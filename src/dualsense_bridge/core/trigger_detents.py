"""Opt-in Trigger-Synchronized VCM Micro-Detent waveform synthesizer (Layer 3)."""

from __future__ import annotations

import math
import operator
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, fields
from typing import Any

from dualsense_bridge.protocol.constants import USB_AUDIO_SAMPLE_RATE
from dualsense_bridge.protocol.reports import InputState

_MIN_POS, _MAX_POS, _MIN_SPACING, _MAX_DETENTS = 16, 245, 12, 8
_MIN_HYST, _MAX_HYST, _MIN_SR, _MAX_SR, _MAX_PULSES = 2, 32, 1_000, 768_000, 4
_RELEASE_SCALE, _DECAY_MULT, _TIME_EPS_S, _PULSE_END_EPS_S = 0.7, 5.0, 1e-9, 1e-12
_FLOAT_BOUNDS: tuple[tuple[str, float, float], ...] = (
    ("strength", 0.05, 1.0), ("pulse_ms", 4.0, 30.0),
    ("pulse_hz", 60.0, 320.0), ("cooldown_ms", 10.0, 250.0),
)


def _require_bool(name: str, value: object) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a bool, got {type(value).__name__}")
    return value


def _require_int(name: str, value: object, low: int, high: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int (not {type(value).__name__})")
    if value < low or (high is not None and value > high):
        raise ValueError(f"{name} out of range: {value}")
    return value


def _require_finite_float(
    name: str, value: object, low: float | None = None, high: float | None = None
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric (not {type(value).__name__})")
    try:
        fval = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(fval):
        raise ValueError(f"{name} must be finite, got {value!r}")
    if (low is not None and fval < low) or (high is not None and fval > high):
        raise ValueError(f"{name} out of range [{low}, {high}]: {value!r}")
    return fval


def _validate_detent_positions(raw: object) -> tuple[int, ...]:
    if not isinstance(raw, (tuple, list)) or not 1 <= len(raw) <= _MAX_DETENTS:
        raise ValueError(f"detent_positions must be a 1..{_MAX_DETENTS} tuple/list of ints")
    validated: list[int] = []
    for idx, item in enumerate(raw):
        pos = _require_int(f"detent_positions[{idx}]", item, _MIN_POS, _MAX_POS)
        if validated and pos - validated[-1] < _MIN_SPACING:
            raise ValueError(f"detent_positions must ascend with spacing >= {_MIN_SPACING}")
        validated.append(pos)
    return tuple(validated)


def _soft_clip(value: float) -> float:
    return math.tanh(value) if math.isfinite(value) else 0.0


def _parse_stereo_frame(frame: object) -> tuple[float, float]:
    if (
        not isinstance(frame, Sequence)
        or isinstance(frame, (str, bytes, bytearray, memoryview))
        or len(frame) != 2
    ):
        raise ValueError("Each vcm_frames entry must be a 2-element (left, right) sample")
    out: list[float] = []
    for sample in frame:
        if isinstance(sample, bool) or not isinstance(sample, (int, float)):
            raise ValueError(f"vcm_frames sample must be numeric, got {type(sample).__name__}")
        try:
            fv = float(sample)
        except OverflowError:
            fv = 0.0
        out.append(fv if math.isfinite(fv) else 0.0)
    return out[0], out[1]


@dataclass(frozen=True, slots=True)
class TriggerDetentConfig:
    """Validated immutable configuration for opt-in trigger-synchronized VCM micro-detents."""

    enabled: bool = False
    detent_positions: tuple[int, ...] = (96, 176)
    hysteresis: int = 8
    strength: float = 0.65
    pulse_ms: float = 12.0
    pulse_hz: float = 180.0
    fire_on_release: bool = False
    cooldown_ms: float = 25.0

    def __post_init__(self) -> None:
        _require_bool("enabled", self.enabled)
        _require_bool("fire_on_release", self.fire_on_release)
        object.__setattr__(
            self, "detent_positions", _validate_detent_positions(self.detent_positions)
        )
        _require_int("hysteresis", self.hysteresis, _MIN_HYST, _MAX_HYST)
        for field_name, low, high in _FLOAT_BOUNDS:
            val = _require_finite_float(field_name, getattr(self, field_name), low, high)
            object.__setattr__(self, field_name, val)

    def to_dict(self) -> dict[str, Any]:
        """Return a fresh JSON-serializable dictionary representation."""
        return {
            "enabled": self.enabled,
            "detent_positions": list(self.detent_positions),
            "hysteresis": self.hysteresis,
            "strength": self.strength,
            "pulse_ms": self.pulse_ms,
            "pulse_hz": self.pulse_hz,
            "fire_on_release": self.fire_on_release,
            "cooldown_ms": self.cooldown_ms,
        }

    def with_patch(self, patch: Mapping[str, Any]) -> TriggerDetentConfig:
        """Return a validated copy updated with patch keys (strictly rejects unknown keys)."""
        if not isinstance(patch, Mapping):
            raise ValueError("patch must be a mapping")
        unknown = sorted(str(k) for k in patch if not isinstance(k, str) or k not in _CONFIG_KEYS)
        if unknown:
            raise ValueError(f"Unknown trigger_detents config field(s): {', '.join(unknown)}")
        merged = self.to_dict() | dict(patch)
        if isinstance(merged["detent_positions"], list):
            merged["detent_positions"] = tuple(merged["detent_positions"])
        return TriggerDetentConfig(**merged)


_CONFIG_KEYS: frozenset[str] = frozenset(f.name for f in fields(TriggerDetentConfig))


@dataclass(frozen=True, slots=True)
class DetentTickResult:
    """Immutable per-tick detent detection summary for L2 and R2."""

    enabled: bool
    left_fired: tuple[int, ...] = ()
    right_fired: tuple[int, ...] = ()
    left_release_fired: tuple[int, ...] = ()
    right_release_fired: tuple[int, ...] = ()
    active_left_pulses: int = 0
    active_right_pulses: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Return a fresh JSON-serializable dictionary representation."""
        return {
            "enabled": self.enabled,
            "left_fired": list(self.left_fired),
            "right_fired": list(self.right_fired),
            "left_release_fired": list(self.left_release_fired),
            "right_release_fired": list(self.right_release_fired),
            "active_left_pulses": self.active_left_pulses,
            "active_right_pulses": self.active_right_pulses,
        }


_DISABLED_DETENT_RESULT: DetentTickResult = DetentTickResult(False, (), (), (), (), 0, 0)


class _ActivePulse:
    __slots__ = (
        "amp", "decay", "di", "dr", "duration_s", "elapsed_s", "im",
        "phasor_sr", "pulse_hz", "re", "sample_idx", "sr",
    )

    def __init__(self, amp: float, pulse_hz: float, duration_s: float) -> None:
        self.amp, self.pulse_hz, self.duration_s = amp, pulse_hz, duration_s
        self.decay, self.elapsed_s, self.sample_idx = _DECAY_MULT / duration_s, 0.0, 0
        self.sr: int | None = None
        self.re, self.im, self.dr, self.di, self.phasor_sr = amp, 0.0, 0.0, 0.0, 0


class _TriggerChannelState:
    __slots__ = ("armed", "clicks", "last_fire_ts", "last_pos", "pulses")

    def __init__(self, detent_count: int) -> None:
        self.pulses: list[_ActivePulse] = []
        self.armed: list[bool] = [True] * detent_count
        self.last_fire_ts: float | None = None
        self.last_pos: int | None = None
        self.clicks: int = 0

    def sync_armed(
        self, positions: tuple[int, ...], prev: tuple[int, ...] | None = None
    ) -> None:
        pm = dict(zip(prev, self.armed, strict=True)) if prev is not None else {}
        lp = self.last_pos
        self.armed = [pm.get(p, True if lp is None else lp < p) for p in positions]

    def reset(self, detent_count: int) -> None:
        self.armed, self.last_fire_ts, self.last_pos, self.clicks = (
            [True] * detent_count, None, None, 0,
        )
        self.pulses.clear()


def _validate_vcm_planar(
    vcm_frames: Sequence[tuple[float, float]],
) -> tuple[list[float], list[float], bool]:
    isf = math.isfinite
    out_l: list[float] = []
    out_r: list[float] = []
    app_l, app_r = out_l.append, out_r.append
    all_bounded = True
    for frame in vcm_frames:
        if type(frame) is tuple and len(frame) == 2:
            a, b = frame
            if type(a) is float and type(b) is float:
                if -1e300 <= a <= 1e300 and -1e300 <= b <= 1e300:
                    app_l(a)
                    app_r(b)
                    continue
                fa, fb = (a if isf(a) else 0.0), (b if isf(b) else 0.0)
                if not (-1e300 <= fa <= 1e300 and -1e300 <= fb <= 1e300):
                    all_bounded = False
                app_l(fa)
                app_r(fb)
                continue
        pa, pb = _parse_stereo_frame(frame)
        if not (-1e300 <= pa <= 1e300 and -1e300 <= pb <= 1e300):
            all_bounded = False
        app_l(pa)
        app_r(pb)
    return out_l, out_r, all_bounded


def _pulse_end_idx(
    base_idx: int,
    base_t: float,
    num_frames: int,
    sample_rate: int,
    inv_sr: float,
    dur_limit: float,
    exact_sr: bool,
) -> int:
    if exact_sr:
        est = int(dur_limit * sample_rate) - base_idx
        end = 0 if est < 0 else (num_frames if est > num_frames else est)
        while end < num_frames and (base_idx + end) * inv_sr < dur_limit:
            end += 1
        while end > 0 and (base_idx + end - 1) * inv_sr >= dur_limit:
            end -= 1
        return end
    est = int((dur_limit - base_t) * sample_rate)
    end = 0 if est < 0 else (num_frames if est > num_frames else est)
    while end < num_frames and (base_t + end * inv_sr) < dur_limit:
        end += 1
    while end > 0 and (base_t + (end - 1) * inv_sr) >= dur_limit:
        end -= 1
    return end


def _phasor_pulse(
    pulse: _ActivePulse,
    out: list[float] | None,
    num_frames: int,
    end: int,
    t0: float,
    sample_rate: int,
    inv_sr: float,
    omega: float,
    exact_sr: bool,
) -> list[float]:
    if exact_sr and pulse.phasor_sr == sample_rate:
        re, im, dr, di = pulse.re, pulse.im, pulse.dr, pulse.di
    else:
        if exact_sr and pulse.sample_idx == 0:
            re, im = pulse.amp, 0.0
        else:
            env0, ph0 = pulse.amp * math.exp(-pulse.decay * t0), omega * t0
            re, im = env0 * math.cos(ph0), env0 * math.sin(ph0)
        step_env, d_phi = math.exp(-pulse.decay * inv_sr), omega * inv_sr
        dr, di = step_env * math.cos(d_phi), step_env * math.sin(d_phi)
        pulse.dr, pulse.di, pulse.phasor_sr = dr, di, (sample_rate if exact_sr else -1)
    if out is None:
        res: list[float] = []
        app = res.append
        for _ in range(end):
            app(im)
            nxt = re * dr - im * di
            im = re * di + im * dr
            re = nxt
        pulse.re, pulse.im = re, im
        if end < num_frames:
            res.extend([0.0] * (num_frames - end))
        return res
    for idx in range(end):
        out[idx] += im
        nxt = re * dr - im * di
        im = re * di + im * dr
        re = nxt
    pulse.re, pulse.im = re, im
    return out


def _accumulate_pulse(
    pulse: _ActivePulse,
    out: list[float] | None,
    num_frames: int,
    sample_rate: int,
    inv_sr: float,
) -> tuple[bool, list[float]]:
    if pulse.sr is None:
        pulse.sr = sample_rate
    exact_sr = pulse.sr == sample_rate
    if not exact_sr:
        pulse.sr = 0
    base_idx, base_t = pulse.sample_idx, pulse.elapsed_s
    dur_limit = pulse.duration_s - _PULSE_END_EPS_S
    end = _pulse_end_idx(base_idx, base_t, num_frames, sample_rate, inv_sr, dur_limit, exact_sr)
    amp, decay, omega = pulse.amp, pulse.decay, 2.0 * math.pi * pulse.pulse_hz
    if end > 0 and sample_rate <= 96_000:
        t0 = base_idx * inv_sr if exact_sr else base_t
        out = _phasor_pulse(pulse, out, num_frames, end, t0, sample_rate, inv_sr, omega, exact_sr)
    else:
        if out is None:
            out = [0.0] * num_frames
        if end > 0:
            exp_fn, sin_fn = math.exp, math.sin
            for idx in range(end):
                t = (base_idx + idx) * inv_sr if exact_sr else (base_t + idx * inv_sr)
                out[idx] += amp * exp_fn(-decay * t) * sin_fn(omega * t)
    if end < num_frames:
        pulse.elapsed_s = pulse.duration_s
        return False, out
    pulse.sample_idx = base_idx + num_frames if exact_sr else pulse.sample_idx
    pulse.elapsed_s = pulse.sample_idx * inv_sr if exact_sr else base_t + num_frames * inv_sr
    return pulse.elapsed_s < dur_limit, out


def _mix_planar_tanh(
    base_l: Sequence[float],
    base_r: Sequence[float],
    left_raw: list[float] | None,
    right_raw: list[float] | None,
    all_bounded: bool,
) -> tuple[list[float], list[float]]:
    tanh, add = math.tanh, operator.add
    if all_bounded:
        out_l = list(
            map(tanh, map(add, base_l, left_raw)) if left_raw is not None else map(tanh, base_l)
        )
        out_r = list(
            map(tanh, map(add, base_r, right_raw)) if right_raw is not None else map(tanh, base_r)
        )
        return out_l, out_r
    out_l = (
        [_soft_clip(bl + dl) for bl, dl in zip(base_l, left_raw, strict=True)]
        if left_raw is not None
        else [_soft_clip(bl) for bl in base_l]
    )
    out_r = (
        [_soft_clip(br + dr) for br, dr in zip(base_r, right_raw, strict=True)]
        if right_raw is not None
        else [_soft_clip(br) for br in base_r]
    )
    return out_l, out_r


def _render_channel_pulses(
    pulses: list[_ActivePulse], num_frames: int, sample_rate: int
) -> list[float] | None:
    if not pulses:
        return None
    inv_sr = 1.0 / sample_rate
    out: list[float] | None = None
    kept: list[_ActivePulse] = []
    for p in pulses:
        alive, out = _accumulate_pulse(p, out, num_frames, sample_rate, inv_sr)
        if alive:
            kept.append(p)
    pulses[:] = kept
    return out


class TriggerVcmDetentSynthesizer:
    """Thread-safe pure-audio VCM micro-detent synthesizer synchronized to L2/R2 travel."""

    def __init__(self, config: TriggerDetentConfig | None = None) -> None:
        if config is not None and not isinstance(config, TriggerDetentConfig):
            raise ValueError(f"config must be TriggerDetentConfig or None, got {type(config)}")
        self._lock = threading.Lock()
        self._config: TriggerDetentConfig = TriggerDetentConfig() if config is None else config
        n = len(self._config.detent_positions)
        self._left, self._right = _TriggerChannelState(n), _TriggerChannelState(n)
        self._disabled_synced = False

    @property
    def config(self) -> TriggerDetentConfig:
        """Current validated TriggerDetentConfig."""
        with self._lock:
            return self._config

    def update_config(
        self, patch_or_config: TriggerDetentConfig | Mapping[str, Any]
    ) -> TriggerDetentConfig:
        """Update config cleanly while syncing Schmitt states against held trigger positions."""
        if not isinstance(patch_or_config, (TriggerDetentConfig, Mapping)):
            raise ValueError("patch_or_config must be TriggerDetentConfig or Mapping")
        with self._lock:
            old_cfg = self._config
            new_cfg = (
                patch_or_config if isinstance(patch_or_config, TriggerDetentConfig)
                else old_cfg.with_patch(patch_or_config)
            )
            self._config = new_cfg
            self._disabled_synced = False
            if not new_cfg.enabled:
                self._left.pulses.clear()
                self._right.pulses.clear()
            if (new_cfg.detent_positions != old_cfg.detent_positions) or (
                new_cfg.enabled and not old_cfg.enabled
            ):
                prev_pos = old_cfg.detent_positions if old_cfg.enabled else None
                self._left.sync_armed(new_cfg.detent_positions, prev_pos)
                self._right.sync_armed(new_cfg.detent_positions, prev_pos)
            return new_cfg

    def reset(self) -> None:
        """Clear active pulses, Schmitt states, cooldowns, positions, and click counters."""
        with self._lock:
            n = len(self._config.detent_positions)
            self._left.reset(n)
            self._right.reset(n)
            self._disabled_synced = False

    def _try_fire_locked(
        self, ch: _TriggerChannelState, amplitude: float, cfg: TriggerDetentConfig, ts: float
    ) -> bool:
        if ch.last_fire_ts is not None and (ts - ch.last_fire_ts) < (
            cfg.cooldown_ms / 1000.0 - _TIME_EPS_S
        ):
            return False
        if len(ch.pulses) >= _MAX_PULSES:
            ch.pulses.pop(0)
        ch.pulses.append(_ActivePulse(amplitude, cfg.pulse_hz, cfg.pulse_ms / 1000.0))
        ch.last_fire_ts, ch.clicks = ts, ch.clicks + 1
        return True

    def _eval_channel_locked(
        self, ch: _TriggerChannelState, val: int, cfg: TriggerDetentConfig, ts: float
    ) -> tuple[tuple[int, ...], tuple[int, ...]]:
        ch.last_pos = val
        if ch.last_fire_ts is not None and ts < ch.last_fire_ts:
            ch.last_fire_ts = ts
        press_fired, release_fired = [], []
        for idx, pos in enumerate(cfg.detent_positions):
            if ch.armed[idx] and val >= pos:
                ch.armed[idx] = False
                if self._try_fire_locked(ch, cfg.strength, cfg, ts):
                    press_fired.append(pos)
            elif (not ch.armed[idx]) and val <= max(0, pos - cfg.hysteresis):
                ch.armed[idx] = True
                if cfg.fire_on_release and self._try_fire_locked(
                    ch, cfg.strength * _RELEASE_SCALE, cfg, ts
                ):
                    release_fired.append(pos)
        return tuple(press_fired), tuple(release_fired)

    def ingest_input(self, state: InputState, *, now: float | None = None) -> DetentTickResult:
        """Process L2/R2 trigger positions via independent Schmitt detent detectors."""
        if type(state) is not InputState and not isinstance(state, InputState):
            raise ValueError(f"state must be InputState, got {type(state).__name__}")
        explicit_ts = None if now is None else _require_finite_float("now", now)
        if explicit_ts is not None and (
            not math.isfinite(explicit_ts + 0.001) or (explicit_ts + 0.001) <= explicit_ts
        ):
            raise ValueError(f"now must have ms precision, got {now!r}")
        l2_raw, r2_raw = state.l2, state.r2
        l2_val = (
            l2_raw if type(l2_raw) is int and 0 <= l2_raw <= 255
            else max(0, min(255, int(_require_finite_float("l2", l2_raw))))
        )
        r2_val = (
            r2_raw if type(r2_raw) is int and 0 <= r2_raw <= 255
            else max(0, min(255, int(_require_finite_float("r2", r2_raw))))
        )
        with self._lock:
            cfg = self._config
            if not cfg.enabled:
                if (not self._disabled_synced or self._left.last_pos != l2_val
                        or self._right.last_pos != r2_val):
                    self._left.last_pos, self._right.last_pos = l2_val, r2_val
                    self._left.sync_armed(cfg.detent_positions)
                    self._right.sync_armed(cfg.detent_positions)
                    self._disabled_synced = True
                if not self._left.pulses and not self._right.pulses:
                    return _DISABLED_DETENT_RESULT
                return DetentTickResult(
                    False, (), (), (), (), len(self._left.pulses), len(self._right.pulses)
                )
            ts = time.monotonic() if explicit_ts is None else explicit_ts
            l_press, l_rel = self._eval_channel_locked(self._left, l2_val, cfg, ts)
            r_press, r_rel = self._eval_channel_locked(self._right, r2_val, cfg, ts)
            return DetentTickResult(
                True, l_press, r_press, l_rel, r_rel,
                len(self._left.pulses), len(self._right.pulses),
            )

    def render_vcm_frames(
        self, num_frames: int, *, sample_rate: int = USB_AUDIO_SAMPLE_RATE
    ) -> list[tuple[float, float]]:
        """Synthesize damped-sinusoid stereo VCM frames in [-1.0, 1.0] (L2->ch0, R2->ch1)."""
        count = _require_int("num_frames", num_frames, 0, _MAX_SR)
        sr = _require_int("sample_rate", sample_rate, _MIN_SR, _MAX_SR)
        if count == 0:
            return []
        with self._lock:
            if not self._config.enabled or (not self._left.pulses and not self._right.pulses):
                return [(0.0, 0.0)] * count
            left_raw = _render_channel_pulses(self._left.pulses, count, sr)
            right_raw = _render_channel_pulses(self._right.pulses, count, sr)
        tanh = math.tanh
        if left_raw is None and right_raw is None:
            return [(0.0, 0.0)] * count
        if left_raw is None and right_raw is not None:
            return [(0.0, tanh(rv)) for rv in right_raw]
        if right_raw is None and left_raw is not None:
            return [(tanh(lv), 0.0) for lv in left_raw]
        return [
            (tanh(lv), tanh(rv))
            for lv, rv in zip(left_raw or (), right_raw or (), strict=True)
        ]

    def mix_into_vcm_planar(
        self,
        vcm_l: list[float],
        vcm_r: list[float],
        *,
        sample_rate: int = USB_AUDIO_SAMPLE_RATE,
    ) -> tuple[list[float], list[float]]:
        """Trusted internal planar detent mixer returning inputs unchanged when idle."""
        count = len(vcm_l)
        if count == 0:
            return vcm_l, vcm_r
        with self._lock:
            if not self._config.enabled or (not self._left.pulses and not self._right.pulses):
                return vcm_l, vcm_r
            left_raw = _render_channel_pulses(self._left.pulses, count, sample_rate)
            right_raw = _render_channel_pulses(self._right.pulses, count, sample_rate)
        return _mix_planar_tanh(vcm_l, vcm_r, left_raw, right_raw, True)

    def mix_into_vcm(
        self, vcm_frames: Sequence[tuple[float, float]], *, sample_rate: int = USB_AUDIO_SAMPLE_RATE
    ) -> list[tuple[float, float]]:
        """Mix active detent clicks additively into stereo VCM frames with tanh soft-clamp."""
        if not isinstance(vcm_frames, Sequence) or isinstance(
            vcm_frames, (str, bytes, bytearray, memoryview)
        ):
            raise ValueError("vcm_frames must be a Sequence of (left, right) tuples")
        sr, count = _require_int("sample_rate", sample_rate, _MIN_SR, _MAX_SR), len(vcm_frames)
        if count == 0:
            return vcm_frames if isinstance(vcm_frames, list) else []
        with self._lock:
            if not self._config.enabled or (not self._left.pulses and not self._right.pulses):
                return vcm_frames if isinstance(vcm_frames, list) else list(vcm_frames)
            base_l, base_r, all_bounded = _validate_vcm_planar(vcm_frames)
            left_raw = _render_channel_pulses(self._left.pulses, count, sr)
            right_raw = _render_channel_pulses(self._right.pulses, count, sr)
        out_l, out_r = _mix_planar_tanh(base_l, base_r, left_raw, right_raw, all_bounded)
        return list(zip(out_l, out_r, strict=True))

    def get_status(self) -> dict[str, Any]:
        """Return a fresh JSON-serializable status snapshot."""
        with self._lock:
            return {
                "enabled": self._config.enabled, "config": self._config.to_dict(),
                "left_clicks": self._left.clicks, "right_clicks": self._right.clicks,
                "active_left_pulses": len(self._left.pulses),
                "active_right_pulses": len(self._right.pulses),
            }


__all__ = ["DetentTickResult", "TriggerDetentConfig", "TriggerVcmDetentSynthesizer"]
