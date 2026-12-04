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
    ("strength", 0.05, 1.0), ("pulse_ms", 4.0, 30.0), ("pulse_hz", 60.0, 320.0), ("cooldown_ms", 10.0, 250.0))  # noqa: E501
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
def _require_finite_float(name: str, value: object, lo: float | None = None, hi: float | None = None) -> float:  # noqa: E501
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric (not {type(value).__name__})")
    try:
        fval = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(fval):
        raise ValueError(f"{name} must be finite, got {value!r}")
    if (lo is not None and fval < lo) or (hi is not None and fval > hi):
        raise ValueError(f"{name} out of range [{lo}, {hi}]: {value!r}")
    return fval
def _validate_detent_positions(raw: object) -> tuple[int, ...]:
    if not isinstance(raw, (tuple, list)) or not 1 <= len(raw) <= _MAX_DETENTS:
        raise ValueError(f"detent_positions must be a 1..{_MAX_DETENTS} tuple/list of ints")
    out: list[int] = []
    for idx, item in enumerate(raw):
        pos = _require_int(f"detent_positions[{idx}]", item, _MIN_POS, _MAX_POS)
        if out and pos - out[-1] < _MIN_SPACING:
            raise ValueError(f"detent_positions must ascend with spacing >= {_MIN_SPACING}")
        out.append(pos)
    return tuple(out)
def _soft_clip(value: float) -> float:
    return math.tanh(value) if math.isfinite(value) else 0.0
def _parse_stereo_frame(frame: object) -> tuple[float, float]:
    if (not isinstance(frame, Sequence)
            or isinstance(frame, (str, bytes, bytearray, memoryview)) or len(frame) != 2):
        raise ValueError("Each vcm_frames entry must be a 2-element (left, right) sample")
    res: list[float] = []
    for sample in frame:
        if isinstance(sample, bool) or not isinstance(sample, (int, float)):
            raise ValueError(f"vcm_frames sample must be numeric, got {type(sample).__name__}")
        try:
            fv = float(sample)
        except OverflowError:
            fv = 0.0
        res.append(fv if math.isfinite(fv) else 0.0)
    return res[0], res[1]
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
        object.__setattr__(self, "detent_positions", _validate_detent_positions(self.detent_positions))  # noqa: E501
        _require_int("hysteresis", self.hysteresis, _MIN_HYST, _MAX_HYST)
        for name, lo, hi in _FLOAT_BOUNDS:
            object.__setattr__(self, name, _require_finite_float(name, getattr(self, name), lo, hi))
    def to_dict(self) -> dict[str, Any]:
        return {"enabled": self.enabled, "detent_positions": list(self.detent_positions),
                "hysteresis": self.hysteresis, "strength": self.strength,
                "pulse_ms": self.pulse_ms, "pulse_hz": self.pulse_hz,
                "fire_on_release": self.fire_on_release, "cooldown_ms": self.cooldown_ms}
    def with_patch(self, patch: Mapping[str, Any]) -> TriggerDetentConfig:
        if not isinstance(patch, Mapping):
            raise ValueError("patch must be a mapping")
        if bad := sorted(str(k) for k in patch if not isinstance(k, str) or k not in _CONFIG_KEYS):
            raise ValueError(f"Unknown trigger_detents config field(s): {', '.join(bad)}")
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
        return {
            "enabled": self.enabled, "left_fired": list(self.left_fired),
            "right_fired": list(self.right_fired), "left_release_fired": list(self.left_release_fired),  # noqa: E501
            "right_release_fired": list(self.right_release_fired),
            "active_left_pulses": self.active_left_pulses,
            "active_right_pulses": self.active_right_pulses,
        }
_DISABLED_DETENT_RESULT: DetentTickResult = DetentTickResult(False, (), (), (), (), 0, 0)
class _ActivePulse:
    __slots__ = ("amp", "decay", "di", "dr", "duration_s", "elapsed_s", "im", "phasor_sr", "pulse_hz", "re", "sample_idx", "sr")  # noqa: E501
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
    def sync_armed(self, positions: tuple[int, ...], prev: tuple[int, ...] | None = None) -> None:
        pm = dict(zip(prev, self.armed, strict=True)) if prev is not None else {}
        lp = self.last_pos
        self.armed = [pm.get(p, True if lp is None else lp < p) for p in positions]
    def reset(self, detent_count: int) -> None:
        self.armed, self.last_fire_ts, self.last_pos, self.clicks = [True] * detent_count, None, None, 0  # noqa: E501
        self.pulses.clear()

def _validate_vcm_planar(vcm: Sequence[tuple[float, float]]) -> tuple[list[float], list[float], bool]:  # noqa: E501
    isf, bounded = math.isfinite, True
    out_l: list[float] = []
    out_r: list[float] = []
    al, ar = out_l.append, out_r.append
    for fr in vcm:
        if type(fr) is tuple and len(fr) == 2 and type(fr[0]) is float and type(fr[1]) is float:
            a, b = fr
            if not (-1e300 <= a <= 1e300 and -1e300 <= b <= 1e300):
                a, b = (a if isf(a) else 0.0), (b if isf(b) else 0.0)
                bounded = bounded and (-1e300 <= a <= 1e300 and -1e300 <= b <= 1e300)
            al(a)
            ar(b)
            continue
        pa, pb = _parse_stereo_frame(fr)
        bounded = bounded and (-1e300 <= pa <= 1e300 and -1e300 <= pb <= 1e300)
        al(pa)
        ar(pb)
    return out_l, out_r, bounded
def _phasor_pulse(
    p: _ActivePulse, out: list[float] | None, n: int, end: int,
    t0: float, sr: int, inv_sr: float, omega: float, ex: bool,
) -> list[float]:
    if ex and p.phasor_sr == sr:
        re, im, dr, di = p.re, p.im, p.dr, p.di
    else:
        if ex and p.sample_idx == 0:
            re, im = p.amp, 0.0
        else:
            env0, ph0 = p.amp * math.exp(-p.decay * t0), omega * t0
            re, im = env0 * math.cos(ph0), env0 * math.sin(ph0)
        se, dp = math.exp(-p.decay * inv_sr), omega * inv_sr
        dr, di = se * math.cos(dp), se * math.sin(dp)
        p.dr, p.di, p.phasor_sr = dr, di, (sr if ex else -1)
    buf = [0.0] * n if out is None else out
    for idx in range(end):
        buf[idx] += im
        re, im = re * dr - im * di, re * di + im * dr
    p.re, p.im = re, im
    return buf
def _accumulate_pulse(p: _ActivePulse, out: list[float] | None, n: int, sr: int, inv_sr: float) -> tuple[bool, list[float]]:  # noqa: E501
    p.sr = sr if p.sr is None else p.sr
    ex = p.sr == sr
    p.sr = p.sr if ex else 0
    b_idx, b_t, lim = p.sample_idx, p.elapsed_s, p.duration_s - _PULSE_END_EPS_S
    est = (int(lim * sr) - b_idx) if ex else int((lim - b_t) * sr)
    end = 0 if est < 0 else (n if est > n else est)
    while end < n and ((b_idx + end) * inv_sr if ex else b_t + end * inv_sr) < lim:
        end += 1
    while end > 0 and ((b_idx + end - 1) * inv_sr if ex else b_t + (end - 1) * inv_sr) >= lim:
        end -= 1
    amp, dec, omega = p.amp, p.decay, 2.0 * math.pi * p.pulse_hz
    if end > 0 and sr <= 96_000:
        out = _phasor_pulse(p, out, n, end, b_idx * inv_sr if ex else b_t, sr, inv_sr, omega, ex)
    else:
        out = [0.0] * n if out is None else out
        exp_fn, sin_fn = math.exp, math.sin
        for idx in range(end):
            t = (b_idx + idx) * inv_sr if ex else (b_t + idx * inv_sr)
            out[idx] += amp * exp_fn(-dec * t) * sin_fn(omega * t)
    if end < n:
        p.elapsed_s = p.duration_s
        return False, out
    p.sample_idx = b_idx + n if ex else p.sample_idx
    p.elapsed_s = p.sample_idx * inv_sr if ex else b_t + n * inv_sr
    return p.elapsed_s < lim, out
def _sanitize_planar_chan(vals: list[float], n: int) -> tuple[list[float], bool]:
    isf, ok, out = math.isfinite, True, list[float]()
    for v in (vals if len(vals) == n else vals[:n]):
        if not (-1e300 <= v <= 1e300):
            try:
                fv = v if type(v) is float else float(v)
                v = fv if isf(fv) else 0.0
            except OverflowError:
                v = 0.0
            ok = ok and (-1e300 <= v <= 1e300)
        out.append(v)
    return out, ok
def _pass_or_clip(vals: Sequence[float]) -> list[float]:
    return [v if -1.0 <= v <= 1.0 else _soft_clip(v) for v in vals]
def _mix_planar_tanh(
    bl: Sequence[float], br: Sequence[float], lr: list[float] | None, rr: list[float] | None, ok: bool,  # noqa: E501
) -> tuple[list[float], list[float]]:
    if ok:
        th, add = math.tanh, operator.add
        return (list(map(th, map(add, bl, lr))) if lr is not None else _pass_or_clip(bl),
                list(map(th, map(add, br, rr))) if rr is not None else _pass_or_clip(br))
    return ([_soft_clip(a + d) for a, d in zip(bl, lr, strict=True)]
            if lr is not None else _pass_or_clip(bl),
            [_soft_clip(a + d) for a, d in zip(br, rr, strict=True)]
            if rr is not None else _pass_or_clip(br))
def _render_channel_pulses(pulses: list[_ActivePulse], n: int, sr: int) -> list[float] | None:
    if not pulses:
        return None
    inv_sr, out, kept = 1.0 / sr, None, []
    for p in pulses:
        alive, out = _accumulate_pulse(p, out, n, sr, inv_sr)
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
        self._left, self._right, self._disabled_synced = (
            _TriggerChannelState(n), _TriggerChannelState(n), False)
    @property
    def config(self) -> TriggerDetentConfig:
        with self._lock:
            return self._config
    def update_config(self, patch_or_config: TriggerDetentConfig | Mapping[str, Any]) -> TriggerDetentConfig:  # noqa: E501
        if not isinstance(patch_or_config, (TriggerDetentConfig, Mapping)):
            raise ValueError("patch_or_config must be TriggerDetentConfig or Mapping")
        with self._lock:
            old = self._config
            new = (patch_or_config if isinstance(patch_or_config, TriggerDetentConfig)
                   else old.with_patch(patch_or_config))
            self._config, self._disabled_synced = new, False
            if not new.enabled:
                self._left.pulses.clear()
                self._right.pulses.clear()
            if new.detent_positions != old.detent_positions or (new.enabled and not old.enabled):
                prev = old.detent_positions if old.enabled else None
                self._left.sync_armed(new.detent_positions, prev)
                self._right.sync_armed(new.detent_positions, prev)
            return new
    def reset(self) -> None:
        with self._lock:
            n = len(self._config.detent_positions)
            self._left.reset(n)
            self._right.reset(n)
            self._disabled_synced = False
    def _try_fire_locked(self, ch: _TriggerChannelState, amp: float, cfg: TriggerDetentConfig, ts: float) -> bool:  # noqa: E501
        if ch.last_fire_ts is not None and (ts - ch.last_fire_ts) < (cfg.cooldown_ms / 1000.0 - _TIME_EPS_S):  # noqa: E501
            return False
        if len(ch.pulses) >= _MAX_PULSES:
            ch.pulses.pop(0)
        ch.pulses.append(_ActivePulse(amp, cfg.pulse_hz, cfg.pulse_ms / 1000.0))
        ch.last_fire_ts, ch.clicks = ts, ch.clicks + 1
        return True
    def _eval_channel_locked(self, ch: _TriggerChannelState, val: int, cfg: TriggerDetentConfig, ts: float) -> tuple[tuple[int, ...], tuple[int, ...]]:  # noqa: E501
        ch.last_pos = val
        if ch.last_fire_ts is not None and ts < ch.last_fire_ts:
            ch.last_fire_ts = ts
        pf, rf = [], []
        for idx, pos in enumerate(cfg.detent_positions):
            if ch.armed[idx] and val >= pos:
                ch.armed[idx] = False
                if self._try_fire_locked(ch, cfg.strength, cfg, ts):
                    pf.append(pos)
            elif (not ch.armed[idx]) and val <= max(0, pos - cfg.hysteresis):
                ch.armed[idx] = True
                if cfg.fire_on_release and self._try_fire_locked(ch, cfg.strength * _RELEASE_SCALE, cfg, ts):  # noqa: E501
                    rf.append(pos)
        return tuple(pf), tuple(rf)
    def ingest_input(self, state: InputState, *, now: float | None = None) -> DetentTickResult:
        if type(state) is not InputState and not isinstance(state, InputState):
            raise ValueError(f"state must be InputState, got {type(state).__name__}")
        ex_ts = None if now is None else _require_finite_float("now", now)
        if ex_ts is not None and (not math.isfinite(ex_ts + 0.001) or (ex_ts + 0.001) <= ex_ts):
            raise ValueError(f"now must have ms precision, got {now!r}")
        l2_r, r2_r = state.l2, state.r2
        l2_v = (l2_r if type(l2_r) is int and 0 <= l2_r <= 255
                else max(0, min(255, int(_require_finite_float("l2", l2_r)))))
        r2_v = (r2_r if type(r2_r) is int and 0 <= r2_r <= 255
                else max(0, min(255, int(_require_finite_float("r2", r2_r)))))
        with self._lock:
            cfg = self._config
            if not cfg.enabled:
                if (not self._disabled_synced or self._left.last_pos != l2_v
                        or self._right.last_pos != r2_v):
                    self._left.last_pos, self._right.last_pos = l2_v, r2_v
                    self._disabled_synced = True
                    self._left.sync_armed(cfg.detent_positions)
                    self._right.sync_armed(cfg.detent_positions)
                lp_n, rp_n = len(self._left.pulses), len(self._right.pulses)
                return (
                    _DISABLED_DETENT_RESULT if not (lp_n or rp_n)
                    else DetentTickResult(False, (), (), (), (), lp_n, rp_n))
            ts = time.monotonic() if ex_ts is None else ex_ts
            lp, lrel = self._eval_channel_locked(self._left, l2_v, cfg, ts)
            rp, rrel = self._eval_channel_locked(self._right, r2_v, cfg, ts)
            return DetentTickResult(
                True, lp, rp, lrel, rrel, len(self._left.pulses), len(self._right.pulses))
    def _render_lr_locked(
        self, count: int, sr: int
    ) -> tuple[list[float] | None, list[float] | None]:
        return (_render_channel_pulses(self._left.pulses, count, sr),
                _render_channel_pulses(self._right.pulses, count, sr))
    def render_vcm_frames(self, num_frames: int, *, sample_rate: int = USB_AUDIO_SAMPLE_RATE) -> list[tuple[float, float]]:  # noqa: E501
        count = _require_int("num_frames", num_frames, 0, _MAX_SR)
        sr = _require_int("sample_rate", sample_rate, _MIN_SR, _MAX_SR)
        if count == 0:
            return []
        with self._lock:
            if not self._config.enabled or (not self._left.pulses and not self._right.pulses):
                return [(0.0, 0.0)] * count
            lr, rr = self._render_lr_locked(count, sr)
        if lr is None and rr is None:
            return [(0.0, 0.0)] * count
        ol, or_ = _mix_planar_tanh([0.0] * count, [0.0] * count, lr, rr, True)
        return list(zip(ol, or_, strict=True))
    def mix_into_vcm_planar(self, vcm_l: list[float], vcm_r: list[float], *, sample_rate: int = USB_AUDIO_SAMPLE_RATE) -> tuple[list[float], list[float]]:  # noqa: E501
        sr, count = _require_int("sample_rate", sample_rate, _MIN_SR, _MAX_SR), min(len(vcm_l), len(vcm_r))  # noqa: E501
        if count == 0:
            return vcm_l, vcm_r
        with self._lock:
            if not self._config.enabled or (not self._left.pulses and not self._right.pulses):
                return vcm_l, vcm_r
            (bl, ok_l), (br, ok_r) = _sanitize_planar_chan(vcm_l, count), _sanitize_planar_chan(vcm_r, count)  # noqa: E501
            lr, rr = self._render_lr_locked(count, sr)
        return _mix_planar_tanh(bl, br, lr, rr, ok_l and ok_r)
    def mix_into_vcm(self, vcm_frames: Sequence[tuple[float, float]], *, sample_rate: int = USB_AUDIO_SAMPLE_RATE) -> list[tuple[float, float]]:  # noqa: E501
        if (not isinstance(vcm_frames, Sequence)
                or isinstance(vcm_frames, (str, bytes, bytearray, memoryview))):
            raise ValueError("vcm_frames must be a Sequence of (left, right) tuples")
        sr, count = _require_int("sample_rate", sample_rate, _MIN_SR, _MAX_SR), len(vcm_frames)
        if count == 0:
            return vcm_frames if isinstance(vcm_frames, list) else []
        with self._lock:
            if not self._config.enabled or (not self._left.pulses and not self._right.pulses):
                return vcm_frames if isinstance(vcm_frames, list) else list(vcm_frames)
            bl, br, bounded = _validate_vcm_planar(vcm_frames)
            lr, rr = self._render_lr_locked(count, sr)
        ol, or_ = _mix_planar_tanh(bl, br, lr, rr, bounded)
        return list(zip(ol, or_, strict=True))
    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._config.enabled, "config": self._config.to_dict(),
                "left_clicks": self._left.clicks, "right_clicks": self._right.clicks,
                "active_left_pulses": len(self._left.pulses),
                "active_right_pulses": len(self._right.pulses),
            }
__all__ = ["DetentTickResult", "TriggerDetentConfig", "TriggerVcmDetentSynthesizer"]
