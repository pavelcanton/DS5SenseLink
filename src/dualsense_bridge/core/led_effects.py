"""Dynamic DualSense lightbar effects controller with BT bandwidth guard (Layer 3)."""
from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from dualsense_bridge.transport.base import ConnectionMode

DynamicLightbarMode = Literal["static", "battery", "charging_pulse", "audio_reactive"]
VALID_DYNAMIC_LIGHTBAR_MODES: frozenset[str] = frozenset(
    {"static", "battery", "charging_pulse", "audio_reactive"})
_CONFIG_KEYS: frozenset[str] = frozenset(
    {"mode", "brightness", "bt_max_hz", "usb_max_hz", "min_channel_delta"})
_MODE_ALIASES: dict[str, ConnectionMode] = {
    "usb": "usb", "bluetooth": "bluetooth", "bt": "bluetooth", "mock": "mock"}
_RATE_WINDOW_S, _TIME_EPSILON_S = 1.0, 1e-9
_AUDIO_ATTACK_ALPHA, _AUDIO_RELEASE_ALPHA = 0.45, 0.18
_RGB_GREEN, _RGB_AMBER, _RGB_RED = (0, 240, 48), (255, 165, 0), (255, 24, 16)
_RGB_CHARGE_AMBER, _RGB_CHARGE_CYAN, _RGB_EMERALD = (255, 160, 16), (0, 210, 255), (0, 224, 112)
_RGB_AUDIO_IDLE, _RGB_AUDIO_MID, _RGB_AUDIO_PEAK = (12, 24, 72), (0, 220, 255), (255, 32, 210)
MODE_FLASH_DURATION_S: float = 0.4
MODE_FLASH_COLORS: dict[str, tuple[int, int, int]] = {
    "auto": (0, 210, 255), "fps": (255, 36, 24), "race": (255, 168, 0),
    "story": (156, 72, 255), "eco": (0, 224, 96), "yield": (0, 224, 96)}
_Rgb = tuple[int, int, int]
def _require_int_in_range(name: str, value: object, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError(f"{name} must be int in [{low}, {high}], got {value!r}")
    return value
def _to_finite_float(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric, got {type(value).__name__}")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(val):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return val
def _require_float_in_range(name: str, value: object, low: float, high: float) -> float:
    val = _to_finite_float(name, value)
    if not low <= val <= high:
        raise ValueError(f"{name} must be finite in [{low}, {high}], got {value!r}")
    return val
def _normalize_connection_mode(mode: object) -> ConnectionMode:
    if not isinstance(mode, str):
        raise ValueError(f"connection_mode must be a str, got {type(mode).__name__}")
    resolved = _MODE_ALIASES.get(mode) or _MODE_ALIASES.get(mode.strip().lower())
    if resolved is None:
        raise ValueError(f"Unsupported connection_mode: {mode!r}")
    return resolved
def _validate_explicit_timestamp(now: object) -> float:
    ts = _to_finite_float("now", now)
    if not math.isfinite(ts + 0.001) or (ts + 0.001) <= ts:
        raise ValueError(f"now must have ms precision, got {now!r}")
    return ts
def _sanitize_audio_level(name: str, value: object) -> float:
    if type(value) is float:
        return 0.0 if (value <= 0.0 or not math.isfinite(value)) else min(1.0, value)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric, got {type(value).__name__}")
    try:
        val = float(value)
    except OverflowError:
        return 0.0
    return 0.0 if (not math.isfinite(val) or val <= 0.0) else min(1.0, val)
def _clamp_u8(value: float) -> int:
    return 0 if (not math.isfinite(value) or value <= 0.0) else (
        255 if value >= 255.0 else round(value))
def _lerp_rgb(a: _Rgb, b: _Rgb, t: float) -> tuple[float, float, float]:
    k = 0.0 if t <= 0.0 else (1.0 if t >= 1.0 else t)
    return (a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k, a[2] + (b[2] - a[2]) * k)
def _scale_rgb(rgb: tuple[float, float, float] | _Rgb, scale: float) -> _Rgb:
    return (_clamp_u8(rgb[0] * scale), _clamp_u8(rgb[1] * scale), _clamp_u8(rgb[2] * scale))
def _battery_rgb(battery_percent: int, ts: float, brightness: float) -> _Rgb:
    pct = max(0, min(100, battery_percent))
    if pct >= 40:
        return _scale_rgb(_lerp_rgb(_RGB_AMBER, _RGB_GREEN, (pct - 40) / 60.0), brightness)
    if pct >= 15:
        return _scale_rgb(_lerp_rgb(_RGB_RED, _RGB_AMBER, (pct - 15) / 25.0), brightness)
    pulse = 0.5 + 0.5 * math.sin(2.0 * math.pi * ((ts * 0.6) % 1.0))
    return _scale_rgb((255.0, 18.0, 12.0), (0.35 + 0.65 * pulse) * brightness)
def _charging_pulse_rgb(
    battery_percent: int, battery_status: str, ts: float, brightness: float
) -> _Rgb:
    status = battery_status.strip().lower()
    if status == "full":
        return _scale_rgb(_RGB_EMERALD, brightness)
    if status == "charging":
        wave = 0.5 + 0.5 * math.sin(2.0 * math.pi * ((ts * 0.45) % 1.0))
        return _scale_rgb(_lerp_rgb(_RGB_CHARGE_AMBER, _RGB_CHARGE_CYAN, wave),
                          (0.65 + 0.35 * wave) * brightness)
    return _battery_rgb(battery_percent, ts, brightness)
def _audio_reactive_rgb(energy: float, brightness: float) -> _Rgb:
    lvl = 0.0 if energy <= 0.0 else (1.0 if energy >= 1.0 else energy)
    base = (_lerp_rgb(_RGB_AUDIO_IDLE, _RGB_AUDIO_MID, lvl / 0.55) if lvl <= 0.55
            else _lerp_rgb(_RGB_AUDIO_MID, _RGB_AUDIO_PEAK, (lvl - 0.55) / 0.45))
    return _scale_rgb(base, brightness)
@dataclass(frozen=True, slots=True)
class DynamicLightbarConfig:
    """Validated immutable configuration for dynamic lightbar effect synthesis."""
    mode: DynamicLightbarMode = "static"
    brightness: float = 1.0
    bt_max_hz: float = 10.0
    usb_max_hz: float = 30.0
    min_channel_delta: int = 4
    def __post_init__(self) -> None:
        if not isinstance(self.mode, str) or self.mode not in VALID_DYNAMIC_LIGHTBAR_MODES:
            raise ValueError(f"mode must be one of {sorted(VALID_DYNAMIC_LIGHTBAR_MODES)}")
        set_a, rng = object.__setattr__, _require_float_in_range
        set_a(self, "brightness", rng("brightness", self.brightness, 0.1, 1.0))
        set_a(self, "bt_max_hz", rng("bt_max_hz", self.bt_max_hz, 1.0, 10.0))
        set_a(self, "usb_max_hz", rng("usb_max_hz", self.usb_max_hz, 1.0, 60.0))
        _require_int_in_range("min_channel_delta", self.min_channel_delta, 1, 32)
    def to_dict(self) -> dict[str, Any]:
        return {"mode": self.mode, "brightness": self.brightness, "bt_max_hz": self.bt_max_hz,
                "usb_max_hz": self.usb_max_hz, "min_channel_delta": self.min_channel_delta}
    def with_patch(self, patch: Mapping[str, Any]) -> DynamicLightbarConfig:
        if not isinstance(patch, Mapping):
            raise ValueError("patch must be a mapping")
        unknown = sorted(str(k) for k in patch if not isinstance(k, str) or k not in _CONFIG_KEYS)
        if unknown:
            raise ValueError(f"Unknown led_effects config field(s): {', '.join(unknown)}")
        return DynamicLightbarConfig(**(self.to_dict() | dict(patch)))
@dataclass(frozen=True, slots=True)
class LightbarTickResult:
    """Single-tick output from DynamicLightbarController."""
    rgb: _Rgb | None
    should_emit: bool
    mode: DynamicLightbarMode
    rate_limited: bool
    def to_dict(self) -> dict[str, Any]:
        return {"rgb": list(self.rgb) if self.rgb is not None else None, "mode": self.mode,
                "should_emit": self.should_emit, "rate_limited": self.rate_limited}
@dataclass(frozen=True, slots=True)
class ModeFlashResult:
    """Result of a 0.4s hardware-native mode-switch Lightbar pulse + optional VCM tap."""
    active: bool
    mode_id: str
    rgb: _Rgb | None
    vcm_tap_triggered: bool = False
    suppressed_reason: str = ""
    def to_dict(self) -> dict[str, Any]:
        return {"active": self.active, "mode_id": self.mode_id,
                "rgb": list(self.rgb) if self.rgb is not None else None,
                "vcm_tap_triggered": self.vcm_tap_triggered,
                "suppressed_reason": self.suppressed_reason}
_STATIC_TICK_RESULT: LightbarTickResult = LightbarTickResult(None, False, "static", False)
class DynamicLightbarController:
    """Thread-safe dynamic RGB lightbar synthesizer with BT/USB rate & delta guards."""
    def __init__(self, config: DynamicLightbarConfig | None = None) -> None:
        if config is not None and not isinstance(config, DynamicLightbarConfig):
            raise ValueError(f"config must be DynamicLightbarConfig, got {type(config).__name__}")
        self._lock = threading.Lock()
        self._config: DynamicLightbarConfig = DynamicLightbarConfig() if config is None else config
        self._last_emit_ts: float | None = None
        self._emit_timestamps: deque[float] = deque()
        self._last_emitted_rgb: _Rgb | None = None
        self._audio_ema, self._flash_start = 0.0, 0.0
        self._emit_count = self._rate_limited_count = self._delta_suppressed_count = 0
        self._flash_active = self._flash_wall_clock = self._flash_onset_emitted = False
        self._flash_mode: str | None = None
        self._flash_rgb: _Rgb | None = None
        self._flash_until: float | None = None
    @property
    def config(self) -> DynamicLightbarConfig:
        with self._lock:
            return self._config
    def reset(self) -> None:
        """Reset rate-limiter state, EMA energy, flash pulse, and cached RGB emission."""
        with self._lock:
            self._last_emit_ts = self._last_emitted_rgb = None
            self._emit_timestamps.clear()
            self._audio_ema, self._flash_start = 0.0, 0.0
            self._emit_count = self._rate_limited_count = self._delta_suppressed_count = 0
            self._flash_active = self._flash_wall_clock = self._flash_onset_emitted = False
            self._flash_mode = self._flash_rgb = self._flash_until = None
    def clear_flash(self) -> None:
        """Immediately expire any active mode-change Lightbar flash pulse."""
        with self._lock:
            self._flash_active = self._flash_wall_clock = self._flash_onset_emitted = False
            self._flash_mode = self._flash_rgb = self._flash_until = None
    def has_active_flash(self, *, now: float | None = None) -> bool:
        """Return True while a temporary mode-change Lightbar pulse is active."""
        exp_ts = None if now is None else _validate_explicit_timestamp(now)
        with self._lock:
            if not self._flash_active or self._flash_until is None:
                return False
            if exp_ts is None:
                if not self._flash_wall_clock:
                    return True
                if time.monotonic() < self._flash_until - _TIME_EPSILON_S:
                    return True
                self._flash_active = self._flash_wall_clock = False
                self._flash_mode = self._flash_rgb = self._flash_until = None
                return False
            lo, hi = self._flash_start - _TIME_EPSILON_S, self._flash_until - _TIME_EPSILON_S
            return lo <= exp_ts < hi
    def trigger_mode_flash(
        self, mode_id: str, *, yield_active: bool = False, r2: int = 0,
        duration_s: float = MODE_FLASH_DURATION_S, now: float | None = None,
        vcm_tap_cb: Callable[[], Any] | None = None,
    ) -> ModeFlashResult:
        """Trigger a 0.4s Lightbar color pulse + optional VCM tap (blocked on yield or r2>=16)."""
        if not isinstance(mode_id, str) or mode_id.strip().lower() not in MODE_FLASH_COLORS:
            raise ValueError(f"Unsupported mode_id for flash: {mode_id!r}")
        if not isinstance(yield_active, bool):
            raise ValueError("yield_active must be a bool")
        r2_val = _require_int_in_range("r2", r2, 0, 255)
        dur = _require_float_in_range("duration_s", duration_s, 0.05, 2.0)
        if vcm_tap_cb is not None and not callable(vcm_tap_cb):
            raise TypeError("vcm_tap_cb must be callable or None")
        exp_ts = None if now is None else _validate_explicit_timestamp(now)
        key = mode_id.strip().lower()
        if yield_active or r2_val >= 16:
            return ModeFlashResult(False, key, None, False,
                                   "yield_active" if yield_active else "r2_pressed")
        with self._lock:
            ts = time.monotonic() if exp_ts is None else exp_ts
            rgb = _scale_rgb(MODE_FLASH_COLORS[key], self._config.brightness)
            self._flash_active, self._flash_wall_clock = True, (exp_ts is None)
            self._flash_onset_emitted = False
            self._flash_mode, self._flash_rgb = key, rgb
            self._flash_start, self._flash_until = ts, ts + dur
            self._last_emit_ts = self._last_emitted_rgb = None
        if vcm_tap_cb is not None:
            vcm_tap_cb()
        return ModeFlashResult(True, key, rgb, vcm_tap_cb is not None, "")
    def _prune_emit_window_locked(self, ts: float) -> None:
        while self._emit_timestamps and self._emit_timestamps[-1] > ts:
            self._emit_timestamps.pop()
        while (self._emit_timestamps
               and (ts - self._emit_timestamps[0]) >= _RATE_WINDOW_S - _TIME_EPSILON_S):
            self._emit_timestamps.popleft()
    def _eval_flash_locked(
        self, cfg: DynamicLightbarConfig, conn: ConnectionMode, ts: float
    ) -> LightbarTickResult | None:
        if not self._flash_active or self._flash_until is None or self._flash_rgb is None:
            return None
        span = max(0.05, self._flash_until - self._flash_start)
        if self._flash_wall_clock and ts < self._flash_start - _TIME_EPSILON_S:
            self._flash_start, self._flash_until, self._flash_wall_clock = ts, ts + span, False
        if ts >= self._flash_until - _TIME_EPSILON_S or ts < self._flash_start - _TIME_EPSILON_S:
            self._flash_active = self._flash_wall_clock = self._flash_onset_emitted = False
            self._flash_mode = self._flash_rgb = self._flash_until = self._last_emitted_rgb = None
            return None
        prog = min(1.0, max(0.0, (ts - self._flash_start) / span))
        rgb = _scale_rgb(self._flash_rgb, max(0.3, 1.0 - 0.65 * prog))
        if self._flash_onset_emitted:
            if self._check_rate_limit_locked(cfg, conn, ts):
                return LightbarTickResult(self._last_emitted_rgb, False, cfg.mode, True)
            if self._is_delta_suppressed(rgb, cfg.min_channel_delta):
                self._delta_suppressed_count += 1
                return LightbarTickResult(self._last_emitted_rgb, False, cfg.mode, False)
        else:
            self._prune_emit_window_locked(ts)
            self._flash_onset_emitted = True
        self._last_emitted_rgb, self._last_emit_ts = rgb, ts
        self._emit_timestamps.append(ts)
        self._emit_count += 1
        return LightbarTickResult(rgb, True, cfg.mode, False)
    def _status_locked(self) -> dict[str, Any]:
        return {"config": self._config.to_dict(),
                "last_rgb": list(self._last_emitted_rgb) if self._last_emitted_rgb else None,
                "audio_ema": round(self._audio_ema, 4), "emit_count": self._emit_count,
                "rate_limited_count": self._rate_limited_count,
                "delta_suppressed_count": self._delta_suppressed_count}
    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return self._status_locked()
    def update_config(self, patch: Mapping[str, Any]) -> dict[str, Any]:
        """Apply a validated config patch; resets rate/delta cache on mode/brightness change."""
        with self._lock:
            old_cfg, new_cfg = self._config, self._config.with_patch(patch)
            self._config = new_cfg
            if new_cfg.mode != old_cfg.mode or new_cfg.brightness != old_cfg.brightness:
                self._last_emit_ts = self._last_emitted_rgb = None
                self._emit_timestamps.clear()
            if new_cfg.mode != "audio_reactive":
                self._audio_ema = 0.0
            return self._status_locked()
    def _compute_rgb_locked(
        self, cfg: DynamicLightbarConfig, battery_percent: int, battery_status: str,
        clean_rms: float, clean_peak: float, ts: float,
    ) -> _Rgb:
        if cfg.mode == "battery":
            return _battery_rgb(battery_percent, ts, cfg.brightness)
        if cfg.mode == "charging_pulse":
            return _charging_pulse_rgb(battery_percent, battery_status, ts, cfg.brightness)
        raw_energy = min(1.0, max(0.0, 0.45 * clean_rms + 0.55 * clean_peak))
        alpha = _AUDIO_ATTACK_ALPHA if raw_energy >= self._audio_ema else _AUDIO_RELEASE_ALPHA
        next_ema = (1.0 - alpha) * self._audio_ema + alpha * raw_energy
        self._audio_ema = next_ema if math.isfinite(next_ema) else 0.0
        return _audio_reactive_rgb(self._audio_ema, cfg.brightness)
    def _check_rate_limit_locked(
        self, cfg: DynamicLightbarConfig, mode: ConnectionMode, ts: float
    ) -> bool:
        self._prune_emit_window_locked(ts)
        if self._last_emit_ts is None:
            return False
        if (dt := ts - self._last_emit_ts) < 0.0:
            self._last_emit_ts = ts
            self._rate_limited_count += 1
            return True
        max_hz = cfg.bt_max_hz if mode == "bluetooth" else cfg.usb_max_hz
        max_in_win = max(1, math.ceil(max_hz - _TIME_EPSILON_S))
        if dt < (1.0 / max_hz) - _TIME_EPSILON_S or len(self._emit_timestamps) >= max_in_win:
            self._rate_limited_count += 1
            return True
        return False
    def _is_delta_suppressed(self, target: _Rgb, min_delta: int) -> bool:
        if (prev := self._last_emitted_rgb) is None:
            return False
        return max(abs(target[0] - prev[0]), abs(target[1] - prev[1]),
                   abs(target[2] - prev[2])) < min_delta
    def tick(
        self, *, battery_percent: int, battery_status: str, audio_rms: float = 0.0,
        audio_peak: float = 0.0, connection_mode: ConnectionMode = "usb", now: float | None = None,
    ) -> LightbarTickResult:
        """Synthesize the next lightbar RGB tick under transport rate and delta guards."""
        if isinstance(battery_percent, bool) or not isinstance(battery_percent, int):
            raise ValueError(f"battery_percent must be int, got {type(battery_percent).__name__}")
        if not isinstance(battery_status, str):
            raise ValueError(f"battery_status must be str, got {type(battery_status).__name__}")
        conn = _normalize_connection_mode(connection_mode)
        c_rms = _sanitize_audio_level("audio_rms", audio_rms)
        c_peak = _sanitize_audio_level("audio_peak", audio_peak)
        explicit_ts = None if now is None else _validate_explicit_timestamp(now)
        with self._lock:
            cfg = self._config
            ts = time.monotonic() if explicit_ts is None else explicit_ts
            if self._flash_active and (f_res := self._eval_flash_locked(cfg, conn, ts)) is not None:
                return f_res
            if cfg.mode == "static":
                return _STATIC_TICK_RESULT
            target = self._compute_rgb_locked(
                cfg, battery_percent, battery_status, c_rms, c_peak, ts)
            if self._check_rate_limit_locked(cfg, conn, ts):
                return LightbarTickResult(self._last_emitted_rgb, False, cfg.mode, True)
            if self._is_delta_suppressed(target, cfg.min_channel_delta):
                self._delta_suppressed_count += 1
                return LightbarTickResult(self._last_emitted_rgb, False, cfg.mode, False)
            self._last_emitted_rgb, self._last_emit_ts = target, ts
            self._emit_timestamps.append(ts)
            self._emit_count += 1
            return LightbarTickResult(target, True, cfg.mode, False)
    def evaluate(
        self, *, battery_percent: int, battery_status: str, audio_rms: float = 0.0,
        audio_peak: float = 0.0, connection_mode: ConnectionMode = "usb", now: float | None = None,
    ) -> _Rgb | None:
        res = self.tick(
            battery_percent=battery_percent, battery_status=battery_status, audio_rms=audio_rms,
            audio_peak=audio_peak, connection_mode=connection_mode, now=now)
        return res.rgb if res.should_emit else None
