"""Dynamic DualSense lightbar effects controller with BT bandwidth guard (Layer 3)."""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from dualsense_bridge.transport.base import ConnectionMode

DynamicLightbarMode = Literal["static", "battery", "charging_pulse", "audio_reactive"]
VALID_DYNAMIC_LIGHTBAR_MODES: frozenset[str] = frozenset(
    {"static", "battery", "charging_pulse", "audio_reactive"}
)

_CONFIG_KEYS: frozenset[str] = frozenset(
    {"mode", "brightness", "bt_max_hz", "usb_max_hz", "min_channel_delta"}
)
_MODE_ALIASES: dict[str, ConnectionMode] = {
    "usb": "usb", "bluetooth": "bluetooth", "bt": "bluetooth", "mock": "mock",
}
_RATE_WINDOW_S: float = 1.0
_TIME_EPSILON_S: float = 1e-9
_AUDIO_ATTACK_ALPHA, _AUDIO_RELEASE_ALPHA = 0.45, 0.18

_RGB_GREEN, _RGB_AMBER, _RGB_RED = (0, 240, 48), (255, 165, 0), (255, 24, 16)
_RGB_CHARGE_AMBER, _RGB_CHARGE_CYAN, _RGB_EMERALD = (255, 160, 16), (0, 210, 255), (0, 224, 112)
_RGB_AUDIO_IDLE, _RGB_AUDIO_MID, _RGB_AUDIO_PEAK = (12, 24, 72), (0, 220, 255), (255, 32, 210)


def _require_int_in_range(name: str, value: object, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int, got {type(value).__name__}")
    if not low <= value <= high:
        raise ValueError(f"{name} must be in [{low}, {high}], got {value}")
    return value


def _require_float_in_range(name: str, value: object, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric, got {type(value).__name__}")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(val) or not low <= val <= high:
        raise ValueError(f"{name} must be finite in [{low}, {high}], got {value!r}")
    return val


def _normalize_connection_mode(mode: object) -> ConnectionMode:
    if not isinstance(mode, str):
        raise ValueError(f"connection_mode must be a str, got {type(mode).__name__}")
    resolved = _MODE_ALIASES.get(mode)
    if resolved is None:
        resolved = _MODE_ALIASES.get(mode.strip().lower())
    if resolved is None:
        raise ValueError(f"Unsupported connection_mode: {mode!r}")
    return resolved


def _validate_explicit_timestamp(now: object) -> float:
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"now must be numeric or None, got {type(now).__name__}")
    try:
        ts = float(now)
    except OverflowError as exc:
        raise ValueError("now numeric value exceeds float range") from exc
    if not math.isfinite(ts):
        raise ValueError(f"now must be a finite timestamp, got {now!r}")
    return ts


def _sanitize_audio_level(name: str, value: object) -> float:
    if type(value) is float:
        if value <= 0.0 or not math.isfinite(value):
            return 0.0
        return 1.0 if value >= 1.0 else value
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric, got {type(value).__name__}")
    try:
        val = float(value)
    except OverflowError:
        return 0.0
    if not math.isfinite(val) or val <= 0.0:
        return 0.0
    return 1.0 if val >= 1.0 else val


def _clamp_u8(value: float) -> int:
    if not math.isfinite(value) or value <= 0.0:
        return 0
    return 255 if value >= 255.0 else round(value)


def _lerp_rgb(
    a: tuple[int, int, int], b: tuple[int, int, int], t: float
) -> tuple[float, float, float]:
    k = 0.0 if t <= 0.0 else (1.0 if t >= 1.0 else t)
    return (a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k, a[2] + (b[2] - a[2]) * k)


def _scale_rgb(
    rgb: tuple[float, float, float] | tuple[int, int, int], scale: float
) -> tuple[int, int, int]:
    return (_clamp_u8(rgb[0] * scale), _clamp_u8(rgb[1] * scale), _clamp_u8(rgb[2] * scale))


def _battery_rgb(battery_percent: int, ts: float, brightness: float) -> tuple[int, int, int]:
    pct = max(0, min(100, battery_percent))
    if pct >= 40:
        return _scale_rgb(_lerp_rgb(_RGB_AMBER, _RGB_GREEN, (pct - 40) / 60.0), brightness)
    if pct >= 15:
        return _scale_rgb(_lerp_rgb(_RGB_RED, _RGB_AMBER, (pct - 15) / 25.0), brightness)
    pulse = 0.5 + 0.5 * math.sin(2.0 * math.pi * ((ts * 0.6) % 1.0))
    return _scale_rgb((255.0, 18.0, 12.0), (0.35 + 0.65 * pulse) * brightness)


def _charging_pulse_rgb(
    battery_percent: int, battery_status: str, ts: float, brightness: float
) -> tuple[int, int, int]:
    status = battery_status.strip().lower()
    if status == "full":
        return _scale_rgb(_RGB_EMERALD, brightness)
    if status == "charging":
        wave = 0.5 + 0.5 * math.sin(2.0 * math.pi * ((ts * 0.45) % 1.0))
        blended = _lerp_rgb(_RGB_CHARGE_AMBER, _RGB_CHARGE_CYAN, wave)
        return _scale_rgb(blended, (0.65 + 0.35 * wave) * brightness)
    return _battery_rgb(battery_percent, ts, brightness)


def _audio_reactive_rgb(energy: float, brightness: float) -> tuple[int, int, int]:
    level = 0.0 if energy <= 0.0 else (1.0 if energy >= 1.0 else energy)
    if level <= 0.55:
        base = _lerp_rgb(_RGB_AUDIO_IDLE, _RGB_AUDIO_MID, level / 0.55)
    else:
        base = _lerp_rgb(_RGB_AUDIO_MID, _RGB_AUDIO_PEAK, (level - 0.55) / 0.45)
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
        b = _require_float_in_range("brightness", self.brightness, 0.1, 1.0)
        bt = _require_float_in_range("bt_max_hz", self.bt_max_hz, 1.0, 10.0)
        usb = _require_float_in_range("usb_max_hz", self.usb_max_hz, 1.0, 60.0)
        object.__setattr__(self, "brightness", b)
        object.__setattr__(self, "bt_max_hz", bt)
        object.__setattr__(self, "usb_max_hz", usb)
        _require_int_in_range("min_channel_delta", self.min_channel_delta, 1, 32)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode, "brightness": self.brightness, "bt_max_hz": self.bt_max_hz,
            "usb_max_hz": self.usb_max_hz, "min_channel_delta": self.min_channel_delta,
        }

    def with_patch(self, patch: Mapping[str, Any]) -> DynamicLightbarConfig:
        if not isinstance(patch, Mapping):
            raise ValueError("patch must be a mapping")
        unknown = sorted(str(k) for k in patch if not isinstance(k, str) or k not in _CONFIG_KEYS)
        if unknown:
            raise ValueError(f"Unknown led_effects config field(s): {', '.join(unknown)}")
        merged = self.to_dict()
        merged.update(patch)
        return DynamicLightbarConfig(**merged)


@dataclass(frozen=True, slots=True)
class LightbarTickResult:
    """Single-tick output from DynamicLightbarController."""

    rgb: tuple[int, int, int] | None
    should_emit: bool
    mode: DynamicLightbarMode
    rate_limited: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "rgb": list(self.rgb) if self.rgb is not None else None,
            "should_emit": self.should_emit, "mode": self.mode, "rate_limited": self.rate_limited,
        }


_STATIC_TICK_RESULT: LightbarTickResult = LightbarTickResult(None, False, "static", False)


class DynamicLightbarController:
    """Thread-safe dynamic RGB lightbar synthesizer with BT/USB rate & delta guards."""

    def __init__(self, config: DynamicLightbarConfig | None = None) -> None:
        if config is not None and not isinstance(config, DynamicLightbarConfig):
            raise ValueError(
                f"config must be DynamicLightbarConfig or None, got {type(config).__name__}"
            )
        self._lock = threading.Lock()
        self._config: DynamicLightbarConfig = DynamicLightbarConfig() if config is None else config
        self._last_emit_ts: float | None = None
        self._emit_timestamps: deque[float] = deque()
        self._last_emitted_rgb: tuple[int, int, int] | None = None
        self._audio_ema: float = 0.0
        self._emit_count = 0
        self._rate_limited_count = 0
        self._delta_suppressed_count = 0

    @property
    def config(self) -> DynamicLightbarConfig:
        with self._lock:
            return self._config

    def reset(self) -> None:
        """Reset rate-limiter state, EMA energy, and cached RGB emission."""
        with self._lock:
            self._last_emit_ts = None
            self._emit_timestamps.clear()
            self._last_emitted_rgb = None
            self._audio_ema = 0.0
            self._emit_count = 0
            self._rate_limited_count = 0
            self._delta_suppressed_count = 0

    def _status_locked(self) -> dict[str, Any]:
        last = list(self._last_emitted_rgb) if self._last_emitted_rgb is not None else None
        return {
            "config": self._config.to_dict(), "last_rgb": last,
            "audio_ema": round(self._audio_ema, 4), "emit_count": self._emit_count,
            "rate_limited_count": self._rate_limited_count,
            "delta_suppressed_count": self._delta_suppressed_count,
        }

    def get_status(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of controller state and counters."""
        with self._lock:
            return self._status_locked()

    def update_config(self, patch: Mapping[str, Any]) -> dict[str, Any]:
        """Apply a validated config patch; resets rate/delta cache on mode/brightness change."""
        with self._lock:
            old_cfg = self._config
            new_cfg = old_cfg.with_patch(patch)
            self._config = new_cfg
            if new_cfg.mode != old_cfg.mode or new_cfg.brightness != old_cfg.brightness:
                self._last_emit_ts = None
                self._emit_timestamps.clear()
                self._last_emitted_rgb = None
            if new_cfg.mode != "audio_reactive":
                self._audio_ema = 0.0
            return self._status_locked()

    def _compute_rgb_locked(
        self, cfg: DynamicLightbarConfig, battery_percent: int, battery_status: str,
        clean_rms: float, clean_peak: float, ts: float,
    ) -> tuple[int, int, int]:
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
        while self._emit_timestamps and self._emit_timestamps[-1] > ts:
            self._emit_timestamps.pop()
        while self._emit_timestamps and (
            (ts - self._emit_timestamps[0]) >= _RATE_WINDOW_S - _TIME_EPSILON_S
        ):
            self._emit_timestamps.popleft()
        if self._last_emit_ts is None:
            return False
        dt = ts - self._last_emit_ts
        if dt < 0.0:
            self._last_emit_ts = ts
            self._rate_limited_count += 1
            return True
        max_hz = cfg.bt_max_hz if mode == "bluetooth" else cfg.usb_max_hz
        max_in_window = max(1, math.ceil(max_hz - _TIME_EPSILON_S))
        if dt < (1.0 / max_hz) - _TIME_EPSILON_S or len(self._emit_timestamps) >= max_in_window:
            self._rate_limited_count += 1
            return True
        return False

    def _is_delta_suppressed(self, target: tuple[int, int, int], min_delta: int) -> bool:
        prev = self._last_emitted_rgb
        if prev is None:
            return False
        delta = max(abs(target[0] - prev[0]), abs(target[1] - prev[1]), abs(target[2] - prev[2]))
        return delta < min_delta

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
        c_rms, c_peak = _sanitize_audio_level("audio_rms", audio_rms), _sanitize_audio_level(
            "audio_peak", audio_peak
        )
        explicit_ts = None if now is None else _validate_explicit_timestamp(now)
        with self._lock:
            cfg = self._config
            if cfg.mode == "static":
                return _STATIC_TICK_RESULT
            ts = time.monotonic() if explicit_ts is None else explicit_ts
            target = self._compute_rgb_locked(
                cfg, battery_percent, battery_status, c_rms, c_peak, ts
            )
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
    ) -> tuple[int, int, int] | None:
        """Return an RGB tuple when emission is warranted, otherwise None."""
        res = self.tick(
            battery_percent=battery_percent, battery_status=battery_status,
            audio_rms=audio_rms, audio_peak=audio_peak, connection_mode=connection_mode, now=now,
        )
        return res.rgb if res.should_emit else None
