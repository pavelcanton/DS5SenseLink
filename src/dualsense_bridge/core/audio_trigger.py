"""Opt-in experimental Audio-to-Trigger (A2T) transient recoil engine (Layer 3)."""

from __future__ import annotations

import math
import threading
import time
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Literal

from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect

AudioTriggerTarget = Literal["r2", "l2", "both"]
AudioTriggerStyle = Literal["recoil_kick", "vibration_burst", "heavy_wall"]

VALID_AUDIO_TRIGGER_TARGETS: frozenset[str] = frozenset({"r2", "l2", "both"})
VALID_AUDIO_TRIGGER_STYLES: frozenset[str] = frozenset(
    {"recoil_kick", "vibration_burst", "heavy_wall"}
)
AUDIO_TRIGGER_BADGES: tuple[str, ...] = (
    "opt_in_experimental",
    "official_opcodes_only",
    "bt_rate_guarded",
)

_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "enabled",
        "target",
        "effect_style",
        "threshold",
        "transient_delta",
        "strength",
        "cooldown_ms",
        "pulse_ms",
        "bt_max_hz",
        "release_safe_gate",
        "require_ads_l2",
    }
)
_TRIGGER_PULL_GATE: int = 16
_ADS_L2_THRESHOLD: int = 96
_MODE_ALIASES: dict[str, str] = {
    "usb": "usb",
    "bluetooth": "bluetooth",
    "bt": "bluetooth",
    "mock": "mock",
}
_EMA_ALPHA: float = 0.12
_USB_MAX_HZ: float = 30.0
_RATE_WINDOW_S: float = 1.0
_TIME_EPSILON_S: float = 1e-9
_NOTES_TEXT: str = (
    "Opt-in experimental Audio-to-Trigger recoil using official trigger opcodes only "
    "(0x21/0x25/0x26) with adaptive EMA floor suppression and transport Hz rate guard."
)


def _require_bool(name: str, value: object) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a bool, got {type(value).__name__}")
    return value


def _require_int_in_range(name: str, value: object, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int (not {type(value).__name__})")
    if not low <= value <= high:
        raise ValueError(f"{name} must be in [{low}, {high}], got {value}")
    return value


def _require_float_in_range(name: str, value: object, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric (not {type(value).__name__})")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(val) or not low <= val <= high:
        raise ValueError(f"{name} must be finite in [{low}, {high}], got {value!r}")
    return val


@dataclass(frozen=True, slots=True)
class AudioTriggerConfig:
    """Validated immutable configuration for opt-in Audio-to-Trigger recoil synthesis."""

    enabled: bool = False
    target: AudioTriggerTarget = "r2"
    effect_style: AudioTriggerStyle = "recoil_kick"
    threshold: float = 0.35
    transient_delta: float = 0.12
    strength: int = 6
    cooldown_ms: int = 160
    pulse_ms: int = 220
    bt_max_hz: float = 10.0
    release_safe_gate: bool = True
    require_ads_l2: bool = False

    def __post_init__(self) -> None:
        _require_bool("enabled", self.enabled)
        _require_bool("release_safe_gate", self.release_safe_gate)
        _require_bool("require_ads_l2", self.require_ads_l2)
        if not isinstance(self.target, str) or self.target not in VALID_AUDIO_TRIGGER_TARGETS:
            raise ValueError(f"target must be one of {sorted(VALID_AUDIO_TRIGGER_TARGETS)}")
        if (
            not isinstance(self.effect_style, str)
            or self.effect_style not in VALID_AUDIO_TRIGGER_STYLES
        ):
            raise ValueError(f"effect_style must be one of {sorted(VALID_AUDIO_TRIGGER_STYLES)}")
        object.__setattr__(
            self, "threshold", _require_float_in_range("threshold", self.threshold, 0.05, 0.95)
        )
        object.__setattr__(
            self,
            "transient_delta",
            _require_float_in_range("transient_delta", self.transient_delta, 0.0, 0.8),
        )
        _require_int_in_range("strength", self.strength, 1, 8)
        _require_int_in_range("cooldown_ms", self.cooldown_ms, 50, 2000)
        _require_int_in_range("pulse_ms", self.pulse_ms, 60, 1000)
        object.__setattr__(
            self, "bt_max_hz", _require_float_in_range("bt_max_hz", self.bt_max_hz, 1.0, 10.0)
        )
        if self.target == "l2" and self.require_ads_l2 and self.release_safe_gate:
            raise ValueError(
                "target='l2' cannot combine require_ads_l2=True with release_safe_gate=True "
                "(use target='r2' or 'both', or disable release_safe_gate)"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "enabled": self.enabled,
            "target": self.target,
            "effect_style": self.effect_style,
            "threshold": self.threshold,
            "transient_delta": self.transient_delta,
            "strength": self.strength,
            "cooldown_ms": self.cooldown_ms,
            "pulse_ms": self.pulse_ms,
            "bt_max_hz": self.bt_max_hz,
            "release_safe_gate": self.release_safe_gate,
            "require_ads_l2": self.require_ads_l2,
        }

    def with_patch(self, patch: Mapping[str, Any]) -> AudioTriggerConfig:
        """Return a validated copy updated with patch keys (strictly rejects unknown keys)."""
        if not isinstance(patch, Mapping):
            raise ValueError("patch must be a mapping")
        unknown = sorted(str(k) for k in patch if not isinstance(k, str) or k not in _CONFIG_KEYS)
        if unknown:
            raise ValueError(f"Unknown audio_trigger config field(s): {', '.join(unknown)}")
        merged = self.to_dict()
        merged.update(patch)
        return AudioTriggerConfig(**merged)


def _sanitize_audio_level(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric (not {type(value).__name__})")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(val):
        return 0.0
    return 0.0 if val <= 0.0 else (1.0 if val >= 1.0 else val)


def _sanitize_trigger_axis(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be finite numeric (not {type(value).__name__})")
    try:
        num = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(num):
        raise ValueError(f"{name} must be finite, got {value!r}")
    if num <= 0.0:
        return 0
    if num >= 255.0:
        return 255
    return int(num)


def _normalize_connection_mode(mode: object) -> str:
    if not isinstance(mode, str):
        raise ValueError(f"connection_mode must be a str, got {type(mode).__name__}")
    resolved = _MODE_ALIASES.get(mode.strip().lower())
    if resolved is None:
        raise ValueError(f"Unsupported connection_mode: {mode!r}")
    return resolved


def _validate_explicit_timestamp(now: float | None) -> float | None:
    if now is None:
        return None
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"now must be numeric or None, got {type(now).__name__}")
    try:
        ts = float(now)
    except OverflowError as exc:
        raise ValueError("now numeric value exceeds float range") from exc
    if not math.isfinite(ts) or not math.isfinite(ts + 0.001) or (ts + 0.001) <= ts:
        raise ValueError(f"now must be a finite timestamp with ms precision, got {now!r}")
    return ts


def _resolve_timestamp(now: float | None) -> float:
    ts = _validate_explicit_timestamp(now)
    return time.monotonic() if ts is None else ts


def _build_official_trigger_command(
    cfg: AudioTriggerConfig, *, skip_left: bool = False
) -> OutputCommand:
    if cfg.effect_style == "recoil_kick":
        effect = TriggerEffect(mode="weapon", position=2, end_position=6, strength=cfg.strength)
    elif cfg.effect_style == "vibration_burst":
        effect = TriggerEffect(
            mode="vibration", position=2, strength=cfg.strength, frequency=32
        )
    else:
        effect = TriggerEffect(mode="feedback", position=3, strength=cfg.strength)
    effect.encode(allow_unofficial=False)
    return OutputCommand(
        left_trigger=effect if (cfg.target in ("l2", "both") and not skip_left) else None,
        right_trigger=effect if cfg.target in ("r2", "both") else None,
        allow_unofficial_triggers=False,
    )


def _transport_max_hz(cfg: AudioTriggerConfig, connection_mode: str) -> float:
    if connection_mode == "bluetooth":
        return cfg.bt_max_hz
    return _USB_MAX_HZ


class AudioToTriggerEngine:
    """Thread-safe transient audio detector driving official-opcode adaptive trigger pulses."""

    def __init__(self, config: AudioTriggerConfig | None = None) -> None:
        if config is not None and not isinstance(config, AudioTriggerConfig):
            raise ValueError(
                f"config must be AudioTriggerConfig or None, got {type(config).__name__}"
            )
        self._lock = threading.Lock()
        self._config: AudioTriggerConfig = AudioTriggerConfig() if config is None else config
        self._ema_floor: float = 0.0
        self._last_rms: float = 0.0
        self._last_peak: float = 0.0
        self._last_pulse_ts: float | None = None
        self._active_until: float | None = None
        self._pulse_count: int = 0
        self._rate_limited_count: int = 0
        self._gear_gated_count: int = 0
        self._pulse_timestamps: deque[float] = deque()

    @property
    def config(self) -> AudioTriggerConfig:
        with self._lock:
            return self._config

    def reset(self) -> None:
        """Reset noise floor, pulse history, and rate-limiter counters."""
        with self._lock:
            self._ema_floor = 0.0
            self._last_rms = 0.0
            self._last_peak = 0.0
            self._last_pulse_ts = None
            self._active_until = None
            self._pulse_count = 0
            self._rate_limited_count = 0
            self._gear_gated_count = 0
            self._pulse_timestamps.clear()

    def clear_active(self) -> None:
        """Clear any active pulse indicator immediately (e.g. when entering HID yield)."""
        with self._lock:
            self._active_until = None

    def _rebase_backward_locked(
        self,
        ts: float,
        cfg: AudioTriggerConfig,
        connection_mode: str,
        had_active_pulse: bool,
        popped_future: bool,
    ) -> None:
        self._active_until = None
        if popped_future and self._pulse_timestamps:
            min_gap = min(cfg.cooldown_ms / 1000.0, 1.0 / _transport_max_hz(cfg, connection_mode))
            if (ts - self._pulse_timestamps[-1]) >= min_gap - _TIME_EPSILON_S:
                self._last_pulse_ts = ts
                self._pulse_timestamps.append(ts)
            else:
                self._last_pulse_ts = self._pulse_timestamps[-1]
        elif popped_future or (had_active_pulse and not self._pulse_timestamps):
            self._last_pulse_ts = ts
            self._pulse_timestamps.append(ts)
        elif self._pulse_timestamps:
            self._last_pulse_ts = self._pulse_timestamps[-1]
        else:
            self._last_pulse_ts = None

    def _prune_window_locked(
        self, ts: float, cfg: AudioTriggerConfig, connection_mode: str
    ) -> None:
        had_active_pulse = bool(self._pulse_timestamps)
        popped_future = False
        while self._pulse_timestamps and self._pulse_timestamps[-1] > ts:
            self._pulse_timestamps.pop()
            popped_future = True
        while self._pulse_timestamps and (
            (ts - self._pulse_timestamps[0]) >= _RATE_WINDOW_S - _TIME_EPSILON_S
        ):
            self._pulse_timestamps.popleft()
        if self._last_pulse_ts is not None and ts < self._last_pulse_ts:
            self._rebase_backward_locked(ts, cfg, connection_mode, had_active_pulse, popped_future)

    def _status_locked(self, *, connection_mode: str, ts: float) -> dict[str, Any]:
        cfg = self._config
        not_before_pulse = self._last_pulse_ts is None or ts >= self._last_pulse_ts
        active = bool(
            cfg.enabled
            and self._active_until is not None
            and ts < self._active_until
            and not_before_pulse
        )
        return {
            "config": cfg.to_dict(),
            "active": active,
            "active_until": (
                self._active_until if (active and self._active_until is not None) else 0.0
            ),
            "pulse_count": self._pulse_count,
            "last_peak": round(self._last_peak, 4),
            "last_rms": round(self._last_rms, 4),
            "ema_floor": round(self._ema_floor, 4),
            "rate_limited_count": self._rate_limited_count,
            "gear_gated_count": self._gear_gated_count,
            "max_hz": _transport_max_hz(cfg, connection_mode),
            "badges": list(AUDIO_TRIGGER_BADGES),
            "notes": _NOTES_TEXT,
        }

    def get_status(
        self, *, connection_mode: str = "mock", now: float | None = None
    ) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of Audio-to-Trigger state and guardrails."""
        conn = _normalize_connection_mode(connection_mode)
        exp_ts = _validate_explicit_timestamp(now)
        with self._lock:
            ts = time.monotonic() if exp_ts is None else exp_ts
            return self._status_locked(connection_mode=conn, ts=ts)

    def update_config(
        self,
        patch: Mapping[str, Any],
        *,
        connection_mode: str = "mock",
        now: float | None = None,
    ) -> dict[str, Any]:
        """Apply a validated partial config update and return updated status."""
        conn = _normalize_connection_mode(connection_mode)
        exp_ts = _validate_explicit_timestamp(now)
        with self._lock:
            ts = time.monotonic() if exp_ts is None else exp_ts
            new_cfg = self._config.with_patch(patch)
            self._config = new_cfg
            if not new_cfg.enabled:
                self._active_until = None
            return self._status_locked(connection_mode=conn, ts=ts)

    def _check_fire_allowed_locked(
        self, cfg: AudioTriggerConfig, connection_mode: str, ts: float
    ) -> bool:
        cooldown_s = cfg.cooldown_ms / 1000.0
        if (
            self._last_pulse_ts is not None
            and (ts - self._last_pulse_ts) < cooldown_s - _TIME_EPSILON_S
        ):
            return False
        max_hz = _transport_max_hz(cfg, connection_mode)
        min_interval_s = 1.0 / max_hz
        max_in_window = max(1, math.ceil(max_hz - _TIME_EPSILON_S))
        interval_blocked = (
            self._last_pulse_ts is not None
            and (ts - self._last_pulse_ts) < min_interval_s - _TIME_EPSILON_S
        )
        if interval_blocked or len(self._pulse_timestamps) >= max_in_window:
            self._rate_limited_count += 1
            return False
        return True

    @staticmethod
    def _is_gear_gated(cfg: AudioTriggerConfig, l2: int, r2: int) -> bool:
        if not cfg.release_safe_gate:
            return False
        if cfg.target == "r2" or (cfg.target == "both" and cfg.require_ads_l2):
            return r2 >= _TRIGGER_PULL_GATE
        if cfg.target == "l2":
            return l2 >= _TRIGGER_PULL_GATE
        return l2 >= _TRIGGER_PULL_GATE or r2 >= _TRIGGER_PULL_GATE

    def evaluate_sample(
        self,
        rms: float,
        peak: float,
        *,
        connection_mode: str = "mock",
        now: float | None = None,
        l2: int | float = 0,
        r2: int | float = 0,
    ) -> tuple[OutputCommand | None, float, dict[str, Any]]:
        """Evaluate an audio RMS/peak sample; return (OutputCommand | None, ttl_s, status)."""
        conn = _normalize_connection_mode(connection_mode)
        clean_rms = _sanitize_audio_level("rms", rms)
        clean_peak = _sanitize_audio_level("peak", peak)
        clean_l2 = _sanitize_trigger_axis("l2", l2)
        clean_r2 = _sanitize_trigger_axis("r2", r2)
        exp_ts = _validate_explicit_timestamp(now)
        with self._lock:
            ts = time.monotonic() if exp_ts is None else exp_ts
            cfg = self._config
            ema_before = self._ema_floor
            self._last_rms = clean_rms
            self._last_peak = clean_peak
            self._ema_floor = (1.0 - _EMA_ALPHA) * ema_before + _EMA_ALPHA * clean_peak
            pulse_s = cfg.pulse_ms / 1000.0
            self._prune_window_locked(ts, cfg, conn)
            is_transient = (
                cfg.enabled
                and clean_peak >= cfg.threshold
                and (clean_peak - ema_before) >= cfg.transient_delta - _TIME_EPSILON_S
            )
            if not is_transient or (cfg.require_ads_l2 and clean_l2 < _ADS_L2_THRESHOLD):
                return None, 0.0, self._status_locked(connection_mode=conn, ts=ts)
            if self._is_gear_gated(cfg, clean_l2, clean_r2):
                self._gear_gated_count += 1
                return None, 0.0, self._status_locked(connection_mode=conn, ts=ts)
            if not self._check_fire_allowed_locked(cfg, conn, ts):
                return None, 0.0, self._status_locked(connection_mode=conn, ts=ts)
            skip_l2 = (
                cfg.target == "both" and cfg.release_safe_gate and clean_l2 >= _TRIGGER_PULL_GATE
            )
            cmd = _build_official_trigger_command(cfg, skip_left=skip_l2)
            self._last_pulse_ts = ts
            self._active_until = ts + pulse_s
            self._pulse_timestamps.append(ts)
            self._pulse_count += 1
            return cmd, pulse_s, self._status_locked(connection_mode=conn, ts=ts)


class A2TReleaseHoldGate:
    """Defer A2T TTL expiry and disable teardown while L2/R2 remains pulled (>= 16)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last_cmd: OutputCommand | None = None
        self._held_left: TriggerEffect | None = None
        self._held_right: TriggerEffect | None = None
        self._displaced_left: TriggerEffect | None = None
        self._displaced_right: TriggerEffect | None = None

    def clear(self) -> None:
        with self._lock:
            self._last_cmd = None
            self._held_left = None
            self._held_right = None
            self._displaced_left = None
            self._displaced_right = None

    def record_fire(
        self,
        cmd: OutputCommand,
        *,
        release_safe_gate: bool,
        l2: int | None = None,
        r2: int | None = None,
    ) -> None:
        with self._lock:
            if not release_safe_gate:
                self._last_cmd = self._held_left = self._held_right = None
                self._displaced_left = self._displaced_right = None
                return
            prev, self._last_cmd = self._last_cmd, cmd
            if cmd.left_trigger is not None:
                self._held_left = self._displaced_left = None
            elif prev is not None and prev.left_trigger is not None:
                if l2 is None:
                    self._displaced_left = prev.left_trigger
                elif l2 >= _TRIGGER_PULL_GATE:
                    self._held_left, self._displaced_left = prev.left_trigger, None
                else:
                    self._displaced_left = None
            if cmd.right_trigger is not None:
                self._held_right = self._displaced_right = None
            elif prev is not None and prev.right_trigger is not None:
                if r2 is None:
                    self._displaced_right = prev.right_trigger
                elif r2 >= _TRIGGER_PULL_GATE:
                    self._held_right, self._displaced_right = prev.right_trigger, None
                else:
                    self._displaced_right = None

    def has_hold(self) -> bool:
        with self._lock:
            return self._held_left is not None or self._held_right is not None

    def should_flush_release(self, l2: int, r2: int) -> bool:
        with self._lock:
            return (self._held_left is not None and l2 < _TRIGGER_PULL_GATE) or (
                self._held_right is not None and r2 < _TRIGGER_PULL_GATE
            )

    def sync_gate(
        self, active_layers: Sequence[str], *, l2: int, r2: int, yield_active: bool
    ) -> bool:
        with self._lock:
            if yield_active:
                had = self._held_left is not None or self._held_right is not None
                self._last_cmd = self._held_left = self._held_right = None
                self._displaced_left = self._displaced_right = None
                return had
            if self._displaced_left is not None:
                disp_l, self._displaced_left = self._displaced_left, None
                if l2 >= _TRIGGER_PULL_GATE:
                    self._held_left = disp_l
            if self._displaced_right is not None:
                disp_r, self._displaced_right = self._displaced_right, None
                if r2 >= _TRIGGER_PULL_GATE:
                    self._held_right = disp_r
            if "AUDIO_TRIGGER" not in active_layers and self._last_cmd is not None:
                last_cmd, self._last_cmd = self._last_cmd, None
                if last_cmd.left_trigger is not None and l2 >= _TRIGGER_PULL_GATE:
                    self._held_left = last_cmd.left_trigger
                if last_cmd.right_trigger is not None and r2 >= _TRIGGER_PULL_GATE:
                    self._held_right = last_cmd.right_trigger
            released = False
            if self._held_left is not None and l2 < _TRIGGER_PULL_GATE:
                self._held_left, released = None, True
            if self._held_right is not None and r2 < _TRIGGER_PULL_GATE:
                self._held_right, released = None, True
            return released

    def apply_hold(
        self, cmd: OutputCommand, *, active_source: str, yield_active: bool
    ) -> OutputCommand:
        if yield_active or active_source in ("MOD_UDP", "MANUAL_LAB", "TELEMETRY"):
            return cmd
        with self._lock:
            hl, hr = self._held_left, self._held_right
        if hl is None and hr is None:
            return cmd
        return replace(
            cmd,
            left_trigger=hl if hl is not None else cmd.left_trigger,
            right_trigger=hr if hr is not None else cmd.right_trigger,
        )

    def defer_on_disable(
        self, *, had_layer: bool, eff_gate: bool, l2: int, r2: int
    ) -> bool:
        with self._lock:
            last_cmd, self._last_cmd = self._last_cmd, None
            disp_l, disp_r = self._displaced_left, self._displaced_right
            self._displaced_left = self._displaced_right = None
            if had_layer and eff_gate and (
                last_cmd is not None or disp_l is not None or disp_r is not None
            ):
                eff_l = (last_cmd.left_trigger if last_cmd is not None else None) or disp_l
                eff_r = (last_cmd.right_trigger if last_cmd is not None else None) or disp_r
                l_act, r_act = eff_l is not None, eff_r is not None
                l_held = l_act and l2 >= _TRIGGER_PULL_GATE
                r_held = r_act and r2 >= _TRIGGER_PULL_GATE
                if l_held:
                    self._held_left = eff_l
                if r_held:
                    self._held_right = eff_r
                return (l_act or r_act) and ((not l_act or l_held) and (not r_act or r_held))
            if not eff_gate:
                self._held_left = self._held_right = None
            return False
