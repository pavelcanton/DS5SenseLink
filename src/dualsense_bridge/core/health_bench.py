"""Read-only Controller Health Lab metrics, safe actuator bench, and Zero-PII Passport (Layer 3)."""

from __future__ import annotations

import bisect
import itertools
import math
import operator
import os
import re
import threading
import time
from collections import deque
from collections.abc import Mapping
from typing import Any, Literal

from dualsense_bridge.core._runtime._pii import SERIAL_KV_RE, scrub_local_identity
from dualsense_bridge.doctor import scrub_pii_text
from dualsense_bridge.protocol.calibration import ImuCalibration
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.base import ConnectionMode

HealthGrade = Literal["insufficient_data", "excellent", "good", "warn", "degraded"]
ActuatorBenchStep = Literal[
    "off", "l2_soft", "r2_soft", "both_medium", "rumble_left", "rumble_right"
]

_VALID_CONNECTION_MODES: frozenset[str] = frozenset({"usb", "bluetooth", "mock"})
_TICKS_PER_MS, _IDLE_GAP_MS, _RF_DROP_MULTIPLIER = 3000.0, 500.0, 1.75
_STICK_REST_THRESHOLD, _STICK_OUTER_THRESHOLD = 0.25, 0.50
_SNAPBACK_ARM_THRESHOLD, _SNAPBACK_WINDOW_S, _SNAPBACK_OVERSHOOT_THRESHOLD = 0.85, 0.120, 0.12
_NUM_SECTORS = 36
_MIN_GRADE_INTERVALS = 50
_GRADES: tuple[HealthGrade, ...] = ("excellent", "good", "warn", "degraded")

_SEG = r"(?:[^\s/\\]+(?:[ \t]+[^\s/\\]+){0,2}[\\/])"
_OCT = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4 = rf"{_OCT}(?:\.{_OCT}){{3}}"
_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_QUOTED_EXTRA_PATH_RE = re.compile(
    r"""(?i)(?P<q>["'])(?:file://|(?:\$\{?HOME\}?|~[^\s/\\'"]*)[\\/])[^\r\n"']+(?P=q)"""
)
_FILE_URL_RE = re.compile(r"(?i)file://[^\s'\"<>|;,?*]+")
_EXTRA_PATH_RE = re.compile(
    rf"(?i)(?:(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s'\"<>|;,?*]+"
    rf"|(?<![A-Za-z0-9_])(?:~[^\s/\\]*|\$\{{?HOME\}}?)[\\/]{_SEG}*[^\s'\"<>|;,?*]+"
    rf"|(?<![A-Za-z0-9_\\])\\(?:Users|home)\\{_SEG}*[^\s'\"<>|;,?*]+"
    r"|(?<![A-Za-z0-9])(?:hid|usb|bth|bthenum)[#\\][^\s'\"<>|,;)]+"
    r"|(?<![A-Za-z0-9_])/dev/[^\s'\"<>|,;)]+)"
)
_IPV6_BRACKET_RE = re.compile(
    rf"\[(?:[0-9A-Fa-f]{{0,4}}:){{2,8}}(?:{_IPV4}|[0-9A-Fa-f]{{0,4}})"
    r"(?:%[0-9A-Za-z._-]+)?\](?::\d{1,5})?"
)
_IPV6_BARE_RE = re.compile(
    rf"(?<![0-9A-Za-z])(?:(?:[0-9A-Fa-f]{{1,4}}:){{7}}[0-9A-Fa-f]{{1,4}}"
    rf"|(?:[0-9A-Fa-f]{{1,4}}:){{6}}{_IPV4}|(?:[0-9A-Fa-f]{{1,4}}:){{0,6}}[0-9A-Fa-f]{{1,4}}::"
    rf"(?:(?:[0-9A-Fa-f]{{1,4}}:){{0,6}}(?:{_IPV4}|[0-9A-Fa-f]{{1,4}}))?"
    rf"|::(?:[0-9A-Fa-f]{{1,4}}:){{0,6}}(?:{_IPV4}|[0-9A-Fa-f]{{1,4}}))"
    r"(?:%[0-9A-Za-z._-]+)?(?![0-9A-Za-z])"
)
_IPV4_RE = re.compile(rf"(?<![0-9])(?<![0-9]\.)(?:{_IPV4})(?::\d{{1,5}})?(?![0-9])(?!\.[0-9])")
_EMAIL_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])"
)
_MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f])(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|"
    r"(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|[0-9A-Fa-f]{12})(?![0-9A-Fa-f])"
)
_COMPACT_MAC_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])mac(?:[\s_-]?address)?\s*[:=#]\s*['\"]?"
    r"(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|"
    r"[0-9A-Fa-f]{12})['\"]?(?![0-9A-Fa-f])"
)
_SERIAL_KV_RE = SERIAL_KV_RE
_CTRL_MD_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff\ufeff`|]+"
)


def _safe_bench_cmd(
    lt: TriggerEffect, rt: TriggerEffect, *, ml: int = 0, mr: int = 0, rumble: bool = False
) -> OutputCommand:
    return OutputCommand(
        left_trigger=lt, right_trigger=rt, motor_left=ml, motor_right=mr,
        enable_rumble=rumble, preserve_audio_haptics=True, allow_unofficial_triggers=False,
    )


_OFF_TRIG = TriggerEffect(mode="off")
_SOFT_TRIG = TriggerEffect(mode="feedback", position=2, strength=3)
_MED_TRIG = TriggerEffect(mode="feedback", position=2, strength=5)
_BENCH_COMMANDS: dict[ActuatorBenchStep, OutputCommand] = {
    "off": _safe_bench_cmd(_OFF_TRIG, _OFF_TRIG, rumble=True),
    "l2_soft": _safe_bench_cmd(_SOFT_TRIG, _OFF_TRIG),
    "r2_soft": _safe_bench_cmd(_OFF_TRIG, _SOFT_TRIG),
    "both_medium": _safe_bench_cmd(_MED_TRIG, _MED_TRIG),
    "rumble_left": _safe_bench_cmd(_OFF_TRIG, _OFF_TRIG, ml=128, rumble=True),
    "rumble_right": _safe_bench_cmd(_OFF_TRIG, _OFF_TRIG, mr=128, rumble=True),
}


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = min(len(sorted_vals) - 1, lo + 1)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo)


def _require_stick_axis(name: str, val: object) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be finite numeric, got {type(val).__name__}")
    try:
        fv = float(val)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(fv):
        raise ValueError(f"{name} must be finite, got {val!r}")
    return fv


def _require_sensor_ts(val: object) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"sensor_timestamp must be an int, got {type(val).__name__}")
    return val & 0xFFFFFFFF


def _normalize_stick_axis(raw_val: int | float) -> float:
    if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
        return 0.0
    try:
        norm = (float(raw_val) - 128.0) / 127.0
    except OverflowError:
        return 0.0
    if not math.isfinite(norm):
        return 0.0
    return -1.0 if norm <= -1.0 else (1.0 if norm >= 1.0 else norm)


def _scrub_passport_text(text: str, *, max_len: int = 160) -> str:
    """Strip paths, IPs, emails, MACs, serials, env/home vars, user/host tokens, ANSI & bidi."""
    cleaned = _SERIAL_KV_RE.sub("<redacted>", _CTRL_MD_RE.sub(" ", _ANSI_RE.sub(" ", text)).strip())
    cleaned = _FILE_URL_RE.sub("<path>", _QUOTED_EXTRA_PATH_RE.sub(r"\g<q><path>\g<q>", cleaned))
    cleaned = _EXTRA_PATH_RE.sub("<path>", _SERIAL_KV_RE.sub("<redacted>", scrub_pii_text(cleaned)))
    for pat in (_IPV6_BRACKET_RE, _IPV6_BARE_RE, _IPV4_RE, _EMAIL_RE, _COMPACT_MAC_RE, _MAC_RE):
        cleaned = pat.sub("<redacted>", cleaned)
    cleaned = scrub_local_identity(cleaned, "<redacted>")
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
    return (cleaned[: max_len - 3].rstrip() + "...") if len(cleaned) > max_len else cleaned


class _StickTracker:
    """Tracks center drift, rest jitter, 36-sector circularity, and snapback for one stick."""

    def __init__(self, window_size: int) -> None:
        self._rest_xs: deque[float] = deque(maxlen=window_size)
        self._rest_ys: deque[float] = deque(maxlen=window_size)
        self.reset()

    def reset(self) -> None:
        self._rest_xs.clear()
        self._rest_ys.clear()
        self._sectors: list[float] = [0.0] * _NUM_SECTORS
        self._sectors_rounded: list[float] = [0.0] * _NUM_SECTORS
        self._covered_count = 0
        self._covered_abs_sum = 0.0
        self._armed_vec: tuple[float, float] | None = None
        self._armed_at_s = self._max_snapback_overshoot = 0.0
        self._snapback_triggered = False
        self._snapback_count = 0

    def record(self, raw_x: int | float, raw_y: int | float, now_s: float) -> None:
        x, y = _normalize_stick_axis(raw_x), _normalize_stick_axis(raw_y)
        r = math.hypot(x, y)
        if r < _STICK_REST_THRESHOLD:
            self._rest_xs.append(x)
            self._rest_ys.append(y)
        elif r >= _STICK_OUTER_THRESHOLD:
            sector = int((math.degrees(math.atan2(y, x)) % 360.0) // 10.0) % _NUM_SECTORS
            prev_r = self._sectors[sector]
            if r > prev_r:
                if prev_r == 0.0:
                    self._covered_count += 1
                else:
                    self._covered_abs_sum -= abs(prev_r - 1.0)
                self._sectors[sector] = r
                self._sectors_rounded[sector] = round(r, 4)
                self._covered_abs_sum += abs(r - 1.0)
        if self._check_snapback(x, y, r, now_s):
            return
        if r > _SNAPBACK_ARM_THRESHOLD:
            self._armed_vec, self._armed_at_s = (x / r, y / r), now_s
            self._snapback_triggered = False

    def _check_snapback(self, x: float, y: float, r: float, now_s: float) -> bool:
        if self._armed_vec is None:
            return False
        elapsed = now_s - self._armed_at_s
        if elapsed < 0.0 or elapsed > _SNAPBACK_WINDOW_S:
            self._armed_vec, self._snapback_triggered = None, False
            return False
        ux, uy = self._armed_vec
        opp_proj, perp = -(x * ux + y * uy), -x * uy + y * ux
        if opp_proj > _SNAPBACK_OVERSHOOT_THRESHOLD and opp_proj >= abs(perp):
            if not self._snapback_triggered:
                self._snapback_count += 1
                self._snapback_triggered = True
            self._max_snapback_overshoot = max(self._max_snapback_overshoot, opp_proj)
            if r > _SNAPBACK_ARM_THRESHOLD:
                self._armed_vec, self._armed_at_s = (x / r, y / r), now_s
                self._snapback_triggered = False
            return True
        if self._snapback_triggered:
            self._armed_vec, self._snapback_triggered = None, False
        return False

    def snapshot(self) -> dict[str, Any]:
        xs, ys = self._rest_xs, self._rest_ys
        rest_n = len(xs)
        if rest_n > 0:
            mean_x, mean_y = sum(xs) / rest_n, sum(ys) / rest_n
            center_offset = math.hypot(mean_x, mean_y)
            sub, mul, add, rep = operator.sub, operator.mul, operator.add, itertools.repeat
            dxs = list(map(sub, xs, rep(mean_x)))
            dys = list(map(sub, ys, rep(mean_y)))
            jitter = math.sqrt(max(map(add, map(mul, dxs, dxs), map(mul, dys, dys))))
        else:
            mean_x = mean_y = center_offset = jitter = 0.0
        cov = self._covered_count
        circ_err = (self._covered_abs_sum / cov) * 100.0 if cov else 0.0
        return {
            "rest_samples": rest_n, "center_x": round(mean_x, 4), "center_y": round(mean_y, 4),
            "center_offset": round(center_offset, 4), "drift_pct": round(center_offset * 100.0, 2),
            "jitter_radius": round(jitter, 4), "sectors_covered": cov,
            "circularity_error_pct": round(circ_err, 2), "snapback_count": self._snapback_count,
            "max_snapback_overshoot": round(self._max_snapback_overshoot, 4),
            "sector_radii": list(self._sectors_rounded),
        }


def build_actuator_bench_command(step: ActuatorBenchStep) -> OutputCommand:
    """Build a strictly official, bounded, read-only-safe actuator bench OutputCommand."""
    if not isinstance(step, str) or step not in _BENCH_COMMANDS:
        raise ValueError(
            f"Unknown actuator bench step {step!r}; expected one of {sorted(_BENCH_COMMANDS)}"
        )
    return _BENCH_COMMANDS[step]


def _evaluate_stick_and_imu_advice(
    metrics: Mapping[str, Any], connection_mode: ConnectionMode,
    calibration: ImuCalibration | None, severity: int, advice: list[str],
) -> int:
    left, right = metrics["sticks"]["left"], metrics["sticks"]["right"]
    max_drift = max(float(left["center_offset"]), float(right["center_offset"]))
    total_snap = int(left["snapback_count"]) + int(right["snapback_count"])
    circ_errs = [
        float(s["circularity_error_pct"]) for s in (left, right) if int(s["sectors_covered"]) >= 18
    ]
    if max_drift >= 0.12 or total_snap >= 3:
        severity = max(severity, 3)
        advice.append(
            "Significant stick drift or snapback detected; use the external WebHID calibration "
            "tool linked in the Guide tab (Health Lab is strictly read-only)."
        )
    elif max_drift >= 0.06 or total_snap >= 1 or max(circ_errs, default=0.0) >= 12.0:
        severity = max(severity, 2)
        advice.append(
            "Minor stick drift, circularity deviation, or snapback observed; consider increasing "
            "in-game deadzone or checking the WebHID calibration link in the Guide tab."
        )
    elif max_drift >= 0.03:
        severity = max(severity, 1)
    if calibration is None or not calibration.is_valid:
        severity = max(severity, 1)
        advice.append(
            f"Factory Feature 0x05 IMU calibration unavailable over {connection_mode}; "
            "safe default gyro/accel fallback scales are active."
        )
    return severity


def _evaluate_health_grade_and_advice(
    metrics: Mapping[str, Any], connection_mode: ConnectionMode, calibration: ImuCalibration | None,
) -> tuple[HealthGrade, list[str]]:
    severity, advice = 0, []
    polling = metrics["polling"]
    intervals = int(polling.get("intervals", 0))
    if intervals < _MIN_GRADE_INTERVALS:
        advice.append(
            f"Insufficient telemetry samples ({intervals}/{_MIN_GRADE_INTERVALS} intervals) for a "
            "reliable grade; keep the controller connected briefly and re-run."
        )
        advice.append(
            "Read-only Health Lab: zero NVS/EEPROM calibration writes were sent to the controller."
        )
        return "insufficient_data", advice
    rf_drop_pct, os_jitter_p95 = float(polling["rf_drop_pct"]), float(polling["os_jitter_p95_ms"])
    if rf_drop_pct >= 5.0:
        severity = max(severity, 3)
        advice.append(
            "High RF/USB packet drop rate detected; switch to USB-C or move closer to a "
            "Bluetooth 5.3 dongle with clear line-of-sight."
        )
    elif rf_drop_pct >= 1.0:
        severity = max(severity, 2)
        advice.append(
            "Moderate packet drops detected; prefer USB-C or reduce Bluetooth 2.4 GHz interference."
        )
    elif rf_drop_pct > 0.0:
        severity = max(severity, 1)
    if os_jitter_p95 >= 8.0:
        severity = max(severity, 2)
        advice.append(
            "Elevated OS scheduling jitter detected; check background CPU load, Windows power "
            "plan, and USB selective suspend."
        )
    elif os_jitter_p95 >= 3.0:
        severity = max(severity, 1)
    severity = _evaluate_stick_and_imu_advice(
        metrics, connection_mode, calibration, severity, advice
    )
    advice.append(
        "Read-only Health Lab: zero NVS/EEPROM calibration writes were sent to the controller."
    )
    return _GRADES[severity], advice


def _copy_metrics_dict(cached: dict[str, Any]) -> dict[str, Any]:
    sticks = cached["sticks"]
    sl, sr = sticks["left"], sticks["right"]
    return {
        "sample_count": cached["sample_count"],
        "connection_mode": cached["connection_mode"],
        "polling": dict(cached["polling"]),
        "sticks": {
            "left": {**sl, "sector_radii": list(sl["sector_radii"])},
            "right": {**sr, "sector_radii": list(sr["sector_radii"])},
        },
    }


class ControllerHealthBench:
    """Thread-safe read-only DualSense polling, stick, and link health analyzer."""

    def __init__(self, window_size: int = 512) -> None:
        if isinstance(window_size, bool) or not isinstance(window_size, int):
            raise TypeError(f"window_size must be int (not bool), got {type(window_size).__name__}")
        if not 4 <= window_size <= 8192:
            raise ValueError(f"window_size must be in [4, 8192], got {window_size}")
        self._lock = threading.Lock()
        self._hw_dts_ms: deque[float] = deque(maxlen=window_size)
        self._os_jitters_ms: deque[float] = deque(maxlen=window_size)
        self._left_stick, self._right_stick = _StickTracker(window_size), _StickTracker(window_size)
        self._connection_mode: ConnectionMode = "usb"
        self._reset_gen: int = 0
        self._metrics_cache: tuple[int, int, dict[str, Any]] | None = None
        self._summary_cache: (
            tuple[
                int, int, ConnectionMode, bool, tuple[str, str],
                dict[str, Any], HealthGrade, tuple[str, ...],
            ]
            | None
        ) = None
        self._advice_scrub_cache: (
            tuple[tuple[str, str], tuple[str, ...], tuple[str, ...]] | None
        ) = None
        self.reset()

    def reset(self) -> None:
        """Clear all recorded polling and stick metrics."""
        with self._lock:
            self._hw_dts_ms.clear()
            self._os_jitters_ms.clear()
            self._prev_sensor_ts: int | None = None
            self._prev_host_s: float | None = None
            self._sample_count = 0
            self._reset_gen += 1
            self._metrics_cache = None
            self._summary_cache = None
            self._left_stick.reset()
            self._right_stick.reset()

    def _reset_timing_locked(self) -> None:
        self._hw_dts_ms.clear()
        self._os_jitters_ms.clear()
        self._prev_sensor_ts = None
        self._prev_host_s = None
        self._reset_gen += 1
        self._metrics_cache = None
        self._summary_cache = None

    def record_sample(
        self, state: InputState, *, host_monotonic_s: float | None = None,
        connection_mode: ConnectionMode = "usb",
    ) -> None:
        """Record a parsed InputState sample into rolling polling and stick diagnostics."""
        if not isinstance(state, InputState):
            raise TypeError(f"state must be InputState, got {type(state).__name__}")
        if connection_mode not in _VALID_CONNECTION_MODES:
            raise ValueError(f"Invalid connection_mode: {connection_mode!r}")
        exp_host_s: float | None = None
        if host_monotonic_s is not None:
            if isinstance(host_monotonic_s, bool) or not isinstance(host_monotonic_s, (int, float)):
                raise TypeError("host_monotonic_s must be a finite float or None")
            try:
                exp_host_s = float(host_monotonic_s)
            except OverflowError as exc:
                raise ValueError("host_monotonic_s numeric value exceeds float range") from exc
            if not math.isfinite(exp_host_s):
                raise ValueError("host_monotonic_s must be finite")
            if not math.isfinite(exp_host_s + 0.001) or (exp_host_s + 0.001) <= exp_host_s:
                raise ValueError(
                    f"host_monotonic_s must have ms precision, got {host_monotonic_s!r}"
                )
        cur_ts = _require_sensor_ts(state.sensor_timestamp)
        lx = _require_stick_axis("lx", state.lx)
        ly = _require_stick_axis("ly", state.ly)
        rx = _require_stick_axis("rx", state.rx)
        ry = _require_stick_axis("ry", state.ry)
        with self._lock:
            now_s = time.monotonic() if exp_host_s is None else exp_host_s
            if self._sample_count > 0 and connection_mode != self._connection_mode:
                self._reset_timing_locked()
            self._sample_count += 1
            self._connection_mode = connection_mode
            self._record_timing_locked(cur_ts, now_s)
            self._left_stick.record(lx, ly, now_s)
            self._right_stick.record(rx, ry, now_s)

    def _record_timing_locked(self, cur_ts: int, now_s: float) -> None:
        if self._prev_sensor_ts is None:
            self._prev_sensor_ts, self._prev_host_s = cur_ts, now_s
            return
        delta_ticks = (cur_ts - self._prev_sensor_ts) & 0xFFFFFFFF
        if delta_ticks == 0:
            self._prev_host_s = None
            return
        hw_dt_ms = delta_ticks / _TICKS_PER_MS
        prev_host = self._prev_host_s
        self._prev_sensor_ts, self._prev_host_s = cur_ts, now_s
        if hw_dt_ms >= _IDLE_GAP_MS:
            return
        self._hw_dts_ms.append(hw_dt_ms)
        if prev_host is not None:
            host_dt_ms = (now_s - prev_host) * 1000.0
            if 0.0 <= host_dt_ms < _IDLE_GAP_MS:
                self._os_jitters_ms.append(abs(host_dt_ms - hw_dt_ms))

    def get_metrics(self) -> dict[str, Any]:
        """Return thread-safe snapshot of polling, RF drop, OS jitter, and stick health."""
        with self._lock:
            cache = self._metrics_cache
            if cache is not None and cache[0] == self._sample_count and cache[1] == self._reset_gen:
                return _copy_metrics_dict(cache[2])
            hw_dts, jitters = list(self._hw_dts_ms), list(self._os_jitters_ms)
            sample_count, reset_gen = self._sample_count, self._reset_gen
            conn_mode = self._connection_mode
            left_snap, right_snap = self._left_stick.snapshot(), self._right_stick.snapshot()
        sorted_hw, sorted_jit = sorted(hw_dts), sorted(jitters)
        p50_ms = _percentile(sorted_hw, 50.0)
        if sorted_hw:
            effective_hz = 1000.0 / (sum(sorted_hw) / len(sorted_hw))
            p25_ms = _percentile(sorted_hw, 25.0)
            p95_ms = _percentile(sorted_hw, 95.0)
            if p25_ms < 1.8 and p50_ms <= 3.0 and p95_ms <= 1.35 * p50_ms:
                baseline_ms = p50_ms
            else:
                baseline_ms = min(p50_ms, p25_ms)
            rf_drops = len(sorted_hw) - bisect.bisect_right(
                sorted_hw, _RF_DROP_MULTIPLIER * baseline_ms
            )
            rf_drop_pct = (rf_drops / len(sorted_hw)) * 100.0
        else:
            effective_hz, rf_drops, rf_drop_pct = 0.0, 0, 0.0
            p95_ms = 0.0
        res: dict[str, Any] = {
            "sample_count": sample_count, "connection_mode": conn_mode,
            "polling": {
                "intervals": len(sorted_hw), "effective_hz": round(effective_hz, 2),
                "p50_ms": round(p50_ms, 3), "p95_ms": round(p95_ms, 3),
                "p99_ms": round(_percentile(sorted_hw, 99.0), 3),
                "rf_drop_count": rf_drops, "rf_drop_pct": round(rf_drop_pct, 2),
                "os_jitter_p95_ms": round(_percentile(sorted_jit, 95.0), 3),
            },
            "sticks": {"left": left_snap, "right": right_snap},
        }
        with self._lock:
            if self._sample_count == sample_count and self._reset_gen == reset_gen:
                self._metrics_cache = (sample_count, reset_gen, res)
        return _copy_metrics_dict(res)

    def _scrub_advice_cached(
        self, advice: list[str], env_key: tuple[str, str]
    ) -> tuple[str, ...]:
        raw_key = tuple(advice)
        with self._lock:
            cached = self._advice_scrub_cache
            if cached is not None and cached[0] == env_key and cached[1] == raw_key:
                return cached[2]
        scrubbed = tuple(_scrub_passport_text(item, max_len=240) for item in raw_key)
        with self._lock:
            self._advice_scrub_cache = (env_key, raw_key, scrubbed)
        return scrubbed

    def evaluate_summary(
        self,
        *,
        connection_mode: ConnectionMode = "usb",
        calibration: ImuCalibration | None = None,
    ) -> tuple[dict[str, Any], HealthGrade, list[str]]:
        """Return (metrics, grade, scrubbed_advice) for live Health Lab summary."""
        mode: ConnectionMode = (
            connection_mode if connection_mode in _VALID_CONNECTION_MODES else "usb"
        )
        cal_ok = bool(calibration is not None and calibration.is_valid)
        env_key = (os.environ.get("USERNAME", ""), os.environ.get("USERPROFILE", ""))
        with self._lock:
            sc = self._summary_cache
            if (
                sc is not None
                and sc[0] == self._sample_count
                and sc[1] == self._reset_gen
                and sc[2] == mode
                and sc[3] == cal_ok
                and sc[4] == env_key
            ):
                return _copy_metrics_dict(sc[5]), sc[6], list(sc[7])
            sample_count, reset_gen = self._sample_count, self._reset_gen
        metrics = self.get_metrics()
        grade, advice = _evaluate_health_grade_and_advice(metrics, mode, calibration)
        scrubbed = self._scrub_advice_cached(advice, env_key)
        with self._lock:
            if self._sample_count == sample_count and self._reset_gen == reset_gen:
                self._summary_cache = (
                    sample_count, reset_gen, mode, cal_ok, env_key,
                    _copy_metrics_dict(metrics), grade, scrubbed,
                )
        return metrics, grade, list(scrubbed)

    def export_passport(
        self, *, device_model: str, connection_mode: ConnectionMode, firmware_hex: str,
        calibration: ImuCalibration | None, battery_percent: int, battery_status: str,
        board_revision: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Export a strictly Zero-PII, read-only Controller Health Lab Passport dictionary."""
        if connection_mode not in _VALID_CONNECTION_MODES:
            raise ValueError(f"Invalid connection_mode: {connection_mode!r}")
        if isinstance(battery_percent, bool) or not isinstance(battery_percent, int):
            raise TypeError("battery_percent must be an int (not bool)")
        if calibration is not None and not isinstance(calibration, ImuCalibration):
            raise TypeError("calibration must be ImuCalibration or None")
        metrics = self.get_metrics()
        grade, advice = _evaluate_health_grade_and_advice(metrics, connection_mode, calibration)
        cal_ok = bool(calibration is not None and calibration.is_valid)
        model = (
            _scrub_passport_text(str(device_model), max_len=96) if device_model is not None else ""
        ) or "DualSense Controller"
        fw = (
            _scrub_passport_text(str(firmware_hex), max_len=48) if firmware_hex is not None else ""
        ) or "unknown"
        bat_st = (
            _scrub_passport_text(str(battery_status), max_len=32)
            if battery_status is not None
            else ""
        ) or "unknown"
        raw_bdm = (
            board_revision.get("bdm_revision") if isinstance(board_revision, Mapping) else None
        )
        bdm = _scrub_passport_text(str(raw_bdm), max_len=32) if raw_bdm is not None else ""
        ctrl: dict[str, Any] = {
            "model": model, "connection_mode": connection_mode, "firmware_hex": fw,
            "battery_percent": max(0, min(100, battery_percent)), "battery_status": bat_st,
        }
        if bdm:
            ctrl["bdm_revision"] = bdm
        return {
            "schema_version": 1, "read_only": True, "grade": grade,
            "controller": ctrl,
            "imu_calibration": {
                "available": cal_ok, "source": "feature_0x05" if cal_ok else "fallback",
                "speed_2x": calibration.speed_2x if calibration is not None else 0,
            },
            "metrics": metrics,
            "advice": [_scrub_passport_text(item, max_len=240) for item in advice],
        }


def _as_map(obj: object) -> Mapping[str, Any]:
    return obj if isinstance(obj, Mapping) else {}


def _safe_num(src: Mapping[str, Any], key: str, *, as_int: bool = False) -> int | float:
    val = src.get(key, 0 if as_int else 0.0)
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return 0 if as_int else 0.0
    try:
        fv = float(val)
    except OverflowError:
        return 0 if as_int else 0.0
    if not math.isfinite(fv):
        return 0 if as_int else 0.0
    return int(val) if as_int else fv


def _scrub_field(src: Mapping[str, Any], key: str, default: str, max_len: int = 48) -> str:
    raw = src.get(key)
    text = default if raw is None else str(raw)
    return _scrub_passport_text(text, max_len=max_len) or default


def _format_stick_md_row(label: str, stick: Mapping[str, Any]) -> str:
    off, drift = _safe_num(stick, "center_offset"), _safe_num(stick, "drift_pct")
    jit = _safe_num(stick, "jitter_radius")
    secs = _safe_num(stick, "sectors_covered", as_int=True)
    circ = _safe_num(stick, "circularity_error_pct")
    snap = _safe_num(stick, "snapback_count", as_int=True)
    over = _safe_num(stick, "max_snapback_overshoot")
    return f"| {label} | {off} ({drift}%) | {jit} | {secs}/36 | {circ}% | {snap} (max {over}) |"


def format_passport_markdown(passport: Mapping[str, Any]) -> str:
    """Render a Health Lab Passport dictionary as clean Zero-PII GitHub-flavored Markdown."""
    ctrl, imu = _as_map(passport.get("controller")), _as_map(passport.get("imu_calibration"))
    metrics = _as_map(passport.get("metrics"))
    polling, sticks = _as_map(metrics.get("polling")), _as_map(metrics.get("sticks"))
    drop_n = _safe_num(polling, "rf_drop_count", as_int=True)
    drop_p = _safe_num(polling, "rf_drop_pct")
    p50, p95, p99 = (
        _safe_num(polling, "p50_ms"), _safe_num(polling, "p95_ms"), _safe_num(polling, "p99_ms"),
    )
    imu_state = "valid" if imu.get("available") else "fallback"
    bat_st = _scrub_field(ctrl, "battery_status", "unknown", 32)
    bat = f"{_safe_num(ctrl, 'battery_percent', as_int=True)}% ({bat_st})"
    raw_adv = passport.get("advice")
    advice_items = raw_adv if isinstance(raw_adv, (list, tuple)) else ()
    bdm_rev = _scrub_field(ctrl, "bdm_revision", "", 32)
    lines = [
        "# DualSense Health Lab Passport (Read-Only)", "",
        f"- **Overall Grade**: `{_scrub_field(passport, 'grade', 'unknown', 32)}`",
        f"- **Model**: {_scrub_field(ctrl, 'model', 'DualSense Controller', 96)}",
        *([f"- **Board Revision**: `{bdm_rev}`"] if bdm_rev else []),
        f"- **Connection**: `{_scrub_field(ctrl, 'connection_mode', 'unknown', 32)}`",
        f"- **Firmware**: `{_scrub_field(ctrl, 'firmware_hex', 'unknown', 48)}`",
        f"- **Battery**: {bat}",
        f"- **IMU Calibration**: `{imu_state}` (`{_scrub_field(imu, 'source', 'fallback', 32)}`)",
        "", "## Polling & Link Quality", "", "| Metric | Value |", "| --- | --- |",
        f"| Effective Rate | {_safe_num(polling, 'effective_hz')} Hz |",
        f"| Interval p50 / p95 / p99 | {p50} / {p95} / {p99} ms |",
        f"| RF/USB Drops | {drop_n} ({drop_p}%) |",
        f"| OS Scheduling Jitter (p95) | {_safe_num(polling, 'os_jitter_p95_ms')} ms |",
        "", "## Analog Stick Health", "",
        "| Stick | Center Offset | Jitter Radius | Sectors | Circularity Err | Snapback |",
        "| --- | --- | --- | --- | --- | --- |",
        _format_stick_md_row("Left", _as_map(sticks.get("left"))),
        _format_stick_md_row("Right", _as_map(sticks.get("right"))),
        "", "## Recommendations", "",
        *[f"- {_scrub_passport_text(str(a), max_len=240)}" for a in advice_items if a is not None],
        "", "_Zero-PII export: hardware MAC, serial, user, host, and local paths are omitted._",
    ]
    return "\n".join(lines)


__all__ = [
    "ActuatorBenchStep", "ControllerHealthBench", "HealthGrade",
    "build_actuator_bench_command", "format_passport_markdown",
]
