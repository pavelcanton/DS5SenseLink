"""Immutable racing telemetry frame model and DualSense trigger/RGB mapper (Layer 2c)."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Literal, cast

from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect

TelemetrySource = Literal["forza", "f1", "ac_acc", "ac_evo", "beamng", "codemasters", "scs"]
VALID_TELEMETRY_SOURCES: frozenset[str] = frozenset(
    {"forza", "f1", "ac_acc", "ac_evo", "beamng", "codemasters", "scs"}
)

_FRAME_NON_NEG_FLOATS: tuple[tuple[str, float], ...] = (
    ("speed_kmh", 0.0),
    ("rpm", 0.0),
    ("max_rpm", 8000.0),
    ("impact_g", 0.0),
)
_FRAME_UNIT_FLOATS: tuple[str, ...] = (
    "throttle",
    "brake",
    "brake_pressure",
    "wheel_slip_front",
    "wheel_slip_rear",
    "kerb_vibration",
    "abs_vibration",
)
_FRAME_BOOL_FIELDS: tuple[str, ...] = (
    "is_race_on",
    "abs_active",
    "tc_active",
    "handbrake",
    "shift_light",
)


_ISF = math.isfinite
_COPYSIGN = math.copysign


def _coerce_finite(value: Any) -> float | None:
    t = type(value)
    if t is float:
        return (0.0 if value == 0.0 else value) if _ISF(value) else None
    if t is int:
        try:
            f = float(value)
        except OverflowError:
            return None
        return 0.0 if f == 0.0 else f
    if isinstance(value, bool):
        return None
    try:
        f = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not _ISF(f):
        return None
    return 0.0 if f == 0.0 else f


def finite_float(value: Any, default: Any = 0.0) -> float:
    """Sanitize NaN/Inf/-0.0/bool/overflow telemetry values into safe finite floats."""
    if type(value) is float and _ISF(value):
        return 0.0 if value == 0.0 else value
    clean = _coerce_finite(value)
    if clean is not None:
        return clean
    if type(default) is float and _ISF(default):
        return 0.0 if default == 0.0 else default
    safe_default = _coerce_finite(default)
    return safe_default if safe_default is not None else 0.0


def clamp_unit(value: Any) -> float:
    """Clamp a finite float into [0.0, 1.0] with -0.0 normalized to +0.0."""
    if type(value) is float:
        if 0.0 < value < 1.0:
            return value
        if _ISF(value):
            return 0.0 if value <= 0.0 else 1.0
        return 0.0
    val = _coerce_finite(value)
    if val is None or val <= 0.0:
        return 0.0
    return 1.0 if val >= 1.0 else val


@dataclass(frozen=True, slots=True)
class TelemetryFrame:
    """Normalized immutable telemetry sample from any supported racing sim."""

    source: TelemetrySource
    is_race_on: bool = True
    speed_kmh: float = 0.0
    rpm: float = 0.0
    max_rpm: float = 8000.0
    gear: int = 1
    throttle: float = 0.0
    brake: float = 0.0
    brake_pressure: float = 0.0
    abs_active: bool = False
    tc_active: bool = False
    handbrake: bool = False
    shift_light: bool = False
    wheel_slip_front: float = 0.0
    wheel_slip_rear: float = 0.0
    kerb_vibration: float = 0.0
    abs_vibration: float = 0.0
    impact_g: float = 0.0
    format_tag: str = ""

    def _sanitize_non_neg_fields(self) -> None:
        setter, isf, cs = object.__setattr__, _ISF, _COPYSIGN
        v: Any = self.speed_kmh
        if not (type(v) is float and ((v > 0.0 and isf(v)) or (v == 0.0 and cs(1.0, v) > 0.0))):
            c = max(0.0, finite_float(v, 0.0))
            setter(self, "speed_kmh", 0.0 if c == 0.0 else c)
        v = self.rpm
        if not (type(v) is float and ((v > 0.0 and isf(v)) or (v == 0.0 and cs(1.0, v) > 0.0))):
            c = max(0.0, finite_float(v, 0.0))
            setter(self, "rpm", 0.0 if c == 0.0 else c)
        v = self.max_rpm
        if not (type(v) is float and ((v > 0.0 and isf(v)) or (v == 0.0 and cs(1.0, v) > 0.0))):
            c = max(0.0, finite_float(v, 8000.0))
            setter(self, "max_rpm", 0.0 if c == 0.0 else c)
        v = self.impact_g
        if not (type(v) is float and ((v > 0.0 and isf(v)) or (v == 0.0 and cs(1.0, v) > 0.0))):
            c = max(0.0, finite_float(v, 0.0))
            setter(self, "impact_g", 0.0 if c == 0.0 else c)

    def _sanitize_unit_fields(self) -> None:
        setter, cs = object.__setattr__, _COPYSIGN
        v: Any = self.throttle
        if not (type(v) is float and ((0.0 < v <= 1.0) or (v == 0.0 and cs(1.0, v) > 0.0))):
            setter(self, "throttle", clamp_unit(v))
        v = self.brake
        if not (type(v) is float and ((0.0 < v <= 1.0) or (v == 0.0 and cs(1.0, v) > 0.0))):
            setter(self, "brake", clamp_unit(v))
        v = self.brake_pressure
        if not (type(v) is float and ((0.0 < v <= 1.0) or (v == 0.0 and cs(1.0, v) > 0.0))):
            setter(self, "brake_pressure", clamp_unit(v))
        v = self.wheel_slip_front
        if not (type(v) is float and ((0.0 < v <= 1.0) or (v == 0.0 and cs(1.0, v) > 0.0))):
            setter(self, "wheel_slip_front", clamp_unit(v))
        v = self.wheel_slip_rear
        if not (type(v) is float and ((0.0 < v <= 1.0) or (v == 0.0 and cs(1.0, v) > 0.0))):
            setter(self, "wheel_slip_rear", clamp_unit(v))
        v = self.kerb_vibration
        if not (type(v) is float and ((0.0 < v <= 1.0) or (v == 0.0 and cs(1.0, v) > 0.0))):
            setter(self, "kerb_vibration", clamp_unit(v))
        v = self.abs_vibration
        if not (type(v) is float and ((0.0 < v <= 1.0) or (v == 0.0 and cs(1.0, v) > 0.0))):
            setter(self, "abs_vibration", clamp_unit(v))

    def __post_init__(self) -> None:
        if not isinstance(self.source, str) or self.source not in VALID_TELEMETRY_SOURCES:
            raise ValueError(f"Invalid telemetry source: {self.source!r}")
        if type(self.format_tag) is not str and not isinstance(self.format_tag, str):
            raise TypeError(f"format_tag must be str, got {type(self.format_tag).__name__}")
        if type(self.gear) is not int and (
            isinstance(self.gear, bool) or not isinstance(self.gear, int)
        ):
            raise TypeError(f"gear must be int (not bool), got {type(self.gear).__name__}")
        if (
            type(self.is_race_on) is not bool
            or type(self.abs_active) is not bool
            or type(self.tc_active) is not bool
            or type(self.handbrake) is not bool
            or type(self.shift_light) is not bool
        ):
            for flag_name in _FRAME_BOOL_FIELDS:
                if not isinstance(getattr(self, flag_name), bool):
                    raise TypeError(f"{flag_name} must be bool")
        self._sanitize_non_neg_fields()
        self._sanitize_unit_fields()

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "is_race_on": self.is_race_on,
            "speed_kmh": self.speed_kmh,
            "rpm": self.rpm,
            "max_rpm": self.max_rpm,
            "gear": self.gear,
            "throttle": self.throttle,
            "brake": self.brake,
            "brake_pressure": self.brake_pressure,
            "abs_active": self.abs_active,
            "tc_active": self.tc_active,
            "handbrake": self.handbrake,
            "shift_light": self.shift_light,
            "wheel_slip_front": self.wheel_slip_front,
            "wheel_slip_rear": self.wheel_slip_rear,
            "kerb_vibration": self.kerb_vibration,
            "abs_vibration": self.abs_vibration,
            "impact_g": self.impact_g,
            "format_tag": self.format_tag,
        }


def _compute_rpm_lightbar(frame: TelemetryFrame) -> tuple[int, int, int]:
    if frame.handbrake:
        return (56, 189, 248)  # Cyan handbrake indicator
    rpm = finite_float(frame.rpm, 0.0)
    max_rpm = finite_float(frame.max_rpm, 8000.0)
    denom = max_rpm if max_rpm > 100.0 else 8000.0
    rpm_ratio = clamp_unit(rpm / denom)
    if frame.shift_light or rpm_ratio >= 0.88:
        return (239, 68, 68)  # Red shift zone
    if rpm_ratio >= 0.70:
        return (245, 158, 11)  # Amber high RPM
    return (16, 185, 129)  # Emerald normal RPM


def _build_brake_trigger(frame: TelemetryFrame) -> TriggerEffect:
    slip_f = clamp_unit(frame.wheel_slip_front)
    abs_vib = clamp_unit(frame.abs_vibration)
    brake = clamp_unit(frame.brake)
    if frame.abs_active or abs_vib > 0.12 or (brake > 0.25 and slip_f > 0.65):
        intensity = max(slip_f, abs_vib, 0.5 if frame.abs_active else 0.0)
        strength = max(3, min(8, round(3 + intensity * 5)))
        freq = max(20, min(55, round(24 + intensity * 26)))
        return TriggerEffect(mode="vibration", position=1, strength=strength, frequency=freq)

    pressure = max(brake, clamp_unit(frame.brake_pressure))
    if pressure > 0.03:
        peak = max(2, min(8, round(2 + pressure * 6)))
        zones = tuple(max(0, min(8, round((idx / 9.0) * peak))) for idx in range(10))
        return TriggerEffect(mode="feedback", zones=zones)

    return TriggerEffect(mode="feedback", position=2, strength=2)


def _build_throttle_trigger(frame: TelemetryFrame) -> TriggerEffect:
    slip_r = clamp_unit(frame.wheel_slip_rear)
    kerb = clamp_unit(frame.kerb_vibration)
    throttle = clamp_unit(frame.throttle)
    if frame.tc_active or (throttle > 0.20 and slip_r > 0.65):
        intensity = max(slip_r, 0.55 if frame.tc_active else 0.0)
        strength = max(3, min(8, round(3 + intensity * 5)))
        freq = max(18, min(48, round(20 + intensity * 24)))
        return TriggerEffect(mode="vibration", position=2, strength=strength, frequency=freq)

    if kerb > 0.15:
        strength = max(2, min(6, round(2 + kerb * 4)))
        freq = max(25, min(60, round(28 + kerb * 28)))
        return TriggerEffect(mode="vibration", position=1, strength=strength, frequency=freq)

    speed_kmh = finite_float(frame.speed_kmh, 0.0)
    speed_weight = max(1, min(4, round(1 + clamp_unit(speed_kmh / 260.0) * 3)))
    return TriggerEffect(mode="feedback", position=1, strength=speed_weight)


def map_telemetry_to_output(frame: TelemetryFrame) -> OutputCommand:
    """Convert a live racing TelemetryFrame into safe DualSense triggers, rumble & RPM RGB."""
    if not isinstance(frame, TelemetryFrame):
        raise TypeError(f"frame must be TelemetryFrame, got {type(frame).__name__}")
    if not frame.is_race_on:
        return OutputCommand(
            left_trigger=TriggerEffect(mode="off"),
            right_trigger=TriggerEffect(mode="off"),
            motor_left=0,
            motor_right=0,
            enable_rumble=True,
            preserve_audio_haptics=True,
            lightbar_rgb=(0, 112, 243),
            allow_unofficial_triggers=False,
        )

    impact = clamp_unit(finite_float(frame.impact_g, 0.0) / 4.0)
    kerb = clamp_unit(frame.kerb_vibration)
    slip_r = clamp_unit(frame.wheel_slip_rear)
    motor_l = max(0, min(255, round(max(impact, kerb * 0.7) * 200)))
    motor_r = max(0, min(255, round(max(kerb, slip_r * 0.5) * 160)))
    return OutputCommand(
        left_trigger=_build_brake_trigger(frame),
        right_trigger=_build_throttle_trigger(frame),
        motor_left=motor_l,
        motor_right=motor_r,
        enable_rumble=True,
        preserve_audio_haptics=True,
        lightbar_rgb=_compute_rpm_lightbar(frame),
        allow_unofficial_triggers=False,
    )


_MAX_WIN32_SHM_SIZE: int = 16 * 1024 * 1024
_MIN_POLL_HZ: float = 10.0
_MAX_POLL_HZ: float = 240.0
FORBIDDEN_TELEMETRY_PORT: int = 3240


def _validate_shm_name_and_size(name: Any, size: Any) -> None:
    if not isinstance(name, str) or not name or "\x00" in name:
        raise ValueError("SHM name must be a non-empty string without NUL bytes")
    if isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= _MAX_WIN32_SHM_SIZE:
        raise ValueError(f"SHM size must be an int in [1, {_MAX_WIN32_SHM_SIZE}]")


def _validate_finite_real(value: Any, label: str, *, non_negative: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a finite real number")
    try:
        fval = float(value)
    except OverflowError as exc:
        raise ValueError(f"{label} overflows float range") from exc
    if not math.isfinite(fval) or (non_negative and fval < 0.0):
        raise ValueError(f"{label} must be finite{' and >= 0.0' if non_negative else ''}")
    return 0.0 if fval == 0.0 else fval


def _validate_poll_hz(poll_hz: Any) -> float:
    if (hz := _validate_finite_real(poll_hz, "poll_hz")) <= 0.0:
        raise ValueError("poll_hz must be > 0.0")
    return max(_MIN_POLL_HZ, min(_MAX_POLL_HZ, hz))


def _validate_udp_ports(ports: dict[str, int]) -> dict[str, int]:
    seen: set[int] = set()
    for name, port in ports.items():
        if isinstance(port, bool) or not isinstance(port, int) or port < -1 or port > 65535:
            raise ValueError(f"Invalid UDP port for {name}: {port!r}")
        if port == FORBIDDEN_TELEMETRY_PORT:
            raise ValueError(f"Port {FORBIDDEN_TELEMETRY_PORT} is forbidden (RuDesktop)")
        if port > 0:
            if port in seen:
                raise ValueError(f"Duplicate active UDP port {port} for {name}")
            seen.add(port)
    return ports


def _coerce_udp_bytes(data: Any) -> bytes:
    if isinstance(data, (bytes, bytearray, memoryview)):
        return data if isinstance(data, bytes) else bytes(data)
    raise TypeError(f"UDP payload must be bytes-like, got {type(data).__name__}")


def _validate_sim_flags(
    source: Any, is_race_on: Any, abs_active: Any, tc_active: Any, handbrake: Any, gear: Any
) -> tuple[TelemetrySource, bool, bool, bool, bool, int]:
    if not isinstance(source, str) or source not in VALID_TELEMETRY_SOURCES:
        raise ValueError(f"Unknown telemetry source: {source!r}")
    for val, nm in (
        (is_race_on, "is_race_on"),
        (abs_active, "abs_active"),
        (tc_active, "tc_active"),
        (handbrake, "handbrake"),
    ):
        if not isinstance(val, bool):
            raise ValueError(f"{nm} must be a bool")
    if isinstance(gear, bool) or not isinstance(gear, int):
        raise ValueError("gear must be an int")
    return (
        cast(TelemetrySource, source),
        is_race_on,
        abs_active,
        tc_active,
        handbrake,
        max(-1, min(18, gear)),
    )
