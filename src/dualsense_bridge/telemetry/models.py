"""Immutable racing telemetry frame model and DualSense trigger/RGB mapper (Layer 2c)."""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Literal

from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect

TelemetrySource = Literal["forza", "f1", "ac_acc", "ac_evo", "beamng", "codemasters", "scs"]


def finite_float(value: float, default: float = 0.0) -> float:
    """Sanitize NaN/Inf telemetry floats into safe finite values."""
    return float(value) if math.isfinite(value) else default


def clamp_unit(value: float) -> float:
    """Clamp a finite float into [0.0, 1.0]."""
    val = finite_float(value, 0.0)
    return 0.0 if val < 0.0 else (1.0 if val > 1.0 else val)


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

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _compute_rpm_lightbar(frame: TelemetryFrame) -> tuple[int, int, int]:
    if frame.handbrake:
        return (56, 189, 248)  # Cyan handbrake indicator
    rpm_ratio = (
        clamp_unit(frame.rpm / frame.max_rpm)
        if math.isfinite(frame.max_rpm) and frame.max_rpm > 100.0
        else clamp_unit(frame.rpm / 8000.0)
    )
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

    speed_weight = max(1, min(4, round(1 + clamp_unit(frame.speed_kmh / 260.0) * 3)))
    return TriggerEffect(mode="feedback", position=1, strength=speed_weight)


def map_telemetry_to_output(frame: TelemetryFrame) -> OutputCommand:
    """Convert a live racing TelemetryFrame into safe DualSense triggers, rumble & RPM RGB."""
    if not frame.is_race_on:
        return OutputCommand(
            left_trigger=TriggerEffect(mode="off"),
            right_trigger=TriggerEffect(mode="off"),
            motor_left=0,
            motor_right=0,
            enable_rumble=True,
            preserve_audio_haptics=True,
            lightbar_rgb=(0, 112, 243),
        )

    impact = clamp_unit(frame.impact_g / 4.0)
    kerb = clamp_unit(frame.kerb_vibration)
    slip_r = clamp_unit(frame.wheel_slip_rear)
    motor_l = max(0, min(255, round(max(impact, kerb * 0.7) * 200)))
    motor_r = max(0, min(255, round(max(kerb, slip_r * 0.5) * 160)))
    return OutputCommand(
        left_trigger=_build_brake_trigger(frame),
        right_trigger=_build_throttle_trigger(frame),
        motor_left=motor_l,
        motor_right=motor_r,
        enable_rumble=motor_l > 0 or motor_r > 0,
        preserve_audio_haptics=True,
        lightbar_rgb=_compute_rpm_lightbar(frame),
    )
