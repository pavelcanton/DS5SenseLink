"""Atomic Easy-mode preset controller, safe trigger scaling, and guarded Feel Test (Layer 3)."""

from __future__ import annotations

import contextlib
import logging
import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any, Literal

from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect

logger = logging.getLogger(__name__)

EasyPresetId = Literal["auto", "fps", "race", "story", "eco"]
EASY_PRESET_ORDER: tuple[EasyPresetId, ...] = ("auto", "fps", "race", "story", "eco")
_VALID_PRESETS: frozenset[str] = frozenset(EASY_PRESET_ORDER)
_R2_MID_PULL_THRESHOLD: int = 16
_DEFAULT_FEEL_COOLDOWN_S: float = 1.0


@dataclass(frozen=True, slots=True)
class EasyModeState:
    """Immutable Simple-mode user settings."""

    preset: EasyPresetId = "auto"
    trigger_strength_pct: int = 80
    haptics_strength_pct: int = 80
    auto_adapt: bool = True

    def to_dict(self) -> dict[str, object]:
        return {
            "preset": self.preset,
            "trigger_strength_pct": self.trigger_strength_pct,
            "haptics_strength_pct": self.haptics_strength_pct,
            "auto_adapt": self.auto_adapt,
        }


@dataclass(frozen=True, slots=True)
class _PresetSpec:
    left: TriggerEffect
    right: TriggerEffect
    rgb: tuple[int, int, int]
    haptics_mode: Literal["standard", "transient_center_duck"]
    crossover_hz: float
    duck: float
    transient: float
    eco: bool


_OFF = TriggerEffect(mode="off")
_PRESET_SPECS: dict[EasyPresetId, _PresetSpec] = {
    "auto": _PresetSpec(
        left=_OFF, right=_OFF, rgb=(0, 180, 216),
        haptics_mode="standard", crossover_hz=160.0, duck=0.0, transient=0.5, eco=False,
    ),
    "fps": _PresetSpec(
        left=TriggerEffect(mode="feedback", position=2, strength=4),
        right=TriggerEffect(mode="weapon", position=2, end_position=5, strength=7),
        rgb=(230, 57, 70), haptics_mode="transient_center_duck",
        crossover_hz=180.0, duck=0.65, transient=1.4, eco=False,
    ),
    "race": _PresetSpec(
        left=TriggerEffect(mode="feedback", zones=(0, 1, 2, 3, 4, 5, 6, 7, 8, 8)),
        right=TriggerEffect(mode="vibration", position=4, strength=6, frequency=28),
        rgb=(245, 158, 11), haptics_mode="standard",
        crossover_hz=120.0, duck=0.0, transient=0.4, eco=False,
    ),
    "story": _PresetSpec(
        left=TriggerEffect(mode="feedback", position=2, strength=4),
        right=TriggerEffect(mode="weapon", position=2, end_position=6, strength=6),
        rgb=(147, 51, 234), haptics_mode="transient_center_duck",
        crossover_hz=155.0, duck=0.70, transient=1.2, eco=False,
    ),
    "eco": _PresetSpec(
        left=_OFF, right=_OFF, rgb=(16, 185, 129),
        haptics_mode="standard", crossover_hz=160.0, duck=0.0, transient=0.0, eco=True,
    ),
}


def _require_pct(name: str, val: object) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or not (0 <= val <= 100):
        raise ValueError(f"{name} must be an int in [0, 100], got {val!r}")
    return val


def _require_preset(val: object) -> EasyPresetId:
    if not isinstance(val, str) or val not in _VALID_PRESETS:
        raise ValueError(f"Unsupported easy preset: {val!r}")
    return val  # type: ignore[return-value]


def _require_bool(name: str, val: object) -> bool:
    if type(val) is not bool:
        raise ValueError(f"{name} must be a bool, got {type(val).__name__}")
    return val


def _scale_force(raw: int, factor: float) -> int:
    if raw <= 0:
        return 0
    return max(1, min(8, round(raw * factor)))


def scale_trigger_effect(effect: TriggerEffect, strength_pct: int) -> TriggerEffect:
    """Scale an official TriggerEffect by [0..100]% (0%->off; ALWAYS allow_unofficial=False)."""
    if not isinstance(effect, TriggerEffect):
        raise TypeError(f"Expected TriggerEffect, got {type(effect).__name__}")
    pct = _require_pct("strength_pct", strength_pct)
    if pct == 0 or effect.mode == "off":
        return TriggerEffect(mode="off")
    # Enforce Trigger Opcode Firewall BEFORE & AFTER scaling (never allows unofficial opcodes).
    effect.encode(allow_unofficial=False)
    factor = pct / 100.0
    if effect.mode == "feedback" and effect.zones is not None:
        scaled = replace(effect, zones=tuple(_scale_force(z, factor) for z in effect.zones))
    else:
        scaled = replace(effect, strength=_scale_force(effect.strength, factor))
    scaled.encode(allow_unofficial=False)
    return scaled


def _validate_now(now: float | None, clock: Callable[[], float]) -> float:
    if now is None:
        return float(clock())
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(float(now)):
        raise ValueError(f"now must be finite numeric or None, got {now!r}")
    return float(now)


class EasyPresetController:
    """Thread-safe atomic controller for Simple-mode Feel presets, sliders, and Feel Test."""

    def __init__(
        self,
        engine: Any,
        *,
        clock: Callable[[], float] = time.monotonic,
        feel_test_cooldown_s: float = _DEFAULT_FEEL_COOLDOWN_S,
    ) -> None:
        self._engine = engine
        self._clock = clock
        self._feel_cooldown_s = max(0.0, float(feel_test_cooldown_s))
        self._lock = threading.Lock()
        self._state = EasyModeState()
        self._last_feel_ts: float = -1e9
        self._pending_r2: tuple[TriggerEffect, str] | None = None

    def get_state(self) -> EasyModeState:
        with self._lock:
            return self._state

    def get_status(self) -> dict[str, object]:
        with self._lock:
            data = self._state.to_dict()
            data["r2_deferred"] = self._pending_r2 is not None
            return data

    def _current_r2(self) -> int:
        inp = getattr(self._engine, "_latest_input", None)
        return int(getattr(inp, "r2", 0))

    def _is_yield_active(self) -> bool:
        return bool(getattr(self._engine, "is_yielding_hid", False))

    def _apply_haptics_and_eco(self, st: EasyModeState, spec: _PresetSpec) -> None:
        gain = 0.0 if st.haptics_strength_pct == 0 else round(st.haptics_strength_pct * 0.016, 3)
        if spec.eco:
            gain = min(gain, 0.5)
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            self._engine.configure_haptics(
                crossover_hz=spec.crossover_hz,
                haptics_gain=gain,
                haptics_mode=spec.haptics_mode,
                center_duck_strength=spec.duck,
                transient_boost=spec.transient,
            )
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            pg_patch: dict[str, object] = (
                {"enabled": True, "auto_eco_throttle_enabled": True}
                if spec.eco
                else {"auto_eco_throttle_enabled": False}
            )
            self._engine.update_power_guardian_config(pg_patch)

    def _apply_triggers_and_led(
        self, st: EasyModeState, spec: _PresetSpec,
        *, yield_active: bool, r2: int, now: float | None,
    ) -> bool:
        left_eff = scale_trigger_effect(spec.left, st.trigger_strength_pct)
        right_eff = scale_trigger_effect(spec.right, st.trigger_strength_pct)
        r2_deferred = r2 >= _R2_MID_PULL_THRESHOLD
        label = f"easy:{st.preset}"
        with self._lock:
            self._pending_r2 = (right_eff, label) if r2_deferred else None
        if yield_active:
            return r2_deferred
        if st.preset == "auto":
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                self._engine.set_auto_profile_enabled(st.auto_adapt)
            if not r2_deferred:
                with contextlib.suppress(OSError, RuntimeError):
                    self._engine.clear_manual_override(now=now)
        else:
            cmd = (
                OutputCommand(left_trigger=left_eff, lightbar_rgb=spec.rgb)
                if r2_deferred
                else OutputCommand(
                    left_trigger=left_eff, right_trigger=right_eff, lightbar_rgb=spec.rgb
                )
            )
            with contextlib.suppress(OSError, RuntimeError):
                self._engine.apply_manual_command(cmd, label=label, now=now)
        self._trigger_mode_flash(st.preset, yield_active=yield_active, r2=r2)
        return r2_deferred

    def _trigger_mode_flash(self, preset: EasyPresetId, *, yield_active: bool, r2: int) -> None:
        if yield_active or r2 >= _R2_MID_PULL_THRESHOLD:
            return
        fw2 = getattr(self._engine, "_fw2", None)
        led = getattr(fw2, "_led_effects", None)
        flash = getattr(led, "trigger_mode_flash", None)
        if callable(flash):
            with contextlib.suppress(Exception):
                flash(preset, yield_active=yield_active, r2=r2)

    def poll_pending_release(self, *, now: float | None = None) -> bool:
        """Apply deferred R2 trigger swap once user releases R2 below 16 and not yielding."""
        if self._is_yield_active() or self._current_r2() >= _R2_MID_PULL_THRESHOLD:
            return False
        with self._lock:
            pending = self._pending_r2
            if pending is None:
                return False
            self._pending_r2 = None
            st = self._state
        eff, label = pending
        with contextlib.suppress(OSError, RuntimeError):
            if st.preset == "auto":
                self._engine.clear_manual_override(now=now)
            else:
                self._engine.apply_manual_command(
                    OutputCommand(right_trigger=eff), label=label, now=now
                )
        return True

    def apply_preset(
        self,
        preset: EasyPresetId | None = None,
        *,
        trigger_strength_pct: int | None = None,
        haptics_strength_pct: int | None = None,
        auto_adapt: bool | None = None,
        now: float | None = None,
    ) -> dict[str, object]:
        """Atomically update Easy preset/sliders while honoring yield & mid-pull protection."""
        with self._lock:
            cur = self._state
            nxt = EasyModeState(
                preset=cur.preset if preset is None else _require_preset(preset),
                trigger_strength_pct=(
                    cur.trigger_strength_pct
                    if trigger_strength_pct is None
                    else _require_pct("trigger_strength_pct", trigger_strength_pct)
                ),
                haptics_strength_pct=(
                    cur.haptics_strength_pct
                    if haptics_strength_pct is None
                    else _require_pct("haptics_strength_pct", haptics_strength_pct)
                ),
                auto_adapt=(
                    cur.auto_adapt
                    if auto_adapt is None
                    else _require_bool("auto_adapt", auto_adapt)
                ),
            )
            self._state = nxt
        spec = _PRESET_SPECS[nxt.preset]
        if auto_adapt is not None:
            with contextlib.suppress(OSError, RuntimeError):
                self._engine.set_auto_profile_enabled(nxt.auto_adapt)
        self._apply_haptics_and_eco(nxt, spec)
        r2_def = self._apply_triggers_and_led(
            nxt, spec, yield_active=self._is_yield_active(), r2=self._current_r2(), now=now
        )
        out = nxt.to_dict()
        out["r2_deferred"] = r2_def
        return out

    def cycle_preset(self, delta: int = 1, *, now: float | None = None) -> dict[str, object]:
        """Step through the 5 Easy presets cyclically (used by opt-in P10 chords)."""
        cur = self.get_state().preset
        idx = EASY_PRESET_ORDER.index(cur)
        nxt = EASY_PRESET_ORDER[(idx + (1 if delta >= 0 else -1)) % len(EASY_PRESET_ORDER)]
        return self.apply_preset(nxt, now=now)

    def adjust_haptics_strength(
        self, delta_pct: int, *, now: float | None = None
    ) -> dict[str, object]:
        """Adjust Easy haptics strength slider by delta_pct clamped to [0, 100]."""
        cur = self.get_state().haptics_strength_pct
        nxt_pct = max(0, min(100, cur + int(delta_pct)))
        return self.apply_preset(haptics_strength_pct=nxt_pct, now=now)

    def run_feel_test(self, *, now: float | None = None) -> dict[str, object]:
        """Fire a guarded short tactile preview pulse (1.0s cooldown, yield & r2>=16 blocked)."""
        ts = _validate_now(now, self._clock)
        if self._is_yield_active():
            return {"ok": False, "triggered": False, "reason": "yield_active"}
        if self._current_r2() >= _R2_MID_PULL_THRESHOLD:
            return {"ok": False, "triggered": False, "reason": "r2_pressed"}
        with self._lock:
            if (ts - self._last_feel_ts) < self._feel_cooldown_s:
                return {"ok": False, "triggered": False, "reason": "cooldown"}
            self._last_feel_ts = ts
            st = self._state
        gain = max(0.15, min(0.85, (st.haptics_strength_pct / 100.0) * 0.7))
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            self._engine.run_channel_test("vcm_both", duration_ms=160, gain=gain)
        return {"ok": True, "triggered": True, "reason": "ok", "preset": st.preset}


__all__ = [
    "EASY_PRESET_ORDER",
    "EasyModeState",
    "EasyPresetController",
    "EasyPresetId",
    "scale_trigger_effect",
]
