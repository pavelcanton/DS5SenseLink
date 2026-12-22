"""Atomic Easy-mode preset controller, safe trigger scaling, P10 chords & autostart (Layer 3)."""
from __future__ import annotations

import contextlib
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

from dualsense_bridge.core._runtime._easy_prefs import EasyPrefsStore
from dualsense_bridge.core._runtime._pnp_helpers import (
    AUTOSTART_REG_PATH,
    AUTOSTART_VALUE_NAME,
    STARTUP_APPROVED_REG_PATH,
    _deferral_reason,
    _extract_autostart_exe_and_port,
    _load_winreg,
    _require_pct,
    _scale_force,
    _validate_autostart_executable,
    _validate_now,
    build_autostart_command,
    get_autostart_audit,
    get_autostart_enabled,
    plan_p10_chords,
    scale_trigger_effect,
    set_autostart_enabled,
)
from dualsense_bridge.core._runtime._pnp_helpers import _require_bool as _require_bool
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect, UnsafeTriggerOpcodeError

logger = logging.getLogger(__name__)
EasyPresetId = Literal["auto", "fps", "race", "story", "eco"]
PlaygroundSensation = Literal["weapon", "bow_ramp", "abs_brake", "rain_vcm", "stop"]
EASY_PRESET_ORDER: tuple[EasyPresetId, ...] = ("auto", "fps", "race", "story", "eco")
_PRESET_MAP: dict[str, EasyPresetId] = {p: p for p in EASY_PRESET_ORDER}
_R2_MID_PULL_THRESHOLD, _DEFAULT_FEEL_COOLDOWN_S, _PLAYGROUND_TTL_S = 16, 1.0, 6.0
_RUMBLE_FALLBACK_REASONS: tuple[str, ...] = (
    "usb_only", "no dualsense", "muted", "unavailable", "not found", "bluetooth", "bt_0x32",
)
_PLAYGROUND_EFFECTS: dict[str, tuple[TriggerEffect, TriggerEffect]] = {
    "weapon": (
        TriggerEffect(mode="feedback", position=2, strength=4),
        TriggerEffect(mode="weapon", position=2, end_position=5, strength=7),
    ),
    "bow_ramp": (
        TriggerEffect(mode="feedback", zones=(1, 2, 3, 4, 5, 6, 7, 8, 8, 8)),
        TriggerEffect(mode="feedback", zones=(1, 2, 3, 4, 5, 6, 7, 8, 8, 8)),
    ),
    "abs_brake": (
        TriggerEffect(mode="vibration", position=3, strength=6, frequency=30),
        TriggerEffect(mode="vibration", position=3, strength=6, frequency=30),
    ),
}
@dataclass(frozen=True, slots=True)
class EasyModeState:
    """Immutable Simple-mode user settings."""
    preset: EasyPresetId = "auto"
    trigger_strength_pct: int = 80
    haptics_strength_pct: int = 80
    auto_adapt: bool = True
    def to_dict(self) -> dict[str, object]:
        return {"preset": self.preset, "trigger_strength_pct": self.trigger_strength_pct,
                "haptics_strength_pct": self.haptics_strength_pct, "auto_adapt": self.auto_adapt}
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
    "auto": _PresetSpec(_OFF, _OFF, (0, 180, 216), "standard", 160.0, 0.0, 0.5, False),
    "fps": _PresetSpec(
        TriggerEffect(mode="feedback", position=2, strength=4),
        TriggerEffect(mode="weapon", position=2, end_position=5, strength=7),
        (230, 57, 70), "transient_center_duck", 180.0, 0.65, 1.4, False),
    "race": _PresetSpec(
        TriggerEffect(mode="feedback", zones=(0, 1, 2, 3, 4, 5, 6, 7, 8, 8)),
        TriggerEffect(mode="vibration", position=4, strength=6, frequency=28),
        (245, 158, 11), "standard", 120.0, 0.0, 0.4, False),
    "story": _PresetSpec(
        TriggerEffect(mode="feedback", position=2, strength=4),
        TriggerEffect(mode="weapon", position=2, end_position=6, strength=6),
        (147, 51, 234), "transient_center_duck", 155.0, 0.70, 1.2, False),
    "eco": _PresetSpec(_OFF, _OFF, (16, 185, 129), "standard", 160.0, 0.0, 0.0, True),
}
def _require_preset(val: object) -> EasyPresetId:
    if not isinstance(val, str) or val not in _PRESET_MAP:
        raise ValueError(f"Unsupported easy preset: {val!r}")
    return _PRESET_MAP[val]


class EasyPresetController:
    """Thread-safe atomic controller for Simple-mode Feel presets, sliders, and Feel Test."""
    def __init__(
        self, engine: Any, *, clock: Callable[[], float] = time.monotonic,
        feel_test_cooldown_s: float = _DEFAULT_FEEL_COOLDOWN_S,
        prefs_store: EasyPrefsStore | None = None,
    ) -> None:
        self._engine, self._clock, self._prefs = engine, clock, prefs_store
        if feel_test_cooldown_s is None:
            raise ValueError("feel_test_cooldown_s must be finite numeric")
        self._feel_cooldown_s = max(0.0, _validate_now(feel_test_cooldown_s, lambda: 0.0))
        self._op_lock = threading.RLock()
        self._lock, self._state, self._last_feel_ts = threading.Lock(), EasyModeState(), -1e9
        self._state_gen: int = 0
        self._pending_l2: tuple[TriggerEffect | None, str] | None = None
        self._pending_r2: tuple[TriggerEffect | None, str] | None = None
        self._pending_auto_adapt: bool | None = None
        self._pending_adapt_l2: bool = False
        self._pending_adapt_r2: bool = False
        self._pending_yield_sync: bool = False
        self._prev_eco_throttle: bool | None = None
        self._prev_pg_enabled: bool | None = None
        self._restored_preset: str | None = None
        self._playground_active: str | None = None
        self._playground_expires_at: float | None = None
        self._rumble_expires_at: float | None = None
        self._vcm_tap_busy: bool = False
        self._hydrate_from_prefs()
        with contextlib.suppress(AttributeError, TypeError):
            engine._easy_ctrl = self
        if callable(bind := getattr(getattr(engine, "_fw2", None), "bind_p10_chords", None)):
            bind(on_cycle_easy_mode=self.cycle_preset,
                 on_adjust_haptics=self.adjust_haptics_strength)
    def rehydrate_from_prefs(self, *, clear_missing_yield: bool = False) -> None:
        """Re-apply persisted EasyPrefsStore values into live engine and controller state."""
        with self._op_lock:
            self._hydrate_from_prefs(clear_missing_yield=clear_missing_yield, is_rehydrate=True)
    def reset_local_state_without_haptics(self) -> None:
        """Reset Simple-mode controller state to defaults without altering Pro haptics/deck."""
        with self._op_lock, self._lock:
            self._state = EasyModeState()
            self._state_gen += 1
            self._prev_eco_throttle = self._prev_pg_enabled = self._restored_preset = None
            self._pending_l2 = self._pending_r2 = self._pending_auto_adapt = None
            self._pending_adapt_l2 = self._pending_adapt_r2 = self._pending_yield_sync = False
            self._playground_active = self._playground_expires_at = self._rumble_expires_at = None
    def cancel_pending_disarm(self) -> bool:
        """Cancel any deferred trigger/adapt/yield re-arms and playground timers (Panic Reset)."""
        with self._op_lock, self._lock:
            had = bool(
                self._pending_l2 is not None
                or self._pending_r2 is not None
                or self._pending_auto_adapt is not None
                or self._pending_yield_sync
                or self._playground_active is not None
                or self._playground_expires_at is not None
                or self._rumble_expires_at is not None
            )
            self._pending_l2 = self._pending_r2 = self._pending_auto_adapt = None
            self._pending_adapt_l2 = self._pending_adapt_r2 = self._pending_yield_sync = False
            self._playground_active = self._playground_expires_at = self._rumble_expires_at = None
            return had
    def has_pending_work(self) -> bool:
        """Fast leaf-lock check for any deferred Easy Mode release, yield sync, or preview TTL."""
        with self._lock:
            return bool(
                self._pending_l2 is not None
                or self._pending_r2 is not None
                or self._pending_auto_adapt is not None
                or self._pending_yield_sync
                or self._playground_expires_at is not None
                or self._rumble_expires_at is not None
            )
    def restore_local_state(self, state: EasyModeState) -> None:
        """Restore exact prior Simple-mode controller state during backup rollback."""
        with self._op_lock, self._lock:
            self._state = state
            self._state_gen += 1
            self._restored_preset = state.preset if state.preset != "auto" else None
    def _apply_hydrated_easy_mode(self, em: dict[str, Any], *, is_rehydrate: bool) -> None:
        preset = _PRESET_MAP.get(str(em.get("preset", "auto")), "auto")
        st = EasyModeState(
            preset=preset, trigger_strength_pct=int(em.get("trigger_strength_pct", 80)),
            haptics_strength_pct=int(em.get("haptics_strength_pct", 80)),
            auto_adapt=bool(em.get("auto_adapt", True)),
        )
        prev_eco, prev_pg = em.get("prev_eco_throttle"), em.get("prev_pg_enabled")
        with self._lock:
            old_preset = self._state.preset
            old_eco, old_pg = self._prev_eco_throttle, self._prev_pg_enabled
            self._state = st
            self._state_gen += 1
            keep = is_rehydrate and old_preset == "eco" and preset != "eco"
            self._prev_eco_throttle = (
                prev_eco if type(prev_eco) is bool else (old_eco if keep else None))
            self._prev_pg_enabled = (
                prev_pg if type(prev_pg) is bool else (old_pg if keep else None))
            self._restored_preset = preset if preset != "auto" else None
        spec, l2, r2 = _PRESET_SPECS[st.preset], self._current_l2(), self._current_r2()
        self._apply_auto_adapt(st.auto_adapt, l2=l2, r2=r2, flush=is_rehydrate)
        prev_p = old_preset if is_rehydrate else "auto"
        p_chg = (st.preset != old_preset) if is_rehydrate else (st.preset != "auto")
        self._apply_haptics_and_eco(
            st, spec, prev_preset=prev_p, preset_changed=p_chg, flush=is_rehydrate,
        )
        if st.preset != "auto" or (is_rehydrate and old_preset != "auto"):
            self._apply_triggers_and_led(
                st, spec, yield_active=self._is_yield_active(), l2=l2, r2=r2,
                now=None, flash_mode=False, sync_adapt=False, flush=is_rehydrate,
            )
    def _hydrate_from_prefs(
        self, *, clear_missing_yield: bool = False, is_rehydrate: bool = False
    ) -> None:
        if self._prefs is None:
            return
        try:
            doc = self._prefs.load()
        except OSError:
            return
        chords = doc.get("chords_enabled")
        if type(chords) is bool:
            fw2 = getattr(self._engine, "_fw2", None)
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                if not is_rehydrate and fw2 is not None and hasattr(
                    fw2, "update_hardware_deck_config"
                ):
                    fw2.update_hardware_deck_config({"chords_enabled": chords})
                elif callable(upd := getattr(self._engine, "update_hardware_deck_config", None)):
                    upd({"chords_enabled": chords})
        yg, fg = doc.get("direct_hid_yield_games"), doc.get("force_profile_games")
        kw: dict[str, Any] = {}
        if isinstance(yg, list) and (yg or clear_missing_yield):
            kw["direct_hid_yield_games"] = frozenset(str(g) for g in yg)
        if isinstance(fg, list) and (fg or clear_missing_yield):
            kw["force_profile_games"] = frozenset(str(g) for g in fg)
        if kw:
            pol = getattr(self._engine, "_policy", None)
            tx = getattr(self._engine, "_transport", None)
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                if not is_rehydrate and pol is not None and tx is not None and hasattr(
                    pol, "apply_connection_policy"
                ):
                    pol.apply_connection_policy(
                        tx, force_override_native=None, simulated_connection_mode=None,
                        direct_hid_yield_games=kw.get("direct_hid_yield_games"),
                        force_profile_games=kw.get("force_profile_games"), now=None,
                    )
                elif callable(sp := getattr(self._engine, "set_connection_policy", None)):
                    sp(**kw)
        if isinstance(em := doc.get("easy_mode"), dict):
            self._apply_hydrated_easy_mode(em, is_rehydrate=is_rehydrate)
    def _persist_state(
        self, st: EasyModeState, prev_eco: bool | None, prev_pg: bool | None = None
    ) -> None:
        if self._prefs is None:
            return
        self._prefs.save_easy_mode(
            preset=st.preset, trigger_strength_pct=st.trigger_strength_pct,
            haptics_strength_pct=st.haptics_strength_pct, auto_adapt=st.auto_adapt,
            prev_eco_throttle=prev_eco, prev_pg_enabled=prev_pg,
        )
    def get_state(self) -> EasyModeState:
        with self._lock:
            return self._state
    def get_status(self) -> dict[str, object]:
        l2_down = self._current_l2() >= _R2_MID_PULL_THRESHOLD
        r2_down = self._current_r2() >= _R2_MID_PULL_THRESHOLD
        with self._lock:
            data = self._state.to_dict()
            adapt_pend = self._pending_auto_adapt is not None
            data["r2_deferred"] = self._pending_r2 is not None or (
                adapt_pend and (r2_down or (not l2_down and self._pending_adapt_r2))
            )
            data["l2_deferred"] = self._pending_l2 is not None or (
                adapt_pend and (l2_down or (not r2_down and self._pending_adapt_l2))
            )
            data["restored_preset"] = self._restored_preset
            data["playground_active"] = self._playground_active
            return data
    def _current_l2(self) -> int:
        return int(getattr(getattr(self._engine, "_latest_input", None), "l2", 0))
    def _current_r2(self) -> int:
        return int(getattr(getattr(self._engine, "_latest_input", None), "r2", 0))
    def _current_wire_triggers(
        self, *, now: float | None = None
    ) -> tuple[TriggerEffect, TriggerEffect, tuple[int, int, int] | None]:
        last_cmd = getattr(self._engine, "_last_sent_command", None)
        if isinstance(last_cmd, OutputCommand):
            return (
                last_cmd.left_trigger or _OFF,
                last_cmd.right_trigger or _OFF,
                last_cmd.lightbar_rgb,
            )
        arb = getattr(self._engine, "_arbiter", None)
        if arb is not None:
            with contextlib.suppress(Exception):
                cmd = arb.resolve(now=now).command
                return (cmd.left_trigger or _OFF, cmd.right_trigger or _OFF, cmd.lightbar_rgb)
        return _OFF, _OFF, None
    @staticmethod
    def _needs_unofficial(trigger: TriggerEffect | None) -> bool:
        if trigger is None:
            return False
        try:
            trigger.encode(allow_unofficial=False)
        except UnsafeTriggerOpcodeError:
            return True
        return False

    @classmethod
    def _build_trigger_command(
        cls,
        *,
        left_trigger: TriggerEffect | None,
        right_trigger: TriggerEffect | None,
        left_held: bool,
        right_held: bool,
        lightbar_rgb: tuple[int, int, int] | None = None,
        motor_left: int = 0,
        motor_right: int = 0,
        enable_rumble: bool = False,
        preserve_audio_haptics: bool | None = None,
    ) -> OutputCommand:
        if not left_held and left_trigger is not None:
            left_trigger.encode(allow_unofficial=False)
        if not right_held and right_trigger is not None:
            right_trigger.encode(allow_unofficial=False)
        allow_unoff = (left_held and cls._needs_unofficial(left_trigger)) or (
            right_held and cls._needs_unofficial(right_trigger)
        )
        return OutputCommand(
            left_trigger=left_trigger, right_trigger=right_trigger,
            lightbar_rgb=lightbar_rgb, motor_left=motor_left, motor_right=motor_right,
            enable_rumble=enable_rumble, preserve_audio_haptics=preserve_audio_haptics,
            allow_unofficial_triggers=allow_unoff,
        )

    def _write_manual_layer(
        self,
        cmd: OutputCommand,
        *,
        label: str,
        ttl_seconds: float | None,
        now: float | None,
        flush: bool = True,
    ) -> None:
        arb = getattr(self._engine, "_arbiter", None)
        flush_fn = getattr(self._engine, "_flush_output_safe", None)
        if arb is not None and callable(flush_fn):
            with contextlib.suppress(OSError, RuntimeError):
                arb.set_layer("MANUAL_LAB", cmd, label=label, ttl_seconds=ttl_seconds, now=now)
                if flush:
                    flush_fn(now=now, note=label)
        else:
            with contextlib.suppress(OSError, RuntimeError):
                self._engine.apply_manual_command(cmd, label=label, now=now)
    def _clear_manual_layer(self, *, now: float | None, flush: bool = True) -> None:
        arb = getattr(self._engine, "_arbiter", None)
        flush_fn = getattr(self._engine, "_flush_output_safe", None)
        if arb is not None and callable(flush_fn):
            with contextlib.suppress(OSError, RuntimeError):
                arb.clear_layer("MANUAL_LAB")
                if flush:
                    flush_fn(now=now, note="clear_manual")
        else:
            with contextlib.suppress(OSError, RuntimeError):
                self._engine.clear_manual_override(now=now)
    def _is_yield_active(self) -> bool:
        return bool(getattr(self._engine, "is_yielding_hid", False))
    def _read_current_power_guardian(self) -> tuple[bool, bool]:
        get_pg = getattr(self._engine, "get_power_guardian_status", None)
        if callable(get_pg):
            with contextlib.suppress(Exception):
                st = get_pg()
                if isinstance(st, dict) and isinstance(cfg := st.get("config"), dict):
                    return (
                        bool(cfg.get("enabled", True)),
                        bool(cfg.get("auto_eco_throttle_enabled", True)),
                    )
        return True, True
    def _read_current_eco_throttle(self) -> bool:
        return self._read_current_power_guardian()[1]
    def _update_power_guardian(self, patch: dict[str, bool], *, flush: bool) -> None:
        fw2 = getattr(self._engine, "_fw2", None)
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            if not flush and fw2 is not None and hasattr(fw2, "update_power_guardian_config"):
                fw2.update_power_guardian_config(patch)
            else:
                self._engine.update_power_guardian_config(patch)

    def _sync_eco_power_guardian(
        self, spec: _PresetSpec, *, prev_preset: EasyPresetId, flush: bool = True
    ) -> None:
        with self._lock:
            saved_eco, saved_pg = self._prev_eco_throttle, self._prev_pg_enabled
        if spec.eco:
            if prev_preset != "eco" and (saved_eco is None or saved_pg is None):
                cur_pg, cur_eco = self._read_current_power_guardian()
                with self._lock:
                    if self._prev_pg_enabled is None:
                        self._prev_pg_enabled = cur_pg
                    if self._prev_eco_throttle is None:
                        self._prev_eco_throttle = cur_eco
            self._update_power_guardian(
                {"enabled": True, "auto_eco_throttle_enabled": True}, flush=flush
            )
        elif prev_preset == "eco":
            restore_eco = True if saved_eco is None else saved_eco
            restore_pg = True if saved_pg is None else saved_pg
            with self._lock:
                self._prev_eco_throttle = None
                self._prev_pg_enabled = None
            self._update_power_guardian(
                {"enabled": restore_pg, "auto_eco_throttle_enabled": restore_eco}, flush=flush
            )
    def _apply_haptics_and_eco(
        self, st: EasyModeState, spec: _PresetSpec, *, prev_preset: EasyPresetId,
        preset_changed: bool, flush: bool = True,
    ) -> None:
        gain = 0.0 if st.haptics_strength_pct == 0 else round(st.haptics_strength_pct * 0.016, 3)
        gain = min(gain, 0.5) if spec.eco else gain
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            if preset_changed:
                self._engine.configure_haptics(
                    crossover_hz=spec.crossover_hz, haptics_gain=gain,
                    haptics_mode=spec.haptics_mode, center_duck_strength=spec.duck,
                    transient_boost=spec.transient)
            else:
                self._engine.configure_haptics(haptics_gain=gain)
        if preset_changed:
            self._sync_eco_power_guardian(spec, prev_preset=prev_preset, flush=flush)
    def _apply_auto_adapt_now(self, enabled: bool, *, flush: bool) -> None:
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            pol = getattr(self._engine, "_policy", None)
            if not flush and pol is not None and callable(
                set_ap := getattr(pol, "set_auto_profile_enabled", None)
            ):
                if set_ap(enabled) and callable(
                    restore := getattr(self._engine, "_restore_default_profile_haptics_dsp", None)
                ):
                    restore()
                return
            self._engine.set_auto_profile_enabled(enabled)
    def _apply_auto_adapt(
        self, enabled: bool, *, l2: int = 0, r2: int = 0, flush: bool = True
    ) -> tuple[bool, bool]:
        l2_down = l2 >= _R2_MID_PULL_THRESHOLD
        r2_down = r2 >= _R2_MID_PULL_THRESHOLD
        if not enabled and (l2_down or r2_down):
            with self._lock:
                self._pending_auto_adapt = False
                self._pending_adapt_l2 = l2_down
                self._pending_adapt_r2 = r2_down
            return l2_down, r2_down
        with self._lock:
            self._pending_auto_adapt = None
            self._pending_adapt_l2 = False
            self._pending_adapt_r2 = False
        self._apply_auto_adapt_now(enabled, flush=flush)
        return False, False
    def _write_preset_triggers(
        self, st: EasyModeState, spec: _PresetSpec,
        *, left_eff: TriggerEffect, right_eff: TriggerEffect, label: str,
        l2: int, r2: int, l2_def: bool, r2_def: bool, now: float | None,
        sync_adapt: bool, flush: bool,
    ) -> tuple[bool, bool]:
        adapt_l2, adapt_r2 = False, False
        cur_l, cur_r, _cur_rgb = self._current_wire_triggers(now=now)
        if st.preset == "auto":
            if sync_adapt:
                adapt_l2, adapt_r2 = self._apply_auto_adapt(
                    st.auto_adapt, l2=l2, r2=r2, flush=flush
                )
            if not l2_def and not r2_def:
                self._clear_manual_layer(now=now, flush=flush)
            else:
                hold_cmd = self._build_trigger_command(
                    left_trigger=cur_l if l2_def else None,
                    right_trigger=cur_r if r2_def else None,
                    left_held=l2_def, right_held=r2_def,
                )
                self._write_manual_layer(
                    hold_cmd, label=label, ttl_seconds=None, now=now,
                    flush=flush and not (l2_def and r2_def),
                )
        else:
            cmd = self._build_trigger_command(
                left_trigger=cur_l if l2_def else left_eff,
                right_trigger=cur_r if r2_def else right_eff,
                left_held=l2_def, right_held=r2_def, lightbar_rgb=spec.rgb,
            )
            self._write_manual_layer(cmd, label=label, ttl_seconds=None, now=now, flush=flush)
        return adapt_l2, adapt_r2
    def _apply_triggers_and_led(
        self, st: EasyModeState, spec: _PresetSpec,
        *, yield_active: bool, l2: int, r2: int, now: float | None, flash_mode: bool = True,
        sync_adapt: bool = True, flush: bool = True,
    ) -> tuple[bool, bool]:
        left_eff = scale_trigger_effect(spec.left, st.trigger_strength_pct)
        right_eff = scale_trigger_effect(spec.right, st.trigger_strength_pct)
        l2_def, r2_def = l2 >= _R2_MID_PULL_THRESHOLD, r2 >= _R2_MID_PULL_THRESHOLD
        label = f"easy:{st.preset}"
        with self._lock:
            self._pending_l2 = (
                (None if st.preset == "auto" else left_eff, label) if l2_def else None
            )
            self._pending_r2 = (
                (None if st.preset == "auto" else right_eff, label) if r2_def else None
            )
            self._playground_active = self._playground_expires_at = self._rumble_expires_at = None
            self._pending_yield_sync = yield_active
        if yield_active:
            if self._is_yield_active():
                return l2_def, r2_def
            with self._lock:
                self._pending_yield_sync = False
        adapt_l2, adapt_r2 = self._write_preset_triggers(
            st, spec, left_eff=left_eff, right_eff=right_eff, label=label,
            l2=l2, r2=r2, l2_def=l2_def, r2_def=r2_def, now=now,
            sync_adapt=sync_adapt, flush=flush,
        )
        if flash_mode:
            self._trigger_mode_flash(st.preset, yield_active=False, r2=r2)
        return bool(l2_def or adapt_l2), bool(r2_def or adapt_r2)
    def reconcile_after_yield(self, *, now: float | None = None, flush: bool = False) -> bool:
        """Reconcile pending Easy Mode MANUAL_LAB changes immediately on yield exit."""
        if self._is_yield_active():
            return False
        clean_now = None if now is None else _validate_now(now, self._clock)
        with self._lock:
            if not self._pending_yield_sync:
                return False
            self._pending_yield_sync = False
            st, gen = self._state, self._state_gen
        l2, r2 = self._current_l2(), self._current_r2()
        self._apply_triggers_and_led(
            st, _PRESET_SPECS[st.preset], yield_active=False, l2=l2, r2=r2,
            now=clean_now, flash_mode=False, sync_adapt=False, flush=flush,
        )
        with self._lock:
            if self._state_gen != gen:
                self._pending_yield_sync = True
        return True
    def _schedule_vcm_tap(self) -> None:
        if getattr(self._engine, "is_mock", False):
            if getattr(self._engine, "_explicit_mock", False):
                with contextlib.suppress(OSError, RuntimeError, ValueError):
                    self._engine.run_channel_test("vcm_both", duration_ms=60, gain=0.22)
            return
        with self._lock:
            if self._vcm_tap_busy:
                return
            self._vcm_tap_busy = True

        def _worker() -> None:
            try:
                with contextlib.suppress(OSError, RuntimeError, ValueError):
                    self._engine.run_channel_test("vcm_both", duration_ms=60, gain=0.22)
            finally:
                with self._lock:
                    self._vcm_tap_busy = False

        try:
            threading.Thread(target=_worker, name="dualsense-vcm-tap", daemon=True).start()
        except BaseException:
            with self._lock:
                self._vcm_tap_busy = False
            raise
    def _trigger_mode_flash(self, preset: EasyPresetId, *, yield_active: bool, r2: int) -> None:
        if yield_active or r2 >= _R2_MID_PULL_THRESHOLD:
            return
        led = getattr(getattr(self._engine, "_fw2", None), "_led_effects", None)
        if callable(flash := getattr(led, "trigger_mode_flash", None)):
            with contextlib.suppress(Exception):
                flash(preset, yield_active=yield_active, r2=r2,
                      vcm_tap_cb=self._schedule_vcm_tap)
    def _consume_expired_previews(self, ts: float) -> tuple[bool, bool, EasyModeState]:
        with self._lock:
            pg_exp = (
                self._playground_expires_at is not None and ts >= self._playground_expires_at
            )
            rb_exp = self._rumble_expires_at is not None and ts >= self._rumble_expires_at
            if pg_exp:
                self._playground_expires_at = None
                self._playground_active = None
            if rb_exp:
                self._rumble_expires_at = None
            return pg_exp, rb_exp, self._state

    def _pop_released_pending(
        self, l2_down: bool, r2_down: bool
    ) -> tuple[
        tuple[TriggerEffect | None, str] | None,
        tuple[TriggerEffect | None, str] | None,
        bool | None,
        tuple[TriggerEffect | None, str] | None,
        tuple[TriggerEffect | None, str] | None,
        str | None,
        float | None,
        EasyModeState,
    ] | None:
        with self._lock:
            pend_l = self._pending_l2 if not l2_down else None
            pend_r = self._pending_r2 if not r2_down else None
            pend_adapt = self._pending_auto_adapt if (not l2_down and not r2_down) else None
            if pend_l is None and pend_r is None and pend_adapt is None:
                return None
            if pend_l is not None:
                self._pending_l2 = None
            if pend_r is not None:
                self._pending_r2 = None
            if pend_adapt is not None:
                self._pending_auto_adapt = None
                self._pending_adapt_l2 = False
                self._pending_adapt_r2 = False
            return (
                pend_l, pend_r, pend_adapt, self._pending_l2, self._pending_r2,
                self._playground_active, self._playground_expires_at, self._state,
            )

    def _apply_pending_playground(
        self, pg_active: str, pg_exp_ts: float | None, *, rem_l: Any, rem_r: Any,
        ts: float, clean_now: float | None, flush: bool,
    ) -> bool:
        if pg_exp_ts is not None and ts >= pg_exp_ts:
            with self._lock:
                if self._playground_active == pg_active:
                    self._playground_active = None
                    self._playground_expires_at = None
            return False
        pg_l, pg_r = _PLAYGROUND_EFFECTS[pg_active]
        cur_l, cur_r, _ = self._current_wire_triggers(now=clean_now)
        cmd = self._build_trigger_command(
            left_trigger=cur_l if rem_l is not None else pg_l,
            right_trigger=cur_r if rem_r is not None else pg_r,
            left_held=rem_l is not None, right_held=rem_r is not None,
        )
        rem_ttl = max(0.05, pg_exp_ts - ts) if pg_exp_ts is not None else _PLAYGROUND_TTL_S
        self._write_manual_layer(
            cmd, label=f"easy:playground:{pg_active}", ttl_seconds=rem_ttl,
            now=clean_now, flush=flush,
        )
        return True

    def _poll_pending_release_locked(
        self, *, clean_now: float | None, flush: bool
    ) -> bool:
        if self._is_yield_active():
            return False
        if self.reconcile_after_yield(now=clean_now, flush=flush):
            return True
        ts = float(self._clock()) if clean_now is None else clean_now
        l2, r2 = self._current_l2(), self._current_r2()
        pg_exp, rb_exp, exp_st = self._consume_expired_previews(ts)
        if pg_exp:
            self._apply_triggers_and_led(
                exp_st, _PRESET_SPECS[exp_st.preset], yield_active=False, l2=l2, r2=r2,
                now=clean_now, flash_mode=False, sync_adapt=False, flush=flush,
            )
            return True
        if rb_exp:
            flush_fn = getattr(self._engine, "_flush_output_safe", None)
            if flush and callable(flush_fn):
                with contextlib.suppress(OSError, RuntimeError):
                    flush_fn(now=clean_now, note="easy:feel_rumble_end")
            return True
        popped = self._pop_released_pending(
            l2 >= _R2_MID_PULL_THRESHOLD, r2 >= _R2_MID_PULL_THRESHOLD
        )
        if popped is None:
            return False
        pend_l, pend_r, pend_adapt, rem_l, rem_r, pg_active, pg_exp_ts, st = popped
        if pend_adapt is not None:
            self._apply_auto_adapt_now(pend_adapt, flush=flush)
        if pend_l is None and pend_r is None:
            return True
        if (
            pg_active is not None
            and pg_active in _PLAYGROUND_EFFECTS
            and self._apply_pending_playground(
                pg_active, pg_exp_ts, rem_l=rem_l, rem_r=rem_r,
                ts=ts, clean_now=clean_now, flush=flush,
            )
        ):
            return True
        self._apply_triggers_and_led(
            st, _PRESET_SPECS[st.preset], yield_active=False, l2=l2, r2=r2,
            now=clean_now, flash_mode=False, sync_adapt=False, flush=flush,
        )
        return True

    def poll_pending_release(
        self, *, now: float | None = None, flush: bool = True, nonblocking_op: bool = False
    ) -> bool:
        """Apply deferred L2/R2 trigger swaps, TTL restores, and auto_adapt once < 16."""
        clean_now = None if now is None else _validate_now(now, self._clock)
        if nonblocking_op:
            if not self._op_lock.acquire(blocking=False):
                return False
            try:
                return self._poll_pending_release_locked(clean_now=clean_now, flush=flush)
            finally:
                self._op_lock.release()
        with self._op_lock:
            return self._poll_pending_release_locked(clean_now=clean_now, flush=flush)
    def _commit_next_state(
        self, preset: EasyPresetId | None, trigger_strength_pct: int | None,
        haptics_strength_pct: int | None, auto_adapt: bool | None,
    ) -> tuple[EasyModeState, EasyModeState]:
        with self._lock:
            cur = self._state
            nxt = EasyModeState(
                preset=cur.preset if preset is None else _require_preset(preset),
                trigger_strength_pct=(
                    cur.trigger_strength_pct if trigger_strength_pct is None
                    else _require_pct("trigger_strength_pct", trigger_strength_pct)
                ),
                haptics_strength_pct=(
                    cur.haptics_strength_pct if haptics_strength_pct is None
                    else _require_pct("haptics_strength_pct", haptics_strength_pct)
                ),
                auto_adapt=(
                    cur.auto_adapt if auto_adapt is None
                    else _require_bool("auto_adapt", auto_adapt)
                ),
            )
            self._state = nxt
            self._state_gen += 1
            if preset is not None:
                self._restored_preset = self._playground_active = None
                self._playground_expires_at = self._rumble_expires_at = None
            return cur, nxt

    def apply_preset(
        self, preset: EasyPresetId | None = None, *, trigger_strength_pct: int | None = None,
        haptics_strength_pct: int | None = None, auto_adapt: bool | None = None,
        now: float | None = None,
    ) -> dict[str, object]:
        """Atomically update Easy preset/sliders while honoring yield & mid-pull protection."""
        clean_now = None if now is None else _validate_now(now, self._clock)
        with self._op_lock:
            cur, nxt = self._commit_next_state(
                preset, trigger_strength_pct, haptics_strength_pct, auto_adapt
            )
            spec, l2, r2 = _PRESET_SPECS[nxt.preset], self._current_l2(), self._current_r2()
            adapt_l2, adapt_r2 = (
                self._apply_auto_adapt(nxt.auto_adapt, l2=l2, r2=r2)
                if auto_adapt is not None else (False, False)
            )
            if preset is not None or haptics_strength_pct is not None:
                self._apply_haptics_and_eco(
                    nxt, spec, prev_preset=cur.preset, preset_changed=(preset is not None)
                )
            l2_def, r2_def = (
                self._apply_triggers_and_led(
                    nxt, spec, yield_active=self._is_yield_active(), l2=l2, r2=r2, now=clean_now,
                    flash_mode=(preset is not None), sync_adapt=(auto_adapt is None),
                )
                if (preset is not None or trigger_strength_pct is not None)
                else (False, False)
            )
            with self._lock:
                adapt_p = self._pending_auto_adapt is not None
                has_l2 = self._pending_l2 is not None or (adapt_p and self._pending_adapt_l2)
                has_r2 = self._pending_r2 is not None or (adapt_p and self._pending_adapt_r2)
                prev_eco, prev_pg = self._prev_eco_throttle, self._prev_pg_enabled
            self._persist_state(nxt, prev_eco, prev_pg)
            return nxt.to_dict() | {
                "r2_deferred": bool(r2_def or adapt_r2 or has_r2),
                "l2_deferred": bool(l2_def or adapt_l2 or has_l2),
            }
    def cycle_preset(self, delta: int = 1, *, now: float | None = None) -> dict[str, object]:
        if isinstance(delta, bool) or not isinstance(delta, int):
            raise ValueError(f"delta must be an int, got {type(delta).__name__}")
        with self._op_lock:
            idx = EASY_PRESET_ORDER.index(self.get_state().preset)
            nxt = EASY_PRESET_ORDER[(idx + (1 if delta >= 0 else -1)) % len(EASY_PRESET_ORDER)]
            return self.apply_preset(nxt, now=now)
    def adjust_haptics_strength(
        self, delta_pct: int, *, now: float | None = None
    ) -> dict[str, object]:
        if isinstance(delta_pct, bool) or not isinstance(delta_pct, int):
            raise ValueError(f"delta_pct must be an int, got {type(delta_pct).__name__}")
        with self._op_lock:
            nxt = max(0, min(100, self.get_state().haptics_strength_pct + delta_pct))
            return self.apply_preset(haptics_strength_pct=nxt, now=now)
    def _transport_hw_state(self) -> tuple[bool, bool, bool]:
        tx = getattr(self._engine, "_transport", None)
        return (
            bool(getattr(tx, "is_connected", False)),
            bool(getattr(self._engine, "is_mock", False)),
            bool(getattr(self._engine, "_explicit_mock", False)),
        )
    def _fire_hid_rumble_fallback(self, gain: float, *, now: float) -> bool:
        """Bounded 160ms HID rumble pulse fallback preserving active triggers & lightbar."""
        arb = getattr(self._engine, "_arbiter", None)
        flush_fn = getattr(self._engine, "_flush_output_safe", None)
        if arb is None or not callable(flush_fn):
            return False
        lvl = max(32, min(140, round(gain * 180)))
        cur_l, cur_r, cur_rgb = self._current_wire_triggers(now=now)
        cmd = self._build_trigger_command(
            left_trigger=cur_l, right_trigger=cur_r, left_held=True, right_held=True,
            lightbar_rgb=cur_rgb, motor_left=lvl, motor_right=lvl,
            enable_rumble=True, preserve_audio_haptics=True,
        )
        with contextlib.suppress(OSError, RuntimeError, ValueError):
            try:
                arb.set_layer(
                    "MANUAL_LAB", cmd, label="easy:feel_rumble", ttl_seconds=0.16,
                    now=now, restore_previous=True,
                )
            except TypeError:
                arb.set_layer(
                    "MANUAL_LAB", cmd, label="easy:feel_rumble", ttl_seconds=0.16, now=now,
                )
            with self._lock:
                self._rumble_expires_at = now + 0.16
            flush_fn(now=now, note="easy:feel_rumble")
            return True
        return False
    def run_feel_test(self, *, now: float | None = None) -> dict[str, object]:
        """Fire a guarded short tactile preview pulse (1.0s cooldown, Standby, yield & r2>=16)."""
        ts = _validate_now(now, self._clock)
        if self._is_yield_active():
            return {"ok": False, "triggered": False, "reason": "yield_active"}
        connected, is_mock, explicit_mock = self._transport_hw_state()
        if not connected or (is_mock and not explicit_mock):
            return {"ok": False, "triggered": False, "reason": "no_controller",
                    "preset": self.get_state().preset}
        if self._current_r2() >= _R2_MID_PULL_THRESHOLD:
            return {"ok": False, "triggered": False, "reason": "r2_pressed"}
        with self._lock:
            if (ts - self._last_feel_ts) < self._feel_cooldown_s:
                return {"ok": False, "triggered": False, "reason": "cooldown"}
            self._last_feel_ts, st = ts, self._state
        gain = max(0.15, min(0.85, (st.haptics_strength_pct / 100.0) * 0.7))
        mode = str(getattr(self._engine, "effective_connection_mode", "usb"))
        if not is_mock and mode == "bluetooth" and self._fire_hid_rumble_fallback(gain, now=ts):
            return {"ok": True, "triggered": True, "reason": "hid_rumble_fallback",
                    "preset": st.preset}
        res: Any = None
        try:
            res = self._engine.run_channel_test("vcm_both", duration_ms=160, gain=gain)
        except (OSError, RuntimeError, ValueError):
            return {"ok": False, "triggered": False, "reason": "unavailable", "preset": st.preset}
        if not is_mock and isinstance(res, dict) and res.get("played") is False:
            reason = str(res.get("reason") or "unavailable")
            if any(tok in reason.lower() for tok in _RUMBLE_FALLBACK_REASONS) and (
                self._fire_hid_rumble_fallback(gain, now=ts)
            ):
                return {"ok": True, "triggered": True, "reason": "hid_rumble_fallback",
                        "preset": st.preset}
            return {"ok": False, "triggered": False, "reason": reason, "preset": st.preset}
        return {"ok": True, "triggered": True, "reason": "ok", "preset": st.preset}
    def run_feel_playground(
        self, sensation: PlaygroundSensation, *, now: float | None = None
    ) -> dict[str, object]:
        """Trigger a safe official-opcode Feel Playground preview (6s TTL, L2/R2 < 16 safe)."""
        if not isinstance(sensation, str) or sensation not in (
            "weapon", "bow_ramp", "abs_brake", "rain_vcm", "stop",
        ):
            raise ValueError(f"Unsupported feel playground sensation: {sensation!r}")
        ts = _validate_now(now, self._clock)
        with self._op_lock:
            if self._is_yield_active():
                return {"sensation": sensation, "active": False, "ttl_s": _PLAYGROUND_TTL_S,
                        "reason": "yield_active", "l2_deferred": False, "r2_deferred": False}
            connected, is_mock, explicit_mock = self._transport_hw_state()
            if not connected or (is_mock and not explicit_mock):
                return {"sensation": sensation, "active": False, "ttl_s": _PLAYGROUND_TTL_S,
                        "reason": "no_controller", "l2_deferred": False, "r2_deferred": False}
            l2, r2 = self._current_l2(), self._current_r2()
            if sensation == "stop":
                return self._stop_feel_playground(l2=l2, r2=r2, now=ts)
            if sensation == "rain_vcm":
                return self._run_rain_vcm_playground(l2=l2, r2=r2, is_mock=is_mock, now=ts)
            left_eff, right_eff = _PLAYGROUND_EFFECTS[sensation]
            left_eff.encode(allow_unofficial=False)
            right_eff.encode(allow_unofficial=False)
            return self._apply_playground_triggers(
                sensation, left_eff, right_eff,
                l2_down=(l2 >= _R2_MID_PULL_THRESHOLD), r2_down=(r2 >= _R2_MID_PULL_THRESHOLD),
                now=ts,
            )

    def _run_rain_vcm_playground(
        self, *, l2: int, r2: int, is_mock: bool, now: float
    ) -> dict[str, object]:
        with self._lock:
            prev_pg = self._playground_active
            had_pend = self._pending_l2 is not None or self._pending_r2 is not None
            st = self._state
        if prev_pg in _PLAYGROUND_EFFECTS or had_pend:
            self._apply_triggers_and_led(
                st, _PRESET_SPECS[st.preset], yield_active=False, l2=l2, r2=r2,
                now=now, flash_mode=False, sync_adapt=False, flush=True,
            )
        with self._lock:
            self._playground_active = "rain_vcm"
            self._playground_expires_at = now + _PLAYGROUND_TTL_S
        if not is_mock and str(getattr(self._engine, "effective_connection_mode", "")) == "usb":
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                self._engine.run_channel_test("vcm_both", duration_ms=240, gain=0.45)
        else:
            self._fire_hid_rumble_fallback(0.45, now=now)
        return {"sensation": "rain_vcm", "active": True, "ttl_s": _PLAYGROUND_TTL_S,
                "reason": "ok", "l2_deferred": False, "r2_deferred": False}

    def _stop_feel_playground(self, *, l2: int, r2: int, now: float) -> dict[str, object]:
        l2_down = l2 >= _R2_MID_PULL_THRESHOLD
        r2_down = r2 >= _R2_MID_PULL_THRESHOLD
        with self._lock:
            self._playground_active = None
            self._playground_expires_at = None
            self._rumble_expires_at = None
            st = self._state
        self._apply_triggers_and_led(
            st, _PRESET_SPECS[st.preset], yield_active=False, l2=l2, r2=r2,
            now=now, flash_mode=False, sync_adapt=False, flush=True,
        )
        return {
            "sensation": "stop", "active": False, "ttl_s": _PLAYGROUND_TTL_S,
            "reason": _deferral_reason(l2_down, r2_down, default="stopped"),
            "l2_deferred": l2_down, "r2_deferred": r2_down,
        }
    def _apply_playground_triggers(
        self, sensation: str, left_eff: TriggerEffect, right_eff: TriggerEffect,
        *, l2_down: bool, r2_down: bool, now: float,
    ) -> dict[str, object]:
        label = f"easy:playground:{sensation}"
        cur_l, cur_r, _cur_rgb = self._current_wire_triggers(now=now)
        with self._lock:
            self._playground_active = sensation
            self._playground_expires_at = now + _PLAYGROUND_TTL_S
            self._rumble_expires_at = None
            self._pending_l2 = (left_eff, label) if l2_down else None
            self._pending_r2 = (right_eff, label) if r2_down else None
        cmd = self._build_trigger_command(
            left_trigger=cur_l if l2_down else left_eff,
            right_trigger=cur_r if r2_down else right_eff,
            left_held=l2_down, right_held=r2_down,
        )
        self._write_manual_layer(
            cmd, label=label, ttl_seconds=_PLAYGROUND_TTL_S, now=now, flush=True
        )
        return {
            "sensation": sensation, "active": True, "ttl_s": _PLAYGROUND_TTL_S,
            "reason": _deferral_reason(l2_down, r2_down, default="ok"),
            "l2_deferred": l2_down, "r2_deferred": r2_down,
        }
__all__ = [
    "AUTOSTART_REG_PATH", "AUTOSTART_VALUE_NAME", "EASY_PRESET_ORDER", "STARTUP_APPROVED_REG_PATH",
    "EasyModeState", "EasyPresetController", "EasyPresetId", "PlaygroundSensation",
    "_extract_autostart_exe_and_port", "_load_winreg", "_scale_force",
    "_validate_autostart_executable", "_validate_now",
    "build_autostart_command", "get_autostart_audit", "get_autostart_enabled",
    "plan_p10_chords", "scale_trigger_effect", "set_autostart_enabled"]
