"""Windows Sleep/Resume, WTS session notifications, Dock Auto-Sleep & Battery Alerts (Layer 3)."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import logging
import math
import sys
import threading
import time
import weakref
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, TypeVar

from dualsense_bridge.protocol import calibration as _cal
from dualsense_bridge.protocol.constants import LedBrightness, MuteLedMode
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.base import ConnectionMode

_T = TypeVar("_T")


@dataclass(frozen=True, slots=True)
class Fw2TickEffect:
    needs_flush: bool
    overlay_changed: bool
    lightbar_emitted: bool
    bt_disconnect_triggered: bool
    dock_sleep_active: bool = False
    dock_sleep_changed: bool = False
    battery_alert: tuple[str, str, str, str] | None = None


@dataclass(slots=True)
class Fw2Overlays:
    disarm: bool = False
    eco: bool = False
    eco_mpr_clear: bool = False
    eco_mpr: int | None = None
    eco_lb: LedBrightness | None = None
    fuel: int | None = None
    mute_led: MuteLedMode | None = None
    rgb: tuple[int, int, int] | None = None
    dock_sleep: bool = False

logger = logging.getLogger(__name__)

PBT_APMSUSPEND: int = 0x0004
PBT_APMRESUMESUSPEND: int = 0x0007
PBT_APMRESUMEAUTOMATIC: int = 0x0012
DEVICE_NOTIFY_CALLBACK: int = 2
WM_WTSSESSION_CHANGE: int = 0x02B1
WTS_SESSION_LOCK: int = 0x7
WTS_SESSION_UNLOCK: int = 0x8
NOTIFY_FOR_THIS_SESSION: int = 0

_LOAD_LIBRARY_SEARCH_SYSTEM32: int = 0x00000800
_OFF_TRIGGER = TriggerEffect(mode="off")
_POWER_CB_TYPE: Any = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
    wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p
)


class _DeviceNotifySubscribeParameters(ctypes.Structure):
    _fields_ = [("Callback", _POWER_CB_TYPE), ("Context", ctypes.c_void_p)]


def _load_powrprof() -> Any | None:
    if sys.platform != "win32" or (windll_cls := getattr(ctypes, "WinDLL", None)) is None:
        return None
    try:
        dll = windll_cls("powrprof", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        dll.PowerRegisterSuspendResumeNotification.argtypes = [
            wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p),
        ]
        dll.PowerRegisterSuspendResumeNotification.restype = wintypes.DWORD
        dll.PowerUnregisterSuspendResumeNotification.argtypes = [ctypes.c_void_p]
        dll.PowerUnregisterSuspendResumeNotification.restype = wintypes.DWORD
        return dll
    except (OSError, AttributeError):
        return None


def _load_wtsapi32() -> Any | None:
    if sys.platform != "win32" or (windll_cls := getattr(ctypes, "WinDLL", None)) is None:
        return None
    try:
        dll = windll_cls("wtsapi32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        dll.WTSRegisterSessionNotification.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        dll.WTSRegisterSessionNotification.restype = wintypes.BOOL
        dll.WTSUnRegisterSessionNotification.argtypes = [ctypes.c_void_p]
        dll.WTSUnRegisterSessionNotification.restype = wintypes.BOOL
        return dll
    except (OSError, AttributeError):
        return None


def register_wts_session_notifications(hwnd: int, *, _wtsapi32: Any = None) -> bool:
    """Register a tray HWND for WM_WTSSESSION_CHANGE lock/unlock messages (fail-safe)."""
    if not hwnd:
        return False
    dll = _wtsapi32 if _wtsapi32 is not None else _load_wtsapi32()
    if dll is None:
        return False
    try:
        return bool(
            dll.WTSRegisterSessionNotification(ctypes.c_void_p(hwnd), NOTIFY_FOR_THIS_SESSION)
        )
    except (OSError, AttributeError):
        return False


def unregister_wts_session_notifications(hwnd: int, *, _wtsapi32: Any = None) -> bool:
    """Unregister a tray HWND from WM_WTSSESSION_CHANGE notifications (fail-safe)."""
    if not hwnd:
        return False
    dll = _wtsapi32 if _wtsapi32 is not None else _load_wtsapi32()
    if dll is None:
        return False
    try:
        return bool(dll.WTSUnRegisterSessionNotification(ctypes.c_void_p(hwnd)))
    except (OSError, AttributeError):
        return False


_PIN_LOCK = threading.Lock()
_PINNED_POWER_REGS: list[tuple[Any, Any, Any, Any]] = []


class _ActivePowerReg:
    """Non-cyclic owner of a native PowerRegisterSuspendResumeNotification handle."""

    __slots__ = ("_unreg_lock", "active", "cb", "dll", "handle", "lock", "params", "pinned")

    def __init__(self, dll: Any, handle: ctypes.c_void_p, cb: Any, params: Any) -> None:
        self.lock = threading.Lock()
        self._unreg_lock = threading.Lock()
        self.dll: Any = dll
        self.handle: ctypes.c_void_p | None = handle
        self.cb: Any = cb
        self.params: Any = params
        self.active = True
        self.pinned = False

    def unregister(self) -> bool:
        with self._unreg_lock:
            with self.lock:
                if not self.active or self.dll is None or self.handle is None:
                    return True
                dll, handle, cb, params = self.dll, self.handle, self.cb, self.params
            rc = -1
            try:
                rc = int(dll.PowerUnregisterSuspendResumeNotification(handle))
            except (OSError, AttributeError):
                rc = -1
            with self.lock:
                if rc == 0:
                    was_pinned = self.pinned
                    self.active = self.pinned = False
                    self.dll = self.handle = self.cb = self.params = None
                    if was_pinned:
                        _unpin_power_reg((dll, handle, cb, params))
                    return True
                if self.active and not self.pinned:
                    self.pinned = True
                    _pin_power_reg((dll, handle, cb, params))
                return False


def _unpin_power_reg(entry: tuple[Any, Any, Any, Any]) -> None:
    with _PIN_LOCK:
        _PINNED_POWER_REGS[:] = [it for it in _PINNED_POWER_REGS if it != entry]


def _pin_power_reg(entry: tuple[Any, Any, Any, Any]) -> None:
    with _PIN_LOCK:
        _PINNED_POWER_REGS.append(entry)


def _finalize_power_reg(reg: _ActivePowerReg) -> None:
    reg.unregister()


def _make_power_native_callback(watcher_ref: weakref.ref[Win32PowerEventsWatcher]) -> Any:
    def _cb(_ctx: Any, event_type: int, _setting: Any) -> int:
        watcher = watcher_ref()
        if watcher is not None:
            with contextlib.suppress(Exception):
                watcher.handle_power_event(int(event_type))
        return 0

    return _POWER_CB_TYPE(_cb)


_MAX_DEBOUNCE_S: float = min(3600.0, float(threading.TIMEOUT_MAX))


def _validate_debounce_s(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric, got {type(value).__name__}")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} exceeds float range") from exc
    if not math.isfinite(val) or val < 0.0 or val > _MAX_DEBOUNCE_S:
        raise ValueError(f"{name} must be finite in [0.0, {_MAX_DEBOUNCE_S}], got {value!r}")
    return val


def _validate_opt_now(now: object) -> float:
    if now is None:
        return time.monotonic()
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"now must be numeric or None, got {type(now).__name__}")
    try:
        val = float(now)
    except OverflowError as exc:
        raise ValueError("now exceeds float range") from exc
    if not math.isfinite(val):
        raise ValueError(f"now must be finite, got {now!r}")
    return val


class Win32PowerEventsWatcher:
    """Zero-HWND Win32 PowerRegisterSuspendResumeNotification watcher with debounced resume."""

    def __init__(
        self,
        *,
        on_suspend: Callable[[], object] | None = None,
        on_resume: Callable[[], object] | None = None,
        resume_debounce_s: float = 1.5,
        _powrprof: Any = None,
    ) -> None:
        self._on_suspend = on_suspend
        self._on_resume = on_resume
        self._resume_debounce_s = _validate_debounce_s("resume_debounce_s", resume_debounce_s)
        self._powrprof_override = _powrprof
        self._powrprof: Any = None
        self._lock = threading.Lock()
        self._lifecycle_lock = threading.RLock()
        self._gen = 0
        self._reg_handle: ctypes.c_void_p | None = None
        self._cb_ref: Any = None
        self._params_ref: _DeviceNotifySubscribeParameters | None = None
        self._active_reg: _ActivePowerReg | None = None
        self._finalizer: weakref.finalize[Any, Any] | None = None
        self._resume_timer: threading.Timer | None = None
        self._stopped = False

    @property
    def is_registered(self) -> bool:
        with self._lock:
            return self._reg_handle is not None

    def _on_native_callback(self, _ctx: Any, event_type: int, _setting: Any) -> int:
        with contextlib.suppress(Exception):
            self.handle_power_event(int(event_type))
        return 0

    def _register_with_powrprof(self, dll: Any) -> _ActivePowerReg | None:
        cb = _make_power_native_callback(weakref.ref(self))
        params = _DeviceNotifySubscribeParameters(Callback=cb, Context=None)
        handle = ctypes.c_void_p(0)
        try:
            rc = int(dll.PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK, ctypes.byref(params), ctypes.byref(handle),
            ))
        except (OSError, AttributeError) as exc:
            logger.debug("PowerRegisterSuspendResumeNotification skipped (%s)", type(exc).__name__)
            return None
        return _ActivePowerReg(dll, handle, cb, params) if (rc == 0 and handle.value) else None

    def start(self) -> bool:
        """Register suspend/resume notification without requiring a Win32 HWND."""
        with self._lifecycle_lock:
            with self._lock:
                if self._active_reg is not None or self._reg_handle is not None:
                    self._stopped = False
                    return True
                self._stopped = False
                start_gen = self._gen
            dll = self._powrprof_override or _load_powrprof()
            if dll is None or (reg := self._register_with_powrprof(dll)) is None:
                return False
            aborted = False
            already_active = False
            with self._lock:
                if self._stopped or self._gen != start_gen:
                    aborted = True
                elif self._active_reg is not None or self._reg_handle is not None:
                    already_active = True
                else:
                    self._powrprof, self._cb_ref, self._params_ref = dll, reg.cb, reg.params
                    self._reg_handle, self._active_reg = reg.handle, reg
                    self._finalizer = weakref.finalize(self, _finalize_power_reg, reg)
            if aborted or already_active:
                reg.unregister()
                return already_active
            return True

    def _fire_resume(self) -> None:
        cur = threading.current_thread()
        with self._lock:
            if self._resume_timer is not cur:
                return
            self._resume_timer = None
            if self._stopped:
                return
            cb = self._on_resume
        if cb is not None:
            with contextlib.suppress(Exception):
                cb()

    def handle_power_event(self, event_type: int) -> str:
        """Handle a Win32 PBT_APM* power event deterministically (also directly unit-testable)."""
        if event_type == PBT_APMSUSPEND:
            with self._lock:
                timer, self._resume_timer = self._resume_timer, None
                cb = None if self._stopped else self._on_suspend
            if timer is not None:
                timer.cancel()
            if cb is not None:
                with contextlib.suppress(Exception):
                    cb()
            return "suspend"
        if event_type in (PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND):
            new_timer: threading.Timer | None = None
            with self._lock:
                if self._stopped:
                    return "ignored"
                old_timer = self._resume_timer
                if self._resume_debounce_s <= 0.0:
                    self._resume_timer = None
                    immediate_cb = self._on_resume
                else:
                    new_timer = threading.Timer(self._resume_debounce_s, self._fire_resume)
                    new_timer.daemon = True
                    self._resume_timer = new_timer
                    immediate_cb = None
            if old_timer is not None:
                old_timer.cancel()
            if immediate_cb is not None:
                with contextlib.suppress(Exception):
                    immediate_cb()
            elif new_timer is not None:
                new_timer.start()
            return "resume_scheduled"
        return "ignored"

    def stop(self) -> None:
        """Cancel pending resume debounce timer and unregister Win32 power callback."""
        with self._lock:
            self._stopped = True
            self._gen += 1
            timer, self._resume_timer = self._resume_timer, None
        if timer is not None:
            timer.cancel()
        with self._lifecycle_lock:
            with self._lock:
                reg, self._active_reg = self._active_reg, None
                fin, self._finalizer = self._finalizer, None
                self._reg_handle = None
                self._powrprof = None
                self._cb_ref = None
                self._params_ref = None
            if reg is None:
                return
            if reg.unregister():
                if fin is not None:
                    fin.detach()
            else:
                with self._lock:
                    if self._active_reg is None:
                        self._active_reg = reg
                        self._finalizer = fin
                        self._reg_handle = reg.handle
                        self._powrprof = reg.dll
                        self._cb_ref = reg.cb
                        self._params_ref = reg.params


def reset_live_headphones(live_haptics: Any) -> None:
    """Clear live haptics headset routing state safely on transport swap or unplug."""
    if callable(set_hp := getattr(live_haptics, "set_headphones_connected", None)):
        with contextlib.suppress(Exception):
            set_hp(False)


def disarm_engine_for_suspend(engine: Any) -> bool:
    """Thread-safely disarm adaptive triggers (0x05) under _flush_lock on PC suspend."""
    with engine._flush_lock:
        tx = engine._transport
        if not getattr(tx, "is_connected", False) or engine._policy.yield_active:
            return False
        off = TriggerEffect(mode="off")
        disarm_cmd = OutputCommand(
            left_trigger=off, right_trigger=off, enable_rumble=bool(engine._motors_active)
        )
        with contextlib.suppress(OSError, RuntimeError):
            tx.send_output(disarm_cmd)
            engine._motors_active = False
            engine._last_sent_command = disarm_cmd
            return True
    return False


_SYSTEM_PAUSE_REASONS: frozenset[str] = frozenset(
    {"device_reconnecting", "system_suspend", "dock_sleep"}
)
_YIELD_PAUSE_REASONS: frozenset[str] = frozenset(
    {"manual_pause", "native_usb_yield", "native_bt_yield", "direct_hid_mod_yield"}
)
_ENGINE_REASSIGNABLE_REASONS: frozenset[str] = (
    _YIELD_PAUSE_REASONS | _SYSTEM_PAUSE_REASONS | {""}
)


def is_engine_tx_suppressed(engine: Any) -> bool:
    """Return True when USB/HID TX must be suppressed (yield, manual_pause, suspend, dock)."""
    pol = getattr(engine, "_policy", None)
    if pol is not None:
        is_y = getattr(pol, "is_yielding", None)
        if (callable(is_y) and is_y()) or getattr(pol, "yield_active", False):
            return True
        if getattr(pol, "manual_pause", False):
            return True
    if getattr(engine, "_suspended", False):
        return True
    fw2 = getattr(engine, "_fw2", None)
    return bool(fw2 is not None and getattr(fw2, "dock_sleep_active", False))


def _desired_engine_pause_reason(
    engine: Any,
    pol: Any,
    fw2: Any,
    *,
    force_suspended: bool | None,
    force_dock_sleep: bool | None,
) -> tuple[str | None, bool]:
    """Return (desired_pause_reason, force_overwrite_any_reason) for current engine state."""
    is_manual = bool(pol is not None and getattr(pol, "manual_pause", False))
    if is_manual or bool(pol is not None and getattr(pol, "yield_active", False)):
        default_r = "manual_pause" if is_manual else "native_usb_yield"
        return str(getattr(pol, "yield_reason", "") or default_r), True
    is_dock = (
        bool(force_dock_sleep)
        if force_dock_sleep is not None
        else bool(fw2 is not None and getattr(fw2, "dock_sleep_active", False))
    )
    if is_dock:
        return "dock_sleep", False
    is_susp = (
        bool(force_suspended)
        if force_suspended is not None
        else bool(getattr(engine, "_suspended", False))
    )
    return ("system_suspend", False) if is_susp else (None, False)


def reconcile_engine_live_haptics_pause_locked(
    engine: Any,
    st: Any = None,
    *,
    require_running: bool = True,
    force_suspended: bool | None = None,
    force_dock_sleep: bool | None = None,
) -> Any:
    """Single-source-of-truth Live Haptics pause-state lattice (caller holds _policy.lock)."""
    lh = getattr(engine, "_live_haptics", None)
    if lh is None:
        return st
    cur = lh.get_status() if hasattr(lh, "get_status") else st
    use_cur = st is None or getattr(cur, "running", False) or not getattr(st, "running", False)
    eff = cur if use_cur else st
    if eff is None:
        return eff
    pol, fw2 = getattr(engine, "_policy", None), getattr(engine, "_fw2", None)
    cur_reason = str(getattr(eff, "pause_reason", ""))
    want, force_any = _desired_engine_pause_reason(
        engine, pol, fw2, force_suspended=force_suspended, force_dock_sleep=force_dock_sleep
    )
    if want is not None:
        if require_running and not getattr(eff, "running", False):
            return eff
        can_set = not eff.paused or (
            cur_reason != want and (force_any or cur_reason in _ENGINE_REASSIGNABLE_REASONS)
        )
        return lh.set_paused(True, reason=want) if can_set else eff
    stale_yield = pol is not None and (cur_reason in _YIELD_PAUSE_REASONS or cur_reason == "")
    stale_susp = cur_reason == "system_suspend" and (
        force_suspended is False or hasattr(engine, "_suspended")
    )
    stale_dock = cur_reason == "dock_sleep" and (
        force_dock_sleep is False or (fw2 is not None and hasattr(fw2, "dock_sleep_active"))
    )
    if eff.paused and (stale_yield or stale_susp or stale_dock):
        return lh.set_paused(False, reason="")
    return eff


def apply_engine_suspend(engine: Any) -> None:
    """Disarm DualSense triggers (0x05), latch suspend, and pause Live Haptics on PC Sleep."""
    pol = getattr(engine, "_policy", None)
    flush_lock = getattr(engine, "_flush_lock", None)
    lock_ctx = flush_lock if flush_lock is not None else contextlib.nullcontext()
    pol_lock = getattr(pol, "lock", None)
    with (pol_lock if pol_lock is not None else contextlib.nullcontext()):
        if hasattr(engine, "_suspended"):
            with lock_ctx:
                engine._suspended = True
        with contextlib.suppress(Exception):
            reconcile_engine_live_haptics_pause_locked(engine, force_suspended=True)
        audio = getattr(engine, "_audio", None)
        if audio is not None and callable(cancel := getattr(audio, "cancel_active_burst", None)):
            with contextlib.suppress(Exception):
                cancel()
    disarm_fn = getattr(engine, "disarm_for_suspend", None)
    if callable(disarm_fn):
        with contextlib.suppress(OSError, RuntimeError):
            disarm_fn()
        return
    with lock_ctx:
        tx = getattr(engine, "_transport", None)
        if tx is None or not getattr(tx, "is_connected", False):
            return
        if pol is not None and getattr(pol, "yield_active", False):
            return
        with contextlib.suppress(OSError, RuntimeError):
            motors_active = bool(getattr(engine, "_motors_active", False))
            disarm_cmd = OutputCommand(
                left_trigger=_OFF_TRIGGER, right_trigger=_OFF_TRIGGER, enable_rumble=motors_active
            )
            tx.send_output(disarm_cmd)
            if hasattr(engine, "_motors_active"):
                engine._motors_active = False
            if hasattr(engine, "_last_sent_command"):
                engine._last_sent_command = disarm_cmd


def apply_engine_resume(engine: Any) -> None:
    """Clear suspend latch & trigger debounced PnP hotplug & WASAPI resync after PC resume."""
    flush_lock = getattr(engine, "_flush_lock", None)
    lock_ctx = flush_lock if flush_lock is not None else contextlib.nullcontext()
    pol = getattr(engine, "_policy", None)
    pol_lock = getattr(pol, "lock", None)
    with (pol_lock if pol_lock is not None else contextlib.nullcontext()):
        if hasattr(engine, "_suspended"):
            with lock_ctx:
                engine._suspended = False
        with contextlib.suppress(Exception):
            reconcile_engine_live_haptics_pause_locked(engine, force_suspended=False)
    with contextlib.suppress(Exception):
        engine._last_discovery_monotonic = 0.0
    chains = getattr(engine, "_auto_chains", None)
    if chains is not None:
        with contextlib.suppress(Exception):
            chains._hotplug_wakeup.set()
            chains._hijack_wakeup.set()
    notify_fn = getattr(engine, "_notify_live_haptics_transport", None)
    if callable(notify_fn):
        with contextlib.suppress(Exception):
            notify_fn()


@dataclass(frozen=True, slots=True)
class DockSleepDecision:
    """Evaluation result from DockSleepTracker for official Sony Charging Station sleep."""

    active: bool = False
    changed: bool = False
    should_disconnect_bt: bool = False


class DockSleepTracker:
    """2.0s-debounced Sony Charging Station (`plug_byte & 0x40`) sleep & instant wake tracker."""

    def __init__(
        self, *, debounce_s: float = 2.0, auto_dock_bt_disconnect: bool = False
    ) -> None:
        self._lock = threading.Lock()
        self._debounce_s = _validate_debounce_s("debounce_s", debounce_s)
        self._auto_dock_bt_disconnect = bool(auto_dock_bt_disconnect)
        self._dock_since: float | None = None
        self._active = False
        self._bt_disc_emitted = False

    @property
    def is_active(self) -> bool:
        with self._lock:
            return self._active

    @property
    def auto_dock_bt_disconnect(self) -> bool:
        with self._lock:
            return self._auto_dock_bt_disconnect

    def set_auto_dock_bt_disconnect(self, enabled: bool) -> None:
        with self._lock:
            self._auto_dock_bt_disconnect = bool(enabled)
            if not self._auto_dock_bt_disconnect:
                self._bt_disc_emitted = False

    def reset(self) -> None:
        with self._lock:
            self._dock_since = None
            self._active = False
            self._bt_disc_emitted = False

    def evaluate(
        self,
        state: InputState,
        *,
        connected: bool,
        connection_mode: ConnectionMode,
        now: float | None = None,
    ) -> DockSleepDecision:
        ts = _validate_opt_now(now)
        docked = bool(connected and getattr(state, "dock_detected", False))
        with self._lock:
            was_active = self._active
            if not docked:
                self._dock_since = None
                self._active = False
                self._bt_disc_emitted = False
                return DockSleepDecision(active=False, changed=was_active)
            if self._dock_since is None or ts < self._dock_since:
                self._dock_since = ts
            if (ts - self._dock_since) < self._debounce_s:
                return DockSleepDecision(active=self._active, changed=False)
            self._active = True
            should_disc = (
                self._auto_dock_bt_disconnect
                and connection_mode == "bluetooth"
                and not self._bt_disc_emitted
            )
            if should_disc:
                self._bt_disc_emitted = True
            return DockSleepDecision(
                active=True, changed=not was_active, should_disconnect_bt=should_disc
            )


class BatteryAlertTracker:
    """Deduplicated Russian tray alerts for 15%/10%/5% discharging and 100% charge-complete."""

    _LOW_TIERS: tuple[tuple[int, str, str, str], ...] = (
        (5, "Критически низкий заряд DualSense", "Осталось 5% заряда. Подключите USB-C.", "warn"),
        (10, "Низкий заряд DualSense", "Осталось 10% заряда батареи.", "warn"),
        (15, "Низкий заряд DualSense", "Осталось 15% заряда батареи.", "info"),
    )

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._fired_low: set[int] = set()
        self._fired_full = False

    def reset(self) -> None:
        with self._lock:
            self._fired_low.clear()
            self._fired_full = False

    def _mark_low_tiers_locked(self, tier: int) -> None:
        self._fired_low.update(t for t, _, _, _ in self._LOW_TIERS if t >= tier)

    def _eval_discharging_locked(self, pct: int) -> tuple[str, str, str, str] | None:
        if pct <= 95:
            self._fired_full = False
        for tier, _, _, _ in self._LOW_TIERS:
            if pct >= tier + 5:
                self._fired_low.discard(tier)
        for tier, title, msg, level in self._LOW_TIERS:
            if pct <= tier and tier not in self._fired_low:
                self._mark_low_tiers_locked(tier)
                return (f"battery:{tier}", title, msg, level)
        return None

    def evaluate(
        self, state: InputState, *, connected: bool, is_mock: bool = False
    ) -> tuple[str, str, str, str] | None:
        if not connected or is_mock:
            return None
        pct, status = int(state.battery_percent), str(state.battery_status)
        with self._lock:
            if status in ("charging", "full"):
                self._fired_low.clear()
                is_full = status == "full" or pct >= 100
                if is_full and not self._fired_full:
                    self._fired_full = True
                    return (
                        "battery:full", "DualSense полностью заряжен",
                        "Заряд батареи достиг 100%.", "info",
                    )
                return None
            if status != "discharging":
                return None
            return self._eval_discharging_locked(pct)


def coerce_mute_led(raw: object) -> MuteLedMode | None:
    if isinstance(raw, MuteLedMode):
        return raw
    if isinstance(raw, int) and not isinstance(raw, bool):
        with contextlib.suppress(ValueError):
            return MuteLedMode(raw)
    return None


def parse_imu_calibration_safe(raw: bytes | None, *, mode: ConnectionMode) -> _cal.ImuCalibration:
    if raw is not None:
        try:
            return _cal.parse_feature_calibration(raw, verify_bt_crc=(mode == "bluetooth"))
        except (TypeError, ValueError) as exc:
            logger.debug("Feature 0x05 IMU calibration fallback (%s)", type(exc).__name__)
    return _cal.DEFAULT_IMU_CALIBRATION


def format_imu_sample(s: _cal.CalibratedImuSample) -> dict[str, Any]:
    return {
        "gyro_dps": [round(float(v), 3) for v in s.gyro_dps],
        "accel_g": [round(float(v), 4) for v in s.accel_g],
        "sensor_timestamp_us": int(s.sensor_timestamp_us),
        "calibrated": bool(s.calibrated),
    }


def safe_fw2_call(name: str, fn: Callable[..., _T], default: _T, *args: Any, **kw: Any) -> _T:
    try:
        return fn(*args, **kw)
    except Exception as exc:
        logger.debug("FW2 %s tick failed (%s)", name, type(exc).__name__)
        return default


_DSU_SECONDARY_CONN_LOCK = threading.Lock()
_DSU_SECONDARY_CONN: weakref.WeakKeyDictionary[Any, dict[int, bool]] = weakref.WeakKeyDictionary()
_DSU_CALL_FAILED = object()


def _dsu_slot_was_connected(dsu: Any, sid: int) -> bool:
    slots = getattr(dsu, "_slots", None)
    if isinstance(slots, tuple) and 0 <= sid < len(slots):
        lock = getattr(dsu, "_state_lock", None)
        with (lock if lock is not None else contextlib.nullcontext()):
            return bool(getattr(slots[sid], "connected", False))
    with _DSU_SECONDARY_CONN_LOCK:
        state = _DSU_SECONDARY_CONN.get(dsu)
        return bool(state.get(sid, False)) if state is not None else False


def _set_dsu_slot_connected(dsu: Any, sid: int, connected: bool) -> None:
    if isinstance(getattr(dsu, "_slots", None), tuple):
        return
    with _DSU_SECONDARY_CONN_LOCK, contextlib.suppress(TypeError):
        state = _DSU_SECONDARY_CONN.get(dsu)
        if state is None:
            state = {}
            _DSU_SECONDARY_CONN[dsu] = state
        state[sid] = connected


async def join_thread_async(th: threading.Thread, timeout_s: float = 1.5) -> None:
    loop = asyncio.get_running_loop()
    join_fut: asyncio.Future[None] = loop.run_in_executor(None, th.join, timeout_s)
    cancelled: asyncio.CancelledError | None = None
    while not join_fut.done():
        try:
            await asyncio.shield(join_fut)
            break
        except asyncio.CancelledError as exc:
            cancelled = exc
    if cancelled is not None:
        if not join_fut.cancelled():
            with contextlib.suppress(Exception):
                join_fut.exception()
        raise cancelled


def push_secondary_dsu_slots(
    dsu: Any, slot_states: Any, *, max_slots: int = 4
) -> None:
    """Push active or transitioning secondary slots 1..3 into DsuMotionServer."""
    for sid in range(1, max_slots):
        entry = slot_states.get(sid)
        is_conn = bool(entry[2]) if entry is not None else False
        if not is_conn and not _dsu_slot_was_connected(dsu, sid):
            continue
        state, mode = (entry[0], entry[1]) if entry is not None else (InputState(), "usb")
        res = safe_fw2_call(
            "DSU", dsu.push_input_state, _DSU_CALL_FAILED, state,
            connection_mode=mode, connected=is_conn, slot_id=sid,
        )
        if res is not _DSU_CALL_FAILED:
            _set_dsu_slot_connected(dsu, sid, is_conn)


def handle_engine_fw2_side_effects(
    engine: Any, tx: Any, inp: InputState, effect: Any
) -> None:
    """Apply dock-sleep haptics pause, headset audio routing, and battery tray notifications."""
    if getattr(effect, "dock_sleep_changed", False):
        dock_act = bool(getattr(effect, "dock_sleep_active", False))
        pol = getattr(engine, "_policy", None)
        pol_lock = getattr(pol, "lock", None)
        with (pol_lock if pol_lock is not None else contextlib.nullcontext()):
            reconcile_engine_live_haptics_pause_locked(engine, force_dock_sleep=dock_act)
    hp = bool(inp.headphones_connected)
    if not is_engine_tx_suppressed(engine):
        prev_hp = getattr(engine, "_last_headphones_connected", None)
        should_sync_hp = (prev_hp is None and hp) or (prev_hp is not None and hp != prev_hp)
        if should_sync_hp:
            mode = engine._policy.effective_connection_mode(tx)
            is_mock = engine.is_mock
            engine._audio.sync_headphones_routing(
                engine._live_haptics, tx,
                headphones_connected=hp, connection_mode=("mock" if is_mock else mode),
                yield_active=is_engine_tx_suppressed(engine),
                is_yielding=lambda: is_engine_tx_suppressed(engine),
                flush_lock=engine._flush_lock,
            )
        if not is_engine_tx_suppressed(engine):
            engine._last_headphones_connected = hp
    alert = getattr(effect, "battery_alert", None)
    if alert is not None and (chains := getattr(engine, "_auto_chains", None)) is not None:
        key, title, msg, level = alert
        try:
            chains._notify_tray(key, title, msg, level=level, dedupe=False)
        except TypeError:
            chains._notify_tray(key, title, msg, level=level)


def run_guarded_bt_disconnect(
    coord: Any, pg_mod: Any, mac_address: str, *, connection_mode: ConnectionMode, connected: bool
) -> dict[str, Any]:
    """Validate MAC & serialize synchronous Bluetooth disconnect against shutdown/in-flight."""
    safe_mac = mac_address if isinstance(mac_address, str) else ""
    masked = pg_mod.mask_mac_address(safe_mac)
    err: tuple[int, str] | None = (
        (50, "Requires an active Bluetooth link") if connection_mode != "bluetooth"
        else (1167, "No active Bluetooth connection") if not connected
        else (87, "Bluetooth MAC unavailable (0x09)") if not safe_mac.strip() else None
    )
    if err is None:
        with coord._lock:
            if coord._stopping:
                err = (1115, "Engine shutdown in progress")
            elif coord._bt_disconnect_in_flight:
                err = (170, "Bluetooth disconnect already in progress")
            else:
                coord._bt_disconnect_in_flight = True
    if err is not None:
        res: dict[str, Any] = pg_mod.BtDisconnectResult(
            False, masked, 0, err[0], err[1]
        ).to_dict()
        with coord._lock:
            coord._last_bt_disconnect = dict(res)
        return res
    res_dict: dict[str, Any] | None = None
    try:
        raw_res: dict[str, Any] = pg_mod.disconnect_bluetooth_device(
            safe_mac, ops=coord._bt_disconnect_ops
        ).to_dict()
        res_dict = raw_res
        return raw_res
    finally:
        with coord._lock:
            coord._bt_disconnect_in_flight = False
            if res_dict is not None:
                coord._last_bt_disconnect = dict(res_dict)


def _call_live_haptics_start(
    live_haptics: Any, transport: Any, *, sink_mode: Any, eff_mode: ConnectionMode,
    bt_sink: Any, connected_arg: bool,
) -> Any:
    try:
        return live_haptics.start(
            sink_mode=sink_mode, connection_mode=eff_mode,
            bt_sink=bt_sink, connected=connected_arg,
        )
    except TypeError:
        st = live_haptics.start(
            sink_mode=sink_mode, connection_mode=eff_mode, bt_sink=bt_sink
        )
        if not connected_arg and not transport.is_connected:
            reconfig = getattr(live_haptics, "reconfigure_transport", None)
            if callable(reconfig):
                reconfig(connection_mode=eff_mode, bt_sink=None, connected=False)
        return st


def _finalize_live_haptics_pause(
    live_haptics: Any, st: Any, *, now_yield: bool, yield_reason: str
) -> Any:
    cur = live_haptics.get_status() if hasattr(live_haptics, "get_status") else st
    eff_st = cur if getattr(cur, "running", False) or not getattr(st, "running", False) else st
    cur_reason = str(getattr(eff_st, "pause_reason", ""))
    if now_yield:
        want = yield_reason or "native_usb_yield"
        if not eff_st.paused or cur_reason in _SYSTEM_PAUSE_REASONS:
            return live_haptics.set_paused(True, reason=want)
        return eff_st
    if eff_st.paused and cur_reason not in _SYSTEM_PAUSE_REASONS:
        return live_haptics.set_paused(False, reason="")
    return eff_st


def start_live_haptics_flow(
    audio_coord: Any, live_haptics: Any, transport: Any, *, sink_mode: Any,
    connection_mode: ConnectionMode, yield_active: bool, yield_reason: str,
    is_mock: bool = False, is_yielding: Callable[[], bool] | None = None,
    flush_lock: threading.Lock | None = None, headphones_connected: bool = False,
    bt_sink_cls: type[Any],
) -> Any:
    """Start live haptics safely without clobbering concurrent yield or prior pause state."""
    if is_mock and sink_mode == "usb_4ch":
        raise ValueError("usb_4ch mode requires a connected USB DualSense transport")
    audio_coord.reset_live_a2t_cursor()
    if callable(set_hp := getattr(live_haptics, "set_headphones_connected", None)):
        set_hp(bool(headphones_connected))
    connected = transport.is_connected
    eff_mode: ConnectionMode = "mock" if (is_mock and sink_mode == "auto") else connection_mode
    initial_yield = bool(is_yielding()) if is_yielding is not None else bool(yield_active)
    if not is_mock and connected and sink_mode in ("auto", "usb_4ch"):
        audio_coord.mute_usb_speaker_for_haptics(
            transport, connection_mode=eff_mode, yield_active=initial_yield,
            is_yielding=is_yielding, flush_lock=flush_lock,
            headphones_connected=bool(headphones_connected),
        )
    bt_sink = (
        transport if (not is_mock and connected and isinstance(transport, bt_sink_cls)) else None
    )
    prev_st = live_haptics.get_status()
    prev_paused, prev_reason = bool(prev_st.paused), str(prev_st.pause_reason)
    initial_yield = bool(is_yielding()) if is_yielding is not None else bool(yield_active)
    did_pre_pause = initial_yield and not prev_paused
    if did_pre_pause:
        live_haptics.set_paused(True, reason=yield_reason)
    connected_arg = True if (is_mock or sink_mode == "mock") else bool(connected)
    try:
        st = _call_live_haptics_start(
            live_haptics, transport, sink_mode=sink_mode, eff_mode=eff_mode,
            bt_sink=bt_sink, connected_arg=connected_arg,
        )
    except BaseException:
        if did_pre_pause and not (is_yielding is not None and is_yielding()):
            with contextlib.suppress(Exception):
                live_haptics.set_paused(prev_paused, reason=prev_reason)
        raise
    now_yield = bool(is_yielding()) if is_yielding is not None else bool(yield_active)
    return _finalize_live_haptics_pause(
        live_haptics, st, now_yield=now_yield, yield_reason=yield_reason
    )


def start_engine_live_haptics_unlocked(engine: Any, sink_mode: Any, *, _auto: bool = False) -> Any:
    """Start engine live haptics without holding _policy.lock across blocking worker startup."""
    with engine._policy.lock:
        tx, mode, is_mock = engine._tx_context()
        want_pause, _ = _desired_engine_pause_reason(
            engine, engine._policy, getattr(engine, "_fw2", None),
            force_suspended=None, force_dock_sleep=None,
        )
        hp = bool(engine._latest_input.headphones_connected)
    st = engine._audio.start_live_haptics(
        engine._live_haptics, tx, sink_mode=sink_mode, connection_mode=mode,
        yield_active=(want_pause is not None), yield_reason=(want_pause or ""),
        is_mock=is_mock, is_yielding=lambda: is_engine_tx_suppressed(engine),
        flush_lock=engine._flush_lock, headphones_connected=hp,
    )
    with engine._policy.lock:
        st = reconcile_engine_live_haptics_pause_locked(engine, st)
    if not _auto and (chains := getattr(engine, "_auto_chains", None)) is not None:
        chains.notify_manual_haptics(running=bool(st.running))
    return st


__all__ = [
    "DEVICE_NOTIFY_CALLBACK", "NOTIFY_FOR_THIS_SESSION", "PBT_APMRESUMEAUTOMATIC",
    "PBT_APMRESUMESUSPEND", "PBT_APMSUSPEND", "WM_WTSSESSION_CHANGE", "WTS_SESSION_LOCK",
    "WTS_SESSION_UNLOCK", "BatteryAlertTracker", "DockSleepDecision", "DockSleepTracker",
    "Win32PowerEventsWatcher", "apply_engine_resume", "apply_engine_suspend",
    "is_engine_tx_suppressed", "reconcile_engine_live_haptics_pause_locked",
    "register_wts_session_notifications", "unregister_wts_session_notifications",
]
