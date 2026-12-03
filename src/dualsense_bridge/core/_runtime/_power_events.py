"""Windows Sleep/Resume, WTS session notifications, Dock Auto-Sleep & Battery Alerts (Layer 3)."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import logging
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
    _fields_ = [
        ("Callback", _POWER_CB_TYPE),
        ("Context", ctypes.c_void_p),
    ]


def _load_powrprof() -> Any | None:
    if sys.platform != "win32":
        return None
    windll_cls: Any = getattr(ctypes, "WinDLL", None)
    if windll_cls is None:
        return None
    try:
        dll = windll_cls("powrprof", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        dll.PowerRegisterSuspendResumeNotification.argtypes = [
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        dll.PowerRegisterSuspendResumeNotification.restype = wintypes.DWORD
        dll.PowerUnregisterSuspendResumeNotification.argtypes = [ctypes.c_void_p]
        dll.PowerUnregisterSuspendResumeNotification.restype = wintypes.DWORD
        return dll
    except (OSError, AttributeError):
        return None


def _load_wtsapi32() -> Any | None:
    if sys.platform != "win32":
        return None
    windll_cls: Any = getattr(ctypes, "WinDLL", None)
    if windll_cls is None:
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
                    self.active = False
                    self.pinned = False
                    self.dll = self.handle = self.cb = self.params = None
                    if was_pinned:
                        with _PIN_LOCK:
                            _PINNED_POWER_REGS[:] = [
                                it for it in _PINNED_POWER_REGS
                                if it != (dll, handle, cb, params)
                            ]
                    return True
                if self.active and not self.pinned:
                    self.pinned = True
                    with _PIN_LOCK:
                        _PINNED_POWER_REGS.append((dll, handle, cb, params))
                return False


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
        self._resume_debounce_s = max(0.0, float(resume_debounce_s))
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
            rc = int(
                dll.PowerRegisterSuspendResumeNotification(
                    DEVICE_NOTIFY_CALLBACK, ctypes.byref(params), ctypes.byref(handle)
                )
            )
        except (OSError, AttributeError) as exc:
            logger.debug(
                "PowerRegisterSuspendResumeNotification unavailable (%s)",
                type(exc).__name__,
            )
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
            dll = (
                self._powrprof_override
                if self._powrprof_override is not None
                else _load_powrprof()
            )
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


def apply_engine_suspend(engine: Any) -> None:
    """Disarm DualSense triggers (0x05) and pause Live Audio Haptics on PC Sleep/Suspend."""
    lh = getattr(engine, "_live_haptics", None)
    pol = getattr(engine, "_policy", None)
    fw2 = getattr(engine, "_fw2", None)
    if lh is not None:
        with contextlib.suppress(Exception):
            st = lh.get_status()
            if st.running and not st.paused:
                is_yield = bool(pol is not None and getattr(pol, "yield_active", False))
                is_manual = bool(pol is not None and getattr(pol, "manual_pause", False))
                is_dock = bool(fw2 is not None and getattr(fw2, "dock_sleep_active", False))
                if is_manual:
                    lh.set_paused(True, reason="manual_pause")
                elif is_yield:
                    reason = str(getattr(pol, "yield_reason", "") or "native_usb_yield")
                    lh.set_paused(True, reason=reason)
                elif is_dock:
                    lh.set_paused(True, reason="dock_sleep")
                else:
                    lh.set_paused(True, reason="system_suspend")
    disarm_fn = getattr(engine, "disarm_for_suspend", None)
    if callable(disarm_fn):
        with contextlib.suppress(OSError, RuntimeError):
            disarm_fn()
        return
    tx = getattr(engine, "_transport", None)
    if tx is None or not getattr(tx, "is_connected", False):
        return
    if pol is not None and getattr(pol, "yield_active", False):
        return
    flush_lock = getattr(engine, "_flush_lock", None)
    lock_ctx = flush_lock if flush_lock is not None else contextlib.nullcontext()
    with lock_ctx, contextlib.suppress(OSError, RuntimeError):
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
    """Trigger debounced PnP hotplug & WASAPI resync after PC Sleep/Hibernation resume."""
    with contextlib.suppress(Exception):
        engine._last_discovery_monotonic = 0.0
    chains = getattr(engine, "_auto_chains", None)
    if chains is not None:
        with contextlib.suppress(Exception):
            chains._hotplug_wakeup.set()
            chains._hijack_wakeup.set()
    lh = getattr(engine, "_live_haptics", None)
    if lh is not None:
        with contextlib.suppress(Exception):
            pol = getattr(engine, "_policy", None)
            fw2 = getattr(engine, "_fw2", None)
            is_yield = bool(pol is not None and getattr(pol, "yield_active", False))
            is_manual = bool(pol is not None and getattr(pol, "manual_pause", False))
            is_dock = bool(fw2 is not None and getattr(fw2, "dock_sleep_active", False))
            st = lh.get_status()
            if (
                st.running
                and st.paused
                and st.pause_reason == "system_suspend"
                and not is_yield
                and not is_manual
                and not is_dock
            ):
                lh.set_paused(False)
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
        self._debounce_s = max(0.0, float(debounce_s))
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
        ts = time.monotonic() if now is None else float(now)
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
                        "battery:full",
                        "DualSense полностью заряжен",
                        "Заряд батареи достиг 100%.",
                        "info",
                    )
                return None
            if status != "discharging":
                return None
            return self._eval_discharging_locked(pct)


def coerce_mute_led(raw: object) -> MuteLedMode | None:
    return (
        raw if isinstance(raw, MuteLedMode)
        else MuteLedMode(raw) if isinstance(raw, int) and not isinstance(raw, bool) else None
    )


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


async def join_thread_async(th: threading.Thread, timeout_s: float = 1.5) -> None:
    try:
        await asyncio.to_thread(th.join, timeout_s)
    except asyncio.CancelledError:
        th.join(timeout_s)
        raise


def push_secondary_dsu_slots(
    dsu: Any, slot_states: Any, *, max_slots: int = 4
) -> None:
    """Push secondary controller slots 1..3 into DsuMotionServer without holding FW2 lock."""
    for sid in range(1, max_slots):
        entry = slot_states.get(sid)
        if entry is not None:
            safe_fw2_call(
                "DSU", dsu.push_input_state, None, entry[0],
                connection_mode=entry[1], connected=entry[2], slot_id=sid,
            )
        else:
            safe_fw2_call(
                "DSU", dsu.push_input_state, None, InputState(),
                connection_mode="usb", connected=False, slot_id=sid,
            )


def handle_engine_fw2_side_effects(
    engine: Any, tx: Any, inp: InputState, effect: Any
) -> None:
    """Apply headset audio routing, dock-sleep haptics pause, and battery tray notifications."""
    hp = bool(inp.headphones_connected)
    if not engine._policy.yield_active:
        prev_hp = getattr(engine, "_last_headphones_connected", None)
        should_sync_hp = (prev_hp is None and hp) or (prev_hp is not None and hp != prev_hp)
        if should_sync_hp:
            mode = engine._policy.effective_connection_mode(tx)
            is_mock = engine.is_mock
            engine._audio.sync_headphones_routing(
                engine._live_haptics, tx,
                headphones_connected=hp, connection_mode=("mock" if is_mock else mode),
                yield_active=engine._policy.yield_active, is_yielding=engine._policy.is_yielding,
                flush_lock=engine._flush_lock,
            )
        if not engine._policy.yield_active:
            engine._last_headphones_connected = hp
    dock_chg = getattr(effect, "dock_sleep_changed", False)
    if dock_chg:
        dock_act = bool(getattr(effect, "dock_sleep_active", False))
        st = engine._live_haptics.get_status()
        if dock_act and st.running and not st.paused:
            engine._live_haptics.set_paused(True, reason="dock_sleep")
        elif not dock_act and st.running and st.paused and st.pause_reason == "dock_sleep":
            engine._live_haptics.set_paused(False)
    alert = getattr(effect, "battery_alert", None)
    if alert is not None and (chains := getattr(engine, "_auto_chains", None)) is not None:
        key, title, msg, level = alert
        try:
            chains._notify_tray(key, title, msg, level=level, dedupe=False)
        except TypeError:
            chains._notify_tray(key, title, msg, level=level)


__all__ = [
    "DEVICE_NOTIFY_CALLBACK",
    "NOTIFY_FOR_THIS_SESSION",
    "PBT_APMRESUMEAUTOMATIC",
    "PBT_APMRESUMESUSPEND",
    "PBT_APMSUSPEND",
    "WM_WTSSESSION_CHANGE",
    "WTS_SESSION_LOCK",
    "WTS_SESSION_UNLOCK",
    "BatteryAlertTracker",
    "DockSleepDecision",
    "DockSleepTracker",
    "Win32PowerEventsWatcher",
    "apply_engine_resume",
    "apply_engine_suspend",
    "register_wts_session_notifications",
    "unregister_wts_session_notifications",
]
