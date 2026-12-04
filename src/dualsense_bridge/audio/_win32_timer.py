"""Refcounted 1ms Win32 high-resolution timer & Win11 EcoQoS opt-out (Layer 1)."""

from __future__ import annotations

import atexit
import contextlib
import ctypes
import logging
import sys
import threading
from collections.abc import Callable, Iterator
from ctypes import wintypes
from typing import Any

from dualsense_bridge.audio._com_primitives import _load_system_dll

logger = logging.getLogger(__name__)

_PROCESS_POWER_THROTTLING_INFO_CLASS: int = 4
_PROCESS_POWER_THROTTLING_CURRENT_VERSION: int = 1
_PROCESS_POWER_THROTTLING_EXECUTION_SPEED: int = 0x00000001
_PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION: int = 0x00000004


class _ProcessPowerThrottlingState(ctypes.Structure):
    """Win32 PROCESS_POWER_THROTTLING_STATE for Win11 EcoQoS timer resolution opt-out."""

    _fields_ = [
        ("Version", wintypes.ULONG),
        ("ControlMask", wintypes.ULONG),
        ("StateMask", wintypes.ULONG),
    ]


_TIMER_LOCK = threading.Lock()
_TIMER_REFCOUNT: int = 0
_SYNC_TIMER_HELD: bool = False
_TIMER_WINMM_DLL: Any = None
_TIMER_K32_DLL: Any = None
_TIMER_POWER_OPTED_OUT: bool = False
_TIMER_SAVED_POWER_STATE: tuple[int, int] | None = None
_TIMER_ATEXIT_REGISTERED: bool = False


def _query_process_power_throttling(k32: Any) -> tuple[int, int] | None:
    """Query live PROCESS_POWER_THROTTLING_STATE (ControlMask, StateMask) if available."""
    try:
        get_proc = k32.GetCurrentProcess
        get_info = getattr(k32, "GetProcessInformation", None)
        if get_info is None:
            return None
        get_proc.argtypes = []
        get_proc.restype = ctypes.c_void_p
        get_info.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        get_info.restype = wintypes.BOOL
        cur = _ProcessPowerThrottlingState(_PROCESS_POWER_THROTTLING_CURRENT_VERSION, 0, 0)
        ok = bool(
            get_info(
                get_proc(),
                _PROCESS_POWER_THROTTLING_INFO_CLASS,
                ctypes.byref(cur),
                ctypes.sizeof(cur),
            )
        )
        if not ok:
            return None
        return int(cur.ControlMask), int(cur.StateMask)
    except (AttributeError, OSError, ctypes.ArgumentError, TypeError, ValueError):
        return None


def _compute_throttling_masks(
    base_ctrl: int,
    base_state: int,
    *,
    opt_out: bool,
    prior_state: tuple[int, int] | None,
) -> tuple[int, int]:
    bit = _PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION
    other_ctrl, other_state = base_ctrl & ~bit, base_state & ~bit
    if opt_out:
        return other_ctrl | bit, other_state
    saved_ctrl = (prior_state[0] & bit) if prior_state is not None else 0
    saved_state = (prior_state[1] & bit) if prior_state is not None else 0
    return other_ctrl | saved_ctrl, other_state | saved_state


def _set_process_timer_throttling(
    k32: Any,
    *,
    opt_out: bool,
    prior_state: tuple[int, int] | None = None,
) -> bool:
    """Opt out of (or restore) Win11 EcoQoS timer throttling while preserving other bits."""
    try:
        get_proc = k32.GetCurrentProcess
        set_info = k32.SetProcessInformation
        get_proc.argtypes, get_proc.restype = [], ctypes.c_void_p
        set_info.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        set_info.restype = wintypes.BOOL
        queried = _query_process_power_throttling(k32)
        base_ctrl, base_state = (
            queried if queried is not None else (prior_state or (0, 0))
        )
        new_ctrl, new_state = _compute_throttling_masks(
            base_ctrl, base_state, opt_out=opt_out, prior_state=prior_state
        )
        state = _ProcessPowerThrottlingState(
            _PROCESS_POWER_THROTTLING_CURRENT_VERSION, new_ctrl, new_state
        )
        return bool(
            set_info(
                get_proc(),
                _PROCESS_POWER_THROTTLING_INFO_CLASS,
                ctypes.byref(state),
                ctypes.sizeof(state),
            )
        )
    except (AttributeError, OSError, ctypes.ArgumentError, TypeError, ValueError):
        return False


def _teardown_timer_locked() -> None:
    """Restore EcoQoS and end 1ms period while holding _TIMER_LOCK (CJ-18 race-free)."""
    global _TIMER_K32_DLL, _TIMER_POWER_OPTED_OUT, _TIMER_SAVED_POWER_STATE, _TIMER_WINMM_DLL
    winmm, k32 = _TIMER_WINMM_DLL, _TIMER_K32_DLL
    power_ok, saved_state = _TIMER_POWER_OPTED_OUT, _TIMER_SAVED_POWER_STATE
    _TIMER_WINMM_DLL = _TIMER_K32_DLL = None
    _TIMER_POWER_OPTED_OUT = False
    _TIMER_SAVED_POWER_STATE = None
    if power_ok and k32 is not None:
        _set_process_timer_throttling(k32, opt_out=False, prior_state=saved_state)
    if winmm is not None:
        with contextlib.suppress(Exception):
            winmm.timeEndPeriod(1)


def _cleanup_high_res_timer_at_exit() -> None:
    global _SYNC_TIMER_HELD, _TIMER_REFCOUNT
    with _TIMER_LOCK:
        _SYNC_TIMER_HELD = False
        if _TIMER_REFCOUNT <= 0:
            return
        _TIMER_REFCOUNT = 0
        _teardown_timer_locked()


def _begin_winmm_1ms(loader: Callable[[str], Any]) -> Any | None:
    try:
        winmm = loader("winmm")
        winmm.timeBeginPeriod.argtypes = [ctypes.c_uint]
        winmm.timeBeginPeriod.restype = ctypes.c_uint
        winmm.timeEndPeriod.argtypes = [ctypes.c_uint]
        winmm.timeEndPeriod.restype = ctypes.c_uint
        return winmm if int(winmm.timeBeginPeriod(1)) == 0 else None
    except (OSError, ValueError, ctypes.ArgumentError) as exc:
        logger.debug("winmm.timeBeginPeriod(1) unavailable: %s", exc)
        return None


def acquire_high_res_timer_1ms(
    *, _dll_loader: Callable[[str], Any] | None = None
) -> bool:
    """Refcounted 1ms Win32 timer + Win11 EcoQoS timer opt-out (0->1 acquires)."""
    global _TIMER_ATEXIT_REGISTERED, _TIMER_K32_DLL, _TIMER_POWER_OPTED_OUT
    global _TIMER_REFCOUNT, _TIMER_SAVED_POWER_STATE, _TIMER_WINMM_DLL
    if sys.platform != "win32":
        return False
    loader = _load_system_dll if _dll_loader is None else _dll_loader
    with _TIMER_LOCK:
        if _TIMER_REFCOUNT > 0:
            _TIMER_REFCOUNT += 1
            return True
        if (winmm := _begin_winmm_1ms(loader)) is None:
            return False
        k32: Any = None
        power_ok = False
        saved_state: tuple[int, int] | None = None
        try:
            try:
                k32 = loader("kernel32")
                saved_state = _query_process_power_throttling(k32)
                power_ok = _set_process_timer_throttling(k32, opt_out=True, prior_state=saved_state)
            except OSError:
                k32 = None
            _TIMER_REFCOUNT, _TIMER_WINMM_DLL, _TIMER_K32_DLL = 1, winmm, k32
            _TIMER_POWER_OPTED_OUT, _TIMER_SAVED_POWER_STATE = power_ok, saved_state
            if not _TIMER_ATEXIT_REGISTERED:
                atexit.register(_cleanup_high_res_timer_at_exit)
                _TIMER_ATEXIT_REGISTERED = True
            return True
        except BaseException:
            _TIMER_REFCOUNT = 0
            _TIMER_WINMM_DLL = _TIMER_K32_DLL = _TIMER_SAVED_POWER_STATE = None
            _TIMER_POWER_OPTED_OUT = False
            if power_ok and k32 is not None:
                _set_process_timer_throttling(k32, opt_out=False, prior_state=saved_state)
            with contextlib.suppress(Exception):
                winmm.timeEndPeriod(1)
            raise


def _validate_period_ms(period_ms: object) -> int:
    if isinstance(period_ms, bool) or not isinstance(period_ms, int) or period_ms <= 0:
        raise ValueError(f"period_ms must be a positive integer, got {period_ms!r}")
    return period_ms


def release_high_res_timer_1ms() -> None:
    """Release one refcount on 1ms Win32 timer; 1->0 restores EcoQoS + timeEndPeriod under lock."""
    global _SYNC_TIMER_HELD, _TIMER_REFCOUNT
    if sys.platform != "win32":
        return
    with _TIMER_LOCK:
        if _TIMER_REFCOUNT <= 0:
            _SYNC_TIMER_HELD = False
            return
        _TIMER_REFCOUNT -= 1
        if _TIMER_REFCOUNT > 0:
            return
        _SYNC_TIMER_HELD = False
        _teardown_timer_locked()


def sync_high_res_timer_1ms(
    active: bool | None = None,
    held: bool | None = None,
    *,
    enabled: bool | None = None,
    _dll_loader: Callable[[str], Any] | None = None,
) -> bool:
    """Acquire/release the refcounted 1ms timer cleanly (idempotent 1-arg and edge 2-arg)."""
    global _SYNC_TIMER_HELD
    target = active if enabled is None else enabled
    if target is None:
        raise TypeError("sync_high_res_timer_1ms requires a boolean active/enabled flag")
    if held is not None:
        if target == held:
            return held
        if target:
            acquired = acquire_high_res_timer_1ms(_dll_loader=_dll_loader)
            with _TIMER_LOCK:
                _SYNC_TIMER_HELD = acquired or _SYNC_TIMER_HELD
            return acquired
        with _TIMER_LOCK:
            _SYNC_TIMER_HELD = False
        release_high_res_timer_1ms()
        return False
    with _TIMER_LOCK:
        if target and _SYNC_TIMER_HELD and _TIMER_REFCOUNT > 0:
            return True
        if not target and not _SYNC_TIMER_HELD:
            return False
    if target:
        acquired = acquire_high_res_timer_1ms(_dll_loader=_dll_loader)
        with _TIMER_LOCK:
            _SYNC_TIMER_HELD = acquired
        return acquired
    with _TIMER_LOCK:
        was_held = _SYNC_TIMER_HELD
        _SYNC_TIMER_HELD = False
    if was_held:
        release_high_res_timer_1ms()
    return False


@contextlib.contextmanager
def _high_res_timer_scope(
    period_ms: int = 1,
    *,
    _dll_loader: Callable[[str], Any] | None = None,
) -> Iterator[bool]:
    """Acquire Windows high-res timer (refcounted + EcoQoS opt-out for 1ms) while active."""
    valid_period = _validate_period_ms(period_ms)
    if sys.platform != "win32":
        yield False
        return
    if valid_period == 1:
        acquired = acquire_high_res_timer_1ms(_dll_loader=_dll_loader)
        try:
            yield acquired
        finally:
            if acquired:
                release_high_res_timer_1ms()
        return
    loader = _load_system_dll if _dll_loader is None else _dll_loader
    acquired = False
    winmm: Any = None
    with _TIMER_LOCK:
        try:
            winmm = loader("winmm")
            winmm.timeBeginPeriod.argtypes = [ctypes.c_uint]
            winmm.timeBeginPeriod.restype = ctypes.c_uint
            winmm.timeEndPeriod.argtypes = [ctypes.c_uint]
            winmm.timeEndPeriod.restype = ctypes.c_uint
            acquired = int(winmm.timeBeginPeriod(valid_period)) == 0
        except OSError as exc:
            logger.debug("winmm.timeBeginPeriod(%d) unavailable: %s", valid_period, exc)
    try:
        yield acquired
    finally:
        if acquired and winmm is not None:
            with _TIMER_LOCK, contextlib.suppress(OSError):
                winmm.timeEndPeriod(valid_period)


@contextlib.contextmanager
def high_res_timer_scope(
    period_ms: int | bool = 1,
    *,
    enabled: bool | None = None,
    _dll_loader: Callable[[str], Any] | None = None,
) -> Iterator[bool]:
    """Public context manager for 1ms Win32 timer (accepts enabled=bool or period_ms=int)."""
    if isinstance(period_ms, bool):
        eff_enabled = period_ms if enabled is None else enabled
        eff_period = 1
    else:
        eff_enabled = True if enabled is None else enabled
        eff_period = _validate_period_ms(period_ms)
    if not eff_enabled:
        yield False
        return
    with _high_res_timer_scope(eff_period, _dll_loader=_dll_loader) as active:
        yield active


__all__ = [
    "_TIMER_LOCK",
    "_ProcessPowerThrottlingState",
    "_cleanup_high_res_timer_at_exit",
    "_high_res_timer_scope",
    "_set_process_timer_throttling",
    "acquire_high_res_timer_1ms",
    "high_res_timer_scope",
    "release_high_res_timer_1ms",
    "sync_high_res_timer_1ms",
]
