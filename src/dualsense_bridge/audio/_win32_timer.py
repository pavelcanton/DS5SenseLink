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
_TIMER_WINMM_DLL: Any = None
_TIMER_K32_DLL: Any = None
_TIMER_POWER_OPTED_OUT: bool = False
_TIMER_ATEXIT_REGISTERED: bool = False


def _set_process_timer_throttling(k32: Any, *, opt_out: bool) -> bool:
    """Opt out of (or restore) Win11 EcoQoS timer-resolution throttling; no-op on older OS."""
    try:
        get_proc = k32.GetCurrentProcess
        set_info = k32.SetProcessInformation
        get_proc.argtypes = []
        get_proc.restype = ctypes.c_void_p
        set_info.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        set_info.restype = wintypes.BOOL
        state = _ProcessPowerThrottlingState(
            _PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            _PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION if opt_out else 0,
            0,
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
    global _TIMER_K32_DLL, _TIMER_POWER_OPTED_OUT, _TIMER_WINMM_DLL
    winmm, k32, power_ok = _TIMER_WINMM_DLL, _TIMER_K32_DLL, _TIMER_POWER_OPTED_OUT
    _TIMER_WINMM_DLL = _TIMER_K32_DLL = None
    _TIMER_POWER_OPTED_OUT = False
    if power_ok and k32 is not None:
        _set_process_timer_throttling(k32, opt_out=False)
    if winmm is not None:
        with contextlib.suppress(Exception):
            winmm.timeEndPeriod(1)


def _cleanup_high_res_timer_at_exit() -> None:
    global _TIMER_REFCOUNT
    with _TIMER_LOCK:
        if _TIMER_REFCOUNT <= 0:
            return
        _TIMER_REFCOUNT = 0
        _teardown_timer_locked()


def acquire_high_res_timer_1ms(
    *, _dll_loader: Callable[[str], Any] | None = None
) -> bool:
    """Refcounted 1ms Win32 timer + Win11 EcoQoS timer opt-out (0->1 acquires)."""
    global _TIMER_ATEXIT_REGISTERED, _TIMER_K32_DLL, _TIMER_POWER_OPTED_OUT
    global _TIMER_REFCOUNT, _TIMER_WINMM_DLL
    if sys.platform != "win32":
        return False
    loader = _load_system_dll if _dll_loader is None else _dll_loader
    with _TIMER_LOCK:
        if _TIMER_REFCOUNT > 0:
            _TIMER_REFCOUNT += 1
            return True
        try:
            winmm = loader("winmm")
            winmm.timeBeginPeriod.argtypes = [ctypes.c_uint]
            winmm.timeBeginPeriod.restype = ctypes.c_uint
            winmm.timeEndPeriod.argtypes = [ctypes.c_uint]
            winmm.timeEndPeriod.restype = ctypes.c_uint
            if int(winmm.timeBeginPeriod(1)) != 0:
                return False
        except (OSError, ValueError, ctypes.ArgumentError) as exc:
            logger.debug("winmm.timeBeginPeriod(1) unavailable: %s", exc)
            return False
        k32: Any = None
        power_ok = False
        try:
            k32 = loader("kernel32")
            power_ok = _set_process_timer_throttling(k32, opt_out=True)
        except OSError:
            k32 = None
        _TIMER_REFCOUNT = 1
        _TIMER_WINMM_DLL = winmm
        _TIMER_K32_DLL = k32
        _TIMER_POWER_OPTED_OUT = power_ok
        if not _TIMER_ATEXIT_REGISTERED:
            atexit.register(_cleanup_high_res_timer_at_exit)
            _TIMER_ATEXIT_REGISTERED = True
        return True


def release_high_res_timer_1ms() -> None:
    """Release one refcount on 1ms Win32 timer; 1->0 restores EcoQoS + timeEndPeriod under lock."""
    global _TIMER_REFCOUNT
    if sys.platform != "win32":
        return
    with _TIMER_LOCK:
        if _TIMER_REFCOUNT <= 0:
            return
        _TIMER_REFCOUNT -= 1
        if _TIMER_REFCOUNT > 0:
            return
        _teardown_timer_locked()


def sync_high_res_timer_1ms(
    active: bool | None = None,
    held: bool | None = None,
    *,
    enabled: bool | None = None,
) -> bool:
    """Acquire/release the refcounted 1ms timer cleanly (supports 1-arg and edge 2-arg forms)."""
    target = active if enabled is None else enabled
    if target is None:
        raise TypeError("sync_high_res_timer_1ms requires a boolean active/enabled flag")
    if held is not None and target == held:
        return held
    if target:
        return acquire_high_res_timer_1ms()
    release_high_res_timer_1ms()
    return False


@contextlib.contextmanager
def _high_res_timer_scope(
    period_ms: int = 1,
    *,
    _dll_loader: Callable[[str], Any] | None = None,
) -> Iterator[bool]:
    """Acquire Windows high-res timer (refcounted + EcoQoS opt-out for 1ms) while active."""
    if sys.platform != "win32":
        yield False
        return
    if period_ms == 1:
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
    try:
        winmm = loader("winmm")
        winmm.timeBeginPeriod.argtypes = [ctypes.c_uint]
        winmm.timeBeginPeriod.restype = ctypes.c_uint
        winmm.timeEndPeriod.argtypes = [ctypes.c_uint]
        winmm.timeEndPeriod.restype = ctypes.c_uint
        acquired = int(winmm.timeBeginPeriod(period_ms)) == 0
    except OSError as exc:
        logger.debug("winmm.timeBeginPeriod(%d) unavailable: %s", period_ms, exc)
    try:
        yield acquired
    finally:
        if acquired and winmm is not None:
            with contextlib.suppress(OSError):
                winmm.timeEndPeriod(period_ms)


@contextlib.contextmanager
def high_res_timer_scope(
    period_ms: int | bool = 1,
    *,
    enabled: bool | None = None,
) -> Iterator[bool]:
    """Public context manager for 1ms Win32 timer (accepts enabled=bool or period_ms=int)."""
    if isinstance(period_ms, bool):
        eff_enabled = period_ms if enabled is None else enabled
        eff_period = 1
    else:
        eff_enabled = True if enabled is None else enabled
        eff_period = period_ms
    if not eff_enabled:
        yield False
        return
    with _high_res_timer_scope(eff_period) as active:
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
