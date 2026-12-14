"""Refcounted 1ms Win32 high-resolution timer & Win11 EcoQoS opt-out (Layer 1)."""

from __future__ import annotations

import atexit
import contextlib
import ctypes
import logging
import sys
import threading
from collections.abc import Callable, Iterator, Sequence
from ctypes import wintypes
from dataclasses import replace
from typing import Any, Literal, TypeVar, cast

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


def _acquire_timer_1ms_locked(loader: Callable[[str], Any]) -> bool:
    global _TIMER_ATEXIT_REGISTERED, _TIMER_K32_DLL, _TIMER_POWER_OPTED_OUT
    global _TIMER_REFCOUNT, _TIMER_SAVED_POWER_STATE, _TIMER_WINMM_DLL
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


def acquire_high_res_timer_1ms(
    *, _dll_loader: Callable[[str], Any] | None = None
) -> bool:
    """Refcounted 1ms Win32 timer + Win11 EcoQoS timer opt-out (0->1 acquires)."""
    if sys.platform != "win32":
        return False
    loader = _load_system_dll if _dll_loader is None else _dll_loader
    with _TIMER_LOCK:
        return _acquire_timer_1ms_locked(loader)


def _validate_period_ms(period_ms: object) -> int:
    if isinstance(period_ms, bool) or not isinstance(period_ms, int) or period_ms <= 0:
        raise ValueError(f"period_ms must be a positive integer, got {period_ms!r}")
    return period_ms


def _release_timer_1ms_locked() -> None:
    global _SYNC_TIMER_HELD, _TIMER_REFCOUNT
    if _TIMER_REFCOUNT <= 0:
        _SYNC_TIMER_HELD = False
        return
    _TIMER_REFCOUNT -= 1
    if _TIMER_REFCOUNT > 0:
        return
    _SYNC_TIMER_HELD = False
    _teardown_timer_locked()


def release_high_res_timer_1ms() -> None:
    """Release one refcount on 1ms Win32 timer; 1->0 restores EcoQoS + timeEndPeriod under lock."""
    if sys.platform != "win32":
        return
    with _TIMER_LOCK:
        _release_timer_1ms_locked()


_ORIG_ACQUIRE_1MS = acquire_high_res_timer_1ms
_ORIG_RELEASE_1MS = release_high_res_timer_1ms


def _sync_1arg_timer_locked(
    target: bool, dll_loader: Callable[[str], Any] | None
) -> bool:
    global _SYNC_TIMER_HELD
    if sys.platform != "win32":
        _SYNC_TIMER_HELD = False
        return False
    if target:
        is_orig = acquire_high_res_timer_1ms is _ORIG_ACQUIRE_1MS
        if _SYNC_TIMER_HELD and (_TIMER_REFCOUNT > 0 or not is_orig):
            return True
        if is_orig:
            loader = _load_system_dll if dll_loader is None else dll_loader
            acquired = _acquire_timer_1ms_locked(loader)
        else:
            acquired = bool(acquire_high_res_timer_1ms(_dll_loader=dll_loader))
        _SYNC_TIMER_HELD = acquired
        return acquired
    if not _SYNC_TIMER_HELD:
        return False
    _SYNC_TIMER_HELD = False
    if release_high_res_timer_1ms is _ORIG_RELEASE_1MS:
        _release_timer_1ms_locked()
    else:
        release_high_res_timer_1ms()
    return False


def sync_high_res_timer_1ms(
    active: bool | None = None,
    held: bool | None = None,
    *,
    enabled: bool | None = None,
    _dll_loader: Callable[[str], Any] | None = None,
) -> bool:
    """Acquire/release the refcounted 1ms timer cleanly (idempotent 1-arg and edge 2-arg)."""
    target = active if enabled is None else enabled
    if target is None:
        raise TypeError("sync_high_res_timer_1ms requires a boolean active/enabled flag")
    if held is not None:
        if target == held:
            return held
        if target:
            return acquire_high_res_timer_1ms(_dll_loader=_dll_loader)
        release_high_res_timer_1ms()
        return False
    with _TIMER_LOCK:
        return _sync_1arg_timer_locked(bool(target), _dll_loader)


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


_StatusT = TypeVar("_StatusT")


def _resolve_live_sink_mode(
    requested: str, connection_mode: str, has_usb_factory: bool, has_bt_sink: bool,
    enum_endpoints: Callable[[], Sequence[Any]],
) -> Literal["usb_4ch", "bt_0x32", "mock"]:
    if requested == "usb_4ch":
        return "usb_4ch"
    if requested == "bt_0x32":
        return "bt_0x32"
    if requested == "mock":
        return "mock"
    if connection_mode == "usb":
        return "usb_4ch"
    return "bt_0x32" if (connection_mode == "bluetooth" and has_bt_sink) else "mock"


def _status_zeroed(
    st: _StatusT, *, running: bool, paused: bool, pause_reason: str, reconnecting: bool,
    mode: str, mmcss_active: bool, last_error: str | None, render_endpoint: str | None = None,
) -> _StatusT:
    cur: Any = st
    lbl = cur.render_endpoint if render_endpoint is None else render_endpoint
    return cast(
        _StatusT,
        replace(
            cur, running=running, paused=paused, pause_reason=pause_reason,
            reconnecting=reconnecting, sink_mode=mode, render_endpoint=lbl,
            mmcss_active=mmcss_active, last_error=last_error,
            rms_left=0.0, rms_right=0.0, peak_left=0.0, peak_right=0.0,
        ),
    )


def _status_wait_paused(
    st: _StatusT, *, paused: bool, pause_reason: str, reconnecting: bool,
    mode: str, mmcss_active: bool,
) -> _StatusT:
    cur: Any = st
    yld = mode == "usb_4ch" and pause_reason == "native_usb_yield"
    lbl = "DualSense 4-ch WASAPI (Yielded)" if yld else cur.render_endpoint
    return _status_zeroed(
        st, running=True, paused=paused, pause_reason=pause_reason,
        reconnecting=reconnecting, mode=mode, mmcss_active=mmcss_active,
        last_error=cur.last_error, render_endpoint=lbl,
    )


def _classify_live_error(
    exc: BaseException, custom_src: bool, from_capture: bool,
    is_access_denied: Callable[[BaseException], bool],
    is_recoverable: Callable[[BaseException], bool],
    reconnecting: bool, hw_disc: bool,
) -> Literal["ppl", "custom", "recover", "fatal"]:
    is_custom = from_capture and custom_src
    if is_custom and is_access_denied(exc):
        return "ppl"
    if hw_disc or is_recoverable(exc):
        return "recover"
    if is_custom:
        return "custom"
    if reconnecting and isinstance(exc, OSError) and not isinstance(exc, PermissionError):
        return "recover"
    return "fatal"


def _status_batch(
    st: _StatusT, *, paused: bool, pause_reason: str, reconnecting: bool, mode: str,
    rms_l: float, rms_r: float, peak_l: float, peak_r: float, frames_delta: int, bt_delta: int,
) -> _StatusT:
    cur: Any = st
    return cast(
        _StatusT,
        replace(
            cur, paused=paused, pause_reason=pause_reason, reconnecting=reconnecting,
            sink_mode=mode, rms_left=0.0 if paused else rms_l, rms_right=0.0 if paused else rms_r,
            peak_left=0.0 if paused else peak_l, peak_right=0.0 if paused else peak_r,
            frames_processed=cur.frames_processed + frames_delta,
            bt_packets_sent=cur.bt_packets_sent + bt_delta,
            last_error=cur.last_error if reconnecting else None,
        ),
    )


def _status_session_active(
    st: _StatusT, *, paused: bool, pause_reason: str, mode: str,
    capture_ep: str, render_ep: str, mmcss_active: bool,
) -> _StatusT:
    cur: Any = st
    return cast(
        _StatusT,
        replace(
            cur, running=True, paused=paused, pause_reason=pause_reason, reconnecting=False,
            sink_mode=mode, capture_endpoint=capture_ep, render_endpoint=render_ep,
            mmcss_active=mmcss_active, last_error=None,
        ),
    )


def _status_stopped(
    cls: Callable[..., _StatusT], st: Any, paused: bool, pause_reason: str
) -> _StatusT:
    return cls(
        running=False, paused=paused, pause_reason=pause_reason, sink_mode=st.sink_mode,
        frames_processed=st.frames_processed, bt_packets_sent=st.bt_packets_sent,
        last_error=st.last_error,
    )


def _status_started(
    cls: Callable[..., _StatusT], paused: bool, pause_reason: str,
    reconnecting: bool, mode: str,
) -> _StatusT:
    return cls(
        running=True, paused=paused, pause_reason=pause_reason,
        reconnecting=reconnecting, sink_mode=mode,
    )


def _compute_planar_offset(
    total: int, spk_gain: float, usb_render: Any, win32_cls: type[Any],
    write_fn: Callable[[], int],
) -> int:
    if spk_gain > 0.0 and not isinstance(usb_render, win32_cls):
        return 0
    return max(0, min(total, int(write_fn())))


def _abort_error_backoff(ctx: Any, backoff_s: float, min_s: float) -> tuple[bool, float]:
    return (not ctx.stop.is_set()), (backoff_s if ctx.stop.is_set() else min_s)


def _apply_usb_flush_progress(
    st: _StatusT, wrote: int, stalls: int, pending_stereo: list[Any], pending_vcm: list[Any]
) -> tuple[_StatusT, int]:
    if wrote > 0:
        cur: Any = st
        return cast(_StatusT, replace(cur, frames_processed=cur.frames_processed + wrote)), 0
    if pending_vcm:
        stalls += 1
        if stalls >= 20:
            pending_stereo.clear()
            pending_vcm.clear()
            return st, 0
    return st, stalls


def _dispatch_session_error(
    kind: str, mode: Any, safe_err: str, mmcss_active: bool, backoff_s: float,
    min_s: float, max_s: float, ctx: Any, *, emit_denied: Callable[[], None],
    record_err: Callable[[Any, str, int | None], None],
    enter_reconn: Callable[[Any, str, bool, int | None], None],
    wait_backoff: Callable[[float, Any], None], log: Any,
) -> tuple[bool, float]:
    if kind == "ppl":
        emit_denied()
        return True, min_s
    if kind == "custom":
        log.warning("Live A2H (%s) custom capture failed, reverting: %s", mode, safe_err)
        return True, min_s
    if kind == "fatal":
        record_err(mode, safe_err, ctx.gen)
        return False, backoff_s
    log.warning("Live A2H (%s) lost device, retry %.1fs: %s", mode, backoff_s, safe_err)
    enter_reconn(mode, safe_err, mmcss_active, ctx.gen)
    wait_backoff(backoff_s, ctx)
    return True, min(backoff_s * 2.0, max_s)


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
