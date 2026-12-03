"""Per-open Win32 HID handle session state, cancellation refcounting, and race-free reaping."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import threading
import time
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass, field
from typing import Any, Literal

from dualsense_bridge.transport._win32_api import (
    _DISCONNECT_ERRORS,
    _FEATURE_DISCONNECT_ERRORS,
    _TRANSIENT_TIMEOUT_ERROR,
    _TRANSIENT_TIMEOUT_THRESHOLD,
    _execute_overlapped_io,
    _Overlapped,
    _validate_timeout_ms,
)

_HandleSlot = Literal["handle", "read_event", "write_event"]
_ALL_HANDLE_SLOTS: tuple[_HandleSlot, ...] = ("handle", "read_event", "write_event")
_WRITE_TIMEOUT_MS = 250
_FEATURE_TIMEOUT_MS = 250
_IOCTL_HID_GET_FEATURE = 0x000B0192

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class _HidSession:
    """Per-open Win32 handle bundle — single source of truth for handles, locks & reaping."""

    handle: int
    read_event: int
    write_event: int
    hid: Any
    kernel32: Any
    get_last_error: Callable[[], int]
    read_lock: threading.Lock = field(default_factory=threading.Lock)
    write_lock: threading.Lock = field(default_factory=threading.Lock)
    active_reads: int = 0
    active_writes: int = 0
    active_cancels: int = 0
    opening: bool = False
    published: bool = False
    retiring: bool = False
    closing: bool = False
    drain_timed_out: bool = False
    closed_slots: set[_HandleSlot] = field(default_factory=set)
    quarantined_slots: set[_HandleSlot] = field(default_factory=set)
    read_buf: Any = None
    read_buf_size: int = 0
    read_ol: _Overlapped | None = None
    read_xfer: wintypes.DWORD = field(default_factory=lambda: wintypes.DWORD(0))
    write_buf: Any = None
    write_buf_size: int = 0
    write_ol: _Overlapped | None = None
    write_xfer: wintypes.DWORD = field(default_factory=lambda: wintypes.DWORD(0))
    read_sem_timeout_streak: int = 0
    write_sem_timeout_streak: int = 0

    @property
    def sem_timeout_streak(self) -> int:
        return max(self.read_sem_timeout_streak, self.write_sem_timeout_streak)

    @sem_timeout_streak.setter
    def sem_timeout_streak(self, value: int) -> None:
        self.read_sem_timeout_streak = value
        self.write_sem_timeout_streak = value

    def slot_handle(self, slot: _HandleSlot) -> int:
        if slot == "handle":
            return self.handle
        if slot == "read_event":
            return self.read_event
        return self.write_event

    def remaining_closeable_slots(self) -> tuple[_HandleSlot, ...]:
        """Return handle slots neither already closed nor permanently quarantined."""
        return tuple(
            slot
            for slot in _ALL_HANDLE_SLOTS
            if slot not in self.closed_slots and slot not in self.quarantined_slots
        )

    def is_fully_reaped(self) -> bool:
        """Return True once every non-quarantined handle slot has been claimed for close."""
        return not self.remaining_closeable_slots()


def _slot_is_safe_to_close_locked(session: _HidSession, slot: _HandleSlot) -> bool:
    """Return True under io_cond iff closing ``slot`` cannot race with any active user."""
    if session.opening or slot in session.closed_slots or slot in session.quarantined_slots:
        return False
    if slot == "handle":
        return (
            session.active_reads == 0
            and session.active_writes == 0
            and session.active_cancels == 0
        )
    if slot == "read_event":
        return session.active_reads == 0
    return session.active_writes == 0


def _safe_slots_to_close_locked(
    session: _HidSession,
    requested: tuple[_HandleSlot, ...] = _ALL_HANDLE_SLOTS,
) -> tuple[_HandleSlot, ...]:
    """Filter ``requested`` slots to those currently safe to close under io_cond."""
    return tuple(slot for slot in requested if _slot_is_safe_to_close_locked(session, slot))


def _prune_reaped_locked(session: _HidSession, retiring_sessions: list[_HidSession]) -> None:
    if session.is_fully_reaped() and session in retiring_sessions:
        retiring_sessions.remove(session)


def _close_session_slots(
    session: _HidSession,
    slots: tuple[_HandleSlot, ...],
    io_cond: threading.Condition,
    retiring_sessions: list[_HidSession],
) -> None:
    """Atomically claim and close safe handle slots under io_cond (never double-closes)."""
    k32 = session.kernel32
    if k32 is None:
        return
    for slot in slots:
        with io_cond:
            if not _slot_is_safe_to_close_locked(session, slot):
                continue
            # Never unclaim once CloseHandle is entered: a BaseException on return after
            # the kernel closed/recycled h must never trigger a second CloseHandle(h).
            session.closed_slots.add(slot)
            _prune_reaped_locked(session, retiring_sessions)
        h = session.slot_handle(slot)
        try:
            k32.CloseHandle(h)
        except OSError as exc:
            logger.debug("CloseHandle(%s=%d) failed: %s", slot, h, exc)


def _cancel_session_io(
    session: _HidSession,
    io_cond: threading.Condition,
    retiring_sessions: list[_HidSession],
) -> None:
    """Invoke CancelIoEx while pinning active_cancels against concurrent CloseHandle."""
    with io_cond:
        if session.kernel32 is None or "handle" in session.closed_slots:
            return
        session.active_cancels += 1
    try:
        with contextlib.suppress(OSError):
            session.kernel32.CancelIoEx(session.handle, None)
    finally:
        reap_slots: tuple[_HandleSlot, ...] = ()
        with io_cond:
            session.active_cancels -= 1
            if session.retiring and not session.closing and not session.opening:
                reap_slots = _safe_slots_to_close_locked(session)
            io_cond.notify_all()
        if reap_slots:
            _close_session_slots(session, reap_slots, io_cond, retiring_sessions)


def _finish_session_io(
    session: _HidSession,
    *,
    is_read: bool,
    io_cond: threading.Condition,
    retiring_sessions: list[_HidSession],
) -> None:
    """Decrement active read/write count and reap safe deferred handles if retired."""
    reap_slots: tuple[_HandleSlot, ...] = ()
    with io_cond:
        if is_read:
            session.active_reads -= 1
        else:
            session.active_writes -= 1
        if session.retiring and not session.closing and not session.opening:
            reap_slots = _safe_slots_to_close_locked(session)
        io_cond.notify_all()
    if reap_slots:
        _close_session_slots(session, reap_slots, io_cond, retiring_sessions)


def _wait_session_cancels(
    session: _HidSession, io_cond: threading.Condition, timeout_s: float = 0.05
) -> None:
    """Briefly wait for any concurrent CancelIoEx calls on ``session`` to finish."""
    deadline = time.monotonic() + timeout_s
    with io_cond:
        while session.active_cancels > 0:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            io_cond.wait(timeout=min(remaining, 0.01))


def _drain_session_io(
    session: _HidSession,
    io_cond: threading.Condition,
    retiring_sessions: list[_HidSession],
    drain_timeout_s: float,
) -> tuple[bool, bool, bool]:
    """Wait up to ``drain_timeout_s`` for active reads, writes, and cancels to exit."""
    deadline = time.monotonic() + drain_timeout_s
    while True:
        with io_cond:
            reads_done = session.active_reads <= 0
            writes_done = session.active_writes <= 0
            cancels_done = session.active_cancels <= 0
            if reads_done and writes_done and cancels_done:
                return True, True, True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return reads_done, writes_done, cancels_done
            io_cond.wait(timeout=min(remaining, 0.02))
            need_cancel = session.active_reads > 0 or session.active_writes > 0
        if need_cancel:
            _cancel_session_io(session, io_cond, retiring_sessions)


def _collect_close_slots(
    session: _HidSession,
    io_cond: threading.Condition,
    retiring_sessions: list[_HidSession],
    drain_timeout_s: float,
) -> tuple[_HandleSlot, ...]:
    """Drain in-flight I/O, log any timeout UAF protection, and return safe close slots."""
    reads_done, writes_done, cancels_done = _drain_session_io(
        session, io_cond, retiring_sessions, drain_timeout_s
    )
    with io_cond:
        already_timed_out = session.drain_timed_out
        if not (reads_done and writes_done and cancels_done):
            session.drain_timed_out = True
        n_reads = session.active_reads
        n_writes = session.active_writes
        n_cancels = session.active_cancels
        safe_slots = _safe_slots_to_close_locked(session)
    if already_timed_out:
        return safe_slots
    if not writes_done and not reads_done:
        logger.error(
            "Win32HidTransport.close() drain timed out with %d active read(s) and "
            "%d active write(s); skipping CloseHandle on active handles to avoid UAF",
            n_reads,
            n_writes,
        )
    elif not writes_done:
        logger.error(
            "Win32HidTransport.close() write drain timed out with %d active write(s); "
            "skipping CloseHandle on active device/write handles to avoid UAF",
            n_writes,
        )
    elif not reads_done:
        logger.error(
            "Win32HidTransport.close() drain timed out with %d active read(s); "
            "skipping CloseHandle on active device/read handles to avoid UAF",
            n_reads,
        )
    elif not cancels_done:
        logger.error(
            "Win32HidTransport.close() cancel drain timed out with %d active cancel(s); "
            "skipping CloseHandle on active device handle to avoid UAF",
            n_cancels,
        )
    return safe_slots


def _claim_next_retiring_session(
    retiring_sessions: list[_HidSession],
    target_session: _HidSession | None,
    processed_ids: set[int],
    io_cond: threading.Condition,
    drain_timeout_s: float,
) -> tuple[_HidSession | None, float]:
    """Claim the next unclosed retiring session under io_cond, waiting if another closer owns it."""
    while True:
        candidates = (
            [target_session] if target_session is not None else list(retiring_sessions)
        )
        waiting_on: _HidSession | None = None
        for cand in candidates:
            if cand is None or id(cand) in processed_ids or not cand.retiring:
                continue
            if cand.is_fully_reaped():
                _prune_reaped_locked(cand, retiring_sessions)
                continue
            if cand.closing:
                waiting_on = cand
                continue
            if cand.opening:
                continue
            cand.closing = True
            timeout_s = 0.0 if cand.drain_timed_out else drain_timeout_s
            return cand, timeout_s
        if waiting_on is None:
            return None, 0.0
        io_cond.wait(timeout=0.05)


def _close_one_retiring_session(
    session: _HidSession,
    io_cond: threading.Condition,
    retiring_sessions: list[_HidSession],
    *,
    drain_timeout_s: float,
) -> None:
    """Cancel, drain, and close safe handles on a claimed retiring session."""
    close_done = False
    try:
        _cancel_session_io(session, io_cond, retiring_sessions)
        slots = _collect_close_slots(session, io_cond, retiring_sessions, drain_timeout_s)
        _close_session_slots(session, slots, io_cond, retiring_sessions)
        close_done = True
    finally:
        extra_slots: tuple[_HandleSlot, ...] = ()
        with io_cond:
            session.closing = False
            _prune_reaped_locked(session, retiring_sessions)
            if close_done:
                extra_slots = _safe_slots_to_close_locked(session)
            io_cond.notify_all()
        if extra_slots:
            _close_session_slots(session, extra_slots, io_cond, retiring_sessions)


def _reap_retiring_sessions(
    retiring_sessions: list[_HidSession],
    target_session: _HidSession | None,
    io_cond: threading.Condition,
    drain_timeout_s: float,
) -> None:
    """Drain and close all eligible retiring sessions (or ``target_session`` only)."""
    processed_ids: set[int] = set()
    while True:
        with io_cond:
            session, timeout_s = _claim_next_retiring_session(
                retiring_sessions,
                target_session,
                processed_ids,
                io_cond,
                drain_timeout_s,
            )
        if session is None:
            break
        processed_ids.add(id(session))
        _close_one_retiring_session(
            session, io_cond, retiring_sessions, drain_timeout_s=timeout_s
        )


def _retire_unpublished_session(
    session: _HidSession,
    io_cond: threading.Condition,
    retiring_sessions: list[_HidSession],
) -> None:
    """Wait briefly for concurrent CancelIoEx on an unpublished session, then close safe slots."""
    _wait_session_cancels(session, io_cond)
    _close_session_slots(session, _ALL_HANDLE_SLOTS, io_cond, retiring_sessions)


def _session_get_feature_raw(
    session: _HidSession,
    report_id: int,
    feat_len: int,
    *,
    ioctl_code: int = _IOCTL_HID_GET_FEATURE,
    on_orphan: Callable[[], None],
) -> tuple[bytes | None, int, int, bool]:
    """Execute overlapped IOCTL_HID_GET_FEATURE on ``session`` (no transport state mutation)."""
    buf = (ctypes.c_ubyte * feat_len)()
    buf[0] = report_id
    ok, n_ret, err, reset_failed = _execute_overlapped_io(
        handle=session.handle,
        k32=session.kernel32,
        event=session.write_event,
        timeout_ms=_FEATURE_TIMEOUT_MS,
        get_last_error=session.get_last_error,
        pinned_buf=buf,
        submit=lambda ol_ref: session.kernel32.DeviceIoControl(
            session.handle,
            ioctl_code,
            None,
            0,
            ctypes.byref(buf),
            feat_len,
            None,
            ol_ref,
        ),
        on_orphan=on_orphan,
    )
    if not ok:
        hard_disc = (
            err in _DISCONNECT_ERRORS if reset_failed else err in _FEATURE_DISCONNECT_ERRORS
        )
        return None, err, feat_len, hard_disc
    if n_ret <= 0:
        return None, 0, feat_len, False
    return bytes(buf[: min(n_ret, feat_len)]), 0, feat_len, False


def _record_io_outcome(
    session: _HidSession, *, ok: bool, err: int, is_read: bool = True
) -> bool:
    """Track per-direction ERROR_SEM_TIMEOUT(121) streak; return True iff hard disconnect."""
    if ok:
        if is_read:
            session.read_sem_timeout_streak = 0
        else:
            session.write_sem_timeout_streak = 0
        return False
    if err in _DISCONNECT_ERRORS:
        if is_read:
            session.read_sem_timeout_streak = 0
        else:
            session.write_sem_timeout_streak = 0
        return True
    if err == _TRANSIENT_TIMEOUT_ERROR:
        if is_read:
            session.read_sem_timeout_streak += 1
            return session.read_sem_timeout_streak >= _TRANSIENT_TIMEOUT_THRESHOLD
        session.write_sem_timeout_streak += 1
        return session.write_sem_timeout_streak >= _TRANSIENT_TIMEOUT_THRESHOLD
    if is_read:
        session.read_sem_timeout_streak = 0
    else:
        session.write_sem_timeout_streak = 0
    return False


def _session_read_raw(
    session: _HidSession,
    buf_size: int,
    timeout_ms: int,
    *,
    on_orphan: Callable[[], None],
) -> tuple[bytes | None, bool]:
    """Execute one overlapped ReadFile on ``session`` using UAF-safe reusable I/O buffers."""
    clamped_ms = _validate_timeout_ms(timeout_ms)
    if session.read_buf is None or session.read_buf_size != buf_size:
        session.read_buf = (ctypes.c_ubyte * buf_size)()
        session.read_buf_size = buf_size
    if session.read_ol is None:
        session.read_ol = _Overlapped(hEvent=session.read_event)
    buf, ol, xfer = session.read_buf, session.read_ol, session.read_xfer

    def _on_read_orphan() -> None:
        if session.read_buf is buf:
            session.read_buf, session.read_buf_size = None, 0
        if session.read_ol is ol:
            session.read_ol = None
        if session.read_xfer is xfer:
            session.read_xfer = wintypes.DWORD(0)
        on_orphan()

    ok, n_read, err, _reset_failed = _execute_overlapped_io(
        handle=session.handle, k32=session.kernel32, event=session.read_event,
        timeout_ms=clamped_ms, get_last_error=session.get_last_error, pinned_buf=buf,
        submit=lambda ol_ref: session.kernel32.ReadFile(
            session.handle, ctypes.byref(buf), buf_size, None, ol_ref
        ),
        on_orphan=_on_read_orphan, ol=ol, transferred=xfer,
    )
    if not ok:
        return None, _record_io_outcome(session, ok=False, err=err, is_read=True)
    _record_io_outcome(session, ok=True, err=0, is_read=True)
    if n_read <= 0:
        return None, False
    return ctypes.string_at(ctypes.addressof(buf), min(n_read, buf_size)), False


def _prepare_write_buf(
    session: _HidSession, raw: bytes, min_len: int, max_len: int
) -> tuple[Any, _Overlapped, wintypes.DWORD]:
    if session.write_buf is None or session.write_buf_size != max_len:
        session.write_buf = (ctypes.c_char * max_len)()
        session.write_buf_size = max_len
    if session.write_ol is None:
        session.write_ol = _Overlapped(hEvent=session.write_event)
    tx_buf, ol, xfer = session.write_buf, session.write_ol, session.write_xfer
    if min_len > 0:
        ctypes.memmove(tx_buf, raw, min_len)
    if max_len > min_len:
        ctypes.memset(ctypes.addressof(tx_buf) + min_len, 0, max_len - min_len)
    return tx_buf, ol, xfer


def _session_write_raw(
    session: _HidSession,
    raw: bytes,
    out_len: int,
    *,
    on_orphan: Callable[[], None],
) -> tuple[bool, int, str]:
    """Transmit raw HID report via overlapped WriteFile with UAF-safe reusable I/O buffers."""
    min_len = len(raw)
    if out_len > 0 and min_len > out_len:
        raise OSError(
            f"HID output report length ({min_len}B) exceeds device "
            f"Caps.OutputReportByteLength ({out_len}B)"
        )
    max_len = out_len if out_len > min_len else min_len
    tx_buf, ol, xfer = _prepare_write_buf(session, raw, min_len, max_len)

    def _on_write_orphan() -> None:
        if session.write_buf is tx_buf:
            session.write_buf, session.write_buf_size = None, 0
        if session.write_ol is ol:
            session.write_ol = None
        if session.write_xfer is xfer:
            session.write_xfer = wintypes.DWORD(0)
        on_orphan()

    ok, n_written, err, _reset_failed = _execute_overlapped_io(
        handle=session.handle,
        k32=session.kernel32,
        event=session.write_event,
        timeout_ms=_WRITE_TIMEOUT_MS,
        get_last_error=session.get_last_error,
        pinned_buf=tx_buf,
        submit=lambda ol_ref: session.kernel32.WriteFile(
            session.handle, tx_buf, max_len, None, ol_ref
        ),
        on_orphan=_on_write_orphan,
        ol=ol,
        transferred=xfer,
    )
    if ok and min_len <= n_written <= max_len:
        return True, 0, ""
    expected_desc = f"{min_len}" if min_len == max_len else f"{min_len}..{max_len}"
    msg = f"HID WriteFile failed (Win32 error {err}, wrote {n_written}/{expected_desc})"
    return False, err, msg
