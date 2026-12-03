"""Loopback UDP (Forza/F1/BeamNG/Codemasters) & Win32 SHM (AC/EVO/SCS) receivers (Layer 2c)."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import errno
import functools
import importlib
import logging
import math
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterator
from ctypes import wintypes
from typing import Any, Literal

import dualsense_bridge.telemetry.models as _tm
import dualsense_bridge.telemetry.parsers as _tp
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.telemetry.models import TelemetryFrame, TelemetrySource

VALID_TELEMETRY_SOURCES = _tm.VALID_TELEMETRY_SOURCES
clamp_unit, finite_float, map_telemetry_to_output = (
    _tm.clamp_unit, _tm.finite_float, _tm.map_telemetry_to_output
)
AC_PHYSICS_FULL_LEN, AC_PHYSICS_MIN_LEN = _tp.AC_PHYSICS_FULL_LEN, _tp.AC_PHYSICS_MIN_LEN
SCS_SHM_MIN_LEN, SCS_SHM_READ_LEN = _tp.SCS_SHM_MIN_LEN, _tp.SCS_SHM_READ_LEN
F1TelemetryAssembler = _tp.F1TelemetryAssembler
parse_ac_evo_physics, parse_ac_physics = _tp.parse_ac_evo_physics, _tp.parse_ac_physics
parse_beamng_outgauge, parse_codemasters_udp = _tp.parse_beamng_outgauge, _tp.parse_codemasters_udp
parse_forza_packet, parse_scs_telemetry = _tp.parse_forza_packet, _tp.parse_scs_telemetry

DEFAULT_FORZA_PORT, DEFAULT_F1_PORT, FORBIDDEN_TELEMETRY_PORT = 5300, 20777, 3240
DEFAULT_BEAMNG_PORT, DEFAULT_CODEMASTERS_PORT, MAX_UDP_DRAIN_PER_TICK = 4444, 20778, 64
AC_SHM_NAME, AC_GRAPHICS_SHM_NAME = r"Local\acpmf_physics", r"Local\acpmf_graphics"
AC_EVO_SHM_NAME, SCS_SHM_NAME = r"Local\acevo_pmf_physics", r"Local\SCSTelemetry"
AC_GRAPHICS_MIN_LEN, AC_STATUS_LIVE = 8, 2
_FILE_MAP_READ, _ABSENT_SHM_PROBE_INTERVAL_S = 0x0004, 0.5
_MAX_WIN32_SHM_SIZE, _MAX_UDP_DRAIN_CAP = 16 * 1024 * 1024, 1024
_MIN_POLL_HZ, _MAX_POLL_HZ, _DEFAULT_SHM_STALE_TIMEOUT_S = 10.0, 240.0, 2.0
_INVALID_HANDLE_VALUE, _LOAD_LIBRARY_SEARCH_SYSTEM32 = ctypes.c_void_p(-1).value, 0x00000800
_ORIG_STRING_AT, _SHM_UNCHANGED = ctypes.string_at, object()
_WSAEMSGSIZE_ERRNOS = frozenset(
    {10040, getattr(errno, "WSAEMSGSIZE", -1), getattr(errno, "EMSGSIZE", -1)} - {-1}
)
_ORDERED_SOURCES: tuple[TelemetrySource, ...] = (
    "forza", "f1", "ac_acc", "ac_evo", "beamng", "codemasters", "scs",
)
_UDP_PARSERS: dict[str, Callable[[bytes], TelemetryFrame | None]] = {
    "forza": parse_forza_packet, "beamng": parse_beamng_outgauge,
    "codemasters": parse_codemasters_udp,
}
logger = logging.getLogger(__name__)

def _is_valid_win32_ptr(val: int) -> bool:
    return val > 0 and val != _INVALID_HANDLE_VALUE

def _coerce_win32_ptr(raw: Any) -> int:
    ptr = int(raw or 0)
    return ptr if _is_valid_win32_ptr(ptr) else 0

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
    for val, nm in ((is_race_on, "is_race_on"), (abs_active, "abs_active"),
                    (tc_active, "tc_active"), (handbrake, "handbrake")):
        if not isinstance(val, bool):
            raise ValueError(f"{nm} must be a bool")
    if isinstance(gear, bool) or not isinstance(gear, int):
        raise ValueError("gear must be an int")
    return source, is_race_on, abs_active, tc_active, handbrake, max(-1, min(18, gear))  # type: ignore[return-value]

@functools.lru_cache(maxsize=1)
def _get_kernel32_shm() -> Any:
    """Return cached kernel32 WinDLL with configured shared-memory prototypes."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    k32.OpenFileMappingW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    k32.OpenFileMappingW.restype = ctypes.c_void_p
    k32.MapViewOfFile.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_size_t
    ]
    k32.MapViewOfFile.restype = ctypes.c_void_p
    k32.UnmapViewOfFile.argtypes, k32.UnmapViewOfFile.restype = [ctypes.c_void_p], wintypes.BOOL
    k32.CloseHandle.argtypes, k32.CloseHandle.restype = [ctypes.c_void_p], wintypes.BOOL
    return k32

@functools.lru_cache(maxsize=1)
def _get_winmm_timer() -> Any:
    """Return cached winmm WinDLL for scoped 1 ms timer resolution on Windows."""
    winmm = ctypes.WinDLL("winmm", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    winmm.timeBeginPeriod.argtypes, winmm.timeBeginPeriod.restype = [wintypes.UINT], wintypes.UINT
    winmm.timeEndPeriod.argtypes, winmm.timeEndPeriod.restype = [wintypes.UINT], wintypes.UINT
    return winmm


_ORIG_GET_WINMM_TIMER = _get_winmm_timer

def _resolve_win32_timer_mod() -> Any:
    try:
        return importlib.import_module("dualsense_bridge.audio._win32_timer")
    except ImportError:
        return importlib.import_module("dualsense_bridge.audio.wasapi_com")

@contextlib.contextmanager
def _scoped_winmm_timer_period(period_ms: int = 1) -> Iterator[bool]:
    """Request scoped Windows multimedia timer (unified refcounted + EcoQoS opt-out)."""
    if isinstance(period_ms, bool) or not isinstance(period_ms, int) or not 1 <= period_ms <= 1000:
        raise ValueError("period_ms must be an int in [1, 1000]")
    if sys.platform != "win32":
        yield False
        return
    if _get_winmm_timer is _ORIG_GET_WINMM_TIMER and period_ms == 1:
        tmod = _resolve_win32_timer_mod()
        acquired_1ms = bool(tmod.acquire_high_res_timer_1ms())
        try:
            yield acquired_1ms
        finally:
            if acquired_1ms:
                tmod.release_high_res_timer_1ms()
        return
    winmm: Any = None
    acquired = False
    try:
        try:
            winmm = _get_winmm_timer()
            acquired = int(winmm.timeBeginPeriod(period_ms)) == 0
        except (OSError, ValueError, ctypes.ArgumentError) as exc:
            logger.debug("winmm timeBeginPeriod(%d) skipped: %s", period_ms, exc)
        yield acquired
    finally:
        if acquired and winmm is not None:
            with contextlib.suppress(Exception):
                winmm.timeEndPeriod(period_ms)

def _release_win32_mapping(k32: Any, view: int | None, handle: int | None) -> None:
    try:
        if view is not None:
            with contextlib.suppress(Exception):
                k32.UnmapViewOfFile(view)
    finally:
        if handle is not None:
            with contextlib.suppress(Exception):
                k32.CloseHandle(handle)

def _read_mapped_handle(k32: Any, handle: int, size: int) -> bytes | None:
    view = 0
    try:
        view = _coerce_win32_ptr(k32.MapViewOfFile(handle, _FILE_MAP_READ, 0, 0, size))
        return ctypes.string_at(view, size) if view else None
    finally:
        try:
            if view:
                k32.UnmapViewOfFile(view)
        finally:
            k32.CloseHandle(handle)

def read_win32_shared_memory(name: str, size: int) -> bytes | None:
    """Strictly read-only Win32 OpenFileMappingW reader (never creates a phantom mapping)."""
    _validate_shm_name_and_size(name, size)
    if sys.platform != "win32":
        return None
    try:
        k32 = _get_kernel32_shm()
        handle = _coerce_win32_ptr(k32.OpenFileMappingW(_FILE_MAP_READ, False, name))
        return _read_mapped_handle(k32, handle, size) if handle else None
    except (OSError, ValueError, ctypes.ArgumentError) as exc:
        logger.debug("Win32 SHM read failed for %s: %s", name, exc)
        return None


class _PersistentWin32ShmView:
    """Persistent read-only Win32 SHM view cache with lock, seqlock, and 2 Hz probe throttle."""
    def __init__(
        self, name: str, size: int, *,
        absent_probe_interval_s: float = _ABSENT_SHM_PROBE_INTERVAL_S,
        seqlock_slice: tuple[int, int] | None = None,
    ) -> None:
        _validate_shm_name_and_size(name, size)
        interval = _validate_finite_real(
            absent_probe_interval_s, "absent_probe_interval_s", non_negative=True
        )
        if seqlock_slice is not None and not (
            isinstance(seqlock_slice, tuple) and len(seqlock_slice) == 2
            and all(not isinstance(v, bool) and isinstance(v, int) for v in seqlock_slice)
            and 0 <= seqlock_slice[0] < seqlock_slice[1] <= size
        ):
            raise ValueError("seqlock_slice must be a valid (start, end) pair within [0, size]")
        self._name, self._size, self._absent_probe_interval_s = name, size, interval
        self._lock, self._seqlock_slice = threading.Lock(), seqlock_slice
        self._handle: int | None = None
        self._view: int | None = None
        self._counter_addr, self._next_probe_at, self._last_read_reason = 0, 0.0, ""
        self._c_i32: ctypes.c_int32 | None = None
        self._c_i32_off4: ctypes.c_int32 | None = None
        self._c_scs: tuple[ctypes.c_ubyte, ctypes.c_ubyte, ctypes.c_uint64] | None = None
    def _bind_counter_views_locked(self, view: int) -> None:
        self._counter_addr = view
        self._c_i32 = ctypes.c_int32.from_address(view) if self._seqlock_slice == (0, 4) else None
        self._c_i32_off4 = (
            ctypes.c_int32.from_address(view + 4)
            if (self._seqlock_slice is None and self._size >= 8) else None
        )
        self._c_scs = (
            (ctypes.c_ubyte.from_address(view), ctypes.c_ubyte.from_address(view + 4),
             ctypes.c_uint64.from_address(view + 8))
            if self._seqlock_slice == (8, 16) else None
        )
    def _is_counter_unchanged_locked(
        self, view: int, expected_counter: int, *, scs_active_check: bool
    ) -> bool:
        if self._counter_addr != view:
            self._bind_counter_views_locked(view)
        if self._seqlock_slice == (0, 4) and self._c_i32 is not None:
            return self._c_i32.value == expected_counter
        if scs_active_check and self._seqlock_slice == (8, 16) and self._c_scs is not None:
            b0, b4, u64 = self._c_scs
            return b0.value != 0 and b4.value == 0 and u64.value == expected_counter
        return False
    @property
    def is_mapped(self) -> bool:
        with self._lock:
            return self._view is not None
    def consume_torn_flag(self, *, include_throttled: bool = False) -> bool:
        with self._lock:
            reason, self._last_read_reason = self._last_read_reason, ""
            return reason == "torn" or (include_throttled and reason == "throttled")
    def _open_view(self, k32: Any) -> bool:
        if not (handle := _coerce_win32_ptr(
            k32.OpenFileMappingW(_FILE_MAP_READ, False, self._name)
        )):
            return False
        view = 0
        try:
            view = _coerce_win32_ptr(k32.MapViewOfFile(handle, _FILE_MAP_READ, 0, 0, self._size))
        finally:
            if not view:
                with contextlib.suppress(Exception):
                    k32.CloseHandle(handle)
        if not view:
            return False
        self._handle, self._view = handle, view
        return True
    def _ensure_view_locked(self, ts: float) -> int | None:
        if self._view is not None:
            return self._view
        if ts < self._next_probe_at:
            self._last_read_reason = "throttled"
            return None
        if not self._open_view(_get_kernel32_shm()):
            self._next_probe_at = ts + self._absent_probe_interval_s
            return None
        return self._view
    def _read_view_bytes_locked(self, view: int) -> bytes | None:
        if self._seqlock_slice is None:
            return ctypes.string_at(view, self._size)
        start, end = self._seqlock_slice
        for _ in range(2):
            head = ctypes.string_at(view, end)[start:end]
            buf = ctypes.string_at(view, self._size)
            tail = ctypes.string_at(view, end)[start:end]
            if head == tail == buf[start:end]:
                return buf
        self._last_read_reason = "torn"
        return None
    def _with_view_locked(
        self, now: float | None, reader: Callable[[int], Any]
    ) -> Any:
        ts_override = _validate_finite_real(now, "now") if now is not None else None
        if sys.platform != "win32":
            return None
        ts = time.monotonic() if ts_override is None else ts_override
        with self._lock:
            self._last_read_reason = ""
            try:
                view = self._ensure_view_locked(ts)
                return None if view is None else reader(view)
            except (OSError, ValueError, ctypes.ArgumentError) as exc:
                logger.debug("Persistent SHM read error for %s: %s", self._name, exc)
                self._close_locked(defer_probe=True, now=ts)
                return None
    def read(self, *, now: float | None = None) -> bytes | None:
        """Read bytes from cached mapping or probe at ~2 Hz when sim mapping is absent."""
        res: bytes | None = self._with_view_locked(now, self._read_view_bytes_locked)
        return res
    def read_if_changed(
        self, expected_counter: int, *, scs_active_check: bool = False, now: float | None = None
    ) -> bytes | object | None:
        """Zero-copy SHM counter pre-check; runs full seqlock copy when counter advances."""
        def _do(view: int) -> bytes | object | None:
            if ctypes.string_at is _ORIG_STRING_AT and self._is_counter_unchanged_locked(
                view, expected_counter, scs_active_check=scs_active_check
            ):
                return _SHM_UNCHANGED
            return self._read_view_bytes_locked(view)
        res: bytes | object | None = self._with_view_locked(now, _do)
        return res
    def read_i32_off4(self) -> int | None:
        """Read int32 at offset 4 zero-copy when mapped (used by AC graphics status)."""
        def _do(view: int) -> int | None:
            if ctypes.string_at is _ORIG_STRING_AT:
                if self._counter_addr != view:
                    self._bind_counter_views_locked(view)
                if self._c_i32_off4 is not None:
                    return int(self._c_i32_off4.value)
            raw = self._read_view_bytes_locked(view)
            if raw is None or len(raw) < 8:
                return None
            return int.from_bytes(raw[4:8], "little", signed=True)
        res: int | None = self._with_view_locked(None, _do)
        return res
    def _close_locked(self, *, defer_probe: bool = False, now: float | None = None) -> None:
        ts = (time.monotonic() if now is None else now) if defer_probe else 0.0
        self._next_probe_at = (ts + self._absent_probe_interval_s) if defer_probe else 0.0
        self._last_read_reason = ""
        view, handle = self._view, self._handle
        self._view = self._handle = None
        self._counter_addr = 0
        self._c_i32 = self._c_i32_off4 = self._c_scs = None
        if sys.platform != "win32" or (view is None and handle is None):
            return
        try:
            _release_win32_mapping(_get_kernel32_shm(), view, handle)
        except Exception as exc:
            logger.debug("Persistent SHM close skipped (kernel32 unavailable): %s", exc)
    def close(self, *, defer_probe: bool = False, now: float | None = None) -> None:
        """Unmap view and close handle cleanly, optionally throttling the next probe."""
        ts_override = _validate_finite_real(now, "now") if now is not None else None
        with self._lock:
            self._close_locked(defer_probe=defer_probe, now=ts_override)
    def __del__(self, _suppress: Any = contextlib.suppress) -> None:
        with _suppress(Exception):
            if self._view is not None or self._handle is not None:
                self.close()

def drain_udp_socket(sock: socket.socket, max_packets: int = MAX_UDP_DRAIN_PER_TICK) -> list[bytes]:
    """Drain up to max_packets pending datagrams from a non-blocking UDP socket."""
    if isinstance(max_packets, bool) or not isinstance(max_packets, int) or max_packets <= 0:
        raise ValueError("max_packets must be a positive int")
    limit = min(max_packets, _MAX_UDP_DRAIN_CAP)
    packets: list[bytes] = []
    recv_fn = getattr(sock, "recv", None)
    for _ in range(limit):
        try:
            data = recv_fn(4096) if recv_fn is not None else sock.recvfrom(4096)[0]
        except BlockingIOError:
            break
        except OSError as exc:
            if getattr(exc, "winerror", None) == 10040 or exc.errno in _WSAEMSGSIZE_ERRNOS:
                logger.debug("Telemetry UDP dropped oversized datagram: %s", exc)
                continue
            logger.debug("Telemetry UDP recvfrom stopped on OSError: %s", exc)
            break
        packets.append(data)
    return packets

def _is_task_live(
    task: asyncio.Task[None] | None, running_loop: asyncio.AbstractEventLoop | None = None
) -> bool:
    if task is None or task.done():
        return False
    task_loop = task.get_loop()
    return (not task_loop.is_closed()) and (running_loop is None or task_loop is running_loop)


_FOREIGN_TASK_STOP_TIMEOUT_S: float = 1.0

def _wait_foreign_task_done(
    task: asyncio.Task[None], task_loop: asyncio.AbstractEventLoop,
    done_evt: threading.Event, timeout_s: float,
) -> None:
    deadline = time.monotonic() + timeout_s
    while not done_evt.is_set() and not task.done():
        remaining = deadline - time.monotonic()
        if remaining <= 0.0 or task_loop.is_closed() or not task_loop.is_running():
            return
        done_evt.wait(min(0.02, remaining))

async def _await_task_shutdown(
    task: asyncio.Task[None], done_evt: threading.Event | None = None
) -> None:
    task_loop = task.get_loop()
    if task_loop.is_closed():
        return
    if task_loop is not asyncio.get_running_loop():
        if not task.done():
            with contextlib.suppress(RuntimeError):
                task_loop.call_soon_threadsafe(task.cancel)
        if (done_evt is not None and not done_evt.is_set()
                and not task.done() and task_loop.is_running()):
            await asyncio.to_thread(
                _wait_foreign_task_done, task, task_loop, done_evt, _FOREIGN_TASK_STOP_TIMEOUT_S
            )
        return
    if not task.done():
        task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        current = asyncio.current_task()
        if not task.cancelled() or (current is not None and current.cancelling() > 0):
            raise
    except Exception as exc:
        logger.warning("Telemetry poll task ended with error during stop: %s", exc)

def _make_shm_views() -> dict[str, _PersistentWin32ShmView]:
    mk = _PersistentWin32ShmView
    return {
        "ac_acc": mk(AC_SHM_NAME, AC_PHYSICS_FULL_LEN, seqlock_slice=(0, 4)),
        "ac_acc_graphics": mk(AC_GRAPHICS_SHM_NAME, AC_GRAPHICS_MIN_LEN),
        "ac_evo": mk(AC_EVO_SHM_NAME, AC_PHYSICS_FULL_LEN, seqlock_slice=(0, 4)),
        "scs": mk(SCS_SHM_NAME, SCS_SHM_READ_LEN, seqlock_slice=(8, 16)),
    }


class TelemetryManager:
    """Manages live Forza/F1/BeamNG/Codemasters UDP + AC/ACC/EVO/SCS SHM telemetry feeds."""
    def __init__(
        self, on_frame: Callable[[TelemetryFrame, OutputCommand], None] | None = None, *,
        forza_port: int = DEFAULT_FORZA_PORT, f1_port: int = DEFAULT_F1_PORT,
        beamng_port: int = DEFAULT_BEAMNG_PORT, codemasters_port: int = DEFAULT_CODEMASTERS_PORT,
        shm_reader: Callable[[str, int], bytes | None] = read_win32_shared_memory,
        shm_stale_timeout_s: float = _DEFAULT_SHM_STALE_TIMEOUT_S,
    ) -> None:
        if on_frame is not None and not callable(on_frame):
            raise TypeError("on_frame must be callable or None")
        if not callable(shm_reader):
            raise TypeError("shm_reader must be callable")
        stale = _validate_finite_real(shm_stale_timeout_s, "shm_stale_timeout_s")
        if stale <= 0.0:
            raise ValueError("shm_stale_timeout_s must be > 0.0")
        self._on_frame = on_frame
        self._ports = _validate_udp_ports({
            "forza": forza_port, "f1": f1_port,
            "beamng": beamng_port, "codemasters": codemasters_port,
        })
        self._bound_ports: dict[str, int] = {}
        self._sockets: dict[str, socket.socket] = {}
        self._shm_reader, self._shm_stale_timeout_s = shm_reader, stale
        self._use_persistent_shm = shm_reader is read_win32_shared_memory
        self._shm_views, self._f1_assembler = _make_shm_views(), F1TelemetryAssembler()
        self._lifecycle_lock: asyncio.Lock | None = None
        self._lifecycle_loop: asyncio.AbstractEventLoop | None = None
        self._lifecycle_gen, self._running = 0, False
        self._state_lock, self._socket_op_lock = threading.Lock(), threading.Lock()
        self._task: asyncio.Task[None] | None = None
        self._task_done_event: threading.Event | None = None
        self._last_frame: TelemetryFrame | None = None
        self._last_frame_ts: float | None = None
        self._packets_by_source = dict.fromkeys(_ORDERED_SOURCES, 0)
        self._last_ac_pkt_id = {"ac_acc": -1, "ac_evo": -1}
        self._scs_active, self._last_scs_time = False, -1
        self._last_shm_advance_ts: dict[str, float] = {}
        self._bind_warnings: list[str] = []
        self._active_sources: frozenset[str] | None = None
        self._active_poll_hz: float | None = None
    def __del__(self, _suppress: Any = contextlib.suppress) -> None:
        with _suppress(Exception):
            for sock in list((getattr(self, "_sockets", None) or {}).values()):
                with _suppress(OSError):
                    sock.close()
            if (sockets := getattr(self, "_sockets", None)):
                sockets.clear()
            for view in list((getattr(self, "_shm_views", None) or {}).values()):
                with _suppress(Exception):
                    view.close()
    def _get_lifecycle_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        with self._state_lock:
            if self._lifecycle_lock is None or self._lifecycle_loop is not loop:
                self._lifecycle_lock, self._lifecycle_loop = asyncio.Lock(), loop
            return self._lifecycle_lock
    @property
    def is_running(self) -> bool:
        with self._state_lock:
            return self._running and _is_task_live(self._task)
    @property
    def bound_ports(self) -> dict[str, int]:
        with self._state_lock:
            return dict(self._bound_ports)
    @staticmethod
    def _close_sock_map(socks: dict[str, socket.socket]) -> None:
        for sock in socks.values():
            with contextlib.suppress(OSError):
                sock.close()
    def _close_sockets(self) -> None:
        with self._socket_op_lock:
            with self._state_lock:
                socks, self._sockets = self._sockets, {}
                self._bound_ports.clear()
            self._close_sock_map(socks)
    def _reset_polling_state(self) -> None:
        self._last_ac_pkt_id = {"ac_acc": -1, "ac_evo": -1}
        self._scs_active, self._last_scs_time = False, -1
        self._last_shm_advance_ts.clear()
        self._f1_assembler.reset()
    def _cleanup_resources(self, *, expected_gen: int | None = None) -> None:
        with self._socket_op_lock:
            with self._state_lock:
                if expected_gen is not None and self._lifecycle_gen != expected_gen:
                    return
                self._task = self._task_done_event = self._active_sources = None
                self._active_poll_hz, self._running = None, False
                socks, self._sockets = self._sockets, {}
                self._bound_ports.clear()
                self._reset_polling_state()
            self._close_sock_map(socks)
            with self._state_lock:
                close_shm = expected_gen is None or self._lifecycle_gen == expected_gen
            if close_shm:
                for view in self._shm_views.values():
                    view.close()
    @staticmethod
    def _validate_sources(sources: frozenset[str] | None) -> frozenset[str] | None:
        if sources is None:
            return None
        if not isinstance(sources, (frozenset, set)):
            raise ValueError("sources must be a frozenset[str] or None")
        cleaned = frozenset(str(s).strip().lower() for s in sources)
        if invalid := cleaned - set(VALID_TELEMETRY_SOURCES):
            raise ValueError(f"Unsupported telemetry source(s): {sorted(invalid)}")
        return cleaned
    def _install_sockets_for_gen(
        self, my_gen: int, effective_hz: float, allowed: frozenset[str] | None,
        done_evt: threading.Event,
    ) -> bool:
        with self._socket_op_lock:
            with self._state_lock:
                if self._lifecycle_gen != my_gen:
                    return False
            opened, bound, warnings = self._open_udp_sockets(allowed)
            stale_socks: dict[str, socket.socket] = {}
            installed = False
            with self._state_lock:
                if self._lifecycle_gen != my_gen:
                    stale_socks = opened
                else:
                    stale_socks, self._sockets = self._sockets, opened
                    self._bound_ports, self._bind_warnings = bound, warnings
                    self._running, self._active_poll_hz = True, effective_hz
                    self._task_done_event = done_evt
                    installed = True
            if stale_socks:
                self._close_sock_map(stale_socks)
            return installed
    def _spawn_poll_task(
        self, my_gen: int, effective_hz: float, allowed: frozenset[str] | None
    ) -> None:
        done_evt = threading.Event()
        try:
            if not self._install_sockets_for_gen(my_gen, effective_hz, allowed, done_evt):
                return
            if not self._is_run_active(my_gen):
                return
            coro = (
                self._poll_loop(1.0 / effective_hz, run_gen=my_gen, done_evt=done_evt)
                if getattr(self._poll_loop, "__func__", None) is TelemetryManager._poll_loop
                else self._poll_loop(1.0 / effective_hz)
            )
            task = asyncio.create_task(coro)
            task.add_done_callback(lambda _t: done_evt.set())
            with self._state_lock:
                if self._lifecycle_gen == my_gen:
                    self._task = task
                else:
                    task.cancel()
        except BaseException:
            self._cleanup_resources(expected_gen=my_gen)
            raise
    async def start(
        self, poll_hz: float = 60.0, *, sources: frozenset[str] | None = None
    ) -> dict[str, Any]:
        """Bind loopback UDP telemetry sockets and begin deadline-paced polling loop."""
        effective_hz, clean_sources = _validate_poll_hz(poll_hz), self._validate_sources(sources)
        async with self._get_lifecycle_lock():
            running_loop = asyncio.get_running_loop()
            already_live, my_gen = False, 0
            with self._state_lock:
                running, old_task, old_done_evt = self._running, self._task, self._task_done_event
                cur_src, cur_hz = self._active_sources, self._active_poll_hz
                if (running and cur_src == clean_sources and cur_hz == effective_hz
                        and _is_task_live(old_task, running_loop=running_loop)):
                    already_live = True
                else:
                    self._lifecycle_gen += 1
                    my_gen = self._lifecycle_gen
                    self._running = False
            if already_live:
                return self.get_status()
            try:
                if old_task is not None:
                    await _await_task_shutdown(old_task, old_done_evt)
            finally:
                self._cleanup_resources(expected_gen=my_gen)
            stale = False
            with self._state_lock:
                if self._lifecycle_gen != my_gen:
                    stale = True
                else:
                    self._bind_warnings.clear()
                    self._active_sources = clean_sources
            if stale:
                return self.get_status()
            self._spawn_poll_task(my_gen, effective_hz, clean_sources)
            return self.get_status()
    async def stop(self) -> None:
        """Stop telemetry polling and close all UDP sockets & persistent SHM views."""
        async with self._get_lifecycle_lock():
            with self._state_lock:
                self._lifecycle_gen += 1
                my_gen = self._lifecycle_gen
                task, done_evt = self._task, self._task_done_event
                self._running = False
            try:
                if task is not None:
                    await _await_task_shutdown(task, done_evt)
            finally:
                self._cleanup_resources(expected_gen=my_gen)
    def _open_udp_sockets(
        self, allowed: frozenset[str] | None = None
    ) -> tuple[dict[str, socket.socket], dict[str, int], list[str]]:
        if allowed is None:
            with self._state_lock:
                allowed = self._active_sources
        opened: dict[str, socket.socket] = {}
        bound: dict[str, int] = {}
        warnings: list[str] = []
        try:
            for name, port in self._ports.items():
                if port < 0 or (allowed is not None and name not in allowed):
                    continue
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    sock.setblocking(False)
                    sock.bind(("127.0.0.1", port))
                    if (bound_port := int(sock.getsockname()[1])) == FORBIDDEN_TELEMETRY_PORT:
                        raise ValueError(f"UDP bound to forbidden port {FORBIDDEN_TELEMETRY_PORT}")
                except OSError as exc:
                    with contextlib.suppress(OSError):
                        sock.close()
                    warnings.append(f"{name}:{port} ({exc})")
                    continue
                except BaseException:
                    with contextlib.suppress(OSError):
                        sock.close()
                    raise
                opened[name], bound[name] = sock, bound_port
        except BaseException:
            self._close_sock_map(opened)
            raise
        return opened, bound, warnings
    def _safe_poll_once(self) -> None:
        try:
            self.poll_once()
        except Exception as exc:
            logger.warning("Telemetry poll_once failed: %s", exc)
    def _is_run_active(self, run_gen: int | None) -> bool:
        if run_gen is None:
            return self.is_running
        with self._state_lock:
            return self._running and self._lifecycle_gen == run_gen
    async def _run_poll_ticks(self, interval_s: float, run_gen: int | None = None) -> None:
        next_tick = time.perf_counter()
        while self._is_run_active(run_gen):
            self._safe_poll_once()
            if not self._is_run_active(run_gen):
                break
            next_tick += interval_s
            delay = next_tick - (now := time.perf_counter())
            if delay <= -3.0 * interval_s:
                next_tick, delay = now, 0.0
            await asyncio.sleep(delay if delay > 0.0 else 0.0)
    async def _poll_loop(
        self,
        interval_s: float,
        *,
        run_gen: int | None = None,
        done_evt: threading.Event | None = None,
    ) -> None:
        current: asyncio.Task[Any] | None = None
        with contextlib.suppress(RuntimeError):
            current = asyncio.current_task()
        with self._state_lock:
            eff_gen = self._lifecycle_gen if run_gen is None else run_gen
            eff_evt = self._task_done_event if done_evt is None else done_evt
            if self._task is None and current is not None and self._lifecycle_gen == eff_gen:
                self._task = current
        try:
            with _scoped_winmm_timer_period(1):
                await self._run_poll_ticks(interval_s, eff_gen)
        finally:
            with self._state_lock:
                if current is not None and self._task is current:
                    self._running = False
            if eff_evt is not None:
                eff_evt.set()
    def _dispatch_frame(self, frame: TelemetryFrame) -> OutputCommand:
        now_ts = round(time.time(), 3)
        with self._state_lock:
            self._last_frame, self._last_frame_ts = frame, now_ts
            self._packets_by_source[frame.source] = self._packets_by_source.get(frame.source, 0) + 1
        cmd = map_telemetry_to_output(frame)
        if self._on_frame is not None:
            try:
                self._on_frame(frame, cmd)
            except Exception as exc:
                logger.warning("Telemetry on_frame callback failed: %s", exc)
        return cmd
    def ingest_raw_udp(
        self, source: Literal["forza", "f1", "beamng", "codemasters"], data: bytes
    ) -> TelemetryFrame | None:
        """Parse and dispatch a single raw UDP telemetry payload."""
        parser = self._f1_assembler.ingest if source == "f1" else _UDP_PARSERS.get(source)
        if parser is None:
            raise ValueError(f"Unknown UDP telemetry source: {source!r}")
        if (frame := parser(_coerce_udp_bytes(data))) is not None:
            self._dispatch_frame(frame)
        return frame
    def _parse_udp_batch(self, name: str, packets: list[bytes]) -> TelemetryFrame | None:
        if name == "f1":
            f1_latest: TelemetryFrame | None = None
            for pkt in packets:
                if (f := self._f1_assembler.ingest(_coerce_udp_bytes(pkt))) is not None:
                    f1_latest = f
            return f1_latest
        if (parser := _UDP_PARSERS.get(name)) is None:
            raise ValueError(f"Unknown UDP telemetry source: {name!r}")
        return next((f for pkt in reversed(packets) if (f := parser(_coerce_udp_bytes(pkt)))), None)
    def _ingest_udp_batch(self, name: str, packets: list[bytes]) -> TelemetryFrame | None:
        if (frame := self._parse_udp_batch(name, packets)) is not None:
            self._dispatch_frame(frame)
        return frame
    def _has_active_shm(self) -> bool:
        return bool(self._last_shm_advance_ts)
    def _is_shm_stale(self, src: str) -> bool:
        last_ts = self._last_shm_advance_ts.get(src)
        return last_ts is not None and (time.monotonic() - last_ts) >= self._shm_stale_timeout_s
    def poll_once(self) -> TelemetryFrame | None:
        """Drain UDP queues (up to 64 packets each) and poll AC/ACC/AC EVO/SCS shared memory."""
        live_udp: list[TelemetryFrame] = []
        paused_udp: TelemetryFrame | None = None
        with self._state_lock:
            sock_items = list(self._sockets.items())
        for name, sock in sock_items:
            if not (packets := drain_udp_socket(sock, MAX_UDP_DRAIN_PER_TICK)):
                continue
            if (frame := self._parse_udp_batch(name, packets)) is None:
                continue
            if frame.is_race_on:
                live_udp.append(frame)
            elif paused_udp is None:
                paused_udp = frame
        for frame in live_udp:
            self._dispatch_frame(frame)
        shm_frame = self._poll_shared_memory(udp_live=bool(live_udp))
        if shm_frame is not None and shm_frame.is_race_on:
            return shm_frame
        if live_udp or shm_frame is not None:
            return live_udp[-1] if live_udp else shm_frame
        if paused_udp is not None and not self._has_active_shm():
            self._dispatch_frame(paused_udp)
            return paused_udp
        return None
    def _make_ac_pause_frame(self, src: str, *, reset_pkt_id: bool = True) -> TelemetryFrame:
        if reset_pkt_id:
            self._last_ac_pkt_id[src] = 0
        self._last_shm_advance_ts.pop(src, None)
        is_evo = src == "ac_evo"
        return TelemetryFrame(
            source="ac_evo" if is_evo else "ac_acc", is_race_on=False,
            format_tag="ac_evo_shm" if is_evo else "ac_acc_800b",
        )
    def _deactivate_ac(self, src: str, *, force_close: bool = True) -> TelemetryFrame | None:
        is_active = src in self._last_shm_advance_ts
        if self._last_ac_pkt_id[src] > 0:
            self._last_ac_pkt_id[src] = 0
        if force_close or is_active or self._is_shm_mapped(src):
            self._close_persistent_shm(src)
        return self._make_ac_pause_frame(src) if is_active else None
    def _read_sim_shm(
        self, view_key: str, shm_name: str, size: int = AC_PHYSICS_FULL_LEN
    ) -> bytes | None:
        if self._use_persistent_shm:
            return self._shm_views[view_key].read()
        return self._shm_reader(shm_name, size)
    def _is_shm_mapped(self, src: str) -> bool:
        return self._use_persistent_shm and (
            self._shm_views[src].is_mapped
            or (src == "ac_acc" and self._shm_views["ac_acc_graphics"].is_mapped)
        )
    def _close_persistent_shm(self, src: str) -> None:
        if not self._use_persistent_shm:
            return
        now = time.monotonic()
        self._shm_views[src].close(defer_probe=True, now=now)
        if src == "ac_acc":
            self._shm_views["ac_acc_graphics"].close(defer_probe=True, now=now)
    def _is_ac_graphics_paused(self, src: str) -> bool:
        if src != "ac_acc":
            return False
        if self._use_persistent_shm:
            st = self._shm_views["ac_acc_graphics"].read_i32_off4()
            return st is not None and st != AC_STATUS_LIVE
        raw = self._read_sim_shm("ac_acc_graphics", AC_GRAPHICS_SHM_NAME, AC_GRAPHICS_MIN_LEN)
        return (
            raw is not None and len(raw) >= AC_GRAPHICS_MIN_LEN
            and int.from_bytes(raw[4:8], "little", signed=True) != AC_STATUS_LIVE
        )
    def _is_transient_shm_skip(self, src: str) -> bool:
        return self._use_persistent_shm and self._shm_views[src].consume_torn_flag(
            include_throttled=True
        )
    def _handle_ac_unchanged(self, src: str) -> TelemetryFrame | None:
        active = src in self._last_shm_advance_ts
        if active and not self._is_shm_stale(src):
            return None
        self._close_persistent_shm(src)
        return self._make_ac_pause_frame(src, reset_pkt_id=False) if active else None
    def _poll_ac_source(
        self, src: str, shm_name: str, parser: Callable[[bytes], TelemetryFrame | None]
    ) -> TelemetryFrame | None:
        last_pkt = self._last_ac_pkt_id[src]
        raw_or_same: bytes | object | None = (
            self._shm_views[src].read_if_changed(last_pkt)
            if (self._use_persistent_shm and last_pkt > 0)
            else self._read_sim_shm(src, shm_name)
        )
        if raw_or_same is _SHM_UNCHANGED:
            if self._is_ac_graphics_paused(src):
                return self._deactivate_ac(src)
            return self._handle_ac_unchanged(src)
        raw = raw_or_same if isinstance(raw_or_same, bytes) else None
        if raw is None and self._is_transient_shm_skip(src):
            if self._is_shm_stale(src):
                self._close_persistent_shm(src)
                return self._make_ac_pause_frame(src, reset_pkt_id=False)
            return None
        if raw is None or len(raw) < AC_PHYSICS_MIN_LEN:
            return self._deactivate_ac(src, force_close=False)
        pkt_id = int.from_bytes(raw[:4], "little", signed=True)
        if pkt_id <= 0 or self._is_ac_graphics_paused(src):
            return self._deactivate_ac(src)
        if pkt_id == last_pkt:
            return self._handle_ac_unchanged(src)
        if (frame := parser(raw)) is not None:
            self._last_ac_pkt_id[src], self._last_shm_advance_ts[src] = pkt_id, time.monotonic()
        return frame
    def _clear_scs_active(
        self, raw: bytes | None = None, *, reset_time: bool = True
    ) -> TelemetryFrame:
        self._scs_active = False
        if reset_time:
            self._last_scs_time = -1
        self._last_shm_advance_ts.pop("scs", None)
        self._close_persistent_shm("scs")
        parsed = parse_scs_telemetry(raw) if raw is not None else None
        if parsed is not None and not parsed.is_race_on:
            return parsed
        return TelemetryFrame(source="scs", is_race_on=False, format_tag="scs_shm")
    def _deactivate_scs(
        self, raw: bytes | None = None, *, force_close: bool = True
    ) -> TelemetryFrame | None:
        if self._scs_active:
            return self._clear_scs_active(raw)
        self._last_scs_time = -1
        if force_close or raw is not None or self._is_shm_mapped("scs"):
            self._close_persistent_shm("scs")
        return None
    def _poll_scs_shm(self) -> TelemetryFrame | None:
        raw_or_same: bytes | object | None = (
            self._shm_views["scs"].read_if_changed(self._last_scs_time, scs_active_check=True)
            if (self._use_persistent_shm and self._scs_active and self._last_scs_time >= 0)
            else self._read_sim_shm("scs", SCS_SHM_NAME, SCS_SHM_READ_LEN)
        )
        if raw_or_same is _SHM_UNCHANGED:
            return self._clear_scs_active(reset_time=False) if self._is_shm_stale("scs") else None
        raw = raw_or_same if isinstance(raw_or_same, bytes) else None
        if raw is None and self._is_transient_shm_skip("scs"):
            return (
                self._clear_scs_active(reset_time=False)
                if (self._scs_active and self._is_shm_stale("scs")) else None
            )
        if raw is None or len(raw) < SCS_SHM_MIN_LEN:
            return self._deactivate_scs(force_close=raw is not None)
        if raw[0] == 0 or raw[4] != 0:
            return self._deactivate_scs(raw)
        if (scs_time := int.from_bytes(raw[8:16], "little", signed=False)) == self._last_scs_time:
            if not self._scs_active:
                self._close_persistent_shm("scs")
                return None
            return self._clear_scs_active(reset_time=False) if self._is_shm_stale("scs") else None
        if (frame := parse_scs_telemetry(raw)) is not None:
            self._scs_active, self._last_scs_time = True, scs_time
            self._last_shm_advance_ts["scs"] = time.monotonic()
        return frame
    def _poll_shared_memory(self, *, udp_live: bool = False) -> TelemetryFrame | None:
        with self._state_lock:
            allowed = self._active_sources
        cands: list[TelemetryFrame] = []
        poll_ac = self._poll_ac_source
        pollers: tuple[tuple[str, Callable[[], TelemetryFrame | None]], ...] = (
            ("ac_acc", lambda: poll_ac("ac_acc", AC_SHM_NAME, parse_ac_physics)),
            ("ac_evo", lambda: poll_ac("ac_evo", AC_EVO_SHM_NAME, parse_ac_evo_physics)),
            ("scs", self._poll_scs_shm),
        )
        for src, fn in pollers:
            if (allowed is None or src in allowed) and (f := fn()) is not None:
                cands.append(f)
        live = next((f for f in cands if f.is_race_on), None)
        chosen = live or (
            None if (udp_live or self._has_active_shm())
            else next((f for f in cands if not f.is_race_on), None)
        )
        if chosen is not None:
            self._dispatch_frame(chosen)
        return chosen
    def simulate_frame(
        self, source: TelemetrySource = "forza", *, is_race_on: bool = True,
        speed_kmh: float = 185.0, rpm: float = 6800.0, max_rpm: float = 8000.0,
        gear: int = 4, throttle: float = 0.75, brake: float = 0.65,
        abs_active: bool = False, tc_active: bool = False, handbrake: bool = False,
        wheel_slip_front: float = 0.25, wheel_slip_rear: float = 0.30, kerb_vibration: float = 0.0,
    ) -> tuple[TelemetryFrame, OutputCommand]:
        """Inject a deterministic simulated racing frame (for Web UI testing & demos)."""
        src, race_on, abs_on, tc_on, hb_on, clean_gear = _validate_sim_flags(
            source, is_race_on, abs_active, tc_active, handbrake, gear
        )
        clean_rpm = max(0.0, finite_float(rpm, 0.0))
        clean_max_rpm = max(0.0, finite_float(max_rpm, 8000.0))
        clean_brake = clamp_unit(brake)
        frame = TelemetryFrame(
            source=src, is_race_on=race_on, speed_kmh=max(0.0, finite_float(speed_kmh, 0.0)),
            rpm=clean_rpm, max_rpm=clean_max_rpm, gear=clean_gear,
            throttle=clamp_unit(throttle), brake=clean_brake, brake_pressure=clean_brake,
            abs_active=abs_on, tc_active=tc_on, handbrake=hb_on,
            shift_light=clean_max_rpm > 100.0 and clean_rpm >= 0.9 * clean_max_rpm,
            wheel_slip_front=clamp_unit(wheel_slip_front),
            wheel_slip_rear=clamp_unit(wheel_slip_rear),
            kerb_vibration=clamp_unit(kerb_vibration), format_tag=f"{src}_simulated",
        )
        return frame, self._dispatch_frame(frame)
    def get_status(self) -> dict[str, Any]:
        with self._state_lock:
            live = self._running and _is_task_live(self._task)
            return {
                "running": live, "ports": dict(self._bound_ports) if live else dict(self._ports),
                "packets_by_source": dict(self._packets_by_source),
                "last_frame_ts": self._last_frame_ts,
                "last_frame": self._last_frame.to_dict() if self._last_frame else None,
                "warnings": list(self._bind_warnings),
            }
