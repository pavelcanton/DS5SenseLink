"""Loopback UDP (Forza/F1/BeamNG/Codemasters) & Win32 SHM (AC/EVO/SCS) receivers (Layer 2c)."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import errno
import functools
import logging
import math
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterator
from ctypes import wintypes
from typing import Any, Literal

from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.telemetry.models import (
    VALID_TELEMETRY_SOURCES,
    TelemetryFrame,
    TelemetrySource,
    clamp_unit,
    finite_float,
    map_telemetry_to_output,
)
from dualsense_bridge.telemetry.parsers import (
    AC_PHYSICS_FULL_LEN,
    SCS_SHM_MIN_LEN,
    SCS_SHM_READ_LEN,
    F1TelemetryAssembler,
    parse_ac_evo_physics,
    parse_ac_physics,
    parse_beamng_outgauge,
    parse_codemasters_udp,
    parse_forza_packet,
    parse_scs_telemetry,
)

DEFAULT_FORZA_PORT = 5300
DEFAULT_F1_PORT = 20777
DEFAULT_BEAMNG_PORT = 4444
DEFAULT_CODEMASTERS_PORT = 20778
MAX_UDP_DRAIN_PER_TICK = 64

AC_SHM_NAME = r"Local\acpmf_physics"
AC_GRAPHICS_SHM_NAME = r"Local\acpmf_graphics"
AC_EVO_SHM_NAME = r"Local\acevo_pmf_physics"
SCS_SHM_NAME = r"Local\SCSTelemetry"
AC_GRAPHICS_MIN_LEN = 8
AC_STATUS_LIVE = 2
_FILE_MAP_READ = 0x0004
_ABSENT_SHM_PROBE_INTERVAL_S = 0.5  # ~2 Hz probe when racing sim is not running
_MAX_WIN32_SHM_SIZE = 16 * 1024 * 1024
_MAX_UDP_DRAIN_CAP = 1024
_MIN_POLL_HZ = 10.0
_MAX_POLL_HZ = 240.0
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_WSAEMSGSIZE_ERRNOS = frozenset(
    {10040, getattr(errno, "WSAEMSGSIZE", -1), getattr(errno, "EMSGSIZE", -1)} - {-1}
)
_ORDERED_SOURCES: tuple[TelemetrySource, ...] = (
    "forza", "f1", "ac_acc", "ac_evo", "beamng", "codemasters", "scs",
)
_NON_F1_UDP_SOURCES: dict[str, Literal["forza", "beamng", "codemasters"]] = {
    "forza": "forza", "beamng": "beamng", "codemasters": "codemasters",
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
    valid_size = not isinstance(size, bool) and isinstance(size, int)
    if not valid_size or not (1 <= size <= _MAX_WIN32_SHM_SIZE):
        raise ValueError(f"SHM size must be an int in [1, {_MAX_WIN32_SHM_SIZE}]")


def _validate_finite_real(value: Any, label: str, *, non_negative: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a finite real number")
    try:
        fval = float(value)
    except OverflowError as exc:
        raise ValueError(f"{label} overflows float range") from exc
    if not math.isfinite(fval) or (non_negative and fval < 0.0):
        suffix = " and >= 0.0" if non_negative else ""
        raise ValueError(f"{label} must be finite{suffix}")
    return 0.0 if fval == 0.0 else fval


def _validate_poll_hz(poll_hz: Any) -> float:
    hz = _validate_finite_real(poll_hz, "poll_hz")
    if hz <= 0.0:
        raise ValueError("poll_hz must be > 0.0")
    return max(_MIN_POLL_HZ, min(_MAX_POLL_HZ, hz))


def _validate_udp_ports(ports: dict[str, int]) -> dict[str, int]:
    seen_active: set[int] = set()
    for name, port in ports.items():
        if isinstance(port, bool) or not isinstance(port, int) or port > 65535:
            raise ValueError(f"Invalid UDP port for {name}: {port!r}")
        if port > 0:
            if port in seen_active:
                raise ValueError(f"Duplicate active UDP port {port} for {name}")
            seen_active.add(port)
    return ports


def _coerce_udp_bytes(data: Any) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"UDP payload must be bytes-like, got {type(data).__name__}")


def _validate_sim_flags(
    source: Any, is_race_on: Any, abs_active: Any, tc_active: Any, handbrake: Any, gear: Any
) -> tuple[TelemetrySource, bool, bool, bool, bool, int]:
    if not isinstance(source, str) or source not in VALID_TELEMETRY_SOURCES:
        raise ValueError(f"Unknown telemetry source: {source!r}")
    for flag_val, flag_name in (
        (is_race_on, "is_race_on"),
        (abs_active, "abs_active"),
        (tc_active, "tc_active"),
        (handbrake, "handbrake"),
    ):
        if not isinstance(flag_val, bool):
            raise ValueError(f"{flag_name} must be a bool")
    if isinstance(gear, bool) or not isinstance(gear, int):
        raise ValueError("gear must be an int")
    return source, is_race_on, abs_active, tc_active, handbrake, max(-1, min(18, gear))  # type: ignore[return-value]


@functools.lru_cache(maxsize=1)
def _get_kernel32_shm() -> Any:
    """Return cached kernel32 WinDLL with configured shared-memory prototypes."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenFileMappingW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    k32.OpenFileMappingW.restype = ctypes.c_void_p
    k32.MapViewOfFile.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_size_t,
    ]
    k32.MapViewOfFile.restype = ctypes.c_void_p
    k32.UnmapViewOfFile.argtypes = [ctypes.c_void_p]
    k32.UnmapViewOfFile.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = wintypes.BOOL
    return k32


@functools.lru_cache(maxsize=1)
def _get_winmm_timer() -> Any:
    """Return cached winmm WinDLL for scoped 1 ms timer resolution on Windows 10."""
    winmm = ctypes.WinDLL("winmm", use_last_error=True)
    winmm.timeBeginPeriod.argtypes = [wintypes.UINT]
    winmm.timeBeginPeriod.restype = wintypes.UINT
    winmm.timeEndPeriod.argtypes = [wintypes.UINT]
    winmm.timeEndPeriod.restype = wintypes.UINT
    return winmm


@contextlib.contextmanager
def _scoped_winmm_timer_period(period_ms: int = 1) -> Iterator[bool]:
    """Request scoped Windows multimedia timer only while polling is active."""
    valid_int = not isinstance(period_ms, bool) and isinstance(period_ms, int)
    if not valid_int or not (1 <= period_ms <= 1000):
        raise ValueError("period_ms must be an int in [1, 1000]")
    if sys.platform != "win32":
        yield False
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
        if not view:
            return None
        return ctypes.string_at(view, size)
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
        if not handle:
            return None
        return _read_mapped_handle(k32, handle, size)
    except (OSError, ValueError, ctypes.ArgumentError) as exc:
        logger.debug("Win32 SHM read failed for %s: %s", name, exc)
        return None


class _PersistentWin32ShmView:
    """Persistent read-only Win32 SHM view cache with 2 Hz absent-mapping probe throttle."""

    def __init__(
        self,
        name: str,
        size: int,
        *,
        absent_probe_interval_s: float = _ABSENT_SHM_PROBE_INTERVAL_S,
    ) -> None:
        _validate_shm_name_and_size(name, size)
        interval = _validate_finite_real(
            absent_probe_interval_s, "absent_probe_interval_s", non_negative=True
        )
        self._name = name
        self._size = size
        self._absent_probe_interval_s = interval
        self._handle: int | None = None
        self._view: int | None = None
        self._next_probe_at: float = 0.0

    @property
    def is_mapped(self) -> bool:
        return self._view is not None

    def _open_view(self, k32: Any) -> bool:
        handle = _coerce_win32_ptr(k32.OpenFileMappingW(_FILE_MAP_READ, False, self._name))
        if not handle:
            return False
        try:
            view = _coerce_win32_ptr(k32.MapViewOfFile(handle, _FILE_MAP_READ, 0, 0, self._size))
        except BaseException:
            with contextlib.suppress(Exception):
                k32.CloseHandle(handle)
            raise
        if not view:
            with contextlib.suppress(Exception):
                k32.CloseHandle(handle)
            return False
        self._handle = handle
        self._view = view
        return True

    def read(self, *, now: float | None = None) -> bytes | None:
        """Read bytes from cached mapping or probe at ~2 Hz when sim mapping is absent."""
        ts_override = _validate_finite_real(now, "now") if now is not None else None
        if sys.platform != "win32":
            return None
        ts = time.monotonic() if ts_override is None else ts_override
        try:
            view = self._view
            if view is None:
                if ts < self._next_probe_at:
                    return None
                k32 = _get_kernel32_shm()
                if not self._open_view(k32) or self._view is None:
                    self._next_probe_at = ts + self._absent_probe_interval_s
                    return None
                view = self._view
            return ctypes.string_at(view, self._size)
        except (OSError, ValueError, ctypes.ArgumentError) as exc:
            logger.debug("Persistent SHM read error for %s, resetting view: %s", self._name, exc)
            self.close(defer_probe=True, now=ts)
            return None

    def close(self, *, defer_probe: bool = False, now: float | None = None) -> None:
        """Unmap view and close handle cleanly, optionally throttling the next probe."""
        ts_override = _validate_finite_real(now, "now") if now is not None else None
        if defer_probe:
            ts = time.monotonic() if ts_override is None else ts_override
            self._next_probe_at = ts + self._absent_probe_interval_s
        else:
            self._next_probe_at = 0.0
        view, handle = self._view, self._handle
        self._view = None
        self._handle = None
        if sys.platform != "win32" or (view is None and handle is None):
            return
        try:
            k32 = _get_kernel32_shm()
        except Exception as exc:
            logger.debug("Persistent SHM close skipped (kernel32 unavailable): %s", exc)
            return
        _release_win32_mapping(k32, view, handle)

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
    for _ in range(limit):
        try:
            data, _addr = sock.recvfrom(4096)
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


async def _await_task_shutdown(task: asyncio.Task[None]) -> None:
    if not task.done():
        task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    except Exception as exc:
        logger.warning("Telemetry poll task ended with error during stop: %s", exc)


def _make_shm_views() -> dict[str, _PersistentWin32ShmView]:
    return {
        "ac_acc": _PersistentWin32ShmView(AC_SHM_NAME, AC_PHYSICS_FULL_LEN),
        "ac_acc_graphics": _PersistentWin32ShmView(AC_GRAPHICS_SHM_NAME, AC_GRAPHICS_MIN_LEN),
        "ac_evo": _PersistentWin32ShmView(AC_EVO_SHM_NAME, AC_PHYSICS_FULL_LEN),
        "scs": _PersistentWin32ShmView(SCS_SHM_NAME, SCS_SHM_READ_LEN),
    }


class TelemetryManager:
    """Manages live Forza/F1/BeamNG/Codemasters UDP + AC/ACC/EVO/SCS SHM telemetry feeds."""

    def __init__(
        self,
        on_frame: Callable[[TelemetryFrame, OutputCommand], None] | None = None,
        *,
        forza_port: int = DEFAULT_FORZA_PORT,
        f1_port: int = DEFAULT_F1_PORT,
        beamng_port: int = DEFAULT_BEAMNG_PORT,
        codemasters_port: int = DEFAULT_CODEMASTERS_PORT,
        shm_reader: Callable[[str, int], bytes | None] = read_win32_shared_memory,
    ) -> None:
        if on_frame is not None and not callable(on_frame):
            raise TypeError("on_frame must be callable or None")
        if not callable(shm_reader):
            raise TypeError("shm_reader must be callable")
        self._on_frame = on_frame
        self._ports = _validate_udp_ports(
            {
                "forza": forza_port,
                "f1": f1_port,
                "beamng": beamng_port,
                "codemasters": codemasters_port,
            }
        )
        self._bound_ports: dict[str, int] = {}
        self._sockets: dict[str, socket.socket] = {}
        self._shm_reader = shm_reader
        self._use_persistent_shm: bool = shm_reader is read_win32_shared_memory
        self._shm_views: dict[str, _PersistentWin32ShmView] = _make_shm_views()
        self._f1_assembler = F1TelemetryAssembler()
        self._lifecycle_lock = asyncio.Lock()
        self._state_lock = threading.Lock()
        self._running = False
        self._task: asyncio.Task[None] | None = None
        self._last_frame: TelemetryFrame | None = None
        self._last_frame_ts: float | None = None
        self._packets_by_source: dict[str, int] = dict.fromkeys(_ORDERED_SOURCES, 0)
        self._last_ac_pkt_id: dict[str, int] = {"ac_acc": -1, "ac_evo": -1}
        self._scs_active: bool = False
        self._last_scs_time: int = -1
        self._bind_warnings: list[str] = []

    @property
    def is_running(self) -> bool:
        with self._state_lock:
            return self._running

    @property
    def bound_ports(self) -> dict[str, int]:
        with self._state_lock:
            return dict(self._bound_ports)

    def _close_sockets(self) -> None:
        for sock in self._sockets.values():
            with contextlib.suppress(OSError):
                sock.close()
        self._sockets.clear()
        with self._state_lock:
            self._bound_ports.clear()

    def _reset_polling_state(self) -> None:
        self._last_ac_pkt_id = {"ac_acc": -1, "ac_evo": -1}
        self._scs_active = False
        self._last_scs_time = -1
        self._f1_assembler.reset()

    async def start(self, poll_hz: float = 60.0) -> dict[str, Any]:
        """Bind loopback UDP telemetry sockets and begin deadline-paced polling loop."""
        effective_hz = _validate_poll_hz(poll_hz)
        async with self._lifecycle_lock:
            with self._state_lock:
                running = self._running
            if running and self._task is not None and not self._task.done():
                return self.get_status()
            self._close_sockets()
            with self._state_lock:
                self._bind_warnings.clear()
            try:
                self._open_udp_sockets()
                with self._state_lock:
                    self._running = True
                self._task = asyncio.create_task(self._poll_loop(1.0 / effective_hz))
            except BaseException:
                with self._state_lock:
                    self._running = False
                self._close_sockets()
                raise
            return self.get_status()

    async def stop(self) -> None:
        """Stop telemetry polling and close all UDP sockets & persistent SHM views."""
        async with self._lifecycle_lock:
            task = self._task
            with self._state_lock:
                self._running = False
            try:
                if task is not None:
                    await _await_task_shutdown(task)
            finally:
                self._task = None
                self._close_sockets()
                for view in self._shm_views.values():
                    view.close()
                self._reset_polling_state()

    def _open_udp_sockets(self) -> None:
        for name, port in self._ports.items():
            if port < 0:
                continue
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.setblocking(False)
                sock.bind(("127.0.0.1", port))
                bound_port = int(sock.getsockname()[1])
            except OSError as exc:
                with contextlib.suppress(OSError):
                    sock.close()
                with self._state_lock:
                    self._bind_warnings.append(f"{name}:{port} ({exc})")
                continue
            except BaseException:
                with contextlib.suppress(OSError):
                    sock.close()
                raise
            self._sockets[name] = sock
            with self._state_lock:
                self._bound_ports[name] = bound_port

    def _safe_poll_once(self) -> None:
        try:
            self.poll_once()
        except Exception as exc:
            logger.warning("Telemetry poll_once failed: %s", exc)

    async def _run_poll_ticks(self, interval_s: float) -> None:
        next_tick = time.perf_counter()
        while self.is_running:
            self._safe_poll_once()
            if not self.is_running:
                break
            next_tick += interval_s
            now = time.perf_counter()
            delay = next_tick - now
            if delay <= -3.0 * interval_s:
                next_tick = now
                delay = 0.0
            await asyncio.sleep(delay if delay > 0.0 else 0.0)

    async def _poll_loop(self, interval_s: float) -> None:
        try:
            with _scoped_winmm_timer_period(1):
                await self._run_poll_ticks(interval_s)
        finally:
            if self._task is asyncio.current_task():
                with self._state_lock:
                    self._running = False

    def _dispatch_frame(self, frame: TelemetryFrame) -> OutputCommand:
        now_ts = round(time.time(), 3)
        with self._state_lock:
            self._last_frame = frame
            self._last_frame_ts = now_ts
            self._packets_by_source[frame.source] = (
                self._packets_by_source.get(frame.source, 0) + 1
            )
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
        payload = _coerce_udp_bytes(data)
        parsers: dict[str, Callable[[bytes], TelemetryFrame | None]] = {
            "forza": parse_forza_packet,
            "f1": self._f1_assembler.ingest,
            "codemasters": parse_codemasters_udp,
            "beamng": parse_beamng_outgauge,
        }
        parser = parsers.get(source)
        if parser is None:
            raise ValueError(f"Unknown UDP telemetry source: {source!r}")
        frame = parser(payload)
        if frame is not None:
            self._dispatch_frame(frame)
        return frame

    def _ingest_udp_batch(self, name: str, packets: list[bytes]) -> TelemetryFrame | None:
        if name == "f1":
            f1_latest: TelemetryFrame | None = None
            for pkt in packets:
                f = self._f1_assembler.ingest(_coerce_udp_bytes(pkt))
                if f is not None:
                    f1_latest = f
            if f1_latest is not None:
                self._dispatch_frame(f1_latest)
            return f1_latest
        src = _NON_F1_UDP_SOURCES.get(name)
        if src is None:
            raise ValueError(f"Unknown UDP telemetry source: {name!r}")
        for pkt in reversed(packets):
            f = self.ingest_raw_udp(src, pkt)
            if f is not None:
                return f
        return None

    def poll_once(self) -> TelemetryFrame | None:
        """Drain UDP queues (up to 64 packets each) and poll AC/ACC/AC EVO/SCS shared memory."""
        latest: TelemetryFrame | None = None
        for name, sock in list(self._sockets.items()):
            packets = drain_udp_socket(sock, MAX_UDP_DRAIN_PER_TICK)
            if not packets:
                continue
            frame = self._ingest_udp_batch(name, packets)
            if frame is not None:
                latest = frame
        udp_live = latest is not None and latest.is_race_on
        shm_frame = self._poll_shared_memory(udp_live=udp_live)
        return shm_frame or latest

    def _make_ac_pause_frame(self, src: str) -> TelemetryFrame:
        self._last_ac_pkt_id[src] = 0
        return TelemetryFrame(
            source="ac_evo" if src == "ac_evo" else "ac_acc",
            is_race_on=False,
            format_tag="ac_evo_shm" if src == "ac_evo" else "ac_acc_800b",
        )

    def _read_sim_shm(
        self, view_key: str, shm_name: str, size: int = AC_PHYSICS_FULL_LEN
    ) -> bytes | None:
        if self._use_persistent_shm:
            return self._shm_views[view_key].read()
        return self._shm_reader(shm_name, size)

    def _is_shm_mapped(self, src: str) -> bool:
        if not self._use_persistent_shm:
            return False
        if self._shm_views[src].is_mapped:
            return True
        return src == "ac_acc" and self._shm_views["ac_acc_graphics"].is_mapped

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
        raw = self._read_sim_shm("ac_acc_graphics", AC_GRAPHICS_SHM_NAME, AC_GRAPHICS_MIN_LEN)
        if raw is None or len(raw) < AC_GRAPHICS_MIN_LEN:
            return False
        status = int.from_bytes(raw[4:8], "little", signed=True)
        return status != AC_STATUS_LIVE

    def _poll_ac_source(
        self, src: str, shm_name: str, parser: Callable[[bytes], TelemetryFrame | None]
    ) -> TelemetryFrame | None:
        raw = self._read_sim_shm(src, shm_name)
        if raw is None or len(raw) < 4:
            is_active = self._last_ac_pkt_id[src] > 0
            if is_active or self._is_shm_mapped(src):
                self._close_persistent_shm(src)
            return self._make_ac_pause_frame(src) if is_active else None
        pkt_id = int.from_bytes(raw[:4], "little", signed=True)
        if pkt_id <= 0 or self._is_ac_graphics_paused(src):
            self._close_persistent_shm(src)
            return self._make_ac_pause_frame(src) if self._last_ac_pkt_id[src] > 0 else None
        if pkt_id == self._last_ac_pkt_id[src]:
            return None
        frame = parser(raw)
        if frame is not None:
            self._last_ac_pkt_id[src] = pkt_id
        return frame

    def _poll_scs_shm(self) -> TelemetryFrame | None:
        raw = self._read_sim_shm("scs", SCS_SHM_NAME, SCS_SHM_READ_LEN)
        if raw is None or len(raw) < SCS_SHM_MIN_LEN:
            if self._scs_active:
                self._scs_active = False
                self._last_scs_time = -1
                self._close_persistent_shm("scs")
                return TelemetryFrame(source="scs", is_race_on=False, format_tag="scs_shm")
            if raw is not None or self._is_shm_mapped("scs"):
                self._close_persistent_shm("scs")
            return None
        sdk_active = raw[0] != 0
        paused = raw[4] != 0
        scs_time = int.from_bytes(raw[8:16], "little", signed=False)
        if not sdk_active or paused:
            self._close_persistent_shm("scs")
            if self._scs_active:
                self._scs_active = False
                self._last_scs_time = -1
                return parse_scs_telemetry(raw) or TelemetryFrame(
                    source="scs", is_race_on=False, format_tag="scs_shm"
                )
            return None
        if self._scs_active and scs_time == self._last_scs_time:
            return None
        frame = parse_scs_telemetry(raw)
        if frame is not None:
            self._scs_active = True
            self._last_scs_time = scs_time
        return frame

    def _poll_shared_memory(self, *, udp_live: bool = False) -> TelemetryFrame | None:
        live_frame: TelemetryFrame | None = None
        pause_frame: TelemetryFrame | None = None
        candidates = (
            self._poll_ac_source("ac_acc", AC_SHM_NAME, parse_ac_physics),
            self._poll_ac_source("ac_evo", AC_EVO_SHM_NAME, parse_ac_evo_physics),
            self._poll_scs_shm(),
        )
        for candidate in candidates:
            if candidate is None:
                continue
            if candidate.is_race_on and live_frame is None:
                live_frame = candidate
            elif not candidate.is_race_on and pause_frame is None:
                pause_frame = candidate
        chosen = live_frame if live_frame is not None else (None if udp_live else pause_frame)
        if chosen is not None:
            self._dispatch_frame(chosen)
        return chosen

    def simulate_frame(
        self,
        source: TelemetrySource = "forza",
        *,
        is_race_on: bool = True,
        speed_kmh: float = 185.0,
        rpm: float = 6800.0,
        max_rpm: float = 8000.0,
        gear: int = 4,
        throttle: float = 0.75,
        brake: float = 0.65,
        abs_active: bool = False,
        tc_active: bool = False,
        handbrake: bool = False,
        wheel_slip_front: float = 0.25,
        wheel_slip_rear: float = 0.30,
        kerb_vibration: float = 0.0,
    ) -> tuple[TelemetryFrame, OutputCommand]:
        """Inject a deterministic simulated racing frame (for Web UI testing & demos)."""
        src, race_on, abs_on, tc_on, hb_on, clean_gear = _validate_sim_flags(
            source, is_race_on, abs_active, tc_active, handbrake, gear
        )
        clean_rpm = max(0.0, finite_float(rpm, 0.0))
        clean_max_rpm = max(0.0, finite_float(max_rpm, 8000.0))
        clean_brake = clamp_unit(brake)
        frame = TelemetryFrame(
            source=src,
            is_race_on=race_on,
            speed_kmh=max(0.0, finite_float(speed_kmh, 0.0)),
            rpm=clean_rpm,
            max_rpm=clean_max_rpm,
            gear=clean_gear,
            throttle=clamp_unit(throttle),
            brake=clean_brake,
            brake_pressure=clean_brake,
            abs_active=abs_on,
            tc_active=tc_on,
            handbrake=hb_on,
            shift_light=clean_max_rpm > 100.0 and clean_rpm >= 0.9 * clean_max_rpm,
            wheel_slip_front=clamp_unit(wheel_slip_front),
            wheel_slip_rear=clamp_unit(wheel_slip_rear),
            kerb_vibration=clamp_unit(kerb_vibration),
            format_tag=f"{src}_simulated",
        )
        cmd = self._dispatch_frame(frame)
        return frame, cmd

    def get_status(self) -> dict[str, Any]:
        with self._state_lock:
            running = self._running
            ports = dict(self._bound_ports) if self._bound_ports else dict(self._ports)
            packets = dict(self._packets_by_source)
            last_ts = self._last_frame_ts
            last_frame = self._last_frame
            warnings = list(self._bind_warnings)
        return {
            "running": running,
            "ports": ports,
            "packets_by_source": packets,
            "last_frame_ts": last_ts,
            "last_frame": last_frame.to_dict() if last_frame else None,
            "warnings": warnings,
        }
