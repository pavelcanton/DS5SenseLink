"""Loopback UDP (Forza/F1/BeamNG/Codemasters) & Win32 SHM (AC/EVO/SCS) receivers (Layer 2c)."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import functools
import logging
import socket
import sys
import time
from collections.abc import Callable, Iterator
from ctypes import wintypes
from typing import Any, Literal

from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.telemetry.models import (
    TelemetryFrame,
    TelemetrySource,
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

logger = logging.getLogger(__name__)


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
    """Request scoped 1 ms Windows multimedia timer only while 60 Hz polling is active."""
    if sys.platform != "win32":
        yield False
        return
    winmm: Any = None
    acquired = False
    try:
        winmm = _get_winmm_timer()
        acquired = int(winmm.timeBeginPeriod(period_ms)) == 0
    except OSError as exc:
        logger.debug("winmm timeBeginPeriod(%d) skipped: %s", period_ms, exc)
    try:
        yield acquired
    finally:
        if acquired and winmm is not None:
            with contextlib.suppress(OSError):
                winmm.timeEndPeriod(period_ms)


def read_win32_shared_memory(name: str, size: int) -> bytes | None:
    """Strictly read-only Win32 OpenFileMappingW reader (never creates a phantom mapping)."""
    if sys.platform != "win32":
        return None
    k32 = _get_kernel32_shm()
    handle = k32.OpenFileMappingW(_FILE_MAP_READ, False, name)
    if not handle:
        return None
    view: int | None = None
    try:
        view = int(k32.MapViewOfFile(handle, _FILE_MAP_READ, 0, 0, size) or 0) or None
        if not view:
            return None
        return ctypes.string_at(view, size)
    finally:
        if view:
            k32.UnmapViewOfFile(view)
        k32.CloseHandle(handle)


class _PersistentWin32ShmView:
    """Persistent read-only Win32 SHM view cache with 2 Hz absent-mapping probe throttle."""

    def __init__(
        self,
        name: str,
        size: int,
        *,
        absent_probe_interval_s: float = _ABSENT_SHM_PROBE_INTERVAL_S,
    ) -> None:
        self._name = name
        self._size = size
        self._absent_probe_interval_s = max(0.0, absent_probe_interval_s)
        self._handle: int | None = None
        self._view: int | None = None
        self._next_probe_at: float = 0.0

    @property
    def is_mapped(self) -> bool:
        return self._view is not None

    def _open_view(self, k32: Any) -> bool:
        handle = int(k32.OpenFileMappingW(_FILE_MAP_READ, False, self._name) or 0)
        if not handle:
            return False
        view = int(k32.MapViewOfFile(handle, _FILE_MAP_READ, 0, 0, self._size) or 0)
        if not view:
            k32.CloseHandle(handle)
            return False
        self._handle = handle
        self._view = view
        return True

    def read(self, *, now: float | None = None) -> bytes | None:
        """Read bytes from cached mapping or probe at ~2 Hz when sim mapping is absent."""
        if sys.platform != "win32":
            return None
        k32 = _get_kernel32_shm()
        view = self._view
        if view is None:
            ts = time.monotonic() if now is None else now
            if ts < self._next_probe_at:
                return None
            if not self._open_view(k32) or self._view is None:
                self._next_probe_at = ts + self._absent_probe_interval_s
                return None
            view = self._view
        try:
            return ctypes.string_at(view, self._size)
        except (OSError, ValueError) as exc:
            logger.debug("Persistent SHM read error for %s, resetting view: %s", self._name, exc)
            self.close()
            return None

    def close(self, *, defer_probe: bool = False, now: float | None = None) -> None:
        """Unmap view and close handle cleanly, optionally throttling the next probe."""
        if defer_probe:
            ts = time.monotonic() if now is None else now
            self._next_probe_at = ts + self._absent_probe_interval_s
        view, handle = self._view, self._handle
        self._view = None
        self._handle = None
        if sys.platform != "win32" or (view is None and handle is None):
            return
        k32 = _get_kernel32_shm()
        if view is not None:
            with contextlib.suppress(OSError):
                k32.UnmapViewOfFile(view)
        if handle is not None:
            with contextlib.suppress(OSError):
                k32.CloseHandle(handle)


def drain_udp_socket(sock: socket.socket, max_packets: int = MAX_UDP_DRAIN_PER_TICK) -> list[bytes]:
    """Drain up to max_packets pending datagrams from a non-blocking UDP socket."""
    packets: list[bytes] = []
    for _ in range(max(1, max_packets)):
        try:
            data, _addr = sock.recvfrom(4096)
        except BlockingIOError:
            break
        except OSError as exc:
            logger.debug("Telemetry UDP recvfrom stopped on OSError: %s", exc)
            break
        packets.append(data)
    return packets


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
        self._on_frame = on_frame
        self._ports: dict[str, int] = {
            "forza": forza_port,
            "f1": f1_port,
            "beamng": beamng_port,
            "codemasters": codemasters_port,
        }
        self._bound_ports: dict[str, int] = {}
        self._sockets: dict[str, socket.socket] = {}
        self._shm_reader = shm_reader
        self._use_persistent_shm: bool = shm_reader is read_win32_shared_memory
        self._shm_views: dict[str, _PersistentWin32ShmView] = {
            "ac_acc": _PersistentWin32ShmView(AC_SHM_NAME, AC_PHYSICS_FULL_LEN),
            "ac_acc_graphics": _PersistentWin32ShmView(AC_GRAPHICS_SHM_NAME, AC_GRAPHICS_MIN_LEN),
            "ac_evo": _PersistentWin32ShmView(AC_EVO_SHM_NAME, AC_PHYSICS_FULL_LEN),
            "scs": _PersistentWin32ShmView(SCS_SHM_NAME, SCS_SHM_READ_LEN),
        }
        self._f1_assembler = F1TelemetryAssembler()
        self._running = False
        self._task: asyncio.Task[None] | None = None
        self._last_frame: TelemetryFrame | None = None
        self._last_frame_ts: float | None = None
        self._packets_by_source: dict[str, int] = {
            "forza": 0,
            "f1": 0,
            "ac_acc": 0,
            "ac_evo": 0,
            "beamng": 0,
            "codemasters": 0,
            "scs": 0,
        }
        self._last_ac_pkt_id: dict[str, int] = {"ac_acc": -1, "ac_evo": -1}
        self._scs_active: bool = False
        self._last_scs_time: int = -1
        self._bind_warnings: list[str] = []

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def bound_ports(self) -> dict[str, int]:
        return dict(self._bound_ports)

    async def start(self, poll_hz: float = 60.0) -> dict[str, Any]:
        """Bind loopback UDP telemetry sockets and begin deadline-paced polling loop."""
        if self._running:
            return self.get_status()
        self._bind_warnings.clear()
        self._open_udp_sockets()
        self._running = True
        self._task = asyncio.create_task(self._poll_loop(1.0 / max(10.0, poll_hz)))
        return self.get_status()

    async def stop(self) -> None:
        """Stop telemetry polling and close all UDP sockets & persistent SHM views."""
        self._running = False
        if self._task is not None and not self._task.done():
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
        self._task = None
        for sock in self._sockets.values():
            with contextlib.suppress(OSError):
                sock.close()
        self._sockets.clear()
        self._bound_ports.clear()
        for view in self._shm_views.values():
            view.close()
        self._scs_active = False
        self._last_scs_time = -1

    def _open_udp_sockets(self) -> None:
        for name, port in self._ports.items():
            if port < 0:
                continue
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
            try:
                sock.bind(("127.0.0.1", port))
                self._sockets[name] = sock
                self._bound_ports[name] = int(sock.getsockname()[1])
            except OSError as exc:
                sock.close()
                self._bind_warnings.append(f"{name}:{port} ({exc})")

    async def _poll_loop(self, interval_s: float) -> None:
        with _scoped_winmm_timer_period(1):
            next_tick = time.perf_counter()
            while self._running:
                self.poll_once()
                next_tick += interval_s
                now = time.perf_counter()
                delay = next_tick - now
                if delay <= -3.0 * interval_s:
                    next_tick = now
                    delay = 0.0
                await asyncio.sleep(delay if delay > 0.0 else 0.0)

    def _dispatch_frame(self, frame: TelemetryFrame) -> OutputCommand:
        self._last_frame = frame
        self._last_frame_ts = round(time.time(), 3)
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
        frame: TelemetryFrame | None
        if source == "forza":
            frame = parse_forza_packet(data)
        elif source == "f1":
            frame = self._f1_assembler.ingest(data)
        elif source == "codemasters":
            frame = parse_codemasters_udp(data)
        else:
            frame = parse_beamng_outgauge(data)
        if frame is not None:
            self._dispatch_frame(frame)
        return frame

    def _ingest_udp_batch(self, name: str, packets: list[bytes]) -> TelemetryFrame | None:
        if name == "f1":
            # Track F1 frame locally so ignored F1 packets never re-dispatch other sources
            f1_latest: TelemetryFrame | None = None
            for pkt in packets:
                f = self._f1_assembler.ingest(pkt)
                if f is not None:
                    f1_latest = f
            if f1_latest is not None:
                self._dispatch_frame(f1_latest)
            return f1_latest
        # Scan newest to oldest so a trailing malformed datagram cannot drop a valid frame
        src: Literal["forza", "beamng", "codemasters"]
        if name == "forza":
            src = "forza"
        elif name == "codemasters":
            src = "codemasters"
        else:
            src = "beamng"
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
        shm_frame = self._poll_shared_memory()
        return shm_frame or latest

    def _emit_ac_pause(self, src: str) -> TelemetryFrame:
        self._last_ac_pkt_id[src] = 0
        pause_frame = TelemetryFrame(
            source="ac_evo" if src == "ac_evo" else "ac_acc",
            is_race_on=False,
            format_tag="ac_evo_shm" if src == "ac_evo" else "ac_acc_800b",
        )
        self._dispatch_frame(pause_frame)
        return pause_frame

    def _read_sim_shm(
        self, view_key: str, shm_name: str, size: int = AC_PHYSICS_FULL_LEN
    ) -> bytes | None:
        if self._use_persistent_shm:
            return self._shm_views[view_key].read()
        return self._shm_reader(shm_name, size)

    def _close_persistent_shm(self, src: str) -> None:
        if not self._use_persistent_shm:
            return
        self._shm_views[src].close(defer_probe=True)
        if src == "ac_acc":
            self._shm_views["ac_acc_graphics"].close(defer_probe=True)

    def _is_ac_graphics_paused(self, src: str) -> bool:
        if src != "ac_acc":
            return False
        raw = self._read_sim_shm("ac_acc_graphics", AC_GRAPHICS_SHM_NAME, AC_GRAPHICS_MIN_LEN)
        if raw is None or len(raw) < AC_GRAPHICS_MIN_LEN:
            return False
        status = int.from_bytes(raw[4:8], "little", signed=True)
        return status != AC_STATUS_LIVE

    def _poll_scs_shm(self) -> TelemetryFrame | None:
        raw = self._read_sim_shm("scs", SCS_SHM_NAME, SCS_SHM_READ_LEN)
        if raw is None or len(raw) < SCS_SHM_MIN_LEN:
            if self._scs_active:
                self._scs_active = False
                self._last_scs_time = -1
                self._close_persistent_shm("scs")
                pause_frame = TelemetryFrame(source="scs", is_race_on=False, format_tag="scs_shm")
                self._dispatch_frame(pause_frame)
                return pause_frame
            return None
        sdk_active = raw[0] != 0
        paused = raw[4] != 0
        scs_time = int.from_bytes(raw[8:16], "little", signed=False)
        if not sdk_active or paused:
            self._close_persistent_shm("scs")
            if self._scs_active:
                self._scs_active = False
                self._last_scs_time = -1
                pause_frame = parse_scs_telemetry(raw) or TelemetryFrame(
                    source="scs", is_race_on=False, format_tag="scs_shm"
                )
                self._dispatch_frame(pause_frame)
                return pause_frame
            return None
        if self._scs_active and scs_time == self._last_scs_time:
            return None
        frame = parse_scs_telemetry(raw)
        if frame is not None:
            self._scs_active = True
            self._last_scs_time = scs_time
            self._dispatch_frame(frame)
        return frame

    def _poll_shared_memory(self) -> TelemetryFrame | None:
        for src, shm_name, parser in (
            ("ac_acc", AC_SHM_NAME, parse_ac_physics),
            ("ac_evo", AC_EVO_SHM_NAME, parse_ac_evo_physics),
        ):
            raw = self._read_sim_shm(src, shm_name)
            if raw is None or len(raw) < 4:
                if self._last_ac_pkt_id[src] > 0:
                    return self._emit_ac_pause(src)
                continue
            pkt_id = int.from_bytes(raw[:4], "little", signed=True)
            if pkt_id <= 0 or self._is_ac_graphics_paused(src):
                if pkt_id <= 0:
                    # Release refcount while sim is paused/exiting and throttle reopen probes
                    self._close_persistent_shm(src)
                if self._last_ac_pkt_id[src] > 0:
                    return self._emit_ac_pause(src)
                continue
            if pkt_id == self._last_ac_pkt_id[src]:
                continue
            frame = parser(raw)
            if frame is not None:
                self._last_ac_pkt_id[src] = pkt_id
                self._dispatch_frame(frame)
                return frame
        return self._poll_scs_shm()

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
        frame = TelemetryFrame(
            source=source,
            is_race_on=is_race_on,
            speed_kmh=speed_kmh,
            rpm=rpm,
            max_rpm=max_rpm,
            gear=gear,
            throttle=throttle,
            brake=brake,
            brake_pressure=brake,
            abs_active=abs_active,
            tc_active=tc_active,
            handbrake=handbrake,
            shift_light=(max_rpm > 0 and rpm / max_rpm >= 0.9),
            wheel_slip_front=wheel_slip_front,
            wheel_slip_rear=wheel_slip_rear,
            kerb_vibration=kerb_vibration,
            format_tag=f"{source}_simulated",
        )
        cmd = self._dispatch_frame(frame)
        return frame, cmd

    def get_status(self) -> dict[str, Any]:
        return {
            "running": self._running,
            "ports": dict(self._bound_ports) if self._bound_ports else dict(self._ports),
            "packets_by_source": dict(self._packets_by_source),
            "last_frame_ts": self._last_frame_ts,
            "last_frame": self._last_frame.to_dict() if self._last_frame else None,
            "warnings": list(self._bind_warnings),
        }
