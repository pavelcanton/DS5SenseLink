"""Loopback UDP (Forza/F1/BeamNG) & Win32 Shared Memory (AC/ACC/AC EVO) receivers (Layer 2c)."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import functools
import logging
import socket
import sys
import time
from collections.abc import Callable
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
    F1TelemetryAssembler,
    parse_ac_evo_physics,
    parse_ac_physics,
    parse_beamng_outgauge,
    parse_forza_packet,
)

DEFAULT_FORZA_PORT = 5300
DEFAULT_F1_PORT = 20777
DEFAULT_BEAMNG_PORT = 4444
MAX_UDP_DRAIN_PER_TICK = 64

AC_SHM_NAME = r"Local\acpmf_physics"
AC_EVO_SHM_NAME = r"Local\acevo_pmf_physics"
_FILE_MAP_READ = 0x0004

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
    """Manages live Forza/F1/BeamNG UDP + AC/ACC/EVO SHM racing telemetry feeds."""

    def __init__(
        self,
        on_frame: Callable[[TelemetryFrame, OutputCommand], None] | None = None,
        *,
        forza_port: int = DEFAULT_FORZA_PORT,
        f1_port: int = DEFAULT_F1_PORT,
        beamng_port: int = DEFAULT_BEAMNG_PORT,
        shm_reader: Callable[[str, int], bytes | None] = read_win32_shared_memory,
    ) -> None:
        self._on_frame = on_frame
        self._ports: dict[str, int] = {
            "forza": forza_port,
            "f1": f1_port,
            "beamng": beamng_port,
        }
        self._bound_ports: dict[str, int] = {}
        self._sockets: dict[str, socket.socket] = {}
        self._shm_reader = shm_reader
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
        }
        self._last_ac_pkt_id: dict[str, int] = {"ac_acc": -1, "ac_evo": -1}
        self._bind_warnings: list[str] = []

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def bound_ports(self) -> dict[str, int]:
        return dict(self._bound_ports)

    async def start(self, poll_hz: float = 60.0) -> dict[str, Any]:
        """Bind loopback UDP telemetry sockets and begin polling loop."""
        if self._running:
            return self.get_status()
        self._bind_warnings.clear()
        self._open_udp_sockets()
        self._running = True
        self._task = asyncio.create_task(self._poll_loop(1.0 / max(10.0, poll_hz)))
        return self.get_status()

    async def stop(self) -> None:
        """Stop telemetry polling and close all UDP sockets."""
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
        while self._running:
            self.poll_once()
            await asyncio.sleep(interval_s)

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
        self, source: Literal["forza", "f1", "beamng"], data: bytes
    ) -> TelemetryFrame | None:
        """Parse and dispatch a single raw UDP telemetry payload."""
        frame: TelemetryFrame | None
        if source == "forza":
            frame = parse_forza_packet(data)
        elif source == "f1":
            frame = self._f1_assembler.ingest(data)
        else:
            frame = parse_beamng_outgauge(data)
        if frame is not None:
            self._dispatch_frame(frame)
        return frame

    def poll_once(self) -> TelemetryFrame | None:
        """Drain UDP queues (up to 64 packets each) and poll AC/ACC/AC EVO shared memory."""
        latest: TelemetryFrame | None = None
        for name, sock in list(self._sockets.items()):
            packets = drain_udp_socket(sock, MAX_UDP_DRAIN_PER_TICK)
            if not packets:
                continue
            if name == "f1":
                # Track F1 frame locally so ignored F1 packets never re-dispatch Forza/BeamNG
                f1_latest: TelemetryFrame | None = None
                for pkt in packets:
                    f = self._f1_assembler.ingest(pkt)
                    if f is not None:
                        f1_latest = f
                if f1_latest is not None:
                    self._dispatch_frame(f1_latest)
                    latest = f1_latest
            else:
                # Keep newest packet to minimize trigger latency
                src: Literal["forza", "beamng"] = "forza" if name == "forza" else "beamng"
                f = self.ingest_raw_udp(src, packets[-1])
                if f is not None:
                    latest = f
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

    def _poll_shared_memory(self) -> TelemetryFrame | None:
        for src, shm_name, parser in (
            ("ac_acc", AC_SHM_NAME, parse_ac_physics),
            ("ac_evo", AC_EVO_SHM_NAME, parse_ac_evo_physics),
        ):
            raw = self._shm_reader(shm_name, AC_PHYSICS_FULL_LEN)
            if raw is None or len(raw) < 4:
                if self._last_ac_pkt_id[src] > 0:
                    return self._emit_ac_pause(src)
                continue
            pkt_id = int.from_bytes(raw[:4], "little", signed=True)
            if pkt_id <= 0:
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
        return None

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
