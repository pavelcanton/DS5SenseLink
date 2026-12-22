"""CemuHook / DSU v1001 Motion UDP server (default 127.0.0.1:26760, Layer 2)."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import math
import re
import socket
import struct
import threading
import time
import zlib
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from dualsense_bridge.protocol.calibration import (
    SENSOR_TIMESTAMP_TICKS_PER_US,
    CalibratedImuSample,
    ImuCalibration,
    calibrate_input_state,
)
from dualsense_bridge.protocol.reports import InputState
from dualsense_bridge.transport.base import ConnectionMode

DSU_DEFAULT_HOST, DSU_DEFAULT_PORT, DSU_FORBIDDEN_PORT = "127.0.0.1", 26760, 3240
DSU_PROTOCOL_VERSION, DSU_DEFAULT_SERVER_ID = 1001, 0x44533501
DSU_MSG_VERSION, DSU_MSG_PORTS_INFO, DSU_MSG_PAD_DATA = 0x100000, 0x100001, 0x100002
DSU_MAX_SLOTS = 4
DSU_VIRTUAL_SLOT_MACS: tuple[bytes, ...] = (
    b"\x00\x00\x00\x00\x00\x01", b"\x00\x00\x00\x00\x00\x02",
    b"\x00\x00\x00\x00\x00\x03", b"\x00\x00\x00\x00\x00\x04",
)
DSU_VIRTUAL_SLOT_MAC = DSU_VIRTUAL_SLOT_MACS[0]
_MAC_TO_SLOT: dict[bytes, int] = {mac: idx for idx, mac in enumerate(DSU_VIRTUAL_SLOT_MACS)}
DSU_MAX_DATAGRAM_BYTES, DSU_PAD_DATA_PACKET_SIZE = 1024, 100
DSU_MAX_CLIENTS_CAP, DSU_MAX_CLIENT_TTL_S = 256, 3600.0
_DSU_REPLY_PEER_BURST, _DSU_REPLY_PEER_RATE = 32.0, 16.0
_DSU_REPLY_GLOBAL_BURST, _DSU_REPLY_GLOBAL_RATE = 128.0, 64.0
_DSU_OOO_JITTER_TICKS = 3_000_000
_DSU_VERSION_PAYLOAD = struct.pack("<HH", DSU_PROTOCOL_VERSION, 0)
_ZERO_MAC = b"\x00\x00\x00\x00\x00\x00"
_DSU_HEADER, _DSU_PORT_INFO = struct.Struct("<4sHHIII"), struct.Struct("<BBBB6sBB")
_DSU_PAD_BODY = struct.Struct("<BBBB6sBBIBBBB4B12BBBHHBBHHQ6f")
_DSU_CLIENT_PAD_REQ = struct.Struct("<BB6s")
_DSU_U16, _DSU_U32, _DSU_I32 = struct.Struct("<H"), struct.Struct("<I"), struct.Struct("<i")
_IPV6_ZONE_RE = re.compile(r"\A[A-Za-z0-9_.-]{1,32}\Z")
_IPV4_BROADCAST = ipaddress.IPv4Address("255.255.255.255")
_VALID_CONN_MODES: frozenset[str] = frozenset({"usb", "bluetooth", "mock"})
_BAT_STEPS = ((10, 0x01), (30, 0x02), (60, 0x03), (90, 0x04))
_DPAD_LUT: tuple[tuple[int, int, int, int, int], ...] = (
    (0x10, 0, 0, 0, 255), (0x30, 0, 0, 255, 255), (0x20, 0, 0, 255, 0),
    (0x60, 0, 255, 255, 0), (0x40, 0, 255, 0, 0), (0xC0, 255, 255, 0, 0),
    (0x80, 255, 0, 0, 0), (0x90, 255, 0, 0, 255), (0x00, 0, 0, 0, 0),
)
_F32_CLAMP, _F32_MIN_NORMAL = 1.0e6, 1.17549435e-38
_NEUTRAL_INPUT = InputState()
_UdpAddr = tuple[str, int] | tuple[str, int, int, int]
_IpAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
_CloseEntry = tuple[asyncio.DatagramTransport | None, asyncio.AbstractEventLoop | None]
_PendingClose = tuple[
    threading.Event, asyncio.DatagramTransport | None, asyncio.AbstractEventLoop | None
]
logger = logging.getLogger(__name__)
@dataclass(frozen=True, slots=True)
class DsuClientPacket:
    """Validated CemuHook DSU client request packet (`DSUC`)."""
    protocol_version: int
    client_id: int
    msg_type: int
    payload: bytes
@dataclass(slots=True)
class _DsuSubscriber:
    all_seen: float = -math.inf
    slot_seen: list[float] = field(default_factory=lambda: [-math.inf] * DSU_MAX_SLOTS)
    mac_seen: list[float] = field(default_factory=lambda: [-math.inf] * DSU_MAX_SLOTS)
    last_seen: float = -math.inf
    peer_ip: str = ""
    @property
    def slot0_seen(self) -> float: return self.slot_seen[0]
    @property
    def mac0_seen(self) -> float: return self.mac_seen[0]
@dataclass(slots=True)
class _DsuSlotState:
    slot_id: int
    connected: bool = False
    connection_mode: ConnectionMode = "usb"
    latest_state: InputState | None = None
    latest_calibration: ImuCalibration | None = None
    latest_calibrated_sample: CalibratedImuSample | None = None
    packet_counter: int = 0
    unwrapped_sensor_ticks: int = 0
    last_raw_sensor_ts: int | None = None
    state_seq: int = 0
    last_emitted_seq: int = 0
def _parse_ip_addr(host: str) -> _IpAddr | None:
    if not isinstance(host, str) or not host:
        return None
    clean, sep, zone = host.partition("%")
    if sep and (":" not in clean or not _IPV6_ZONE_RE.fullmatch(zone)):
        return None
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        return None
def _unwrap_ip(ip: _IpAddr) -> _IpAddr:
    mapped = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) else None
    return mapped if mapped is not None else ip
def _is_loopback_peer(host: str) -> bool:
    ip = _parse_ip_addr(host)
    return _unwrap_ip(ip).is_loopback if ip is not None else False
def _canonical_peer_ip(host: str) -> str:
    ip = _parse_ip_addr(host)
    return str(_unwrap_ip(ip)) if ip is not None else host
def _is_self_peer(peer_ip: _IpAddr, bound_host: str | None) -> bool:
    raw_bound = _parse_ip_addr(bound_host) if bound_host is not None else None
    if raw_bound is None:
        return True
    b_ip = _unwrap_ip(raw_bound)
    return b_ip.is_unspecified or peer_ip == b_ip or (peer_ip.is_loopback and b_ip.is_loopback)
def _is_valid_peer_addr(
    addr: _UdpAddr, bound_host: str | None, bound_port: int | None, allow_non_loopback: bool
) -> bool:
    if not isinstance(addr, tuple) or len(addr) < 2:
        return False
    peer_host, peer_port = addr[0], addr[1]
    if isinstance(peer_port, bool) or not isinstance(peer_port, int):
        return False
    if not (1 <= peer_port <= 65535) or peer_port == DSU_FORBIDDEN_PORT:
        return False
    if (raw_ip := _parse_ip_addr(peer_host)) is None:
        return False
    peer_ip = _unwrap_ip(raw_ip)
    if peer_ip.is_multicast or peer_ip.is_unspecified or peer_ip == _IPV4_BROADCAST:
        return False
    if not allow_non_loopback and not peer_ip.is_loopback:
        return False
    return not (bound_port is not None and peer_port == bound_port
                and _is_self_peer(peer_ip, bound_host))
def _validate_u32(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int (not bool), got {type(value).__name__}")
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"{name} must be in [0, 0xFFFFFFFF], got {value}")
    return value
def _validate_host_and_port(host: str, port: int, allow_non_loopback: bool) -> tuple[str, int]:
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    clean_host = host.strip()
    if (parsed_ip := _parse_ip_addr(clean_host)) is not None:
        unwrapped = _unwrap_ip(parsed_ip)
        if unwrapped.is_multicast or unwrapped == _IPV4_BROADCAST:
            raise ValueError(f"Multicast/broadcast DSU host rejected: {host!r}")
    is_local = clean_host.lower() == "localhost" or _is_loopback_peer(clean_host)
    if not allow_non_loopback and not is_local:
        raise ValueError(f"Non-loopback DSU host rejected without allow_non_loopback: {host!r}")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError(f"DSU port must be an int in [1, 65535], got {port!r}")
    if port == DSU_FORBIDDEN_PORT:
        raise ValueError(f"Port {DSU_FORBIDDEN_PORT} is forbidden (reserved for RuDesktop)")
    return clean_host, port
def _validate_server_config(
    host: str, port: int, allow_non_loopback: bool, max_clients: int, client_ttl_s: float,
    max_clients_per_ip: int | None = None,
) -> tuple[str, int, int, float, int]:
    if not isinstance(allow_non_loopback, bool):
        raise TypeError("allow_non_loopback must be bool")
    clean_host, clean_port = _validate_host_and_port(host, port, allow_non_loopback)
    valid_mc = not isinstance(max_clients, bool) and isinstance(max_clients, int)
    if not valid_mc or not 1 <= max_clients <= DSU_MAX_CLIENTS_CAP:
        raise ValueError(f"max_clients must be in [1, {DSU_MAX_CLIENTS_CAP}], got {max_clients!r}")
    if isinstance(client_ttl_s, bool) or not isinstance(client_ttl_s, (int, float)):
        raise ValueError(f"client_ttl_s must be finite in (0, {DSU_MAX_CLIENT_TTL_S}]")
    try:
        ttl = float(client_ttl_s)
    except OverflowError as exc:
        raise ValueError(f"client_ttl_s overflows float range: {client_ttl_s!r}") from exc
    if not math.isfinite(ttl) or not (0.0 < ttl <= DSU_MAX_CLIENT_TTL_S):
        raise ValueError(f"client_ttl_s must be finite in (0, {DSU_MAX_CLIENT_TTL_S}], got {ttl!r}")
    if max_clients_per_ip is None:
        per_ip = min(4, max(1, max_clients // 2)) if allow_non_loopback else max_clients
    else:
        valid_ip = not isinstance(max_clients_per_ip, bool) and isinstance(max_clients_per_ip, int)
        if not valid_ip or not 1 <= max_clients_per_ip <= max_clients:
            raise ValueError(f"max_clients_per_ip must be in [1, {max_clients}]")
        per_ip = max_clients_per_ip
    return clean_host, clean_port, max_clients, ttl, per_ip
def _safe_f32(value: float) -> float:
    if not math.isfinite(value):
        return 0.0
    clamped = max(-_F32_CLAMP, min(_F32_CLAMP, value))
    return 0.0 if abs(clamped) < _F32_MIN_NORMAL else clamped
def _is_on_loop(loop: asyncio.AbstractEventLoop) -> bool:
    try:
        return asyncio.get_running_loop() is loop
    except RuntimeError:
        return False
def _transport_is_closing(transport: asyncio.DatagramTransport | None) -> bool:
    checker = getattr(transport, "is_closing", None) if transport is not None else None
    return True if transport is None else (bool(checker()) if callable(checker) else False)
def _is_transport_live(
    transport: asyncio.DatagramTransport | None, loop: asyncio.AbstractEventLoop | None
) -> bool:
    return (transport is not None and not _transport_is_closing(transport)
            and (loop is None or not loop.is_closed()))
def _close_raw_socket(transport: asyncio.DatagramTransport) -> None:
    get_extra = getattr(transport, "get_extra_info", None)
    extra = get_extra("socket") if callable(get_extra) else None
    for cand in (extra, getattr(extra, "_sock", None), getattr(transport, "_sock", None)):
        if callable(close_fn := getattr(cand, "close", None)):
            with contextlib.suppress(OSError):
                close_fn()
            return
def _close_transport_safely(
    transport: asyncio.DatagramTransport, loop: asyncio.AbstractEventLoop | None
) -> bool:
    if loop is not None and loop.is_closed():
        _close_raw_socket(transport)
        return False
    try:
        if loop is None or _is_on_loop(loop):
            transport.close()
            return False
        loop.call_soon_threadsafe(transport.close)
        return True
    except RuntimeError:
        _close_raw_socket(transport)
        return False
def _wait_foreign_close(
    transport: asyncio.DatagramTransport, old_loop: asyncio.AbstractEventLoop,
    sync_evt: threading.Event, timeout_s: float,
) -> None:
    deadline, stopped_polls = time.monotonic() + timeout_s, 0
    is_closed = getattr(old_loop, "is_closed", None)
    while not sync_evt.is_set():
        remaining = deadline - time.monotonic()
        stopped_polls = 0 if old_loop.is_running() else stopped_polls + 1
        if remaining <= 0.0 or (callable(is_closed) and is_closed()) or stopped_polls >= 3:
            _close_raw_socket(transport)
            return
        sync_evt.wait(min(0.02, remaining))
_TRANSPORT_CLOSE_TIMEOUT_S: float = 1.0
async def _close_and_wait_transport(
    transport: asyncio.DatagramTransport, old_loop: asyncio.AbstractEventLoop | None,
    running_loop: asyncio.AbstractEventLoop, closed_evt: asyncio.Event | None,
    closed_sync_evt: threading.Event | None,
) -> None:
    scheduled_foreign = _close_transport_safely(transport, old_loop)
    if closed_evt is not None and old_loop is running_loop and not old_loop.is_closed():
        try:
            await asyncio.wait_for(closed_evt.wait(), timeout=_TRANSPORT_CLOSE_TIMEOUT_S)
        except TimeoutError:
            _close_raw_socket(transport)
        except BaseException:
            _close_raw_socket(transport)
            raise
    elif scheduled_foreign and old_loop is not None:
        if closed_sync_evt is not None:
            t_s = _TRANSPORT_CLOSE_TIMEOUT_S
            await asyncio.to_thread(_wait_foreign_close, transport, old_loop, closed_sync_evt, t_s)
        else:
            _close_raw_socket(transport)
def _resolve_bind_target(host: str) -> tuple[str, int | None]:
    if host.lower() == "localhost":
        return "127.0.0.1", socket.AF_INET
    if (p := _parse_ip_addr(host)) is not None:
        return host, socket.AF_INET6 if isinstance(p, ipaddress.IPv6Address) else socket.AF_INET
    return host, None
def _encode_dsu_battery(state: InputState | None, connected: bool) -> int:
    if not connected or state is None or state.battery_status in ("error", "unknown"):
        return 0x00
    if state.battery_status == "charging":
        return 0xEE
    if state.battery_status == "full":
        return 0xEF if state.usb_power else 0x05
    return next((c for lim, c in _BAT_STEPS if state.battery_percent <= lim), 0x05)
def _encode_dsu_buttons(state: InputState) -> tuple[int, int, int, int, tuple[int, ...]]:
    d, b0, b1, b2 = state.dpad, state.buttons_0, state.buttons_1, state.buttons_2
    d_bits, dl_a, dd_a, dr_a, du_a = _DPAD_LUT[d if 0 <= d <= 7 else 8]
    sqr, cro, cir, tri = b0 & 0x10, b0 & 0x20, b0 & 0x40, b0 & 0x80
    l1, r1, l2_d, r2_d = b1 & 0x01, b1 & 0x02, b1 & 0x04, b1 & 0x08
    dsu_b1 = (
        d_bits | (0x01 if (b1 & 0x10) else 0) | (0x02 if (b1 & 0x40) else 0)
        | (0x04 if (b1 & 0x80) else 0) | (0x08 if (b1 & 0x20) else 0)
    )
    dsu_b2 = (
        (0x01 if l2_d else 0) | (0x02 if r2_d else 0) | (0x04 if l1 else 0) | (0x08 if r1 else 0)
        | (0x10 if tri else 0) | (0x20 if cir else 0) | (0x40 if cro else 0) | (0x80 if sqr else 0)
    )
    analog = (
        dl_a, dd_a, dr_a, du_a,
        255 if sqr else 0, 255 if cro else 0, 255 if cir else 0, 255 if tri else 0,
        255 if r1 else 0, 255 if l1 else 0, state.r2 & 0xFF, state.l2 & 0xFF,
    )
    return dsu_b1, dsu_b2, 1 if (b2 & 0x01) else 0, 1 if (b2 & 0x02) else 0, analog


def build_dsu_packet(
    msg_type: int, payload: bytes, server_id: int = DSU_DEFAULT_SERVER_ID
) -> bytes:
    """Encode a signed CemuHook DSU server packet (`DSUS`) with IEEE 802.3 CRC-32."""
    msg_u32, srv_u32 = _validate_u32("msg_type", msg_type), _validate_u32("server_id", server_id)
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise TypeError(f"payload must be bytes-like, got {type(payload).__name__}")
    raw_payload = bytes(payload)
    body_len = 4 + len(raw_payload)
    if body_len > 0xFFFF:
        raise ValueError(f"DSU payload too large: {len(raw_payload)} bytes")
    buf = bytearray(20 + len(raw_payload))
    _DSU_HEADER.pack_into(buf, 0, b"DSUS", DSU_PROTOCOL_VERSION, body_len, 0, srv_u32, msg_u32)
    buf[20:] = raw_payload
    _DSU_U32.pack_into(buf, 8, zlib.crc32(buf) & 0xFFFFFFFF)
    return bytes(buf)
class _DsuCrcError(ValueError):
    """Internal ValueError subclass for IEEE CRC-32 verification mismatches."""
def parse_dsu_client_packet(datagram: bytes | bytearray | memoryview) -> DsuClientPacket:
    """Validate and decode an incoming CemuHook DSU client packet (`DSUC`)."""
    if type(datagram) is bytes:
        byte_len = len(datagram)
        if byte_len < 20 or byte_len > DSU_MAX_DATAGRAM_BYTES:
            raise ValueError(f"DSU datagram length out of bounds [20, {DSU_MAX_DATAGRAM_BYTES}]")
        raw = datagram
    else:
        if not isinstance(datagram, (bytes, bytearray, memoryview)):
            raise TypeError(f"datagram must be bytes-like, got {type(datagram).__name__}")
        byte_len = datagram.nbytes if isinstance(datagram, memoryview) else len(datagram)
        if byte_len < 20 or byte_len > DSU_MAX_DATAGRAM_BYTES:
            raise ValueError(f"DSU datagram length out of bounds [20, {DSU_MAX_DATAGRAM_BYTES}]")
        if isinstance(datagram, memoryview):
            view = datagram if datagram.c_contiguous else memoryview(datagram.tobytes())
            raw = bytes(view if view.format == "B" and view.ndim == 1 else view.cast("B"))
        else:
            raw = bytes(datagram)
    magic, version, payload_len, actual_crc, client_id, msg_type = _DSU_HEADER.unpack_from(raw, 0)
    if magic != b"DSUC" or version != DSU_PROTOCOL_VERSION:
        raise ValueError(f"Invalid DSU header magic={magic!r} version={version}")
    if payload_len < 4 or 16 + payload_len != len(raw):
        raise ValueError(f"DSU length mismatch: declared {payload_len}, total {len(raw)}")
    crc = zlib.crc32(raw[:8])
    crc = zlib.crc32(b"\x00\x00\x00\x00", crc)
    if (zlib.crc32(raw[12:], crc) & 0xFFFFFFFF) != actual_crc:
        raise _DsuCrcError("DSU client packet CRC-32 verification failed")
    return DsuClientPacket(version, client_id, msg_type, raw[20:])


def _request_matching_slots(flags: int, slot: int, mac: bytes) -> list[int]:
    if flags == 0:
        return list(range(DSU_MAX_SLOTS))
    out: list[int] = []
    if (flags & 0x01) and 0 <= slot < DSU_MAX_SLOTS:
        out.append(slot)
    if (flags & 0x02) and (mac_slot := _MAC_TO_SLOT.get(mac)) is not None and mac_slot not in out:
        out.append(mac_slot)
    return out
def _update_subscriber(
    sub: _DsuSubscriber, flags: int, slot: int, mac: bytes, now: float
) -> None:
    sub.last_seen = now
    if flags == 0:
        sub.all_seen = now
    if (flags & 0x01) and 0 <= slot < DSU_MAX_SLOTS:
        sub.slot_seen[slot] = now
    if (flags & 0x02) and (mac_slot := _MAC_TO_SLOT.get(mac)) is not None:
        sub.mac_seen[mac_slot] = now
def _subscriber_matches_slot(sub: _DsuSubscriber, slot_id: int, now: float, ttl: float) -> bool:
    seen = (sub.all_seen, sub.slot_seen[slot_id], sub.mac_seen[slot_id])
    return any((now - ts) <= ttl for ts in seen)
def _extract_imu_sticks(
    eff: InputState, *, is_conn: bool, calibrated_sample: CalibratedImuSample | None,
    calibration: ImuCalibration | None,
) -> tuple[float, float, float, float, float, float, int, int, int, int]:
    if not is_conn:
        return 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 128, 128, 128, 128
    cal = (calibrated_sample if calibrated_sample is not None
           else calibrate_input_state(eff, calibration))
    ax, ay, az = cal.accel_g
    gx, gy, gz = cal.gyro_dps
    return (_safe_f32(-ax), _safe_f32(-ay), _safe_f32(-az),
            _safe_f32(gx), _safe_f32(-gy), _safe_f32(-gz),
            eff.lx & 0xFF, (255 - eff.ly) & 0xFF, eff.rx & 0xFF, (255 - eff.ry) & 0xFF)
def _wake_future(w_loop: asyncio.AbstractEventLoop, w_fut: asyncio.Future[None]) -> None:
    if w_fut.done() or w_loop.is_closed():
        return
    if _is_on_loop(w_loop):
        w_fut.set_result(None)
        return
    with contextlib.suppress(RuntimeError):
        w_loop.call_soon_threadsafe(lambda: None if w_fut.done() else w_fut.set_result(None))
class _CrossLoopAsyncLock:
    """Loop-agnostic async mutex serializing start() across same or different loops."""
    __slots__ = ("_lock", "_locked", "_waiters")
    def __init__(self) -> None:
        self._lock, self._locked = threading.Lock(), False
        self._waiters: deque[tuple[asyncio.AbstractEventLoop, asyncio.Future[None]]] = deque()
    async def __aenter__(self) -> _CrossLoopAsyncLock:
        await self.acquire()
        return self
    async def __aexit__(self, *_exc: object) -> None: self.release()
    def _discard_waiter(
        self, entry: tuple[asyncio.AbstractEventLoop, asyncio.Future[None]]
    ) -> None:
        with self._lock, contextlib.suppress(ValueError):
            self._waiters.remove(entry)
    async def acquire(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            with self._lock:
                if not self._locked:
                    self._locked = True
                    return
                fut: asyncio.Future[None] = loop.create_future()
                entry = (loop, fut)
                self._waiters.append(entry)
            try:
                await fut
            finally:
                self._discard_waiter(entry)
    def release(self) -> None:
        with self._lock:
            self._locked, waiters = False, tuple(self._waiters)
            self._waiters.clear()
        for w_loop, w_fut in waiters:
            _wake_future(w_loop, w_fut)
class _DsuDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(
        self, server: DsuMotionServer, closed_event: asyncio.Event | None = None,
        closed_sync_event: threading.Event | None = None, *, ready: bool = True,
    ) -> None:
        self._server, self._closed_event = server, closed_event
        self._closed_sync_event = closed_sync_event
        self._transport: asyncio.DatagramTransport | None = None
        self._ready = ready
    def mark_ready(self) -> None: self._ready = True
    def mark_unready(self) -> None: self._ready = False
    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]
    def datagram_received(self, data: bytes, addr: _UdpAddr) -> None:
        if not self._ready or (tx := self._transport) is None or _transport_is_closing(tx):
            return
        for reply in self._server._handle_datagram(data, addr):
            if not self._ready:
                break
            self._server._send_to_peer(tx, reply, addr)
    def error_received(self, exc: Exception) -> None:
        is_reset = isinstance(exc, ConnectionResetError) or getattr(exc, "winerror", None) == 10054
        (logger.debug if is_reset else logger.warning)("DSU UDP socket error: %s", exc)
    def connection_lost(self, exc: Exception | None) -> None:
        self._ready = False
        transport, self._transport = self._transport, None
        if exc is not None:
            logger.debug("DSU UDP transport closed with error: %s", exc)
        if transport is not None:
            _close_raw_socket(transport)
        self._server._on_transport_closed(transport)
        if self._closed_event is not None:
            self._closed_event.set()
        if self._closed_sync_event is not None:
            self._server._finish_close_event(self._closed_sync_event)
class DsuMotionServer:
    """Asyncio CemuHook / DSU v1001 UDP motion server (default 127.0.0.1:26760)."""
    def __init__(
        self, *, host: str = DSU_DEFAULT_HOST, port: int = DSU_DEFAULT_PORT,
        allow_non_loopback: bool = False, max_clients: int = 16, client_ttl_s: float = 5.0,
        server_id: int = DSU_DEFAULT_SERVER_ID, max_clients_per_ip: int | None = None,
    ) -> None:
        (self._host, self._port, self._max_clients, self._client_ttl_s,
         self._max_clients_per_ip) = _validate_server_config(
            host, port, allow_non_loopback, max_clients, client_ttl_s, max_clients_per_ip
        )
        self._allow_non_loopback = allow_non_loopback
        self._server_id = _validate_u32("server_id", server_id)
        self._state_lock, self._lifecycle_lock = threading.Lock(), _CrossLoopAsyncLock()
        self._closing_events: dict[threading.Event, _CloseEntry] = {}
        self._lifecycle_gen: int = 0
        self._transport: asyncio.DatagramTransport | None = None
        self._protocol: _DsuDatagramProtocol | None = None
        self._bound_host: str | None = None
        self._bound_port: int | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._closed_event: asyncio.Event | None = None
        self._closed_sync_event: threading.Event | None = None
        self._clients: dict[_UdpAddr, _DsuSubscriber] = {}
        self._clients_per_ip: dict[str, int] = {}
        self._peer_reply_buckets: dict[str, tuple[float, float]] = {}
        self._global_reply_tokens, self._global_reply_ts = _DSU_REPLY_GLOBAL_BURST, -math.inf
        self._packets_sent = self._packets_received = self._bad_crc_dropped = 0
        self._malformed_dropped = self._clients_rejected = self._rate_limited_dropped = 0
        self._slots = tuple(_DsuSlotState(slot_id=i) for i in range(DSU_MAX_SLOTS))
        self._pad_pkt_buf = bytearray(DSU_PAD_DATA_PACKET_SIZE)
        _DSU_HEADER.pack_into(
            self._pad_pkt_buf, 0, b"DSUS", DSU_PROTOCOL_VERSION,
            DSU_PAD_DATA_PACKET_SIZE - 16, 0, self._server_id, DSU_MSG_PAD_DATA,
        )
    @property
    def _connected(self) -> bool: return self._slots[0].connected
    @_connected.setter
    def _connected(self, value: bool) -> None: self._slots[0].connected = bool(value)
    @property
    def _packet_counter(self) -> int: return self._slots[0].packet_counter
    @_packet_counter.setter
    def _packet_counter(self, value: int) -> None: self._slots[0].packet_counter = int(value)
    @property
    def _state_seq(self) -> int: return self._slots[0].state_seq
    @_state_seq.setter
    def _state_seq(self, value: int) -> None: self._slots[0].state_seq = int(value)
    @property
    def _last_emitted_seq(self) -> int: return self._slots[0].last_emitted_seq
    @_last_emitted_seq.setter
    def _last_emitted_seq(self, value: int) -> None: self._slots[0].last_emitted_seq = int(value)
    def __del__(
        self, _suppress: Any = contextlib.suppress, _close_fn: Any = _close_transport_safely,
    ) -> None:
        with _suppress(Exception):
            transport, loop = getattr(self, "_transport", None), getattr(self, "_loop", None)
            if transport is not None:
                self._transport = self._loop = None
                _close_fn(transport, loop)
    def _get_lifecycle_lock(self) -> _CrossLoopAsyncLock: return self._lifecycle_lock
    def _on_transport_closed(self, transport: asyncio.DatagramTransport | None) -> None:
        with self._state_lock:
            if transport is not None and self._transport is transport:
                self._transport = self._protocol = self._bound_host = self._bound_port = None
                self._loop = self._closed_event = self._closed_sync_event = None
    def _track_abort_close(
        self, proto: _DsuDatagramProtocol, loop: asyncio.AbstractEventLoop,
        c_sync: threading.Event, tx: asyncio.DatagramTransport | None = None,
    ) -> None:
        proto.mark_unready()
        target = tx if tx is not None else proto._transport
        if target is None:
            if not c_sync.is_set():
                with self._state_lock:
                    if not c_sync.is_set():
                        self._closing_events[c_sync] = (None, loop)
                with contextlib.suppress(RuntimeError):
                    loop.call_soon(self._finish_close_event, c_sync)
            return
        _close_transport_safely(target, loop)
        get_ex = getattr(target, "get_extra_info", None)
        if callable(get_ex) and get_ex("socket") is not None and not loop.is_closed():
            with self._state_lock:
                if not c_sync.is_set():
                    self._closing_events[c_sync] = (target, loop)
            return
        if loop.is_closed():
            _close_raw_socket(target)
        self._finish_close_event(c_sync)
    async def _bind_and_validate_socket(self, loop: asyncio.AbstractEventLoop) -> tuple[
        asyncio.DatagramTransport, _DsuDatagramProtocol, str, int, asyncio.Event, threading.Event
    ]:
        closed_evt, closed_sync_evt = asyncio.Event(), threading.Event()
        bind_host, family = _resolve_bind_target(self._host)
        ep_kw: dict[str, Any] = {"local_addr": (bind_host, self._port)}
        if family is not None:
            ep_kw["family"] = family
        proto_box: list[_DsuDatagramProtocol] = []
        def _make_proto() -> _DsuDatagramProtocol:
            p = _DsuDatagramProtocol(self, closed_evt, closed_sync_evt, ready=False)
            proto_box.append(p)
            return p
        try:
            transport, proto = await loop.create_datagram_endpoint(_make_proto, **ep_kw)
        except BaseException:
            if proto_box:
                self._track_abort_close(proto_box[0], loop, closed_sync_evt)
            raise
        sock = transport.get_extra_info("sockname")
        b_host, b_port = (str(sock[0]), int(sock[1])) if sock else ("", 0)
        if not sock or (not self._allow_non_loopback and not _is_loopback_peer(b_host)):
            self._track_abort_close(proto, loop, closed_sync_evt, tx=transport)
            raise ValueError(f"DSU server resolved to non-loopback address: {b_host!r}")
        if b_port == DSU_FORBIDDEN_PORT:
            self._track_abort_close(proto, loop, closed_sync_evt, tx=transport)
            raise ValueError(f"DSU server bound to forbidden port {DSU_FORBIDDEN_PORT}")
        return transport, proto, b_host, b_port, closed_evt, closed_sync_evt
    def _clear_bound_if_gen(self, expected_gen: int) -> None:
        with self._state_lock:
            if self._lifecycle_gen == expected_gen:
                self._bound_host = self._bound_port = None
    def _finish_close_event(self, close_evt: threading.Event | None) -> None:
        if close_evt is not None:
            with self._state_lock:
                self._closing_events.pop(close_evt, None)
                close_evt.set()
    def _clear_clients_locked(self) -> None:
        self._clients.clear()
        self._clients_per_ip.clear()
    def _detach_transport_locked(self, *, clear_clients: bool) -> tuple[
        int, asyncio.DatagramTransport | None, asyncio.AbstractEventLoop | None,
        asyncio.Event | None, threading.Event | None, threading.Event | None,
        tuple[_PendingClose, ...],
    ]:
        self._lifecycle_gen += 1
        tx, proto, old_loop = self._transport, self._protocol, self._loop
        c_evt, c_sync = self._closed_event, self._closed_sync_event
        if proto is not None:
            proto.mark_unready()
        self._transport = self._protocol = self._loop = None
        self._closed_event = self._closed_sync_event = None
        if clear_clients:
            self._clear_clients_locked()
        own_close = (c_sync or threading.Event()) if tx is not None else None
        if own_close is not None and not own_close.is_set():
            self._closing_events[own_close] = (tx, old_loop)
        pending = tuple(
            (e, pt, pl) for e, (pt, pl) in self._closing_events.items() if e is not own_close
        )
        return self._lifecycle_gen, tx, old_loop, c_evt, c_sync, own_close, pending
    async def _close_and_drain(
        self, tx: asyncio.DatagramTransport | None, old_loop: asyncio.AbstractEventLoop | None,
        run_loop: asyncio.AbstractEventLoop, c_evt: asyncio.Event | None,
        c_sync: threading.Event | None, own_close: threading.Event | None,
        pending: tuple[_PendingClose, ...],
    ) -> None:
        completed = False
        try:
            if tx is not None:
                await _close_and_wait_transport(tx, old_loop, run_loop, c_evt, c_sync)
            completed = True
        finally:
            keep_live = (
                not completed and c_sync is not None and own_close is c_sync
                and old_loop is not None and not old_loop.is_closed() and not own_close.is_set()
            )
            if not keep_live:
                self._finish_close_event(own_close)
        for evt, p_tx, p_loop in pending:
            if not evt.is_set():
                if p_tx is not None and p_loop is not None:
                    await asyncio.to_thread(
                        _wait_foreign_close, p_tx, p_loop, evt, _TRANSPORT_CLOSE_TIMEOUT_S
                    )
                else:
                    await asyncio.to_thread(evt.wait, _TRANSPORT_CLOSE_TIMEOUT_S)
                self._finish_close_event(evt)
    def _publish_or_invalidate(
        self, my_gen: int, tx: asyncio.DatagramTransport, proto: _DsuDatagramProtocol,
        loop: asyncio.AbstractEventLoop, b_host: str, b_port: int,
        c_evt: asyncio.Event, c_sync: threading.Event,
    ) -> threading.Event | None:
        with self._state_lock:
            if self._lifecycle_gen != my_gen:
                proto.mark_unready()
                if not c_sync.is_set():
                    self._closing_events[c_sync] = (tx, loop)
                return c_sync
            self._transport, self._protocol, self._loop = tx, proto, loop
            self._bound_host, self._bound_port = b_host, b_port
            self._closed_event, self._closed_sync_event = c_evt, c_sync
            proto.mark_ready()
            return None
    async def start(self) -> int:
        """Bind UDP socket and begin serving CemuHook/DSU requests."""
        async with self._get_lifecycle_lock():
            loop = asyncio.get_running_loop()
            with self._state_lock:
                if (_is_transport_live(self._transport, self._loop)
                        and self._bound_port is not None
                        and (self._loop is None or self._loop is loop)):
                    return self._bound_port
                my_gen, s_tx, s_loop, s_evt, s_sync, s_close, pending = (
                    self._detach_transport_locked(clear_clients=False)
                )
            try:
                await self._close_and_drain(s_tx, s_loop, loop, s_evt, s_sync, s_close, pending)
            finally:
                if s_tx is not None or pending:
                    self._clear_bound_if_gen(my_gen)
            with self._state_lock:
                if self._lifecycle_gen != my_gen:
                    return 0
            try:
                tx, proto, bh, bp, c_evt, c_sync = await self._bind_and_validate_socket(loop)
            except BaseException:
                self._clear_bound_if_gen(my_gen)
                raise
            inv = self._publish_or_invalidate(my_gen, tx, proto, loop, bh, bp, c_evt, c_sync)
            if inv is not None:
                await self._close_and_drain(tx, loop, loop, c_evt, c_sync, inv, ())
                return 0
            return bp
    async def stop(self) -> None:
        """Close the UDP socket, await protocol shutdown, and clear client subscriptions."""
        rl = asyncio.get_running_loop()
        with self._state_lock:
            self._lifecycle_gen += 1
            self._clear_clients_locked()
        async with self._get_lifecycle_lock():
            with self._state_lock:
                stop_gen, tx, old_loop, c_evt, c_sync, own_close, pending = (
                    self._detach_transport_locked(clear_clients=True)
                )
            try:
                await self._close_and_drain(tx, old_loop, rl, c_evt, c_sync, own_close, pending)
            finally:
                with self._state_lock:
                    if self._lifecycle_gen == stop_gen:
                        self._clear_clients_locked()
                        self._bound_host = self._bound_port = None
    def _evict_expired_locked(self, now: float) -> None:
        ttl = self._client_ttl_s
        for addr in [a for a, sub in self._clients.items() if (now - sub.last_seen) > ttl]:
            sub = self._clients.pop(addr)
            ip = sub.peer_ip or _canonical_peer_ip(addr[0])
            if (cnt := self._clients_per_ip.get(ip, 0)) <= 1:
                self._clients_per_ip.pop(ip, None)
            else:
                self._clients_per_ip[ip] = cnt - 1
    def _build_port_info_packet_locked(self, slot: int) -> bytes:
        s = self._slots[slot] if 0 <= slot < DSU_MAX_SLOTS else None
        active = bool(s is not None and s.connected)
        st = 2 if active else 0
        conn = (2 if s is not None and s.connection_mode == "bluetooth" else 1) if active else 0
        mac = DSU_VIRTUAL_SLOT_MACS[slot] if active else _ZERO_MAC
        bat = _encode_dsu_battery(s.latest_state if s is not None else None, active)
        pay = _DSU_PORT_INFO.pack(slot, st, st, conn, mac, bat, 0)
        return build_dsu_packet(DSU_MSG_PORTS_INFO, pay, server_id=self._server_id)
    def _build_pad_data_packet_locked(
        self, state: InputState, *, slot_id: int = 0,
        calibration: ImuCalibration | None = None,
        calibrated_sample: CalibratedImuSample | None = None,
        connection_mode: ConnectionMode | None = None, connected: bool | None = None,
        ts_us: int | None = None,
    ) -> bytes:
        s = self._slots[slot_id]
        is_conn = s.connected if connected is None else connected
        mode = s.connection_mode if connection_mode is None else connection_mode
        eff = state if is_conn else _NEUTRAL_INPUT
        conn = (2 if mode == "bluetooth" else 1) if is_conn else 0
        st, bat = (2 if is_conn else 0), _encode_dsu_battery(eff, is_conn)
        mac = DSU_VIRTUAL_SLOT_MACS[slot_id] if is_conn else _ZERO_MAC
        cnt = s.packet_counter
        s.packet_counter = (cnt + 1) & 0xFFFFFFFF
        b1, b2, home, touch_btn, analog = _encode_dsu_buttons(eff)
        cal_cfg = s.latest_calibration if connected is None else calibration
        f0, f1, f2, f3, f4, f5, s0, s1, s2, s3 = _extract_imu_sticks(
            eff, is_conn=is_conn, calibrated_sample=calibrated_sample, calibration=cal_cfg,
        )
        eff_ts = (
            (s.unwrapped_sensor_ticks // SENSOR_TIMESTAMP_TICKS_PER_US) & 0xFFFFFFFFFFFFFFFF
            if ts_us is None else ts_us
        )
        t0, t1, buf = eff.touch_0, eff.touch_1, self._pad_pkt_buf
        _DSU_PAD_BODY.pack_into(
            buf, 20, slot_id, st, st, conn, mac, bat, 1 if is_conn else 0, cnt,
            b1, b2, home, touch_btn, s0, s1, s2, s3, *analog,
            1 if t0.active else 0, t0.contact_id & 0x7F, t0.x & 0xFFFF, t0.y & 0xFFFF,
            1 if t1.active else 0, t1.contact_id & 0x7F, t1.x & 0xFFFF, t1.y & 0xFFFF,
            eff_ts, f0, f1, f2, f3, f4, f5,
        )
        buf[8:12] = b"\x00\x00\x00\x00"
        _DSU_U32.pack_into(buf, 8, zlib.crc32(buf) & 0xFFFFFFFF)
        return bytes(buf)
    def _drop_bad_crc(self) -> list[bytes]:
        with self._state_lock:
            self._bad_crc_dropped += 1
        return []
    def _drop_malformed_packet(self) -> list[bytes]:
        with self._state_lock:
            self._malformed_dropped += 1
        return []
    def _consume_reply_budget_locked(self, peer_ip: str, cost: int, now: float) -> bool:
        if cost <= 0 or (not self._allow_non_loopback and _is_loopback_peer(peer_ip)):
            return True
        need, gr = float(cost), _DSU_REPLY_GLOBAL_RATE
        g_dt = 0.0 if self._global_reply_ts == -math.inf else max(0.0, now - self._global_reply_ts)
        g_tok = min(_DSU_REPLY_GLOBAL_BURST, self._global_reply_tokens + g_dt * gr)
        buckets, cap = self._peer_reply_buckets, max(256, self._max_clients * 4)
        p_tok, p_ts = buckets.get(peer_ip, (_DSU_REPLY_PEER_BURST, now))
        p_tok = min(_DSU_REPLY_PEER_BURST, p_tok + max(0.0, now - p_ts) * _DSU_REPLY_PEER_RATE)
        if g_tok < need or p_tok < need:
            self._global_reply_tokens, self._global_reply_ts = g_tok, now
            if peer_ip in buckets or len(buckets) < cap:
                buckets[peer_ip] = (p_tok, now)
            self._rate_limited_dropped += 1
            return False
        if peer_ip not in buckets and len(buckets) >= cap:
            del buckets[min(buckets, key=lambda k: buckets[k][1])]
        self._global_reply_tokens, self._global_reply_ts = g_tok - need, now
        buckets[peer_ip] = (p_tok - need, now)
        return True
    def _handle_datagram(self, data: bytes, addr: _UdpAddr) -> list[bytes]:
        with self._state_lock:
            if not _is_valid_peer_addr(
                addr, self._bound_host, self._bound_port, self._allow_non_loopback
            ):
                return []
            self._packets_received += 1
        try:
            pkt = parse_dsu_client_packet(data)
        except _DsuCrcError:
            return self._drop_bad_crc()
        except ValueError:
            return self._drop_malformed_packet()
        if pkt.msg_type == DSU_MSG_VERSION:
            if len(pkt.payload) != 0:
                return self._drop_malformed_packet()
            now, peer_ip = time.monotonic(), _canonical_peer_ip(addr[0])
            with self._state_lock:
                if not self._consume_reply_budget_locked(peer_ip, 1, now):
                    return []
            return [build_dsu_packet(DSU_MSG_VERSION, _DSU_VERSION_PAYLOAD, self._server_id)]
        if pkt.msg_type == DSU_MSG_PORTS_INFO:
            count = int(_DSU_I32.unpack_from(pkt.payload, 0)[0]) if len(pkt.payload) >= 4 else -1
            if count < 0 or count > 4 or not (4 + count <= len(pkt.payload) <= 8):
                return self._drop_malformed_packet()
            slots = list(dict.fromkeys(s for s in pkt.payload[4 : 4 + count] if s <= 3))
            now, peer_ip = time.monotonic(), _canonical_peer_ip(addr[0])
            with self._state_lock:
                if not self._consume_reply_budget_locked(peer_ip, len(slots), now):
                    return []
                return [self._build_port_info_packet_locked(s) for s in slots]
        if pkt.msg_type == DSU_MSG_PAD_DATA:
            return self._handle_pad_subscribe(pkt.payload, addr)
        return []
    def _handle_pad_subscribe(self, payload: bytes, addr: _UdpAddr) -> list[bytes]:
        if len(payload) != 8:
            return self._drop_malformed_packet()
        flags, slot, mac = _DSU_CLIENT_PAD_REQ.unpack_from(payload, 0)
        if (flags & ~0x03) != 0 or ((flags & 0x01) and slot > 3):
            return self._drop_malformed_packet()
        matched = _request_matching_slots(flags, slot, mac)
        if not matched:
            return []
        now, peer_ip = time.monotonic(), _canonical_peer_ip(addr[0])
        with self._state_lock:
            self._evict_expired_locked(now)
            if (sub := self._clients.get(addr)) is None:
                same_ip = self._clients_per_ip.get(peer_ip, 0)
                if len(self._clients) >= self._max_clients or same_ip >= self._max_clients_per_ip:
                    self._clients_rejected += 1
                    return []
                sub = _DsuSubscriber(peer_ip=peer_ip)
                self._clients[addr] = sub
                self._clients_per_ip[peer_ip] = same_ip + 1
            _update_subscriber(sub, flags, slot, mac, now)
            ready = [sid for sid in matched
                     if self._slots[sid].connected and self._slots[sid].latest_state is not None]
            if not ready or not self._consume_reply_budget_locked(peer_ip, len(ready), now):
                return []
            replies: list[bytes] = []
            for sid in ready:
                if (s := self._slots[sid]).latest_state is not None:
                    s.last_emitted_seq = max(s.last_emitted_seq, s.state_seq)
                    replies.append(self._build_pad_data_packet_locked(
                        s.latest_state, slot_id=sid, calibrated_sample=s.latest_calibrated_sample))
            return replies
    def _send_to_peer(
        self, transport: asyncio.DatagramTransport, packet: bytes, addr: _UdpAddr,
        *, count: bool = True,
    ) -> bool:
        if _transport_is_closing(transport):
            return False
        try:
            transport.sendto(packet, addr)
        except (OSError, RuntimeError) as exc:
            logger.debug("DSU UDP sendto skipped: %s", exc)
            return False
        if count:
            with self._state_lock:
                self._packets_sent += 1
        return True
    def _broadcast_on_loop(
        self, transport: asyncio.DatagramTransport, packet: bytes, targets: list[_UdpAddr]
    ) -> int:
        sent = sum(
            1 for addr in targets if self._send_to_peer(transport, packet, addr, count=False)
        )
        if sent:
            with self._state_lock:
                self._packets_sent += sent
        return sent
    def _send_pad_snapshot_on_loop(
        self, transport: asyncio.DatagramTransport, targets: list[_UdpAddr], state: InputState,
        calibration: ImuCalibration | None, connection_mode: ConnectionMode, connected: bool,
        ts_us: int, state_seq: int, calibrated_sample: CalibratedImuSample | None = None,
        slot_id: int = 0,
    ) -> int:
        if _transport_is_closing(transport):
            return 0
        with self._state_lock:
            s = self._slots[slot_id]
            if (self._transport is not transport or _transport_is_closing(transport)
                    or state_seq < s.last_emitted_seq):
                return 0
            s.last_emitted_seq = state_seq
            packet = self._build_pad_data_packet_locked(
                state, slot_id=slot_id, calibration=calibration,
                calibrated_sample=calibrated_sample, connection_mode=connection_mode,
                connected=connected, ts_us=ts_us)
        return self._broadcast_on_loop(transport, packet, targets)

    def _advance_sensor_ticks_locked(
        self, slot: _DsuSlotState, raw_ts: int, connected: bool
    ) -> int:
        prev_ts, was_connected = slot.last_raw_sensor_ts, slot.connected
        if prev_ts is None:
            slot.unwrapped_sensor_ticks = slot.last_raw_sensor_ts = raw_ts
        elif connected and was_connected:
            delta = (raw_ts - prev_ts) & 0xFFFFFFFF
            if delta < 0x80000000:
                slot.unwrapped_sensor_ticks += delta
                slot.last_raw_sensor_ts = raw_ts
            elif (0x100000000 - delta) > _DSU_OOO_JITTER_TICKS:
                slot.last_raw_sensor_ts = raw_ts
        else:
            slot.last_raw_sensor_ts = raw_ts
        return (slot.unwrapped_sensor_ticks // SENSOR_TIMESTAMP_TICKS_PER_US) & 0xFFFFFFFFFFFFFFFF
    @staticmethod
    def _validate_push_inputs(
        state: InputState, calibration: ImuCalibration | None,
        calibrated_sample: CalibratedImuSample | None,
        connection_mode: ConnectionMode, connected: bool, slot_id: int = 0,
    ) -> None:
        if isinstance(slot_id, bool) or not isinstance(slot_id, int) or not 0 <= slot_id < 4:
            raise ValueError(f"slot_id must be in [0, 3], got {slot_id!r}")
        if not isinstance(state, InputState) or not isinstance(connected, bool):
            raise TypeError("state must be InputState and connected must be bool")
        if calibration is not None and not isinstance(calibration, ImuCalibration):
            raise TypeError("calibration must be ImuCalibration or None")
        if calibrated_sample is not None and not isinstance(calibrated_sample, CalibratedImuSample):
            raise TypeError("calibrated_sample must be CalibratedImuSample or None")
        if connection_mode not in _VALID_CONN_MODES:
            raise ValueError(f"Invalid connection_mode: {connection_mode!r}")
    def push_input_state(
        self, state: InputState, *, calibration: ImuCalibration | None = None,
        calibrated_sample: CalibratedImuSample | None = None,
        connection_mode: ConnectionMode = "usb", connected: bool = True,
        slot_id: int = 0,
    ) -> int:
        """Encode latest calibrated DualSense state for slot 0..3 and broadcast to subscribers."""
        self._validate_push_inputs(
            state, calibration, calibrated_sample, connection_mode, connected, slot_id=slot_id,
        )
        raw_ts = int(state.sensor_timestamp) & 0xFFFFFFFF
        with self._state_lock:
            slot = self._slots[slot_id]
            ts_us = self._advance_sensor_ticks_locked(slot, raw_ts, connected)
            slot.latest_state, slot.latest_calibration = state, calibration
            slot.latest_calibrated_sample = calibrated_sample
            slot.connection_mode, slot.connected = connection_mode, connected
            state_seq = slot.state_seq = slot.state_seq + 1
            if not self._clients:
                slot.last_emitted_seq = state_seq
                return 0
            now = time.monotonic()
            self._evict_expired_locked(now)
            transport, loop = self._transport, self._loop
            targets = [a for a, sub in self._clients.items()
                       if _subscriber_matches_slot(sub, slot_id, now, self._client_ttl_s)]
            if not targets or transport is None or not _is_transport_live(transport, loop):
                slot.last_emitted_seq = state_seq
                return 0
            if loop is not None and not _is_on_loop(loop):
                try:
                    loop.call_soon_threadsafe(
                        self._send_pad_snapshot_on_loop, transport, targets, state, calibration,
                        connection_mode, connected, ts_us, state_seq, calibrated_sample, slot_id)
                    return len(targets)
                except RuntimeError:
                    slot.last_emitted_seq = state_seq
                    return 0
            slot.last_emitted_seq = state_seq
            packet = self._build_pad_data_packet_locked(
                state, slot_id=slot_id, calibration=calibration,
                calibrated_sample=calibrated_sample, connection_mode=connection_mode,
                connected=connected, ts_us=ts_us)
        return self._broadcast_on_loop(transport, packet, targets)
    def get_status(self) -> dict[str, Any]:
        """Return thread-safe runtime telemetry for the DSU Motion UDP server."""
        now = time.monotonic()
        with self._state_lock:
            self._evict_expired_locked(now)
            return {
                "running": _is_transport_live(self._transport, self._loop), "host": self._host,
                "port": self._bound_port if self._bound_port is not None else self._port,
                "active_clients": len(self._clients), "packets_sent": self._packets_sent,
                "packets_received": self._packets_received,
                "bad_crc_dropped": self._bad_crc_dropped,
                "malformed_dropped": self._malformed_dropped,
                "clients_rejected": self._clients_rejected,
                "rate_limited_dropped": self._rate_limited_dropped,
                "connected_slots": [s.slot_id for s in self._slots if s.connected],
            }
__all__ = [
    "DSU_DEFAULT_HOST", "DSU_DEFAULT_PORT", "DSU_DEFAULT_SERVER_ID", "DSU_FORBIDDEN_PORT",
    "DSU_MAX_CLIENTS_CAP", "DSU_MAX_CLIENT_TTL_S", "DSU_MAX_DATAGRAM_BYTES", "DSU_MAX_SLOTS",
    "DSU_MSG_PAD_DATA", "DSU_MSG_PORTS_INFO", "DSU_MSG_VERSION", "DSU_PAD_DATA_PACKET_SIZE",
    "DSU_PROTOCOL_VERSION", "DSU_VIRTUAL_SLOT_MAC", "DSU_VIRTUAL_SLOT_MACS", "DsuClientPacket",
    "DsuMotionServer", "build_dsu_packet", "parse_dsu_client_packet",
]
