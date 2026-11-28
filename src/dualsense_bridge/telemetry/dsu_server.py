"""CemuHook / DSU v1001 Motion UDP server (default 127.0.0.1:26760, Layer 2)."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import math
import re
import struct
import threading
import time
import zlib
from dataclasses import dataclass
from typing import Any

from dualsense_bridge.protocol.calibration import (
    SENSOR_TIMESTAMP_TICKS_PER_US,
    ImuCalibration,
    calibrate_input_state,
)
from dualsense_bridge.protocol.reports import InputState
from dualsense_bridge.transport.base import ConnectionMode

DSU_DEFAULT_HOST, DSU_DEFAULT_PORT, DSU_FORBIDDEN_PORT = "127.0.0.1", 26760, 3240
DSU_PROTOCOL_VERSION, DSU_DEFAULT_SERVER_ID = 1001, 0x44533501
DSU_MSG_VERSION, DSU_MSG_PORTS_INFO, DSU_MSG_PAD_DATA = 0x100000, 0x100001, 0x100002
DSU_VIRTUAL_SLOT_MAC = b"\x00\x00\x00\x00\x00\x01"
DSU_MAX_DATAGRAM_BYTES, DSU_PAD_DATA_PACKET_SIZE = 1024, 100

_DSU_HEADER, _DSU_PORT_INFO = struct.Struct("<4sHHIII"), struct.Struct("<BBBB6sBB")
_DSU_PAD_BODY = struct.Struct("<BBBB6sBBIBBBB4B12BBBHHBBHHQ6f")
_DSU_CLIENT_PAD_REQ = struct.Struct("<BB6s")
_DSU_U16, _DSU_U32, _DSU_I32 = struct.Struct("<H"), struct.Struct("<I"), struct.Struct("<i")
_IPV6_ZONE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
_VALID_CONN_MODES: frozenset[str] = frozenset({"usb", "bluetooth", "mock"})
_BAT_STEPS = ((10, 0x01), (30, 0x02), (60, 0x03), (90, 0x04))
_F32_CLAMP = 1.0e6
_UdpAddr = tuple[str, int] | tuple[str, int, int, int]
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
    flags: int
    slot: int
    mac: bytes
    last_seen: float


def _is_loopback_peer(host: str) -> bool:
    if not isinstance(host, str) or not host:
        return False
    clean, sep, zone = host.partition("%")
    if sep and (":" not in host or not _IPV6_ZONE_RE.match(zone)):
        return False
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False
    mapped = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) else None
    return mapped.is_loopback if mapped is not None else ip.is_loopback


def _validate_u32(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int (not bool), got {type(value).__name__}")
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"{name} must be in [0, 0xFFFFFFFF], got {value}")
    return value


def _validate_server_config(
    host: str, port: int, allow_non_loopback: bool, max_clients: int, client_ttl_s: float
) -> tuple[str, int, int, float]:
    if not isinstance(allow_non_loopback, bool):
        raise TypeError("allow_non_loopback must be bool")
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be a non-empty string")
    clean_host = host.strip()
    is_local = clean_host.lower() == "localhost" or _is_loopback_peer(clean_host)
    if not allow_non_loopback and not is_local:
        raise ValueError(f"Non-loopback DSU host rejected without allow_non_loopback: {host!r}")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError(f"DSU port must be an int in [1, 65535], got {port!r}")
    if port == DSU_FORBIDDEN_PORT:
        raise ValueError(f"Port {DSU_FORBIDDEN_PORT} is forbidden (reserved for RuDesktop)")
    if isinstance(max_clients, bool) or not isinstance(max_clients, int) or max_clients < 1:
        raise ValueError(f"max_clients must be an int >= 1, got {max_clients!r}")
    is_num = not isinstance(client_ttl_s, bool) and isinstance(client_ttl_s, (int, float))
    if not is_num or not math.isfinite(client_ttl_s) or client_ttl_s <= 0.0:
        raise ValueError(f"client_ttl_s must be finite and > 0, got {client_ttl_s!r}")
    return clean_host, port, max_clients, float(client_ttl_s)


def _safe_f32(value: float) -> float:
    clamped = max(-_F32_CLAMP, min(_F32_CLAMP, value)) if math.isfinite(value) else 0.0
    return 0.0 if clamped == 0.0 else clamped


def _transport_is_closing(transport: asyncio.DatagramTransport | None) -> bool:
    checker = getattr(transport, "is_closing", None) if transport is not None else None
    return True if transport is None else (bool(checker()) if callable(checker) else False)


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
    du, dr, dd, dl = d in (0, 1, 7), d in (1, 2, 3), d in (3, 4, 5), d in (5, 6, 7)
    sqr, cro, cir, tri = bool(b0 & 0x10), bool(b0 & 0x20), bool(b0 & 0x40), bool(b0 & 0x80)
    l1, r1, l2_d, r2_d = bool(b1 & 0x01), bool(b1 & 0x02), bool(b1 & 0x04), bool(b1 & 0x08)
    dsu_b1 = (
        (0x01 if (b1 & 0x10) else 0) | (0x02 if (b1 & 0x40) else 0) | (0x04 if (b1 & 0x80) else 0)
        | (0x08 if (b1 & 0x20) else 0) | (0x10 if du else 0) | (0x20 if dr else 0)
        | (0x40 if dd else 0) | (0x80 if dl else 0)
    )
    dsu_b2 = (
        (0x01 if l2_d else 0) | (0x02 if r2_d else 0) | (0x04 if l1 else 0) | (0x08 if r1 else 0)
        | (0x10 if tri else 0) | (0x20 if cir else 0) | (0x40 if cro else 0) | (0x80 if sqr else 0)
    )
    analog = (
        255 if dl else 0, 255 if dd else 0, 255 if dr else 0, 255 if du else 0,
        255 if sqr else 0, 255 if cro else 0, 255 if cir else 0, 255 if tri else 0,
        255 if r1 else 0, 255 if l1 else 0, state.r2 & 0xFF, state.l2 & 0xFF,
    )
    return dsu_b1, dsu_b2, int(bool(b2 & 0x01)), int(bool(b2 & 0x02)), analog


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


def parse_dsu_client_packet(datagram: bytes) -> DsuClientPacket:
    """Validate and decode an incoming CemuHook DSU client packet (`DSUC`)."""
    if not isinstance(datagram, (bytes, bytearray, memoryview)):
        raise TypeError(f"datagram must be bytes-like, got {type(datagram).__name__}")
    raw = bytes(datagram)
    if len(raw) < 20 or len(raw) > DSU_MAX_DATAGRAM_BYTES:
        raise ValueError(f"DSU datagram length out of bounds [20, {DSU_MAX_DATAGRAM_BYTES}]")
    magic, version, payload_len, actual_crc, client_id, msg_type = _DSU_HEADER.unpack_from(raw, 0)
    if magic != b"DSUC" or version != DSU_PROTOCOL_VERSION:
        raise ValueError(f"Invalid DSU header magic={magic!r} version={version}")
    if payload_len < 4 or 16 + payload_len != len(raw):
        raise ValueError(f"DSU length mismatch: declared {payload_len}, total {len(raw)}")
    check_buf = bytearray(raw)
    check_buf[8:12] = b"\x00\x00\x00\x00"
    if (zlib.crc32(check_buf) & 0xFFFFFFFF) != actual_crc:
        raise ValueError("DSU client packet CRC-32 verification failed")
    return DsuClientPacket(version, client_id, msg_type, raw[20:])


def _subscriber_matches_slot0(sub: _DsuSubscriber) -> bool:
    return (
        sub.flags == 0
        or bool((sub.flags & 0x01) and sub.slot == 0)
        or bool((sub.flags & 0x02) and sub.mac == DSU_VIRTUAL_SLOT_MAC)
    )


class _DsuDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: DsuMotionServer, closed_event: asyncio.Event | None = None) -> None:
        self._server, self._closed_event = server, closed_event
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: _UdpAddr) -> None:
        if (transport := self._transport) is None or _transport_is_closing(transport):
            return
        for reply in self._server._handle_datagram(data, addr):
            self._server._send_to_peer(transport, reply, addr)

    def error_received(self, exc: Exception) -> None:
        is_reset = isinstance(exc, ConnectionResetError) or getattr(exc, "winerror", None) == 10054
        (logger.debug if is_reset else logger.warning)("DSU UDP socket error: %s", exc)

    def connection_lost(self, exc: Exception | None) -> None:
        transport, self._transport = self._transport, None
        if exc is not None:
            logger.debug("DSU UDP transport closed with error: %s", exc)
        self._server._on_transport_closed(transport)
        if self._closed_event is not None:
            self._closed_event.set()


class DsuMotionServer:
    """Asyncio CemuHook / DSU v1001 UDP motion server (default 127.0.0.1:26760)."""

    def __init__(
        self, *, host: str = DSU_DEFAULT_HOST, port: int = DSU_DEFAULT_PORT,
        allow_non_loopback: bool = False, max_clients: int = 16,
        client_ttl_s: float = 5.0, server_id: int = DSU_DEFAULT_SERVER_ID,
    ) -> None:
        self._host, self._port, self._max_clients, self._client_ttl_s = _validate_server_config(
            host, port, allow_non_loopback, max_clients, client_ttl_s
        )
        self._allow_non_loopback = allow_non_loopback
        self._server_id = _validate_u32("server_id", server_id)
        self._state_lock = threading.Lock()
        self._lifecycle_lock: asyncio.Lock | None = None
        self._lifecycle_loop: asyncio.AbstractEventLoop | None = None
        self._transport: asyncio.DatagramTransport | None = None
        self._bound_port: int | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._closed_event: asyncio.Event | None = None
        self._clients: dict[_UdpAddr, _DsuSubscriber] = {}
        self._packets_sent = self._packets_received = self._bad_crc_dropped = 0
        self._packet_counter = self._unwrapped_sensor_ticks = 0
        self._last_raw_sensor_ts: int | None = None
        self._latest_state: InputState | None = None
        self._latest_calibration: ImuCalibration | None = None
        self._connection_mode: ConnectionMode = "usb"
        self._connected = False

    def _get_lifecycle_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._lifecycle_lock is None or self._lifecycle_loop is not loop:
            self._lifecycle_lock, self._lifecycle_loop = asyncio.Lock(), loop
        return self._lifecycle_lock

    def _on_transport_closed(self, transport: asyncio.DatagramTransport | None) -> None:
        with self._state_lock:
            if transport is not None and self._transport is transport:
                self._transport = self._bound_port = self._loop = self._closed_event = None

    async def start(self) -> int:
        """Bind UDP socket and begin serving CemuHook/DSU requests."""
        async with self._get_lifecycle_lock():
            with self._state_lock:
                if not _transport_is_closing(self._transport) and self._bound_port is not None:
                    return self._bound_port
            loop, closed_evt = asyncio.get_running_loop(), asyncio.Event()
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _DsuDatagramProtocol(self, closed_evt), local_addr=(self._host, self._port)
            )
            sock = transport.get_extra_info("sockname")
            b_host, b_port = (str(sock[0]), int(sock[1])) if sock else ("", 0)
            if not sock or (not self._allow_non_loopback and not _is_loopback_peer(b_host)):
                transport.close()
                raise ValueError(f"DSU server resolved to non-loopback address: {b_host!r}")
            if b_port == DSU_FORBIDDEN_PORT:
                transport.close()
                raise ValueError(f"DSU server bound to forbidden port {DSU_FORBIDDEN_PORT}")
            with self._state_lock:
                self._transport, self._bound_port = transport, b_port
                self._loop, self._closed_event = loop, closed_evt
            return b_port

    async def stop(self) -> None:
        """Close the UDP socket, await protocol shutdown, and clear client subscriptions."""
        async with self._get_lifecycle_lock():
            with self._state_lock:
                transport, closed_evt = self._transport, self._closed_event
                self._transport = self._bound_port = self._loop = self._closed_event = None
                self._clients.clear()
            if transport is not None:
                transport.close()
                if closed_evt is not None:
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(closed_evt.wait(), timeout=1.0)

    def _evict_expired_locked(self, now: float) -> None:
        ttl = self._client_ttl_s
        for addr in [a for a, sub in self._clients.items() if (now - sub.last_seen) > ttl]:
            del self._clients[addr]

    def _build_port_info_packet_locked(self, slot: int) -> bytes:
        active = slot == 0 and self._connected
        st = 2 if active else 0
        conn = (2 if self._connection_mode == "bluetooth" else 1) if active else 0
        mac = DSU_VIRTUAL_SLOT_MAC if active else b"\x00\x00\x00\x00\x00\x00"
        bat = _encode_dsu_battery(self._latest_state, active)
        pay = _DSU_PORT_INFO.pack(slot, st, st, conn, mac, bat, 0)
        return build_dsu_packet(DSU_MSG_PORTS_INFO, pay, server_id=self._server_id)

    def _build_pad_data_packet_locked(self, state: InputState) -> bytes:
        conn = (2 if self._connection_mode == "bluetooth" else 1) if self._connected else 0
        st, bat = (2 if self._connected else 0), _encode_dsu_battery(state, self._connected)
        cnt = self._packet_counter
        self._packet_counter = (cnt + 1) & 0xFFFFFFFF
        b1, b2, home, touch_btn, analog = _encode_dsu_buttons(state)
        cal = calibrate_input_state(state, self._latest_calibration)
        ts_us = (self._unwrapped_sensor_ticks // SENSOR_TIMESTAMP_TICKS_PER_US) & 0xFFFFFFFFFFFFFFFF
        t0, t1 = state.touch_0, state.touch_1
        pay = _DSU_PAD_BODY.pack(
            0, st, st, conn, DSU_VIRTUAL_SLOT_MAC, bat, int(self._connected), cnt, b1, b2, home,
            touch_btn, state.lx & 0xFF, (255 - state.ly) & 0xFF, state.rx & 0xFF,
            (255 - state.ry) & 0xFF, *analog, int(t0.active), t0.contact_id & 0x7F, t0.x & 0xFFFF,
            t0.y & 0xFFFF, int(t1.active), t1.contact_id & 0x7F, t1.x & 0xFFFF, t1.y & 0xFFFF,
            ts_us, *(_safe_f32(v) for v in (*cal.accel_g, *cal.gyro_dps)),
        )
        return build_dsu_packet(DSU_MSG_PAD_DATA, pay, server_id=self._server_id)

    def _drop_bad_packet(self) -> list[bytes]:
        with self._state_lock:
            self._bad_crc_dropped += 1
        return []

    def _handle_datagram(self, data: bytes, addr: _UdpAddr) -> list[bytes]:
        if not self._allow_non_loopback and not _is_loopback_peer(addr[0]):
            return []
        with self._state_lock:
            self._packets_received += 1
        try:
            pkt = parse_dsu_client_packet(data)
        except ValueError:
            return self._drop_bad_packet()
        if pkt.msg_type == DSU_MSG_VERSION:
            ver = _DSU_U16.pack(DSU_PROTOCOL_VERSION)
            return [build_dsu_packet(DSU_MSG_VERSION, ver, self._server_id)]
        if pkt.msg_type == DSU_MSG_PORTS_INFO:
            count = int(_DSU_I32.unpack_from(pkt.payload, 0)[0]) if len(pkt.payload) >= 4 else -1
            if count < 0 or count > 4 or len(pkt.payload) < 4 + count:
                return self._drop_bad_packet()
            slots = [s for s in pkt.payload[4 : 4 + count] if s <= 3]
            with self._state_lock:
                return [self._build_port_info_packet_locked(s) for s in slots]
        if pkt.msg_type == DSU_MSG_PAD_DATA:
            return self._handle_pad_subscribe(pkt.payload, addr)
        return []

    def _handle_pad_subscribe(self, payload: bytes, addr: _UdpAddr) -> list[bytes]:
        if len(payload) < 8:
            return self._drop_bad_packet()
        flags, slot, mac = _DSU_CLIENT_PAD_REQ.unpack_from(payload, 0)
        if (flags & ~0x03) != 0 or ((flags & 0x01) and slot > 3):
            return self._drop_bad_packet()
        now = time.monotonic()
        with self._state_lock:
            self._evict_expired_locked(now)
            if (sub := self._clients.get(addr)) is not None:
                sub.flags, sub.slot, sub.mac, sub.last_seen = flags, slot, mac, now
            elif len(self._clients) < self._max_clients:
                sub = _DsuSubscriber(flags=flags, slot=slot, mac=mac, last_seen=now)
                self._clients[addr] = sub
            else:
                return []
            if self._connected and self._latest_state and _subscriber_matches_slot0(sub):
                return [self._build_pad_data_packet_locked(self._latest_state)]
        return []

    def _send_to_peer(
        self, transport: asyncio.DatagramTransport, packet: bytes, addr: _UdpAddr
    ) -> bool:
        if _transport_is_closing(transport):
            return False
        try:
            transport.sendto(packet, addr)
        except (OSError, RuntimeError) as exc:
            logger.debug("DSU UDP sendto skipped: %s", exc)
            return False
        with self._state_lock:
            self._packets_sent += 1
        return True

    def _broadcast_on_loop(
        self, transport: asyncio.DatagramTransport, packet: bytes, targets: list[_UdpAddr]
    ) -> int:
        return sum(1 for addr in targets if self._send_to_peer(transport, packet, addr))

    def _dispatch_broadcast(
        self, transport: asyncio.DatagramTransport, loop: asyncio.AbstractEventLoop | None,
        packet: bytes, targets: list[_UdpAddr],
    ) -> int:
        if loop is not None:
            with contextlib.suppress(RuntimeError):
                if asyncio.get_running_loop() is loop:
                    return self._broadcast_on_loop(transport, packet, targets)
            try:
                loop.call_soon_threadsafe(self._broadcast_on_loop, transport, packet, targets)
                return len(targets)
            except RuntimeError:
                return 0
        return self._broadcast_on_loop(transport, packet, targets)

    def push_input_state(
        self, state: InputState, *, calibration: ImuCalibration | None = None,
        connection_mode: ConnectionMode = "usb", connected: bool = True,
    ) -> int:
        """Encode latest calibrated DualSense state and broadcast to active DSU subscribers."""
        if not isinstance(state, InputState) or not isinstance(connected, bool):
            raise TypeError("state must be InputState and connected must be bool")
        if calibration is not None and not isinstance(calibration, ImuCalibration):
            raise TypeError("calibration must be ImuCalibration or None")
        if connection_mode not in _VALID_CONN_MODES:
            raise ValueError(f"Invalid connection_mode: {connection_mode!r}")
        now, raw_ts = time.monotonic(), int(state.sensor_timestamp) & 0xFFFFFFFF
        with self._state_lock:
            prev_ts, ticks = self._last_raw_sensor_ts, self._unwrapped_sensor_ticks
            self._unwrapped_sensor_ticks = (
                raw_ts if prev_ts is None else ticks + ((raw_ts - prev_ts) & 0xFFFFFFFF)
            )
            self._last_raw_sensor_ts, self._latest_state = raw_ts, state
            self._latest_calibration = calibration
            self._connection_mode, self._connected = connection_mode, connected
            self._evict_expired_locked(now)
            transport, loop = self._transport, self._loop
            targets = [a for a, s in self._clients.items() if _subscriber_matches_slot0(s)]
            if not targets or transport is None or _transport_is_closing(transport):
                return 0
            packet = self._build_pad_data_packet_locked(state)
        return self._dispatch_broadcast(transport, loop, packet, targets)

    def get_status(self) -> dict[str, Any]:
        """Return thread-safe runtime telemetry for the DSU Motion UDP server."""
        now = time.monotonic()
        with self._state_lock:
            self._evict_expired_locked(now)
            return {
                "running": not _transport_is_closing(self._transport), "host": self._host,
                "port": self._bound_port if self._bound_port is not None else self._port,
                "active_clients": len(self._clients), "packets_sent": self._packets_sent,
                "packets_received": self._packets_received,
                "bad_crc_dropped": self._bad_crc_dropped,
            }


__all__ = [
    "DSU_DEFAULT_HOST", "DSU_DEFAULT_PORT", "DSU_DEFAULT_SERVER_ID", "DSU_FORBIDDEN_PORT",
    "DSU_MAX_DATAGRAM_BYTES", "DSU_MSG_PAD_DATA", "DSU_MSG_PORTS_INFO", "DSU_MSG_VERSION",
    "DSU_PAD_DATA_PACKET_SIZE", "DSU_PROTOCOL_VERSION", "DSU_VIRTUAL_SLOT_MAC",
    "DsuClientPacket", "DsuMotionServer", "build_dsu_packet", "parse_dsu_client_packet",
]
