"""DSX v2 + v3.1+ Legacy UDP mod bridge (default 127.0.0.1:6969, Types 0..11).

NOTE: Proprietary `\\\\.\\pipe\\DSX.Mod.v1` pins Steam DSX's Authenticode certificate thumbprint
(0691743431BBA4BA653CFC51DB5AD257134B7FE3). This module implements the open DSX Legacy UDP
protocol with strict Pydantic schema validation, size limits, and Trigger Opcode Firewall.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import math
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Sequence
from typing import Any

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods._dsx_codec import (
    MAX_BASE64_AUDIO_CHARS,
    MAX_DSX_INSTRUCTIONS,
    MAX_DSX_PARAM_STR_LEN,
    MAX_DSX_PARAMS,
    MAX_UDP_PACKET_BYTES,
    DsxInstructionModel,
    DsxInstructionType,
    DsxPacketModel,
    DsxProcessResult,
    DsxTriggerMode,
    _as_bool_flag,
    _as_int,
    _build_status_reply,
    _normalize_dsx_json,
    _translate_custom_trigger,
    _validate_base64_audio_payload,
    _validate_ttl_seconds,
    process_dsx_packet,
    translate_dsx_trigger,
)
from dualsense_bridge.mods._fs_safe import scrub_windows_paths

DEFAULT_DSX_UDP_PORT: int = 6969
FORBIDDEN_DSX_UDP_PORT: int = 3240  # Reserved for RuDesktop / USB-IP — NEVER bind!
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_IPV6_ZONE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
_MAX_RECENT_EVENT_ERRORS: int = 4
_MAX_RECENT_ERROR_CHARS: int = 200
_LOGGER = logging.getLogger(__name__)

_UdpAddr = tuple[str, int] | tuple[str, int, int, int]


def _validate_udp_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or port < 0 or port > 65535:
        raise ValueError(f"DSX UDP port must be an int in [0, 65535], got {port!r}")
    if port == FORBIDDEN_DSX_UDP_PORT:
        raise ValueError(
            f"Port {FORBIDDEN_DSX_UDP_PORT} is reserved (RuDesktop/USB-IP) "
            "and forbidden for DSX UDP"
        )
    return port


def _validate_rate_limit(max_packets_per_sec: float, burst_capacity: int) -> tuple[float, int]:
    if (
        isinstance(max_packets_per_sec, bool)
        or not isinstance(max_packets_per_sec, (int, float))
        or not math.isfinite(max_packets_per_sec)
        or max_packets_per_sec <= 0.0
    ):
        raise ValueError(
            f"max_packets_per_sec must be finite and > 0, got {max_packets_per_sec!r}"
        )
    if (
        isinstance(burst_capacity, bool)
        or not isinstance(burst_capacity, int)
        or burst_capacity < 1
    ):
        raise ValueError(f"burst_capacity must be an int >= 1, got {burst_capacity!r}")
    return float(max_packets_per_sec), burst_capacity


def _is_loopback_peer(host: str) -> bool:
    """Return True iff host is a valid loopback IP (127.0.0.0/8, ::1, or ::ffff:127.x)."""
    if not isinstance(host, str) or not host:
        return False
    clean = host
    if "%" in host:
        if ":" not in host:
            return False
        addr_part, _, zone = host.partition("%")
        if not _IPV6_ZONE_RE.match(zone):
            return False
        clean = addr_part
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


def _format_peer(addr: _UdpAddr) -> str:
    clean_host = scrub_windows_paths(str(addr[0]), max_len=128)
    port_part = scrub_windows_paths(str(addr[1]), max_len=16)
    if ":" in clean_host:
        return f"[{clean_host}]:{port_part}"
    return f"{clean_host}:{port_part}"


def _format_recent_errors(errors: Sequence[str]) -> list[str]:
    trimmed = [
        scrub_windows_paths(err, max_len=_MAX_RECENT_ERROR_CHARS)
        for err in errors[:_MAX_RECENT_EVENT_ERRORS]
    ]
    extra = len(errors) - _MAX_RECENT_EVENT_ERRORS
    if extra > 0:
        trimmed.append(f"(+{extra} more)")
    return trimmed


def _consume_done_task_exception(task: asyncio.Task[None]) -> None:
    if not task.cancelled():
        with contextlib.suppress(BaseException):
            task.exception()


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant: {token}")


def _summarize_dsx_instructions(data: bytes) -> tuple[int, list[int]]:
    if len(data) > MAX_UDP_PACKET_BYTES:
        return 0, []
    try:
        raw_obj = json.loads(data.decode("utf-8"), parse_constant=_reject_json_constant)
        norm = _normalize_dsx_json(raw_obj)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return 0, []
    instrs = norm.get("instructions", [])
    types = [
        item["type"] for item in instrs
        if isinstance(item.get("type"), int) and not isinstance(item.get("type"), bool)
        and 0 <= item["type"] <= 65535
    ]
    return len(instrs), types


def _transport_is_closing(transport: asyncio.DatagramTransport | None) -> bool:
    if transport is None:
        return True
    checker = getattr(transport, "is_closing", None)
    return bool(checker()) if callable(checker) else False


class _DsxDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: DsxUdpServer) -> None:
        self._server = server
        self._transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: _UdpAddr) -> None:
        transport = self._transport
        if transport is not None and _transport_is_closing(transport):
            return
        reply = self._server.handle_datagram(data, addr)
        if (
            reply is not None
            and transport is not None
            and not _transport_is_closing(transport)
            and _is_loopback_peer(addr[0])
        ):
            try:
                transport.sendto(reply, addr)
            except OSError as exc:
                _LOGGER.warning(
                    "Failed sending DSX UDP status reply to %s: %s",
                    _format_peer(addr),
                    scrub_windows_paths(str(exc)),
                )

    def error_received(self, exc: Exception) -> None:
        if isinstance(exc, ConnectionResetError) or getattr(exc, "winerror", None) == 10054:
            _LOGGER.debug("DSX UDP transient peer reset: %s", scrub_windows_paths(str(exc)))
            return
        _LOGGER.warning("DSX UDP socket error: %s", scrub_windows_paths(str(exc)))

    def connection_lost(self, exc: Exception | None) -> None:
        transport = self._transport
        self._transport = None
        if exc is not None:
            _LOGGER.debug("DSX UDP transport closed with error: %s", scrub_windows_paths(str(exc)))
        self._server._on_transport_closed(transport)


class DsxUdpServer:
    """Asyncio local UDP server for DSX v2 + v3.1+ mods (default 127.0.0.1:6969)."""

    def __init__(
        self, engine: DualSenseWorkbenchEngine, *, host: str = "127.0.0.1",
        port: int = DEFAULT_DSX_UDP_PORT, ttl_seconds: float = 5.0,
        max_packets_per_sec: float = 500.0, burst_capacity: int = 200,
        on_packet_recorded: Callable[..., Any] | None = None,
        is_enabled: Callable[[], bool] | None = None,
    ) -> None:
        if host not in _LOOPBACK_HOSTS:
            raise ValueError(
                f"DSX UDP server must bind to a loopback address ({sorted(_LOOPBACK_HOSTS)}), "
                f"got {host!r}"
            )
        if on_packet_recorded is not None and not callable(on_packet_recorded):
            raise TypeError("on_packet_recorded must be callable or None")
        if is_enabled is not None and not callable(is_enabled):
            raise TypeError("is_enabled must be callable or None")
        self._engine, self._host = engine, host
        self._port = _validate_udp_port(port)
        self._ttl_seconds = _validate_ttl_seconds(ttl_seconds)
        self._max_pps, self._burst_cap = _validate_rate_limit(max_packets_per_sec, burst_capacity)
        self._state_lock, self._audio_sync_lock = threading.Lock(), threading.Lock()
        self._lifecycle_lock: asyncio.Lock | None = None
        self._lifecycle_lock_loop: asyncio.AbstractEventLoop | None = None
        self._transport: asyncio.DatagramTransport | None = None
        self._bound_port: int | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stopping = False
        self._packets_received = self._packets_rejected = self._blocked_opcodes = 0
        self._last_packet_ts: float | None = None
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=25)
        self._pending_audio_b64: str | None = None
        self._audio_worker_task: asyncio.Task[None] | None = None
        self._rl_tokens: float = float(self._burst_cap)
        self._rl_last_ts: float = time.monotonic()
        self._on_packet_recorded: Callable[..., Any] | None = on_packet_recorded
        self._wiretap_is_enabled: Callable[[], bool] | None = is_enabled

    def set_wiretap_callback(
        self, callback: Callable[..., Any] | None, *, is_enabled: Callable[[], bool] | None = None
    ) -> None:
        """Install or clear a thread-safe callback receiving sanitized DSX packet summaries."""
        if callback is not None and not callable(callback):
            raise TypeError("callback must be callable or None")
        if is_enabled is not None and not callable(is_enabled):
            raise TypeError("is_enabled must be callable or None")
        with self._state_lock:
            self._on_packet_recorded, self._wiretap_is_enabled = callback, is_enabled

    @property
    def bound_port(self) -> int | None:
        with self._state_lock:
            return self._bound_port
    @property
    def is_running(self) -> bool:
        with self._state_lock:
            return not _transport_is_closing(self._transport)
    def _on_transport_closed(self, transport: asyncio.DatagramTransport | None) -> None:
        with self._state_lock:
            if transport is not None and self._transport is transport:
                self._transport = self._bound_port = None
    def _get_lifecycle_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._lifecycle_lock is None or self._lifecycle_lock_loop is not loop:
            self._lifecycle_lock, self._lifecycle_lock_loop = asyncio.Lock(), loop
        return self._lifecycle_lock

    async def start(self) -> int:
        async with self._get_lifecycle_lock():
            with self._state_lock:
                if not _transport_is_closing(self._transport) and self._bound_port is not None:
                    return self._bound_port
            loop = asyncio.get_running_loop()
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _DsxDatagramProtocol(self),
                local_addr=(self._host, self._port),
            )
            sockname = transport.get_extra_info("sockname")
            bound_host = str(sockname[0]) if sockname else ""
            if not sockname or not _is_loopback_peer(bound_host):
                transport.close()
                raise ValueError(
                    f"DSX UDP server resolved to non-loopback bind address: {bound_host!r}"
                )
            bound_port = int(sockname[1])
            if bound_port == FORBIDDEN_DSX_UDP_PORT:
                transport.close()
                raise ValueError(
                    f"DSX UDP server bound to forbidden port {FORBIDDEN_DSX_UDP_PORT}"
                )
            with self._state_lock:
                self._transport = transport
                self._bound_port = bound_port
                self._loop = loop
            return bound_port

    async def stop(self) -> None:
        async with self._get_lifecycle_lock():
            with self._state_lock:
                self._stopping = True
                self._pending_audio_b64 = None
                transport = self._transport
                self._transport = None
                self._bound_port = None
            if transport is not None:
                transport.close()
            try:
                while True:
                    with self._state_lock:
                        task = self._audio_worker_task
                    if task is None:
                        break
                    if task.done():
                        _consume_done_task_exception(task)
                        break
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task
            finally:
                with self._state_lock:
                    self._audio_worker_task = None
                    self._pending_audio_b64 = None
                    self._loop = None
                    self._stopping = False

    def _ensure_audio_worker_on_loop(self) -> None:
        with self._state_lock:
            if self._stopping or self._pending_audio_b64 is None:
                return
            if self._audio_worker_task is not None and not self._audio_worker_task.done():
                return
            loop = self._loop
            if loop is not None and loop.is_running():
                self._audio_worker_task = loop.create_task(self._drain_base64_audio_worker())

    def _enqueue_base64_audio(self, payload: str) -> None:
        compact = _validate_base64_audio_payload(payload)
        try:
            running_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        run_sync = False
        with self._state_lock:
            if self._stopping:
                raise ValueError("DSX UDP server is stopping; rejected audio payload")
            srv_loop = self._loop
            if running_loop is not None and (srv_loop is None or running_loop is srv_loop):
                self._pending_audio_b64 = compact
                if self._audio_worker_task is None or self._audio_worker_task.done():
                    self._audio_worker_task = running_loop.create_task(
                        self._drain_base64_audio_worker()
                    )
            elif srv_loop is not None and srv_loop.is_running():
                self._pending_audio_b64 = compact
                try:
                    srv_loop.call_soon_threadsafe(self._ensure_audio_worker_on_loop)
                except RuntimeError:
                    self._pending_audio_b64 = None
                    run_sync = True
            else:
                run_sync = True

        if run_sync:
            with self._audio_sync_lock:
                self._engine.process_base64_haptic_audio(compact)

    def _run_audio_payload_sync(self, payload: str) -> None:
        with self._audio_sync_lock:
            self._engine.process_base64_haptic_audio(payload)

    async def _drain_base64_audio_worker(self) -> None:
        while True:
            with self._state_lock:
                if self._stopping or self._pending_audio_b64 is None:
                    return
                payload = self._pending_audio_b64
                self._pending_audio_b64 = None
            try:
                await asyncio.to_thread(self._run_audio_payload_sync, payload)
            except (ValueError, TypeError, OSError, RuntimeError) as exc:
                with self._state_lock:
                    self._packets_rejected += 1
                _LOGGER.debug(
                    "DSX async Type 10 audio processing failed: %s",
                    scrub_windows_paths(str(exc)),
                )
            except Exception as exc:
                with self._state_lock:
                    self._packets_rejected += 1
                _LOGGER.warning(
                    "Unexpected error in DSX Type 10 audio worker: %s",
                    scrub_windows_paths(str(exc)),
                )

    def _consume_rate_limit_locked(self) -> bool:
        now = time.monotonic()
        elapsed = max(0.0, now - self._rl_last_ts)
        self._rl_last_ts = now
        self._rl_tokens = min(float(self._burst_cap), self._rl_tokens + elapsed * self._max_pps)
        if self._rl_tokens < 1.0:
            return False
        self._rl_tokens -= 1.0
        return True

    def _get_active_wiretap_cb(self) -> Callable[..., Any] | None:
        with self._state_lock:
            cb, pred = self._on_packet_recorded, self._wiretap_is_enabled
        if cb is None:
            return None
        if pred is not None:
            try:
                if not bool(pred()):
                    return None
            except Exception as exc:
                _LOGGER.debug("DSX wiretap enabled check failed: %s", type(exc).__name__)
                return None
        return cb
    def _invoke_wiretap_cb(
        self, cb: Callable[..., Any] | None, *, instruction_count: int,
        instruction_types: Sequence[int], applied: int, errors: int, note: str = "",
    ) -> None:
        if cb is None:
            return
        try:
            cb(
                instruction_count=instruction_count, instruction_types=instruction_types,
                applied=applied, errors=errors, note=note,
            )
        except Exception as exc:
            _LOGGER.debug("DSX wiretap callback failed: %s", type(exc).__name__)
    def _admit_datagram(
        self, data: bytes, addr: _UdpAddr, peer_label: str, now_ts: float
    ) -> str | None:
        with self._state_lock:
            self._packets_received += 1
            self._last_packet_ts = now_ts
            if not _is_loopback_peer(addr[0]):
                self._packets_rejected += 1
                err_msg = scrub_windows_paths(
                    f"Rejected non-loopback DSX UDP peer: {addr[0]}",
                    max_len=_MAX_RECENT_ERROR_CHARS,
                )
                self._recent_events.appendleft({
                    "ts": now_ts, "peer": peer_label, "bytes": len(data),
                    "applied": 0, "blocked_opcodes": 0, "errors": [err_msg],
                })
                return "non_loopback"
            if not self._consume_rate_limit_locked():
                self._packets_rejected += 1
                return "rate_limited"
            return None

    def handle_datagram(self, data: bytes, addr: _UdpAddr) -> bytes | None:
        peer_label, now_ts = _format_peer(addr), round(time.time(), 3)
        reject_reason = self._admit_datagram(data, addr, peer_label, now_ts)
        if reject_reason is not None:
            if reject_reason == "non_loopback":
                _LOGGER.warning("Rejected non-loopback DSX UDP peer: %s", peer_label)
                note = "non_loopback_rejected"
            else:
                _LOGGER.debug("Rate-limited DSX UDP datagram from %s", peer_label)
                note = "rate_limited"
            self._invoke_wiretap_cb(
                self._get_active_wiretap_cb(), instruction_count=0, instruction_types=[],
                applied=0, errors=1, note=note,
            )
            return None
        result = process_dsx_packet(
            data, self._engine, ttl_seconds=self._ttl_seconds,
            on_base64_audio=self._enqueue_base64_audio,
        )
        with self._state_lock:
            self._blocked_opcodes += result.blocked_opcodes
            if result.errors and result.applied_count == 0:
                self._packets_rejected += 1
            self._recent_events.appendleft({
                "ts": now_ts, "peer": peer_label, "bytes": len(data),
                "applied": result.applied_count, "blocked_opcodes": result.blocked_opcodes,
                "errors": _format_recent_errors(result.errors),
            })
        if (cb := self._get_active_wiretap_cb()) is not None:
            cnt, types = _summarize_dsx_instructions(data)
            note = (
                f"blocked_opcodes={result.blocked_opcodes}" if result.blocked_opcodes
                else ("packet_errors" if result.errors else "")
            )
            self._invoke_wiretap_cb(
                cb, instruction_count=cnt, instruction_types=types,
                applied=result.applied_count, errors=len(result.errors), note=note,
            )
        return json.dumps(result.status_reply).encode("utf-8") if result.status_reply else None
    def get_stats(self) -> dict[str, Any]:
        with self._state_lock:
            return {
                "running": not _transport_is_closing(self._transport), "host": self._host,
                "port": self._bound_port or self._port, "packets_received": self._packets_received,
                "packets_rejected": self._packets_rejected,
                "blocked_opcodes": self._blocked_opcodes,
                "last_packet_ts": self._last_packet_ts, "recent_events": list(self._recent_events),
            }


__all__ = [
    "DEFAULT_DSX_UDP_PORT", "FORBIDDEN_DSX_UDP_PORT", "MAX_BASE64_AUDIO_CHARS",
    "MAX_DSX_INSTRUCTIONS", "MAX_DSX_PARAMS", "MAX_DSX_PARAM_STR_LEN", "MAX_UDP_PACKET_BYTES",
    "DsxInstructionModel", "DsxInstructionType", "DsxPacketModel", "DsxProcessResult",
    "DsxTriggerMode", "DsxUdpServer", "_DsxDatagramProtocol", "_as_bool_flag", "_as_int",
    "_build_status_reply", "_is_loopback_peer", "_normalize_dsx_json",
    "_translate_custom_trigger", "_validate_base64_audio_payload", "process_dsx_packet",
    "translate_dsx_trigger",
]
