"""DSX v2 + v3.1+ Legacy UDP mod bridge (default 127.0.0.1:6969, Types 0..11).

NOTE: Proprietary `\\\\.\\pipe\\DSX.Mod.v1` pins Steam DSX's Authenticode certificate thumbprint
(0691743431BBA4BA653CFC51DB5AD257134B7FE3). This module implements the open DSX Legacy UDP
protocol with strict Pydantic schema validation, size limits, and Trigger Opcode Firewall.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import threading
import time
from collections import deque
from collections.abc import Callable, Sequence
from typing import Any

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods._dsx_codec import (
    _MAX_RECENT_ERROR_CHARS,
    FORBIDDEN_DSX_UDP_PORT,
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
    _format_peer,
    _format_recent_errors,
    _is_loopback_peer,
    _is_safe_reply_port,
    _normalize_dsx_json,
    _parse_finite_float,
    _reject_json_constant,
    _translate_custom_trigger,
    _transport_is_closing,
    _UdpAddr,
    _validate_base64_audio_payload,
    _validate_rate_limit,
    _validate_ttl_seconds,
    _validate_udp_port,
    process_dsx_packet,
    translate_dsx_trigger,
)
from dualsense_bridge.mods._fs_safe import scrub_windows_paths

DEFAULT_DSX_UDP_PORT: int = 6969
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SHED_WIRETAP_INTERVAL_S: float = 1.0
_LOGGER = logging.getLogger(__name__)


def _consume_done_task_exception(task: asyncio.Task[None]) -> None:
    if not task.cancelled():
        with contextlib.suppress(BaseException):
            task.exception()


def _summarize_dsx_instructions(data: bytes) -> tuple[int, list[int]]:
    if len(data) > MAX_UDP_PACKET_BYTES:
        return 0, []
    try:
        raw_obj = json.loads(
            data.decode("utf-8"),
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
        )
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


class _DsxDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: DsxUdpServer, *, active: bool = True) -> None:
        self._server = server
        self._transport: asyncio.DatagramTransport | None = None
        self._active = active

    def activate(self) -> None:
        self._active = True

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: _UdpAddr) -> None:
        if not self._active:
            return
        transport = self._transport
        if transport is not None and _transport_is_closing(transport):
            return
        reply = self._server.handle_datagram(data, addr)
        if (
            reply is not None
            and transport is not None
            and not _transport_is_closing(transport)
            and len(addr) >= 2
            and _is_loopback_peer(addr[0])
            and _is_safe_reply_port(addr[1], self._server.bound_port)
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
        if not isinstance(host, str) or host not in _LOOPBACK_HOSTS:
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
        self._wiretap_shed_last: dict[str, float] = {}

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
            self._wiretap_shed_last.clear()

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
            protocol = _DsxDatagramProtocol(self, active=False)
            transport, _ = await loop.create_datagram_endpoint(
                lambda: protocol,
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
            protocol.activate()
            return bound_port

    async def _cancel_audio_worker(self) -> None:
        running_loop = asyncio.get_running_loop()
        while True:
            with self._state_lock:
                task = self._audio_worker_task
            if task is None:
                return
            if task.done():
                _consume_done_task_exception(task)
                return
            task.add_done_callback(_consume_done_task_exception)
            task_loop = task.get_loop()
            if task_loop is not running_loop:
                with contextlib.suppress(RuntimeError):
                    task_loop.call_soon_threadsafe(task.cancel)
                return
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                cur = asyncio.current_task()
                if cur is not None and cur.cancelling() > 0:
                    raise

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
                await self._cancel_audio_worker()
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
                task = loop.create_task(self._drain_base64_audio_worker())
                task.add_done_callback(_consume_done_task_exception)
                self._audio_worker_task = task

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
                    task = running_loop.create_task(self._drain_base64_audio_worker())
                    task.add_done_callback(_consume_done_task_exception)
                    self._audio_worker_task = task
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

    def _should_emit_shed_wiretap(self, note: str) -> bool:
        now = time.monotonic()
        with self._state_lock:
            last = self._wiretap_shed_last.get(note)
            if last is not None and (now - last) < _SHED_WIRETAP_INTERVAL_S:
                return False
            self._wiretap_shed_last[note] = now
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
        self, data: bytes, addr: _UdpAddr, now_ts: float
    ) -> tuple[str | None, str | None]:
        with self._state_lock:
            self._packets_received += 1
            self._last_packet_ts = now_ts
            if not _is_loopback_peer(addr[0]):
                self._packets_rejected += 1
                peer_label = _format_peer(addr)
                err_msg = scrub_windows_paths(
                    f"Rejected non-loopback DSX UDP peer: {addr[0]}",
                    max_len=_MAX_RECENT_ERROR_CHARS,
                )
                self._recent_events.appendleft({
                    "ts": now_ts, "peer": peer_label, "bytes": len(data),
                    "applied": 0, "blocked_opcodes": 0, "errors": [err_msg],
                })
                return "non_loopback", peer_label
            if (
                len(addr) >= 2
                and not isinstance(addr[1], bool)
                and addr[1] == FORBIDDEN_DSX_UDP_PORT
            ):
                self._packets_rejected += 1
                peer_label = _format_peer(addr)
                err_msg = f"Rejected forbidden DSX UDP port {FORBIDDEN_DSX_UDP_PORT}"
                self._recent_events.appendleft({
                    "ts": now_ts, "peer": peer_label, "bytes": len(data),
                    "applied": 0, "blocked_opcodes": 0, "errors": [err_msg],
                })
                return "forbidden_port", peer_label
            if not self._consume_rate_limit_locked():
                self._packets_rejected += 1
                return "rate_limited", None
            return None, None

    def _handle_rejected_datagram(
        self, reject_reason: str, addr: _UdpAddr, peer_label: str | None
    ) -> None:
        if reject_reason == "non_loopback":
            _LOGGER.warning("Rejected non-loopback DSX UDP peer: %s", peer_label)
            note = "non_loopback_rejected"
        elif reject_reason == "forbidden_port":
            _LOGGER.warning(
                "Rejected forbidden DSX UDP port %d from %s", FORBIDDEN_DSX_UDP_PORT, peer_label
            )
            note = "forbidden_port_3240"
        else:
            if _LOGGER.isEnabledFor(logging.DEBUG):
                _LOGGER.debug("Rate-limited DSX UDP datagram from %s", _format_peer(addr))
            note = "rate_limited"
        cb = self._get_active_wiretap_cb()
        if cb is not None and self._should_emit_shed_wiretap(note):
            self._invoke_wiretap_cb(
                cb, instruction_count=0, instruction_types=[], applied=0, errors=1, note=note
            )

    def handle_datagram(self, data: bytes, addr: _UdpAddr) -> bytes | None:
        now_ts = round(time.time(), 3)
        reject_reason, peer_label = self._admit_datagram(data, addr, now_ts)
        if reject_reason is not None:
            self._handle_rejected_datagram(reject_reason, addr, peer_label)
            return None
        peer_str = _format_peer(addr)
        result = process_dsx_packet(
            data, self._engine, ttl_seconds=self._ttl_seconds,
            on_base64_audio=self._enqueue_base64_audio,
        )
        with self._state_lock:
            self._blocked_opcodes += result.blocked_opcodes
            if result.errors and result.applied_count == 0:
                self._packets_rejected += 1
            self._recent_events.appendleft({
                "ts": now_ts, "peer": peer_str, "bytes": len(data),
                "applied": result.applied_count, "blocked_opcodes": result.blocked_opcodes,
                "errors": _format_recent_errors(result.errors),
            })
        if (cb := self._get_active_wiretap_cb()) is not None:
            if result.instruction_count is not None:
                cnt, types = result.instruction_count, list(result.instruction_types)
            else:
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
                "last_packet_ts": self._last_packet_ts,
                "recent_events": [
                    {**ev, "errors": list(ev["errors"])} for ev in self._recent_events
                ],
            }


__all__ = [
    "DEFAULT_DSX_UDP_PORT", "FORBIDDEN_DSX_UDP_PORT", "MAX_BASE64_AUDIO_CHARS",
    "MAX_DSX_INSTRUCTIONS", "MAX_DSX_PARAMS", "MAX_DSX_PARAM_STR_LEN", "MAX_UDP_PACKET_BYTES",
    "DsxInstructionModel", "DsxInstructionType", "DsxPacketModel", "DsxProcessResult",
    "DsxTriggerMode", "DsxUdpServer", "_DsxDatagramProtocol", "_as_bool_flag", "_as_int",
    "_build_status_reply", "_format_peer", "_is_loopback_peer", "_is_safe_reply_port",
    "_normalize_dsx_json", "_translate_custom_trigger", "_validate_base64_audio_payload",
    "process_dsx_packet", "translate_dsx_trigger",
]
