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
from typing import TYPE_CHECKING, Any

from dualsense_bridge.doctor._fs_primitives import scrub_windows_paths
from dualsense_bridge.mods._dsx_codec import (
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
    _translate_custom_trigger,
    _UdpAddr,
    _validate_base64_audio_payload,
    _validate_rate_limit,
    _validate_ttl_seconds,
    _validate_udp_port,
    process_dsx_packet,
    translate_dsx_trigger,
)
from dualsense_bridge.mods._dsx_transport import (
    _close_raw_socket,
    _consume_done_task_exception,
    _CrossLoopGate,
    _DsxDatagramProtocol,
    _is_transport_live,
    teardown_transport,
)
from dualsense_bridge.mods._dsx_transport import (
    bind_loopback_datagram as bind_loopback_datagram,
)

if TYPE_CHECKING:
    from dualsense_bridge.core.engine import DualSenseWorkbenchEngine

DEFAULT_DSX_UDP_PORT: int = 6969
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SHED_WIRETAP_INTERVAL_S: float = 1.0
_TRANSPORT_CLOSE_TIMEOUT_S: float = 1.0
_LOGGER = logging.getLogger(__name__)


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
        self._lifecycle = _CrossLoopGate(self._state_lock)
        self._lifecycle_gen: int = 0
        self._transport: asyncio.DatagramTransport | None = None
        self._protocol: _DsxDatagramProtocol | None = None
        self._bound_port: int | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stopping = False
        self._pending_stops: int = 0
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

    def __del__(self) -> None:
        transport = getattr(self, "_transport", None)
        if transport is not None:
            self._transport = None
            _close_raw_socket(transport)

    @property
    def bound_port(self) -> int | None:
        with self._state_lock:
            return self._bound_port

    @property
    def is_running(self) -> bool:
        with self._state_lock:
            return _is_transport_live(self._transport, self._loop)

    @property
    def ttl_seconds(self) -> float:
        with self._state_lock:
            return self._ttl_seconds

    def set_ttl_seconds(self, ttl_seconds: float) -> float:
        """Thread-safely update DSX UDP override TTL (0.0 = sticky until game exit/reset)."""
        validated = _validate_ttl_seconds(ttl_seconds)
        with self._state_lock:
            self._ttl_seconds = validated
            return self._ttl_seconds

    def on_active_game_changed(
        self, prev_game_id: str | None, next_game_id: str | None
    ) -> bool:
        """Clear sticky (TTL=0) MOD_UDP overrides when an active game exits or switches."""
        with self._state_lock:
            sticky = self._ttl_seconds == 0.0
        if not sticky or not prev_game_id or prev_game_id == next_game_id:
            return False
        self._engine.reset_mod_override()
        return True

    def _on_transport_closed(self, transport: asyncio.DatagramTransport | None) -> None:
        with self._state_lock:
            if transport is not None and self._transport is transport:
                self._transport = self._protocol = self._bound_port = None

    async def _teardown_transport(
        self, transport: asyncio.DatagramTransport | None, protocol: _DsxDatagramProtocol | None,
        owner_loop: asyncio.AbstractEventLoop | None, running_loop: asyncio.AbstractEventLoop,
    ) -> None:
        await teardown_transport(
            transport, protocol, owner_loop, running_loop, timeout_s=_TRANSPORT_CLOSE_TIMEOUT_S)

    def _is_audio_task_live_locked(self, target_loop: asyncio.AbstractEventLoop) -> bool:
        task = self._audio_worker_task
        if task is None or task.done():
            return False
        t_loop = task.get_loop()
        return t_loop is target_loop and not t_loop.is_closed()

    def _cancel_stale_audio_task(self, task: asyncio.Task[None] | None) -> None:
        if task is None or task.done():
            if task is not None:
                _consume_done_task_exception(task)
            return
        task.add_done_callback(_consume_done_task_exception)
        t_loop = task.get_loop()
        if not t_loop.is_closed():
            with contextlib.suppress(RuntimeError):
                t_loop.call_soon_threadsafe(task.cancel)

    def _prepare_start_locked(
        self, loop: asyncio.AbstractEventLoop
    ) -> tuple[
        int | None, int, asyncio.DatagramTransport | None,
        _DsxDatagramProtocol | None, asyncio.AbstractEventLoop | None, asyncio.Task[None] | None,
    ]:
        if (
            _is_transport_live(self._transport, self._loop)
            and self._loop is loop
            and self._bound_port is not None
        ):
            self._stopping = False
            if self._protocol is not None:
                self._protocol.activate(bound_port=self._bound_port)
            return self._bound_port, self._lifecycle_gen, None, None, None, None
        self._lifecycle_gen += 1
        start_gen = self._lifecycle_gen
        stale_transport, stale_protocol, stale_loop = self._transport, self._protocol, self._loop
        self._transport = self._protocol = self._bound_port = self._loop = None
        stale_audio: asyncio.Task[None] | None = None
        if not self._is_audio_task_live_locked(loop):
            stale_audio = self._audio_worker_task
            self._audio_worker_task = None
            self._pending_audio_b64 = None
        self._stopping = False
        return None, start_gen, stale_transport, stale_protocol, stale_loop, stale_audio

    async def start(self) -> int:
        async with self._lifecycle.gate():
            loop = asyncio.get_running_loop()
            with self._state_lock:
                live_port, start_gen, stale_tr, stale_pr, stale_lp, stale_au = (
                    self._prepare_start_locked(loop)
                )
            if live_port is not None:
                return live_port
            self._cancel_stale_audio_task(stale_au)
            if stale_tr is not None:
                if stale_pr is not None:
                    stale_pr.deactivate()
                await self._teardown_transport(stale_tr, stale_pr, stale_lp, loop)
                with self._state_lock:
                    if self._lifecycle_gen != start_gen:
                        return 0
            transport, protocol, bound_port = await bind_loopback_datagram(
                loop, self._host, self._port, lambda: _DsxDatagramProtocol(self, active=False)
            )
            aborted = False
            with self._state_lock:
                if self._lifecycle_gen != start_gen:
                    aborted = True
                else:
                    self._transport, self._protocol = transport, protocol
                    self._bound_port, self._loop = bound_port, loop
                    protocol.activate(bound_port=bound_port)
            if aborted:
                protocol.deactivate()
                await self._teardown_transport(transport, protocol, loop, loop)
                return 0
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
                if not task_loop.is_closed():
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

    def _rollback_pre_gate_stop_locked(self) -> None:
        self._pending_stops = max(0, self._pending_stops - 1)
        if self._pending_stops > 0:
            return
        self._stopping = False
        if (
            _is_transport_live(self._transport, self._loop)
            and self._protocol is not None
            and self._bound_port is not None
        ):
            self._protocol.activate(bound_port=self._bound_port)

    async def stop(self) -> None:
        with self._state_lock:
            self._lifecycle_gen += 1
            self._pending_stops += 1
            self._stopping = True
            if self._protocol is not None:
                self._protocol.deactivate()
        entered_gate = False
        try:
            async with self._lifecycle.gate():
                entered_gate = True
                running_loop = asyncio.get_running_loop()
                with self._state_lock:
                    self._stopping = True
                    self._pending_audio_b64 = None
                    transport, protocol, owner_loop = self._transport, self._protocol, self._loop
                    if protocol is not None:
                        protocol.deactivate()
                    self._transport = self._protocol = self._bound_port = None
                try:
                    try:
                        await self._teardown_transport(
                            transport, protocol, owner_loop, running_loop
                        )
                    finally:
                        await self._cancel_audio_worker()
                finally:
                    with self._state_lock:
                        self._pending_stops = max(0, self._pending_stops - 1)
                        self._audio_worker_task = None
                        self._pending_audio_b64 = None
                        self._loop = None
                        self._stopping = self._pending_stops > 0
        except BaseException:
            if not entered_gate:
                with self._state_lock:
                    self._rollback_pre_gate_stop_locked()
            raise

    def _ensure_audio_worker_on_loop(self) -> None:
        with self._state_lock:
            if self._stopping or self._pending_audio_b64 is None:
                return
            loop = self._loop
            if loop is None or loop.is_closed() or not loop.is_running():
                return
            if self._is_audio_task_live_locked(loop):
                return
            task = loop.create_task(self._drain_base64_audio_worker())
            task.add_done_callback(_consume_done_task_exception)
            self._audio_worker_task = task

    def _enqueue_prevalidated_audio(self, payload: str) -> None:
        self._enqueue_base64_audio(payload, prevalidated=True)

    def _enqueue_base64_audio(self, payload: str, *, prevalidated: bool = False) -> None:
        compact = payload if prevalidated else _validate_base64_audio_payload(payload)
        try:
            running_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        run_sync = False
        stale_audio: asyncio.Task[None] | None = None
        with self._state_lock:
            if self._stopping:
                raise ValueError("DSX UDP server is stopping; rejected audio payload")
            srv_loop = self._loop
            if running_loop is not None and (srv_loop is None or running_loop is srv_loop):
                self._pending_audio_b64 = compact
                if not self._is_audio_task_live_locked(running_loop):
                    stale_audio = self._audio_worker_task
                    task = running_loop.create_task(self._drain_base64_audio_worker())
                    task.add_done_callback(_consume_done_task_exception)
                    self._audio_worker_task = task
            elif srv_loop is not None and not srv_loop.is_closed() and srv_loop.is_running():
                self._pending_audio_b64 = compact
                try:
                    srv_loop.call_soon_threadsafe(self._ensure_audio_worker_on_loop)
                except RuntimeError:
                    self._pending_audio_b64 = None
                    run_sync = True
            else:
                run_sync = True

        self._cancel_stale_audio_task(stale_audio)
        if run_sync:
            with self._audio_sync_lock:
                self._engine.process_base64_haptic_audio(compact)

    def _run_audio_payload_sync(self, payload: str) -> None:
        with self._audio_sync_lock:
            self._engine.process_base64_haptic_audio(payload)

    async def _drain_base64_audio_worker(self) -> None:
        my_task = asyncio.current_task()
        my_loop = asyncio.get_running_loop()
        while True:
            with self._state_lock:
                if (
                    self._stopping
                    or self._pending_audio_b64 is None
                    or self._audio_worker_task is not my_task
                    or (self._loop is not None and self._loop is not my_loop)
                ):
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

    def _reject_datagram_locked(
        self, now_ts: float, data: bytes, peer_label: str, err_msg: str, reason: str
    ) -> tuple[str, str | None]:
        self._packets_rejected += 1
        self._recent_events.appendleft({
            "ts": now_ts, "peer": peer_label, "bytes": len(data),
            "applied": 0, "blocked_opcodes": 0, "errors": [err_msg],
        })
        notify_peer = (
            peer_label if reason in ("non_loopback", "forbidden_port", "self_port") else None
        )
        return reason, notify_peer

    def _admit_datagram(
        self, data: bytes, addr: _UdpAddr, now_ts: float
    ) -> tuple[str | None, str | None]:
        with self._state_lock:
            self._packets_received += 1
            self._last_packet_ts = now_ts
            if self._stopping:
                self._packets_rejected += 1
                return "stopping", None
            if not _is_loopback_peer(addr[0]):
                return self._reject_datagram_locked(
                    now_ts, data, "<non-loopback>",
                    "Rejected non-loopback DSX UDP peer: <non-loopback>", "non_loopback",
                )
            peer_port = addr[1] if len(addr) >= 2 and not isinstance(addr[1], bool) else None
            if peer_port == FORBIDDEN_DSX_UDP_PORT:
                return self._reject_datagram_locked(
                    now_ts, data, _format_peer(addr),
                    f"Rejected forbidden DSX UDP port {FORBIDDEN_DSX_UDP_PORT}", "forbidden_port",
                )
            if (
                peer_port is not None
                and self._bound_port is not None
                and peer_port == self._bound_port
            ):
                return self._reject_datagram_locked(
                    now_ts, data, _format_peer(addr),
                    f"Rejected self-port DSX UDP datagram on port {self._bound_port}", "self_port",
                )
            if not self._consume_rate_limit_locked():
                self._packets_rejected += 1
                return "rate_limited", None
            if len(data) > MAX_UDP_PACKET_BYTES:
                return self._reject_datagram_locked(
                    now_ts, data, _format_peer(addr),
                    "Packet exceeds 64 KiB safety cap", "oversized",
                )
            return None, None

    def _handle_rejected_datagram(
        self, reject_reason: str, addr: _UdpAddr, peer_label: str | None
    ) -> None:
        note_map = {
            "non_loopback": "non_loopback_rejected",
            "forbidden_port": "forbidden_port_3240",
            "self_port": "self_port_rejected",
            "stopping": "server_stopping",
            "oversized": "oversized_packet",
        }
        note = note_map.get(reject_reason, "rate_limited")
        if not self._should_emit_shed_wiretap(note):
            return
        if reject_reason == "non_loopback":
            _LOGGER.warning("Rejected non-loopback DSX UDP peer: %s", peer_label)
        elif reject_reason == "forbidden_port":
            _LOGGER.warning(
                "Rejected forbidden DSX UDP port %d from %s", FORBIDDEN_DSX_UDP_PORT, peer_label
            )
        elif _LOGGER.isEnabledFor(logging.DEBUG):
            lbl = peer_label or _format_peer(addr)
            _LOGGER.debug("Rejected DSX UDP datagram (%s) from %s", note, lbl)
        if (cb := self._get_active_wiretap_cb()) is not None:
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
            data, self._engine, ttl_seconds=self.ttl_seconds,
            on_base64_audio=self._enqueue_prevalidated_audio,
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
                cnt, types = 0, []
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
                "running": _is_transport_live(self._transport, self._loop), "host": self._host,
                "port": self._bound_port or self._port, "packets_received": self._packets_received,
                "packets_rejected": self._packets_rejected,
                "blocked_opcodes": self._blocked_opcodes,
                "last_packet_ts": self._last_packet_ts,
                "ttl_seconds": self._ttl_seconds,
                "sticky_ttl": self._ttl_seconds == 0.0,
                "recent_events": [
                    {**ev, "errors": list(ev["errors"])} for ev in self._recent_events
                ],
            }


__all__ = [
    "DEFAULT_DSX_UDP_PORT", "FORBIDDEN_DSX_UDP_PORT", "MAX_BASE64_AUDIO_CHARS",
    "MAX_DSX_INSTRUCTIONS", "MAX_DSX_PARAMS", "MAX_DSX_PARAM_STR_LEN", "MAX_UDP_PACKET_BYTES",
    "DsxInstructionModel", "DsxInstructionType", "DsxPacketModel", "DsxProcessResult",
    "DsxTriggerMode", "DsxUdpServer", "_DsxDatagramProtocol", "_as_bool_flag", "_as_int",
    "_build_status_reply", "_close_raw_socket", "_consume_done_task_exception", "_format_peer",
    "_is_loopback_peer", "_is_safe_reply_port", "_is_transport_live",
    "_normalize_dsx_json", "_translate_custom_trigger", "_validate_base64_audio_payload",
    "process_dsx_packet", "translate_dsx_trigger",
]
