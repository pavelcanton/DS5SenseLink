"""Loopback UDP datagram transport & protocol lifecycle helpers for DSX UDP server."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
import threading
from collections import deque
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Any, Protocol, cast

from dualsense_bridge.doctor._fs_primitives import scrub_windows_paths
from dualsense_bridge.mods._dsx_codec import (
    FORBIDDEN_DSX_UDP_PORT,
    _format_peer,
    _is_loopback_peer,
    _is_safe_reply_port,
    _transport_is_closing,
    _UdpAddr,
)

_LOGGER = logging.getLogger("dualsense_bridge.mods.dsx_udp")
_MAX_PENDING_DATAGRAMS: int = 256
_MAX_PENDING_DATAGRAM_BYTES: int = 4 * 1024 * 1024


class _DsxTransportOwner(Protocol):
    @property
    def bound_port(self) -> int | None: ...

    def handle_datagram(self, data: bytes, addr: _UdpAddr) -> bytes | None: ...

    def _on_transport_closed(self, transport: asyncio.DatagramTransport | None) -> None: ...


def _consume_done_task_exception(task: asyncio.Task[None]) -> None:
    if not task.cancelled():
        with contextlib.suppress(BaseException):
            task.exception()


def _is_transport_live(
    transport: asyncio.DatagramTransport | None,
    loop: asyncio.AbstractEventLoop | None,
) -> bool:
    return (
        transport is not None
        and not _transport_is_closing(transport)
        and loop is not None
        and not loop.is_closed()
    )


def _close_raw_socket(transport: asyncio.DatagramTransport | None) -> None:
    if transport is None:
        return
    sock: Any = None
    with contextlib.suppress(Exception):
        sock = transport.get_extra_info("socket")
    if sock is None:
        sock = getattr(transport, "_sock", None)
    if sock is None:
        return
    raw = getattr(sock, "_sock", None)
    target = raw if raw is not None else sock
    close_fn = getattr(target, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


class _DsxDatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: _DsxTransportOwner, *, active: bool = True) -> None:
        self._server = server
        self._transport: asyncio.DatagramTransport | None = None
        self._active = active
        self._bound_port: int | None = None
        self.closed_evt = asyncio.Event()
        self.closed_sync_evt = threading.Event()
        self._worker_lock = threading.Lock()
        self._worker_cond = threading.Condition(self._worker_lock)
        self._pending_datagrams: deque[
            tuple[asyncio.DatagramTransport, bytes, _UdpAddr, int | None]
        ] = deque()
        self._pending_bytes: int = 0
        self._worker_loop: asyncio.AbstractEventLoop | None = None
        self._worker_closed = False
        self._worker_running = False
        self._worker_thread: threading.Thread | None = None

    def activate(self, bound_port: int | None = None) -> None:
        if bound_port is not None:
            self._bound_port = bound_port
        with self._worker_cond:
            if self.closed_sync_evt.is_set():
                return
            self._worker_closed = False
            self._active = True

    def deactivate(self) -> None:
        with self._worker_cond:
            self._active = False
            self._worker_closed = True
            self._pending_datagrams.clear()
            self._pending_bytes = 0
            self._worker_cond.notify_all()

    def _close_worker(self) -> None:
        with self._worker_cond:
            self._worker_closed = True
            self._pending_datagrams.clear()
            self._pending_bytes = 0
            self._worker_cond.notify_all()

    def _has_live_worker(self) -> bool:
        with self._worker_lock:
            thread = self._worker_thread
        return thread is not None and thread.is_alive()

    def _join_worker(self, timeout_s: float) -> None:
        self._close_worker()
        with self._worker_lock:
            thread = self._worker_thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=timeout_s)

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = cast(asyncio.DatagramTransport, transport)
        get_extra = getattr(self._transport, "get_extra_info", None)
        sockname = get_extra("sockname") if callable(get_extra) else None
        if isinstance(sockname, tuple) and len(sockname) >= 2 and isinstance(sockname[1], int):
            self._bound_port = sockname[1]

    def _send_reply(
        self,
        transport: asyncio.DatagramTransport | None,
        reply: bytes | None,
        addr: _UdpAddr,
        bound: int | None,
    ) -> None:
        if (
            reply is None
            or transport is None
            or _transport_is_closing(transport)
            or len(addr) < 2
            or not _is_loopback_peer(addr[0])
            or not _is_safe_reply_port(addr[1], bound)
        ):
            return
        try:
            transport.sendto(reply, addr)
        except OSError as exc:
            _LOGGER.warning(
                "Failed sending DSX UDP status reply to %s: %s",
                _format_peer(addr),
                scrub_windows_paths(str(exc)),
            )

    def _datagram_worker_loop(self) -> None:
        while True:
            with self._worker_cond:
                while not self._pending_datagrams and not self._worker_closed:
                    self._worker_cond.wait()
                if self._worker_closed:
                    self._pending_datagrams.clear()
                    self._pending_bytes = 0
                    if self._worker_thread is threading.current_thread():
                        self._worker_running = False
                    return
                transport, data, addr, bound = self._pending_datagrams.popleft()
                self._pending_bytes = max(0, self._pending_bytes - len(data))
                loop = self._worker_loop
            if not self._active or _transport_is_closing(transport):
                continue
            try:
                reply = self._server.handle_datagram(data, addr)
            except Exception as exc:
                _LOGGER.warning(
                    "Unhandled DSX UDP datagram error from %s: %s",
                    _format_peer(addr),
                    scrub_windows_paths(str(exc)),
                )
                continue
            if reply is None or _transport_is_closing(transport):
                continue
            if loop is not None and not loop.is_closed() and loop.is_running():
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(self._send_reply, transport, reply, addr, bound)

    def _enqueue_datagram(
        self,
        loop: asyncio.AbstractEventLoop,
        transport: asyncio.DatagramTransport,
        data: bytes,
        addr: _UdpAddr,
        bound: int | None,
    ) -> None:
        with self._worker_cond:
            if self._worker_closed:
                return
            while self._pending_datagrams and (
                len(self._pending_datagrams) >= _MAX_PENDING_DATAGRAMS
                or (self._pending_bytes + len(data)) > _MAX_PENDING_DATAGRAM_BYTES
            ):
                _old_tr, old_data, _old_addr, _old_bound = self._pending_datagrams.popleft()
                self._pending_bytes = max(0, self._pending_bytes - len(old_data))
            self._pending_datagrams.append((transport, data, addr, bound))
            self._pending_bytes += len(data)
            self._worker_loop = loop
            if (
                not self._worker_running
                or self._worker_thread is None
                or not self._worker_thread.is_alive()
            ):
                self._worker_thread = threading.Thread(
                    target=self._datagram_worker_loop,
                    name="dsx-udp-datagram-worker",
                    daemon=True,
                )
                self._worker_running = True
                self._worker_thread.start()
            self._worker_cond.notify()

    def datagram_received(self, data: bytes, addr: _UdpAddr) -> None:
        if not self._active:
            return
        transport = self._transport
        if transport is not None and _transport_is_closing(transport):
            return
        bound = self._bound_port if self._bound_port is not None else self._server.bound_port
        try:
            running_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        if running_loop is not None and transport is not None:
            self._enqueue_datagram(running_loop, transport, data, addr, bound)
            return
        reply = self._server.handle_datagram(data, addr)
        self._send_reply(transport, reply, addr, bound)

    def error_received(self, exc: Exception) -> None:
        if isinstance(exc, ConnectionResetError) or getattr(exc, "winerror", None) == 10054:
            _LOGGER.debug("DSX UDP transient peer reset: %s", scrub_windows_paths(str(exc)))
            return
        _LOGGER.warning("DSX UDP socket error: %s", scrub_windows_paths(str(exc)))

    def connection_lost(self, exc: Exception | None) -> None:
        transport = self._transport
        self._transport = None
        self._close_worker()
        self.closed_evt.set()
        self.closed_sync_evt.set()
        if exc is not None:
            _LOGGER.debug("DSX UDP transport closed with error: %s", scrub_windows_paths(str(exc)))
        self._server._on_transport_closed(transport)


async def _teardown_same_loop(
    transport: asyncio.DatagramTransport,
    protocol: _DsxDatagramProtocol | None,
    owner_loop: asyncio.AbstractEventLoop | None,
    *,
    proto_attached: bool,
    timeout_s: float,
) -> None:
    if owner_loop is not None and owner_loop.is_closed():
        _close_raw_socket(transport)
        return
    try:
        transport.close()
    except RuntimeError:
        _close_raw_socket(transport)
        return
    if not (proto_attached and protocol is not None and not protocol.closed_evt.is_set()):
        return
    try:
        await asyncio.wait_for(protocol.closed_evt.wait(), timeout=timeout_s)
    except TimeoutError:
        _close_raw_socket(transport)
    except asyncio.CancelledError:
        _close_raw_socket(transport)
        raise


async def _teardown_foreign_loop(
    transport: asyncio.DatagramTransport,
    protocol: _DsxDatagramProtocol | None,
    owner_loop: asyncio.AbstractEventLoop,
    *,
    proto_attached: bool,
    timeout_s: float,
) -> None:
    if owner_loop.is_closed() or not owner_loop.is_running():
        _close_raw_socket(transport)
        return
    try:
        owner_loop.call_soon_threadsafe(transport.close)
    except RuntimeError:
        _close_raw_socket(transport)
        return
    if not (proto_attached and protocol is not None):
        return
    try:
        closed = await asyncio.to_thread(protocol.closed_sync_evt.wait, timeout_s)
    except asyncio.CancelledError:
        _close_raw_socket(transport)
        raise
    if not closed:
        _close_raw_socket(transport)


async def teardown_transport(
    transport: asyncio.DatagramTransport | None,
    protocol: _DsxDatagramProtocol | None,
    owner_loop: asyncio.AbstractEventLoop | None,
    running_loop: asyncio.AbstractEventLoop,
    *,
    timeout_s: float,
) -> None:
    if protocol is not None:
        protocol._close_worker()
    if transport is not None:
        proto_attached = protocol is not None and protocol._transport is transport
        if owner_loop is None or owner_loop is running_loop:
            await _teardown_same_loop(
                transport, protocol, owner_loop, proto_attached=proto_attached, timeout_s=timeout_s
            )
        else:
            await _teardown_foreign_loop(
                transport, protocol, owner_loop, proto_attached=proto_attached, timeout_s=timeout_s
            )
    if protocol is not None and protocol._has_live_worker():
        await asyncio.to_thread(protocol._join_worker, timeout_s)


async def bind_loopback_datagram(
    loop: asyncio.AbstractEventLoop,
    host: str,
    port: int,
    proto_factory: Callable[[], _DsxDatagramProtocol],
) -> tuple[asyncio.DatagramTransport, _DsxDatagramProtocol, int]:
    bind_host = "127.0.0.1" if host == "localhost" else host
    bind_family = socket.AF_INET6 if bind_host == "::1" else socket.AF_INET
    protocol = proto_factory()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: protocol,
        local_addr=(bind_host, port),
        family=bind_family,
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
        raise ValueError(f"DSX UDP server bound to forbidden port {FORBIDDEN_DSX_UDP_PORT}")
    return transport, protocol, bound_port


@dataclass(slots=True)
class _GateWaiter:
    loop: asyncio.AbstractEventLoop
    fut: asyncio.Future[None]
    handed_off: bool = False
    settled: bool = False


class _CrossLoopGate:
    """Loop-agnostic async FIFO mutex serializing cross-loop start()/stop() lifecycles."""

    def __init__(self, lock: threading.Lock) -> None:
        self._lock = lock
        self._busy = False
        self._waiters: deque[_GateWaiter] = deque()

    def _wake_waiter(self, waiter: _GateWaiter) -> None:
        with self._lock:
            if waiter.settled:
                return
            if waiter.fut.done():
                waiter.settled = True
                self._handoff_locked()
                return
            waiter.fut.set_result(None)

    def _handoff_locked(self) -> None:
        try:
            current_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None
        while self._waiters:
            waiter = self._waiters.popleft()
            w_loop = waiter.loop
            if waiter.fut.done() or w_loop.is_closed():
                waiter.settled = True
                continue
            if w_loop is not current_loop and not w_loop.is_running():
                waiter.settled = True
                continue
            waiter.handed_off = True
            try:
                w_loop.call_soon_threadsafe(self._wake_waiter, waiter)
                return
            except RuntimeError:
                waiter.handed_off = False
                waiter.settled = True
                continue
        self._busy = False

    async def acquire(self) -> None:
        loop = asyncio.get_running_loop()
        with self._lock:
            if not self._busy:
                self._busy = True
                return
            fut: asyncio.Future[None] = loop.create_future()
            waiter = _GateWaiter(loop=loop, fut=fut)
            self._waiters.append(waiter)
        try:
            await fut
        except BaseException:
            with self._lock:
                if waiter in self._waiters:
                    self._waiters.remove(waiter)
                    waiter.settled = True
                elif waiter.handed_off and not waiter.settled:
                    waiter.settled = True
                    self._handoff_locked()
            raise
        with self._lock:
            waiter.settled = True

    @contextlib.asynccontextmanager
    async def gate(self) -> AsyncIterator[None]:
        await self.acquire()
        try:
            yield
        finally:
            with self._lock:
                self._handoff_locked()


def is_task_live(
    task: asyncio.Task[None] | None, target_loop: asyncio.AbstractEventLoop
) -> bool:
    if task is None or task.done():
        return False
    t_loop = task.get_loop()
    return t_loop is target_loop and not t_loop.is_closed()


def cancel_stale_task(task: asyncio.Task[None] | None) -> None:
    if task is None or task.done():
        if task is not None:
            _consume_done_task_exception(task)
        return
    task.add_done_callback(_consume_done_task_exception)
    t_loop = task.get_loop()
    if not t_loop.is_closed():
        with contextlib.suppress(RuntimeError):
            t_loop.call_soon_threadsafe(task.cancel)


async def cancel_loop_task(
    lock: threading.Lock, get_task: Callable[[], asyncio.Task[None] | None]
) -> None:
    running_loop = asyncio.get_running_loop()
    while True:
        with lock:
            task = get_task()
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
        cur = asyncio.current_task()
        base_canc = cur.cancelling() if cur is not None else 0
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            if not task.cancelled() or (cur is not None and cur.cancelling() > base_canc):
                raise


_REJECT_NOTE_MAP: dict[str, str] = {
    "non_loopback": "non_loopback_rejected",
    "forbidden_port": "forbidden_port_3240",
    "self_port": "self_port_rejected",
    "stopping": "server_stopping",
    "oversized": "oversized_packet",
}


def check_datagram_peer(
    addr: _UdpAddr, *, bound_port: int | None
) -> tuple[str | None, str, str]:
    if not _is_loopback_peer(addr[0]):
        return (
            "non_loopback",
            "<non-loopback>",
            "Rejected non-loopback DSX UDP peer: <non-loopback>",
        )
    peer_port = addr[1] if len(addr) >= 2 and not isinstance(addr[1], bool) else None
    if peer_port == FORBIDDEN_DSX_UDP_PORT:
        return (
            "forbidden_port",
            _format_peer(addr),
            f"Rejected forbidden DSX UDP port {FORBIDDEN_DSX_UDP_PORT}",
        )
    if peer_port is not None and bound_port is not None and peer_port == bound_port:
        return (
            "self_port",
            _format_peer(addr),
            f"Rejected self-port DSX UDP datagram on port {bound_port}",
        )
    return None, "", ""


def rejection_note_for(reject_reason: str) -> str:
    return _REJECT_NOTE_MAP.get(reject_reason, "rate_limited")


def log_rejected_datagram(
    reject_reason: str, note: str, addr: _UdpAddr, peer_label: str | None
) -> None:
    if reject_reason == "non_loopback":
        _LOGGER.warning("Rejected non-loopback DSX UDP peer: %s", peer_label)
    elif reject_reason == "forbidden_port":
        _LOGGER.warning(
            "Rejected forbidden DSX UDP port %d from %s", FORBIDDEN_DSX_UDP_PORT, peer_label
        )
    elif _LOGGER.isEnabledFor(logging.DEBUG):
        lbl = peer_label or _format_peer(addr)
        _LOGGER.debug("Rejected DSX UDP datagram (%s) from %s", note, lbl)


__all__ = [
    "_CrossLoopGate",
    "_DsxDatagramProtocol",
    "_DsxTransportOwner",
    "_close_raw_socket",
    "_consume_done_task_exception",
    "_is_transport_live",
    "bind_loopback_datagram",
    "cancel_loop_task",
    "cancel_stale_task",
    "check_datagram_peer",
    "is_task_live",
    "log_rejected_datagram",
    "rejection_note_for",
    "teardown_transport",
]
