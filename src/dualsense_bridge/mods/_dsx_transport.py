"""Loopback UDP datagram transport & protocol lifecycle helpers for DSX UDP server."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import socket
import threading
from collections.abc import Callable
from typing import Any, Protocol, cast

from dualsense_bridge.mods._dsx_codec import (
    FORBIDDEN_DSX_UDP_PORT,
    _format_peer,
    _is_loopback_peer,
    _is_safe_reply_port,
    _transport_is_closing,
    _UdpAddr,
)
from dualsense_bridge.mods._fs_safe import scrub_windows_paths

_LOGGER = logging.getLogger("dualsense_bridge.mods.dsx_udp")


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
        self.closed_evt = asyncio.Event()
        self.closed_sync_evt = threading.Event()

    def activate(self) -> None:
        self._active = True

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = cast(asyncio.DatagramTransport, transport)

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
    if transport is None:
        return
    proto_attached = protocol is not None and protocol._transport is transport
    if owner_loop is None or owner_loop is running_loop:
        await _teardown_same_loop(
            transport, protocol, owner_loop, proto_attached=proto_attached, timeout_s=timeout_s
        )
        return
    await _teardown_foreign_loop(
        transport, protocol, owner_loop, proto_attached=proto_attached, timeout_s=timeout_s
    )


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


__all__ = [
    "_DsxDatagramProtocol",
    "_DsxTransportOwner",
    "_close_raw_socket",
    "_consume_done_task_exception",
    "_is_transport_live",
    "bind_loopback_datagram",
    "teardown_transport",
]
