"""Async single-slot HID flush coalescer & hot-plug transport discovery helpers (Layer 3)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable
from typing import Any

from dualsense_bridge.protocol.reports import InputState
from dualsense_bridge.transport.base import ControllerTransport, DeviceInfo

logger = logging.getLogger(__name__)


def read_transport_latest(
    transport: ControllerTransport, timeout_ms: int = 4
) -> InputState | None:
    """Prefer FIFO-draining read_latest_input when implemented, falling back to read_input."""
    reader = getattr(transport, "read_latest_input", None)
    if callable(reader):
        result = reader(timeout_ms=timeout_ms)
        return result if isinstance(result, InputState) else None
    return transport.read_input(timeout_ms=timeout_ms)


def discover_and_open_hid_transport(
    enumerate_fn: Callable[[], list[DeviceInfo]],
    transport_cls: Callable[[DeviceInfo], Any],
) -> ControllerTransport | None:
    """Enumerate DualSense HID devices and open the first available physical interface."""
    for dev in enumerate_fn():
        candidate: ControllerTransport = transport_cls(dev)
        try:
            candidate.open()
            return candidate
        except OSError as exc:
            logger.debug("Hot-plug open skipped for %s: %s", dev.path, exc)
            with contextlib.suppress(OSError):
                candidate.close()
    return None


class CoalescedAsyncFlusher:
    """Serialized single-slot asyncio.to_thread flusher preventing HID write-lock stalls."""

    def __init__(self, flush_fn: Callable[..., bytes]) -> None:
        self._flush_fn = flush_fn
        self._pending: tuple[float | None, str] | None = None
        self._waiters: list[asyncio.Future[bytes]] = []
        self._task: asyncio.Task[None] | None = None

    async def flush(self, *, now: float | None = None, note: str = "") -> bytes:
        """Enqueue a single-slot coalesced HID flush and await its wire bytes."""
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()
        self._pending = (now, note)
        self._waiters.append(fut)
        if self._task is None or self._task.done():
            self._task = loop.create_task(self._drain())
        return await fut

    def schedule_background(self, *, note: str) -> bool:
        """Schedule a fire-and-forget coalesced flush if an event loop is running."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return False
        self._pending = (None, note)
        if self._task is None or self._task.done():
            self._task = loop.create_task(self._drain())
        return True

    async def _drain(self) -> None:
        while self._pending is not None:
            next_now, next_note = self._pending
            waiters = self._waiters
            self._pending = None
            self._waiters = []
            try:
                raw = await asyncio.to_thread(self._flush_fn, now=next_now, note=next_note)
            except asyncio.CancelledError:
                for fut in waiters:
                    if not fut.done():
                        fut.cancel()
                raise
            except Exception as exc:
                if not waiters:
                    logger.debug(
                        "Background HID flush (%s) skipped: %s", next_note or "output", exc
                    )
                for fut in waiters:
                    if not fut.done():
                        fut.set_exception(exc)
            else:
                for fut in waiters:
                    if not fut.done():
                        fut.set_result(raw)

    async def cancel_all(self) -> None:
        """Cancel any active flush task and waiting futures cleanly on shutdown."""
        self._pending = None
        waiters = self._waiters
        self._waiters = []
        for fut in waiters:
            if not fut.done():
                fut.cancel()
        if self._task is not None and not self._task.done():
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
        self._task = None
