"""Thread-safe, loop-aware snapshot subscriber broadcaster with copy isolation (Layer 3)."""

from __future__ import annotations

import asyncio
import contextlib
import threading
from typing import Any

from dualsense_bridge.core._runtime._snapshot import fast_copy_json_tree


def _push_drop_oldest(queue: asyncio.Queue[dict[str, Any]], payload: dict[str, Any]) -> None:
    if queue.full():
        with contextlib.suppress(asyncio.QueueEmpty):
            queue.get_nowait()
    with contextlib.suppress(asyncio.QueueFull):
        queue.put_nowait(payload)


class _CoalesceSlot:
    __slots__ = ("pending", "scheduled")

    def __init__(self) -> None:
        self.pending: dict[str, Any] | None = None
        self.scheduled: bool = False


class SnapshotBroadcaster:
    """Thread-safe asyncio.Queue registry with off-loop marshalling and multi-reader isolation."""

    def __init__(self, *, maxsize: int = 16, max_subscribers: int = 64) -> None:
        if isinstance(maxsize, bool) or not isinstance(maxsize, int) or maxsize < 1:
            raise ValueError(f"maxsize must be an int >= 1, got {maxsize!r}")
        if (
            isinstance(max_subscribers, bool)
            or not isinstance(max_subscribers, int)
            or max_subscribers < 1
        ):
            raise ValueError(f"max_subscribers must be an int >= 1, got {max_subscribers!r}")
        self._lock = threading.Lock()
        self._maxsize = maxsize
        self._max_subscribers = max_subscribers
        self._entries: dict[asyncio.Queue[dict[str, Any]], asyncio.AbstractEventLoop | None] = {}
        self._slots: dict[asyncio.Queue[dict[str, Any]], _CoalesceSlot] = {}

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def __bool__(self) -> bool:
        with self._lock:
            return bool(self._entries)

    def queues_snapshot(self) -> set[asyncio.Queue[dict[str, Any]]]:
        """Return a shallow snapshot set of currently subscribed queues."""
        with self._lock:
            return set(self._entries.keys())

    def _prune_closed_locked(self) -> None:
        dead = [
            q for q, lp in self._entries.items() if lp is not None and lp.is_closed()
        ]
        for q in dead:
            self._entries.pop(q, None)
            slot = self._slots.pop(q, None)
            if slot is not None:
                slot.pending = None
                slot.scheduled = False

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        """Register a bounded queue bound to the caller's running loop (if any)."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self._maxsize)
        try:
            loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        with self._lock:
            self._prune_closed_locked()
            if len(self._entries) >= self._max_subscribers:
                raise RuntimeError(
                    f"Snapshot subscriber limit reached ({self._max_subscribers})"
                )
            self._entries[queue] = loop
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        """Remove a subscriber queue cleanly."""
        with self._lock:
            self._entries.pop(queue, None)
            slot = self._slots.pop(queue, None)
            if slot is not None:
                slot.pending = None
                slot.scheduled = False

    def clear(self) -> None:
        """Drop all subscriber queues (called on engine shutdown)."""
        with self._lock:
            for slot in self._slots.values():
                slot.pending = None
                slot.scheduled = False
            self._slots.clear()
            self._entries.clear()

    def _drain_slot(
        self, queue: asyncio.Queue[dict[str, Any]], slot: _CoalesceSlot
    ) -> None:
        with self._lock:
            if queue not in self._entries:
                slot.pending = None
                slot.scheduled = False
                return
            payload = slot.pending
            slot.pending = None
            slot.scheduled = False
        if payload is not None:
            _push_drop_oldest(queue, payload)

    def _enqueue_off_loop(
        self,
        queue: asyncio.Queue[dict[str, Any]],
        target_loop: asyncio.AbstractEventLoop,
        payload: dict[str, Any],
    ) -> bool:
        need_schedule = False
        with self._lock:
            if queue not in self._entries:
                return True
            slot = self._slots.get(queue)
            if slot is None:
                slot = _CoalesceSlot()
                self._slots[queue] = slot
            slot.pending = payload
            if not slot.scheduled:
                slot.scheduled = True
                need_schedule = True
        if not need_schedule:
            return True
        try:
            target_loop.call_soon_threadsafe(self._drain_slot, queue, slot)
            return True
        except RuntimeError:
            with self._lock:
                slot.pending = None
                slot.scheduled = False
            return False

    def broadcast(self, snapshot: dict[str, Any], *, owned: bool = False) -> None:
        """Deliver snapshot to all subscribers with loop-aware coalescing and isolation."""
        with self._lock:
            items = list(self._entries.items())
        if not items:
            return
        try:
            current_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            current_loop = None
        dead: list[asyncio.Queue[dict[str, Any]]] = []
        live: list[
            tuple[asyncio.Queue[dict[str, Any]], asyncio.AbstractEventLoop | None, bool]
        ] = []
        for queue, owner_loop in items:
            target_loop: asyncio.AbstractEventLoop | None = (
                owner_loop if owner_loop is not None else getattr(queue, "_loop", None)
            )
            off_loop = target_loop is not None and target_loop is not current_loop
            if off_loop and target_loop is not None and target_loop.is_closed():
                dead.append(queue)
                continue
            live.append((queue, target_loop, off_loop))
        last_idx = len(live) - 1
        for idx, (queue, target_loop, off_loop) in enumerate(live):
            payload = snapshot if (owned and idx == last_idx) else fast_copy_json_tree(snapshot)
            if off_loop and target_loop is not None:
                if not self._enqueue_off_loop(queue, target_loop, payload):
                    dead.append(queue)
            elif target_loop is None:
                with self._lock:
                    _push_drop_oldest(queue, payload)
            else:
                _push_drop_oldest(queue, payload)
        if dead:
            with self._lock:
                for q in dead:
                    self._entries.pop(q, None)
                    slot = self._slots.pop(q, None)
                    if slot is not None:
                        slot.pending = None
                        slot.scheduled = False
