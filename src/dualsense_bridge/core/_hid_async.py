"""Async single-slot HID flush coalescer & hot-plug transport discovery helpers (Layer 3)."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import threading
import time
from collections.abc import Callable, Sequence
from typing import Any, Protocol

from dualsense_bridge.protocol.reports import InputState
from dualsense_bridge.transport.base import ControllerTransport, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport

logger = logging.getLogger(__name__)


async def cancel_task_safely(task: asyncio.Task[Any] | None) -> None:
    """Cancel and await an optional asyncio task suppressing CancelledError."""
    if task is not None and not task.done():
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


async def run_teardown_steps(
    steps: Sequence[Callable[[], Any]],
    *,
    on_cancelled_fallback: Callable[[], None] | None = None,
) -> None:
    """Execute teardown steps in isolation so errors/CancelledError never skip later cleanup."""
    cancelled: asyncio.CancelledError | None = None
    for step in steps:
        try:
            res = step()
            if inspect.isawaitable(res):
                await res
        except asyncio.CancelledError as exc:
            if cancelled is None:
                cancelled = exc
        except Exception as exc:
            logger.debug("Teardown step suppressed %s", type(exc).__name__)
    if cancelled is not None:
        if on_cancelled_fallback is not None:
            on_cancelled_fallback()
        raise cancelled


def _close_quietly(tx: ControllerTransport | None) -> None:
    if tx is not None:
        with contextlib.suppress(OSError, RuntimeError):
            tx.close()


def _discover_with_handoff(
    enumerate_fn: Callable[[], list[DeviceInfo]],
    transport_cls: Callable[[DeviceInfo], Any],
    cancel_evt: threading.Event,
    handoff_lock: threading.Lock,
    state: dict[str, Any],
) -> ControllerTransport | None:
    candidate = discover_and_open_hid_transport(
        enumerate_fn, transport_cls, cancel_event=cancel_evt
    )
    if candidate is None:
        return None
    with handoff_lock:
        if state["cancelled"] or cancel_evt.is_set():
            to_close: ControllerTransport | None = candidate
        else:
            state["tx"] = candidate
            to_close = None
    if to_close is not None:
        _close_quietly(to_close)
        return None
    return candidate


async def discover_hid_cancellable(
    enumerate_fn: Callable[[], list[DeviceInfo]],
    transport_cls: Callable[[DeviceInfo], Any],
    active_cancels: set[threading.Event],
) -> tuple[ControllerTransport | None, threading.Event]:
    """Run hot-plug HID discovery on a worker thread with cancellation-safe handle handoff."""
    cancel_evt = threading.Event()
    handoff_lock = threading.Lock()
    state: dict[str, Any] = {"cancelled": False, "tx": None}
    active_cancels.add(cancel_evt)
    try:
        tx = await asyncio.to_thread(
            _discover_with_handoff, enumerate_fn, transport_cls, cancel_evt, handoff_lock, state
        )
        with handoff_lock:
            published: ControllerTransport | None = state["tx"]
            state["tx"] = None
            cancelled = bool(state["cancelled"]) or cancel_evt.is_set()
        if cancelled:
            await asyncio.to_thread(_close_quietly, published or tx)
            return None, cancel_evt
        return tx, cancel_evt
    except (OSError, RuntimeError) as exc:
        logger.debug("Hot-plug HID discovery failed (%s)", type(exc).__name__)
        return None, cancel_evt
    except BaseException:
        cancel_evt.set()
        with handoff_lock:
            state["cancelled"] = True
            leaked: ControllerTransport | None = state["tx"]
            state["tx"] = None
        _close_quietly(leaked)
        raise
    finally:
        active_cancels.discard(cancel_evt)


class EngineLifecycleHost(Protocol):
    """Structural interface satisfied by DualSenseWorkbenchEngine for HID lifecycle helpers."""

    _transport: ControllerTransport
    _explicit_mock: bool
    _flush_lock: threading.Lock
    _hid_read_lock: threading.Lock
    _running: bool
    _was_connected: bool
    _last_sent_command: Any
    _latest_input: InputState
    _loop_task: asyncio.Task[None] | None
    _lifecycle_lock: asyncio.Lock
    _active_hotplug_cancels: set[threading.Event]
    _discovery_interval_s: float
    _last_discovery_monotonic: float
    _wake_resync_silence_s: float
    _last_input_rx_monotonic: float | None
    _async_flusher: CoalescedAsyncFlusher
    _fast_hid_pump: FastHidInputPump
    _broadcaster: Any
    _replayer: Any
    _live_haptics: Any
    _telemetry: Any
    _audio: Any
    _policy: Any
    _fw2: Any

    @property
    def is_mock(self) -> bool: ...
    def _swap_transport(self, new_transport: ControllerTransport) -> ControllerTransport: ...
    def _apply_yield_and_game_layer(
        self, game: Any, *, now: float | None, defer_speaker_mute: bool = False
    ) -> bool: ...
    def _notify_live_haptics_transport(self) -> None: ...
    def _mute_usb_speaker_for_haptics(self) -> None: ...
    def _sync_arbiter_step_ex(
        self, *, now: float | None = None, poll_game: bool = True,
        read_transport: bool = True, defer_speaker_mute: bool = False,
    ) -> tuple[bool, bool]: ...
    def _flush_output_safe(
        self, *, now: float | None = None, note: str = "", record: bool = True
    ) -> bytes: ...
    async def _flush_output_async_safe(
        self, *, now: float | None = None, note: str = "", record: bool = True
    ) -> bytes: ...
    def _on_fw2_input_sample(
        self, tx: ControllerTransport, inp: InputState, *, now: float | None = None
    ) -> bool: ...
    def _broadcast(self, snapshot: dict[str, Any]) -> None: ...
    def get_snapshot(self, *, now: float | None = None) -> dict[str, Any]: ...
    async def _try_hotplug_reconnect(self) -> bool: ...
    async def _poll_physical_input(self) -> None: ...
    async def _maybe_handle_hotplug(self) -> None: ...


def _ingest_physical_input(
    host: EngineLifecycleHost, tx: ControllerTransport, inp: InputState, *, sync_flush: bool
) -> str | None:
    """Ingest one physical HID input sample (must be called under host._hid_read_lock)."""
    now_rx, prev_rx = time.monotonic(), host._last_input_rx_monotonic
    host._last_input_rx_monotonic = now_rx
    with host._flush_lock:
        host._latest_input = inp
    yield_active = bool(host._policy.yield_active)
    wake_resync = (
        prev_rx is not None
        and (now_rx - prev_rx) >= host._wake_resync_silence_s
        and not yield_active
    )
    fw2_flush = host._on_fw2_input_sample(tx, inp, now=now_rx)
    flush_note: str | None = None
    if wake_resync:
        with host._flush_lock:
            host._last_sent_command = None
        flush_note = "wake_resync"
    elif fw2_flush and not yield_active:
        flush_note = "fw2_overlay"
    if flush_note is not None and sync_flush:
        host._flush_output_safe(note=flush_note)
        return None
    return flush_note


class FastHidInputPump:
    """Dedicated daemon reader pumping physical HID input at >=125-250 Hz without CPU spin."""

    def __init__(self, host: EngineLifecycleHost) -> None:
        self._host = host
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def is_running(self) -> bool:
        with self._lock:
            return (
                self._thread is not None
                and self._thread.is_alive()
                and not self._stop_event.is_set()
            )

    def start(self) -> None:
        """Start the background HID input pump thread idempotently."""
        with self._lock:
            if (
                self._thread is not None
                and self._thread.is_alive()
                and not self._stop_event.is_set()
            ):
                return
            self._stop_event.clear()
            th = threading.Thread(target=self._run, name="dualsense-fast-hid", daemon=True)
            self._thread = th
            th.start()

    def request_stop(self) -> None:
        """Signal the pump loop to exit promptly without blocking."""
        self._stop_event.set()

    def stop(self, timeout_s: float = 1.5) -> None:
        """Stop and join the background HID input pump thread cleanly."""
        self._stop_event.set()
        with self._lock:
            th = self._thread
        if th is not None and th is not threading.current_thread() and th.is_alive():
            th.join(timeout=timeout_s)
        with self._lock:
            if th is not None and self._thread is th and not th.is_alive():
                self._thread = None

    def _step(self) -> None:
        host = self._host
        if host._policy.yield_active:
            self._stop_event.wait(0.02)
            return
        tx = host._transport
        if isinstance(tx, MockDualSenseTransport) or not tx.is_connected:
            self._stop_event.wait(0.02)
            return
        t0 = time.monotonic()
        got_input = False
        with host._hid_read_lock:
            if self._stop_event.is_set() or host._policy.yield_active:
                return
            cur_tx = host._transport
            if isinstance(cur_tx, MockDualSenseTransport) or not cur_tx.is_connected:
                return
            inp = cur_tx.read_input(timeout_ms=4)
            if inp is not None:
                got_input = True
                _ingest_physical_input(host, cur_tx, inp, sync_flush=True)
        if not got_input and (time.monotonic() - t0) < 0.001:
            self._stop_event.wait(0.004)

    def _run(self) -> None:
        cur = threading.current_thread()
        try:
            while not self._stop_event.is_set():
                try:
                    self._step()
                except (OSError, RuntimeError) as exc:
                    logger.debug("Fast HID pump step error: %s", type(exc).__name__)
                    self._stop_event.wait(0.02)
        finally:
            with self._lock:
                if self._thread is cur:
                    self._thread = None


def _signal_hotplug_cancels(host: EngineLifecycleHost) -> None:
    host._running = False
    host._fast_hid_pump.request_stop()
    for evt in list(host._active_hotplug_cancels):
        evt.set()


def _close_host_transport_locked(host: EngineLifecycleHost) -> None:
    with host._flush_lock:
        tx, host._was_connected = host._transport, False
        with contextlib.suppress(OSError, RuntimeError):
            tx.close()


async def stop_engine_lifecycle(host: EngineLifecycleHost) -> None:
    """Stop replay, live haptics, telemetry, FW2, fast HID pump, poll loop & transport cleanly."""
    _signal_hotplug_cancels(host)
    async with host._lifecycle_lock:
        _signal_hotplug_cancels(host)
        host._audio.begin_stop()

        async def _cancel_loop() -> None:
            task, host._loop_task = host._loop_task, None
            await cancel_task_safely(task)

        def _cancelled_fallback() -> None:
            host._fast_hid_pump.request_stop()
            _close_host_transport_locked(host)
            host._audio.finish_stop()

        await run_teardown_steps(
            (
                host._replayer.cancel_all,
                lambda: asyncio.to_thread(host._live_haptics.stop),
                host._telemetry.stop,
                host._fw2.stop,
                lambda: asyncio.to_thread(host._fast_hid_pump.stop),
                _cancel_loop,
                host._async_flusher.cancel_all,
                host._broadcaster.clear,
                lambda: asyncio.to_thread(_close_host_transport_locked, host),
                lambda: asyncio.to_thread(host._audio.finish_stop),
            ),
            on_cancelled_fallback=_cancelled_fallback,
        )


async def try_hotplug_reconnect(
    host: EngineLifecycleHost,
    enumerate_fn: Callable[[], list[DeviceInfo]],
    transport_cls: Callable[[DeviceInfo], Any],
) -> bool:
    """Discover, open, swap, and resync a hot-plugged physical DualSense transport."""
    new_tx, cancel_evt = await discover_hid_cancellable(
        enumerate_fn, transport_cls, host._active_hotplug_cancels
    )
    if new_tx is None:
        return False
    if not host._running or cancel_evt.is_set():
        with contextlib.suppress(OSError, RuntimeError):
            await asyncio.to_thread(new_tx.close)
        return False
    old_tx = host._swap_transport(new_tx)
    with contextlib.suppress(OSError, RuntimeError):
        await asyncio.to_thread(old_tx.close)
    host._was_connected, host._last_input_rx_monotonic = new_tx.is_connected, time.monotonic()
    host._policy.reapply_active_game(
        connection_mode=host._policy.effective_connection_mode(new_tx),
        now=None,
        defer_speaker_mute=True,
    )
    host._notify_live_haptics_transport()
    if (
        host._live_haptics.get_status().running
        and host._policy.effective_connection_mode(new_tx) == "usb"
        and not host._policy.yield_active
    ):
        await asyncio.to_thread(host._mute_usb_speaker_for_haptics)
    await host._flush_output_async_safe(note="reconnect_resync")
    info = new_tx.device_info
    logger.info("Hot-plug connected DualSense (%s, pid=0x%04X)", info.connection_mode, info.pid)
    return True


async def poll_physical_input(host: EngineLifecycleHost) -> None:
    """Poll physical HID input off the event loop and trigger wake resync / FW2 flush."""
    tx = host._transport
    if isinstance(tx, MockDualSenseTransport) or not tx.is_connected:
        return

    def _read_and_ingest() -> str | None:
        with host._hid_read_lock:
            cur_tx = host._transport
            if isinstance(cur_tx, MockDualSenseTransport) or not cur_tx.is_connected:
                return None
            inp = (
                cur_tx.read_input(timeout_ms=0)
                if host._fast_hid_pump.is_running
                else read_transport_latest(cur_tx, 4)
            )
            if inp is None:
                return None
            return _ingest_physical_input(host, cur_tx, inp, sync_flush=False)

    flush_note = await asyncio.to_thread(_read_and_ingest)
    if flush_note is not None:
        await host._flush_output_async_safe(note=flush_note)


async def maybe_handle_hotplug(host: EngineLifecycleHost) -> None:
    """Handle physical disconnect transition and rate-limited hot-plug discovery."""
    tx = host._transport
    connected = tx.is_connected
    if host._was_connected and not connected:
        host._was_connected = False
        with host._flush_lock:
            host._last_sent_command = None
        host._audio.cancel_active_burst()
        host._notify_live_haptics_transport()
    if host._explicit_mock or (connected and not isinstance(tx, MockDualSenseTransport)):
        return
    now_mono = time.monotonic()
    if now_mono - host._last_discovery_monotonic >= host._discovery_interval_s:
        host._last_discovery_monotonic = now_mono
        await host._try_hotplug_reconnect()


async def run_engine_loop(host: EngineLifecycleHost, interval_s: float) -> None:
    """Run periodic hotplug, physical HID read, arbitration sync, and snapshot broadcast loop."""
    detect_counter = 0
    try:
        while host._running:
            try:
                await host._maybe_handle_hotplug()
                if not host._policy.yield_active:
                    await host._poll_physical_input()
                needs_flush, needs_mute = host._sync_arbiter_step_ex(
                    poll_game=(detect_counter % 15 == 0),
                    read_transport=host.is_mock,
                    defer_speaker_mute=True,
                )
                if needs_mute:
                    await asyncio.to_thread(host._mute_usb_speaker_for_haptics)
                if needs_flush:
                    await host._flush_output_async_safe(note="arbiter_sync")
                if host._broadcaster:
                    host._broadcast(host.get_snapshot())
            except (OSError, RuntimeError) as exc:
                logger.warning("HID poll/tick I/O error: %s", type(exc).__name__)
            detect_counter += 1
            await asyncio.sleep(interval_s)
    finally:
        if host._loop_task is None or host._loop_task is asyncio.current_task():
            host._running = False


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
    *,
    cancel_event: threading.Event | None = None,
) -> ControllerTransport | None:
    """Enumerate DualSense HID devices and open the first available physical interface."""
    if cancel_event is not None and cancel_event.is_set():
        return None
    for dev in enumerate_fn():
        if cancel_event is not None and cancel_event.is_set():
            return None
        candidate: ControllerTransport = transport_cls(dev)
        try:
            candidate.open()
        except (OSError, RuntimeError) as exc:
            logger.debug("Hot-plug open skipped (%s)", type(exc).__name__)
            with contextlib.suppress(OSError, RuntimeError):
                candidate.close()
            continue
        if cancel_event is not None and cancel_event.is_set():
            with contextlib.suppress(OSError, RuntimeError):
                candidate.close()
            return None
        return candidate
    return None


def _cancel_waiters(waiters: list[asyncio.Future[bytes]]) -> None:
    for fut in waiters:
        if not fut.done():
            fut.cancel()


def _resolve_waiters(
    waiters: list[asyncio.Future[bytes]],
    *,
    raw: bytes | None = None,
    exc: Exception | None = None,
) -> None:
    for fut in waiters:
        if fut.done():
            continue
        if exc is not None:
            fut.set_exception(exc)
        elif raw is not None:
            fut.set_result(raw)


class CoalescedAsyncFlusher:
    """Serialized single-slot asyncio.to_thread flusher preventing HID write-lock stalls."""

    def __init__(self, flush_fn: Callable[..., bytes]) -> None:
        self._flush_fn = flush_fn
        self._pending: tuple[float | None, str, bool] | None = None
        self._waiters: list[asyncio.Future[bytes]] = []
        self._task: asyncio.Task[None] | None = None

    async def flush(
        self, *, now: float | None = None, note: str = "", record: bool = True
    ) -> bytes:
        """Enqueue a single-slot coalesced HID flush and await its wire bytes."""
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()
        self._pending = (now, note, record)
        self._waiters.append(fut)
        if self._task is None or self._task.done():
            self._task = loop.create_task(self._drain())
        return await fut

    def schedule_background(self, *, note: str, record: bool = True) -> bool:
        """Schedule a fire-and-forget coalesced flush if an event loop is running."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return False
        self._pending = (None, note, record)
        if self._task is None or self._task.done():
            self._task = loop.create_task(self._drain())
        return True

    async def _invoke_flush(
        self, next_now: float | None, next_note: str, next_record: bool
    ) -> bytes:
        if next_record:
            return await asyncio.to_thread(self._flush_fn, now=next_now, note=next_note)
        return await asyncio.to_thread(
            self._flush_fn, now=next_now, note=next_note, record=False
        )

    async def _drain(self) -> None:
        current = asyncio.current_task()
        waiters: list[asyncio.Future[bytes]] = []
        try:
            while self._pending is not None:
                next_now, next_note, next_record = self._pending
                waiters = self._waiters
                self._pending = None
                self._waiters = []
                try:
                    raw = await self._invoke_flush(next_now, next_note, next_record)
                except Exception as exc:
                    if not waiters:
                        logger.debug(
                            "Background HID flush (%s) skipped: %s",
                            next_note or "output",
                            type(exc).__name__,
                        )
                    _resolve_waiters(waiters, exc=exc)
                else:
                    _resolve_waiters(waiters, raw=raw)
                waiters = []
        except BaseException:
            self._pending = None
            pending_waiters = self._waiters
            self._waiters = []
            _cancel_waiters(waiters)
            _cancel_waiters(pending_waiters)
            raise
        finally:
            if self._task is current:
                self._task = None

    async def cancel_all(self) -> None:
        """Cancel any active flush task and waiting futures cleanly on shutdown."""
        while True:
            self._pending = None
            waiters = self._waiters
            self._waiters = []
            _cancel_waiters(waiters)
            task = self._task
            self._task = None
            if task is None or task.done():
                if not self._waiters and self._task is None:
                    return
                continue
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
