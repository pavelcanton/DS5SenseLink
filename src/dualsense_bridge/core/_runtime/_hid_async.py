"""Async single-slot HID flush coalescer & hot-plug transport discovery helpers (Layer 3)."""
from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import threading
import time
import weakref
from collections.abc import Callable, Sequence
from typing import Any, Protocol

from dualsense_bridge.audio import wasapi_com as _wc
from dualsense_bridge.core._runtime import _auto_chains as _ac
from dualsense_bridge.protocol.reports import InputState
from dualsense_bridge.transport.base import ConnectionMode, ControllerTransport, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport as _MockTx

logger = logging.getLogger(__name__)
_Tx = ControllerTransport
_Fut = asyncio.Future[bytes]
_OptF = float | None
_PRELOCK_STOP_CANCELS: weakref.WeakSet[asyncio.Task[Any]] = weakref.WeakSet()
def consume_prelock_stop_cancel(task: asyncio.Task[Any] | None) -> bool:
    if task is None or task not in _PRELOCK_STOP_CANCELS:
        return False
    _PRELOCK_STOP_CANCELS.discard(task)
    return True
def _task_dead_or_foreign(task: asyncio.Task[Any] | None, loop: asyncio.AbstractEventLoop) -> bool:
    return (task is None or task.done()
            or (tlp := task.get_loop()).is_closed() or tlp is not loop)
async def cancel_task_safely(task: asyncio.Task[Any] | None) -> None:
    """Cancel and await an optional asyncio task, propagating caller cancellation."""
    if _task_dead_or_foreign(task, asyncio.get_running_loop()) or task is None:
        return
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        cur = asyncio.current_task()
        if not task.cancelled() or (cur is not None and cur.cancelling() > 0):
            raise
async def run_teardown_steps(
    steps: Sequence[Callable[[], Any]], *, on_cancelled_fallback: Callable[[], None] | None = None
) -> None:
    """Execute teardown steps in isolation so errors/BaseException never skip later cleanup."""
    fatal: BaseException | None = None
    for step in steps:
        try:
            res = step()
            if inspect.isawaitable(res):
                await res
        except Exception as exc:
            logger.debug("Teardown step suppressed %s", type(exc).__name__)
        except BaseException as exc:
            fatal = exc if fatal is None else fatal
    if fatal is not None:
        if on_cancelled_fallback is not None:
            on_cancelled_fallback()
        raise fatal
def _close_quietly(tx: _Tx | None) -> None:
    if tx is not None:
        with contextlib.suppress(OSError, RuntimeError):
            tx.close()
async def _close_async_safe(tx: _Tx) -> None:
    try:
        await asyncio.to_thread(_close_quietly, tx)
    except BaseException:
        _close_quietly(tx)
        raise
def _discover_with_handoff(
    enum_fn: Callable[[], list[DeviceInfo]], tx_cls: Callable[[DeviceInfo], Any],
    cancel_evt: threading.Event, lock: threading.Lock, state: dict[str, Any],
) -> _Tx | None:
    if (cand := discover_and_open_hid_transport(enum_fn, tx_cls, cancel_event=cancel_evt)) is None:
        return None
    with lock:
        to_close: _Tx | None = cand if (state["cancelled"] or cancel_evt.is_set()) else None
        if to_close is None:
            state["tx"] = cand
    if to_close is not None:
        _close_quietly(to_close)
        return None
    return cand
async def discover_hid_cancellable(
    enumerate_fn: Callable[[], list[DeviceInfo]], transport_cls: Callable[[DeviceInfo], Any],
    active_cancels: set[threading.Event],
) -> tuple[_Tx | None, threading.Event]:
    """Run hot-plug HID discovery on a worker thread with cancellation-safe handle handoff."""
    cancel_evt, handoff_lock = threading.Event(), threading.Lock()
    state: dict[str, Any] = {"cancelled": False, "tx": None}
    pending_close: _Tx | None = None
    active_cancels.add(cancel_evt)
    try:
        tx = await asyncio.to_thread(
            _discover_with_handoff, enumerate_fn, transport_cls, cancel_evt, handoff_lock, state)
        with handoff_lock:
            published, state["tx"] = state["tx"], None
            cancelled = bool(state["cancelled"]) or cancel_evt.is_set()
        if cancelled:
            pending_close = published or tx
            await asyncio.to_thread(_close_quietly, pending_close)
            pending_close = None
            return None, cancel_evt
        return tx, cancel_evt
    except (OSError, RuntimeError) as exc:
        _close_quietly(pending_close)
        logger.debug("Hot-plug HID discovery failed (%s)", type(exc).__name__)
        return None, cancel_evt
    except BaseException:
        cancel_evt.set()
        with handoff_lock:
            state["cancelled"], leaked, state["tx"] = True, state["tx"], None
        _close_quietly(leaked or pending_close)
        raise
    finally:
        active_cancels.discard(cancel_evt)
class EngineLifecycleHost(Protocol):
    """Structural interface satisfied by DualSenseWorkbenchEngine for HID lifecycle helpers."""
    _transport: _Tx
    _explicit_mock: bool
    _flush_lock: threading.Lock
    _hid_read_lock: threading.Lock
    _running: bool
    _stopping: bool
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
    _fw3: Any
    @property
    def is_mock(self) -> bool: ...
    def _swap_transport(self, new_transport: _Tx) -> _Tx: ...
    def _notify_live_haptics_transport(self) -> None: ...
    def _mute_usb_speaker_for_haptics(self) -> None: ...
    def _sync_arbiter_step_ex(self, *, poll_game: bool = True, read_transport: bool = True,
                              defer_speaker_mute: bool = False) -> tuple[bool, bool]: ...
    def _flush_output_safe(self, *, note: str = "") -> bytes: ...
    async def _flush_output_async_safe(self, *, note: str = "") -> bytes: ...
    def _on_fw2_input_sample(self, tx: _Tx, inp: InputState, *, now: _OptF = None) -> bool: ...
    def _on_fw2_transport_reset(self, tx: _Tx) -> None: ...
    def _broadcast(self, snapshot: dict[str, Any], *, owned: bool = False) -> None: ...
    def get_snapshot(self, *, now: _OptF = None, _pre_resolved: Any = None) -> dict[str, Any]: ...
    async def _run_loop(self, interval_s: float) -> None: ...
    async def _try_hotplug_reconnect(self) -> bool: ...
    async def _poll_physical_input(self) -> None: ...
    async def _maybe_handle_hotplug(self) -> None: ...
_Host = EngineLifecycleHost
def _record_rx_locked(
    host: _Host, cur_tx: _Tx, inp: InputState, now_rx: float
) -> tuple[_OptF, int] | None:
    pump = host._fast_hid_pump
    with host._flush_lock:
        if host._transport is not cur_tx:
            return None
        host._latest_input = inp
        prev_rx, host._last_input_rx_monotonic = host._last_input_rx_monotonic, now_rx
        pump._rx_seq += 1
        return prev_rx, pump._rx_seq
def _finalize_physical_input(
    host: EngineLifecycleHost, tx: _Tx, inp: InputState, now_rx: float, prev_rx: float | None,
    *, sync_flush: bool, rx_seq: int | None = None,
) -> str | None:
    """Process ingested physical HID input outside _hid_read_lock (zero lock inversion)."""
    pump = host._fast_hid_pump
    with pump._finalize_lock:
        if host._stopping or host._transport is not tx:
            return None
        if rx_seq is not None:
            if rx_seq <= pump._finalized_seq:
                return None
            pump._finalized_seq = rx_seq
        wake = (prev_rx is not None and (now_rx - prev_rx) >= host._wake_resync_silence_s
                and not host._policy.yield_active)
        fw2_flush = host._on_fw2_input_sample(tx, inp, now=now_rx)
        note: str | None = None
        if wake:
            with host._flush_lock:
                if host._transport is tx:
                    host._last_sent_command, note = None, "wake_resync"
        elif fw2_flush and not host._policy.yield_active and host._transport is tx:
            note = "fw2_overlay"
    if note is not None and sync_flush and not host._stopping and host._transport is tx:
        host._flush_output_safe(note=note)
        return None
    return note
def _skip_phys_read(host: _Host, tx: _Tx) -> bool:
    return bool(host._policy.yield_active or isinstance(tx, _MockTx) or not tx.is_connected)
class FastHidInputPump:
    """Dedicated daemon reader pumping physical HID input at >=125-250 Hz without CPU spin."""
    def __init__(self, host: EngineLifecycleHost) -> None:
        self._host, self._lock, self._finalize_lock = host, threading.Lock(), threading.RLock()
        self._rx_seq, self._finalized_seq = 0, 0
        self._thread: threading.Thread | None = None
        self._stop_evt: threading.Event | None = None
    @property
    def is_running(self) -> bool:
        with self._lock:
            th, evt = self._thread, self._stop_evt
            return bool(th and th.is_alive() and evt and not evt.is_set())
    def start(self, *, join_timeout_s: float = 1.5) -> None:
        """Start the background HID input pump thread idempotently (per-thread stop event)."""
        while True:
            with self._lock:
                th, evt = self._thread, self._stop_evt
                if th is not None and th.is_alive():
                    if evt is not None and not evt.is_set():
                        return
                    prev = th
                else:
                    stop_evt = threading.Event()
                    new_th = threading.Thread(
                        target=self._run, args=(stop_evt,), name="dualsense-fast-hid", daemon=True)
                    self._thread, self._stop_evt = new_th, stop_evt
                    new_th.start()
                    return
            if prev is threading.current_thread():
                return
            prev.join(timeout=join_timeout_s)
            if prev.is_alive():
                logger.warning("Previous fast HID pump thread still alive; deferring restart")
                return
    def request_stop(self) -> None:
        with self._lock:
            if self._stop_evt is not None:
                self._stop_evt.set()
    def stop(self, timeout_s: float = 1.5) -> None:
        """Stop and join the background HID input pump thread cleanly."""
        with self._lock:
            th, evt = self._thread, self._stop_evt
            if evt is not None:
                evt.set()
        if th is not None and th is not threading.current_thread() and th.is_alive():
            th.join(timeout=timeout_s)
        with self._lock:
            if th is not None and self._thread is th and not th.is_alive():
                self._thread = self._stop_evt = None
    def _read_sample_locked(
        self, stop_evt: threading.Event
    ) -> tuple[_Tx, InputState, float, _OptF, int] | None:
        with (host := self._host)._hid_read_lock:
            if stop_evt.is_set() or _skip_phys_read(host, cur_tx := host._transport):
                return None
            if (inp := cur_tx.read_input(timeout_ms=4)) is None:
                return None
            now_rx = time.monotonic()
            rec = _record_rx_locked(host, cur_tx, inp, now_rx)
            return None if rec is None else (cur_tx, inp, now_rx, rec[0], rec[1])
    def _step(self, stop_evt: threading.Event) -> None:
        host = self._host
        if stop_evt.is_set() or _skip_phys_read(host, host._transport):
            stop_evt.wait(0.02)
            return
        t0, note, rx_tx = time.monotonic(), None, None
        with self._finalize_lock:
            if (s := self._read_sample_locked(stop_evt)) is not None and not stop_evt.is_set():
                rx_tx, note = s[0], _finalize_physical_input(
                    host, s[0], s[1], s[2], s[3], sync_flush=False, rx_seq=s[4])
        if note is not None and not host._stopping and host._transport is rx_tx:
            host._flush_output_safe(note=note)
        elif s is None and (time.monotonic() - t0) < 0.001:
            stop_evt.wait(0.004)
    def _run(self, stop_evt: threading.Event) -> None:
        cur, host, held = threading.current_thread(), self._host, False
        try:
            while not stop_evt.is_set():
                held = _wc.sync_high_res_timer_1ms(not _skip_phys_read(host, host._transport), held)
                try:
                    self._step(stop_evt)
                except Exception as exc:
                    logger.debug("Fast HID pump step error: %s", type(exc).__name__)
                    stop_evt.wait(0.02)
        finally:
            if held:
                _wc.release_high_res_timer_1ms()
            with self._lock:
                if self._thread is cur:
                    self._thread = self._stop_evt = None
def _signal_non_wedging_cancels(host: EngineLifecycleHost) -> None:
    host._running = False
    host._fast_hid_pump.request_stop()
    for evt in list(host._active_hotplug_cancels):
        evt.set()
def _close_host_transport_locked(host: EngineLifecycleHost) -> None:
    with host._flush_lock:
        tx, host._was_connected = host._transport, False
        _close_quietly(tx)
def _stop_fallback(host: EngineLifecycleHost, fw3: Any) -> None:
    host._fast_hid_pump.request_stop()
    for fn in (host._live_haptics.stop, host._audio.finish_stop, lambda: _ac.on_engine_stop(host)):
        with contextlib.suppress(Exception):
            fn()
    _close_host_transport_locked(host)
    if fw3 is not None:
        with contextlib.suppress(Exception):
            fw3.close_all()
        fw3.clear_stop()
    host._fw2.clear_stop()
    host._stopping = False
async def start_engine_lifecycle(host: _Host, hz: float) -> None:
    """Open transport if needed and start pump + poll loop with rollback on failure."""
    loop = asyncio.get_running_loop()
    async with host._lifecycle_lock:
        task = host._loop_task
        live = not _task_dead_or_foreign(task, loop)
        if host._running and live and task is not None and not task.cancelling():
            return
        if task is not None:
            host._loop_task = None
            if live:
                await cancel_task_safely(task)
        host._fw2.clear_stop()
        if (fw3 := getattr(host, "_fw3", None)) is not None:
            fw3.clear_stop()
        tx, opened = host._transport, False
        try:
            if not tx.is_connected:
                tx.open()
                opened = True
            host._was_connected, host._running, host._stopping = tx.is_connected, True, False
            host._on_fw2_transport_reset(tx)
            host._flush_output_safe(note="start")
            host._fast_hid_pump.start()
            await asyncio.to_thread(_ac.on_engine_start, host)
            host._loop_task = asyncio.create_task(host._run_loop(1.0 / max(1.0, hz)))
        except BaseException:
            host._running = False
            host._fast_hid_pump.stop()
            _ac.on_engine_stop(host)
            if opened:
                host._was_connected = False
                _close_quietly(tx)
            raise
async def stop_engine_lifecycle(host: EngineLifecycleHost) -> None:
    """Stop producers (pump, loop), then consumers (replay, haptics, telemetry, FW2/3) & HID."""
    _signal_non_wedging_cancels(host)
    try:
        await host._lifecycle_lock.acquire()
    except BaseException:
        if (cur := asyncio.current_task()) is not None:
            _PRELOCK_STOP_CANCELS.add(cur)
        raise
    fw3 = getattr(host, "_fw3", None)
    try:
        _signal_non_wedging_cancels(host)
        host._stopping = True
        host._fw2.begin_stop()
        if fw3 is not None:
            fw3.begin_stop()
        host._audio.begin_stop()
        async def _cancel_loop() -> None:
            task, host._loop_task = host._loop_task, None
            await cancel_task_safely(task)
        steps: list[Callable[[], Any]] = [
            lambda: asyncio.to_thread(host._fast_hid_pump.stop), _cancel_loop,
            host._replayer.cancel_all, lambda: asyncio.to_thread(host._live_haptics.stop),
            host._telemetry.stop, host._fw2.stop, host._async_flusher.cancel_all,
            host._broadcaster.clear, lambda: asyncio.to_thread(host._audio.finish_stop),
            lambda: asyncio.to_thread(_close_host_transport_locked, host),
        ]
        if fw3 is not None:
            steps.append(lambda: asyncio.to_thread(fw3.close_all))
        steps.append(lambda: asyncio.to_thread(_ac.on_engine_stop, host))
        await run_teardown_steps(steps, on_cancelled_fallback=lambda: _stop_fallback(host, fw3))
    finally:
        host._stopping = False
        host._fw2.clear_stop()
        if fw3 is not None:
            fw3.clear_stop()
        host._lifecycle_lock.release()
def _commit_hotplug_swap(host: _Host, new_tx: _Tx) -> tuple[_Tx, ConnectionMode, bool]:
    with (pol := host._policy).lock:
        mode: ConnectionMode = pol.effective_connection_mode(new_tx)
        will_yield, _ = pol.compute_yield_decision(pol.active_game, connection_mode=mode)
        if will_yield:
            pol.reapply_active_game(connection_mode=mode, now=None, defer_speaker_mute=True)
        old_tx = host._swap_transport(new_tx)
        with host._flush_lock:
            if host._transport is new_tx:
                host._was_connected = new_tx.is_connected
                host._last_input_rx_monotonic = time.monotonic()
    return old_tx, mode, will_yield
async def try_hotplug_reconnect(host: _Host, enumerate_fn: Callable[[], list[DeviceInfo]],
                                transport_cls: Callable[[DeviceInfo], Any]) -> bool:
    """Discover, open, swap, and resync a hot-plugged physical DualSense transport."""
    mp = getattr(getattr(host, "_fw3", None), "_multi_pad", None)
    evict = getattr(mp, "evict_secondary_path", None)
    def _open(dev: DeviceInfo) -> Any:
        if callable(evict) and dev.path:
            evict(dev.path)
        return transport_cls(dev)
    new_tx, cancel_evt = await discover_hid_cancellable(
        enumerate_fn, _open, host._active_hotplug_cancels)
    if new_tx is None:
        return False
    if not host._running or cancel_evt.is_set():
        await _close_async_safe(new_tx)
        return False
    old_tx, mode, will_yield = _commit_hotplug_swap(host, new_tx)
    await _close_async_safe(old_tx)
    if not host._running or host._transport is not new_tx:
        return False
    host._notify_live_haptics_transport()
    await asyncio.to_thread(_ac.on_hotplug_connected, host)
    if not will_yield:
        with (pol := host._policy).lock:
            if not host._running or host._transport is not new_tx:
                return False
            pol.reapply_active_game(connection_mode=mode, now=None, defer_speaker_mute=True)
    if host._live_haptics.get_status().running and mode == "usb" and not host._policy.yield_active:
        await asyncio.to_thread(host._mute_usb_speaker_for_haptics)
    if not host._running or host._transport is not new_tx:
        return False
    await host._flush_output_async_safe(note="reconnect_resync")
    info = new_tx.device_info
    logger.info("Hot-plug connected DualSense (%s, pid=0x%04X)", info.connection_mode, info.pid)
    return True
async def poll_physical_input(host: _Host) -> None:
    """Poll physical HID input off the event loop and trigger wake resync / FW2 flush."""
    if _skip_phys_read(host, host._transport):
        return
    pump = host._fast_hid_pump
    def _read_and_ingest() -> tuple[_Tx, str] | None:
        with pump._finalize_lock:
            with host._hid_read_lock:
                if _skip_phys_read(host, cur_tx := host._transport):
                    return None
                inp = (cur_tx.read_input(timeout_ms=0) if pump.is_running
                       else read_transport_latest(cur_tx, 4))
                now_rx = time.monotonic()
                if inp is None or (rec := _record_rx_locked(host, cur_tx, inp, now_rx)) is None:
                    return None
            note = _finalize_physical_input(
                host, cur_tx, inp, now_rx, rec[0], sync_flush=False, rx_seq=rec[1])
        return (cur_tx, note) if note is not None else None
    result = await asyncio.to_thread(_read_and_ingest)
    if result is not None and not host._stopping and host._transport is result[0]:
        await host._flush_output_async_safe(note=result[1])
async def maybe_handle_hotplug(host: _Host) -> None:
    """Handle physical disconnect transition and rate-limited hot-plug discovery."""
    tx, connected = host._transport, host._transport.is_connected
    if host._was_connected and not connected:
        host._was_connected = False
        with host._flush_lock:
            host._last_sent_command = None
        host._audio.cancel_active_burst()
        host._on_fw2_transport_reset(tx)
        host._notify_live_haptics_transport()
    if host._explicit_mock or (connected and not isinstance(tx, _MockTx)):
        return
    if (now := time.monotonic()) - host._last_discovery_monotonic >= host._discovery_interval_s:
        host._last_discovery_monotonic = now
        await host._try_hotplug_reconnect()
async def run_engine_loop(host: _Host, interval_s: float) -> None:
    """Run periodic hotplug, physical HID read, arbitration sync, and snapshot broadcast loop."""
    detect_counter, next_tick = 0, time.perf_counter()
    try:
        while host._running:
            try:
                await host._maybe_handle_hotplug()
                if not host._policy.yield_active and (
                    not host._fast_hid_pump.is_running or "_poll_physical_input" in host.__dict__
                ):
                    await host._poll_physical_input()
                needs_flush, needs_mute = host._sync_arbiter_step_ex(
                    poll_game=(detect_counter % 15 == 0), read_transport=host.is_mock,
                    defer_speaker_mute=True)
                if needs_mute:
                    await asyncio.to_thread(host._mute_usb_speaker_for_haptics)
                if needs_flush:
                    await host._flush_output_async_safe(note="arbiter_sync")
                if host._broadcaster:
                    get_pre = getattr(host, "_consume_step_resolved", None)
                    pre = None if (needs_flush or not callable(get_pre)) else get_pre()
                    host._broadcast(host.get_snapshot(_pre_resolved=pre), owned=True)
                await _ac.on_engine_tick(host, detect_counter)
            except (OSError, RuntimeError) as exc:
                logger.warning("HID poll/tick I/O error: %s", type(exc).__name__)
            detect_counter += 1
            next_tick += interval_s
            delay = next_tick - (now_t := time.perf_counter())
            if delay <= -3.0 * interval_s:
                next_tick, delay = now_t, 0.0
            await asyncio.sleep(delay if delay > 0.0 else 0.0)
    finally:
        if host._loop_task is None or host._loop_task is asyncio.current_task():
            host._running = False
def read_transport_latest(transport: _Tx, timeout_ms: int = 4) -> InputState | None:
    """Prefer FIFO-draining read_latest_input when implemented, falling back to read_input."""
    if callable(reader := getattr(transport, "read_latest_input", None)):
        res = reader(timeout_ms=timeout_ms)
        return res if isinstance(res, InputState) else None
    return transport.read_input(timeout_ms=timeout_ms)
def discover_and_open_hid_transport(
    enumerate_fn: Callable[[], list[DeviceInfo]], transport_cls: Callable[[DeviceInfo], Any],
    *, cancel_event: threading.Event | None = None,
) -> _Tx | None:
    """Enumerate DualSense HID devices and open the first available physical interface."""
    if cancel_event is not None and cancel_event.is_set():
        return None
    for dev in enumerate_fn():
        if cancel_event is not None and cancel_event.is_set():
            return None
        cand: _Tx = transport_cls(dev)
        try:
            cand.open()
        except (OSError, RuntimeError) as exc:
            logger.debug("Hot-plug open skipped (%s)", type(exc).__name__)
            _close_quietly(cand)
            continue
        if cancel_event is not None and cancel_event.is_set():
            _close_quietly(cand)
            return None
        return cand
    return None
def _cancel_waiters(waiters: list[_Fut]) -> None:
    for fut in waiters:
        if not fut.get_loop().is_closed() and not fut.done():
            fut.cancel()
def _resolve_waiters(waiters: list[_Fut], *, raw: bytes | None = None,
                     exc: Exception | None = None) -> None:
    for fut in waiters:
        if fut.get_loop().is_closed() or fut.done():
            continue
        if exc is not None:
            fut.set_exception(exc)
        elif raw is not None:
            fut.set_result(raw)
class CoalescedAsyncFlusher:
    """Serialized single-slot asyncio.to_thread flusher preventing HID write-lock stalls."""
    def __init__(self, flush_fn: Callable[..., bytes]) -> None:
        self._flush_fn, self._pending, self._waiters = flush_fn, None, list[_Fut]()
        self._task: asyncio.Task[None] | None = None
    _pending: tuple[_OptF, str, bool] | None
    def _enqueue(self, loop: asyncio.AbstractEventLoop, *, now: _OptF, note: str,
                 record: bool, fut: _Fut | None) -> None:
        task = self._task
        if task is not None and (task.get_loop().is_closed() or task.get_loop() is not loop):
            self._task, self._pending, self._waiters = None, None, []
        elif task is not None and task.done():
            self._task = None
        if self._pending is not None:
            prev_now, _, prev_rec = self._pending
            now, record = (now if now is not None else prev_now), (prev_rec and record)
        self._pending = (now, note, record)
        if fut is not None:
            self._waiters.append(fut)
        if self._task is None:
            self._task = loop.create_task(self._drain())
    async def flush(self, *, now: _OptF = None, note: str = "", record: bool = True) -> bytes:
        """Enqueue a single-slot coalesced HID flush and await its wire bytes."""
        loop = asyncio.get_running_loop()
        fut: _Fut = loop.create_future()
        self._enqueue(loop, now=now, note=note, record=record, fut=fut)
        return await fut
    def schedule_background(self, *, note: str, record: bool = True) -> bool:
        """Schedule a fire-and-forget coalesced flush if an event loop is running."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return False
        self._enqueue(loop, now=None, note=note, record=record, fut=None)
        return True
    async def _invoke_flush(self, now: _OptF, note: str, record: bool) -> bytes:
        return (await asyncio.to_thread(self._flush_fn, now=now, note=note) if record
                else await asyncio.to_thread(self._flush_fn, now=now, note=note, record=False))
    async def _drain(self) -> None:
        current, waiters = asyncio.current_task(), list[_Fut]()
        try:
            while self._pending is not None:
                next_now, next_note, next_record = self._pending
                waiters, self._pending, self._waiters = self._waiters, None, []
                try:
                    raw = await self._invoke_flush(next_now, next_note, next_record)
                except Exception as exc:
                    if not waiters:
                        logger.debug("Bg HID flush (%s) skipped: %s", next_note, type(exc).__name__)
                    _resolve_waiters(waiters, exc=exc)
                else:
                    _resolve_waiters(waiters, raw=raw)
                waiters = []
        except BaseException:
            self._pending, pending_waiters, self._waiters = None, self._waiters, []
            _cancel_waiters(waiters + pending_waiters)
            raise
        finally:
            if self._task is current:
                self._task = None
    async def cancel_all(self) -> None:
        """Cancel any active flush task and waiting futures cleanly on shutdown."""
        loop = asyncio.get_running_loop()
        while True:
            self._pending, waiters, self._waiters = None, self._waiters, []
            _cancel_waiters(waiters)
            if (task := self._task) is None or _task_dead_or_foreign(task, loop):
                self._task = None
                if not self._waiters:
                    return
                continue
            await cancel_task_safely(task)
            if self._task is task:
                self._task = None
