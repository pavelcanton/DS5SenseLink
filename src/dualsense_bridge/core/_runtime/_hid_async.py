"""Async single-slot HID flush coalescer & hot-plug transport discovery helpers (Layer 3)."""
from __future__ import annotations

import asyncio
import contextlib
import importlib
import logging
import threading
import time
import weakref
from collections.abc import Callable, Collection
from typing import Any, Protocol

from dualsense_bridge.core._runtime import _auto_chains as _ac
from dualsense_bridge.core._runtime import _profile_overrides as _po
from dualsense_bridge.core._runtime._yield_policy import (
    CoalescedAsyncFlusher,
    _cancel_task_safely,
    _task_dead_or_foreign,
    validate_poll_hz,
)
from dualsense_bridge.protocol.reports import InputState
from dualsense_bridge.transport.base import ConnectionMode, ControllerTransport, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport as _MockTx

logger = logging.getLogger(__name__)
cancel_task_safely = _cancel_task_safely
maybe_run_bt_wake_followup = _po.maybe_run_bt_wake_followup
run_teardown_steps = _po.run_teardown_steps_ordered
def _timer_mod() -> Any:
    try:
        return importlib.import_module("dualsense_bridge.audio._win32_timer")
    except ImportError:
        return importlib.import_module("dualsense_bridge.audio.wasapi_com")
_Tx = ControllerTransport
_OptF = float | None
_PRELOCK_STOP_CANCELS: weakref.WeakSet[asyncio.Task[Any]] = weakref.WeakSet()
def consume_prelock_stop_cancel(task: asyncio.Task[Any] | None) -> bool:
    if task is None or task not in _PRELOCK_STOP_CANCELS:
        return False
    _PRELOCK_STOP_CANCELS.discard(task)
    return True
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
    *, require_mode: ConnectionMode | None = None, exclude_paths: Collection[str] = (),
    preferred_serial: str = "", preferred_mac: str = "",
) -> _Tx | None:
    cand = discover_and_open_hid_transport(
        enum_fn, tx_cls, cancel_event=cancel_evt, require_mode=require_mode,
        exclude_paths=exclude_paths, preferred_serial=preferred_serial, preferred_mac=preferred_mac)
    if cand is None:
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
    *, require_mode: ConnectionMode | None = None, exclude_paths: Collection[str] = (),
    preferred_serial: str = "", preferred_mac: str = "",
) -> tuple[_Tx | None, threading.Event]:
    """Run hot-plug HID discovery on a worker thread with cancellation-safe handle handoff."""
    cancel_evt, handoff_lock = threading.Event(), threading.Lock()
    state: dict[str, Any] = {"cancelled": False, "tx": None}
    pending_close: _Tx | None = None
    active_cancels.add(cancel_evt)
    try:
        if (require_mode is None and not exclude_paths
                and not preferred_serial and not preferred_mac):
            tx = await asyncio.to_thread(
                _discover_with_handoff, enumerate_fn, transport_cls, cancel_evt, handoff_lock,
                state)
        else:
            tx = await asyncio.to_thread(
                _discover_with_handoff, enumerate_fn, transport_cls, cancel_evt, handoff_lock,
                state, require_mode=require_mode, exclude_paths=exclude_paths,
                preferred_serial=preferred_serial, preferred_mac=preferred_mac)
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
    _suspended: bool
    _was_connected: bool
    _hid_open_blocked: bool
    _bt_seen_enhanced_rx: bool
    _bt_wake_followup_at: float | None
    _bt_last_feature05_recovery_ts: float | None
    _last_sent_command: Any
    _last_headphones_connected: bool | None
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
        fw2_flush = host._on_fw2_input_sample(tx, inp, now=now_rx)
        note = _po.evaluate_physical_wake_recovery(
            host, tx, inp, now_rx, prev_rx, fw2_flush=fw2_flush
        )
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
        self._rx_seq, self._finalized_seq, self._last_sec_poll = 0, 0, 0.0
        self._thread: threading.Thread | None = None
        self._stop_evt: threading.Event | None = None
    @property
    def is_running(self) -> bool:
        with self._lock:
            th, evt = self._thread, self._stop_evt
            return bool(th and th.is_alive() and evt and not evt.is_set())
    def start(self, *, join_timeout_s: float = 1.5) -> None:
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
    def _maybe_poll_secondary_slots(self) -> None:
        host = self._host
        if host._stopping or host._policy.yield_active:
            return
        if (now_sec := time.monotonic()) - self._last_sec_poll >= 0.008:
            self._last_sec_poll = now_sec
            if callable(poll_sec := getattr(host, "_poll_secondary_slots_for_dsu", None)):
                poll_sec()
    def _has_secondary_dsu_activity(self) -> bool:
        fw2 = getattr(self._host, "_fw2", None)
        return bool(fw2 is not None and getattr(fw2, "_dsu_running", False))
    def _step(self, stop_evt: threading.Event) -> None:
        host = self._host
        if stop_evt.is_set():
            return
        if _skip_phys_read(host, host._transport):
            self._maybe_poll_secondary_slots()
            wait_s = (
                0.008
                if (not host._stopping and not host._policy.yield_active
                    and self._has_secondary_dsu_activity())
                else 0.02
            )
            stop_evt.wait(wait_s)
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
        self._maybe_poll_secondary_slots()
    @staticmethod
    def _sync_timer(tm: Any, held: bool, want: bool) -> bool:
        if want == held:
            return held
        if want:
            return bool(tm.acquire_high_res_timer_1ms())
        tm.release_high_res_timer_1ms()
        return False
    def _run(self, stop_evt: threading.Event) -> None:
        cur, host, held, tm = threading.current_thread(), self._host, False, _timer_mod()
        try:
            while not stop_evt.is_set():
                try:
                    held = self._sync_timer(tm, held, not _skip_phys_read(host, host._transport))
                    self._step(stop_evt)
                except Exception as exc:
                    logger.debug("Fast HID pump step error: %s", type(exc).__name__)
                    stop_evt.wait(0.02)
        finally:
            if held:
                with contextlib.suppress(Exception):
                    tm.release_high_res_timer_1ms()
            with self._lock:
                if self._thread is cur:
                    self._thread = self._stop_evt = None
def _signal_non_wedging_cancels(host: EngineLifecycleHost) -> None:
    host._running = False
    host._fast_hid_pump.request_stop()
    for evt in list(host._active_hotplug_cancels):
        evt.set()
def _close_host_transport_locked(host: EngineLifecycleHost) -> None:
    _po.disarm_and_close_host_transport(host, _close_quietly)
def _stop_fallback(host: EngineLifecycleHost, fw3: Any) -> None:
    host._fast_hid_pump.request_stop()
    for fn in (
        host._live_haptics.stop, host._audio.finish_stop, host._audio.clear_stop,
        lambda: _ac.on_engine_stop(host),
    ):
        with contextlib.suppress(Exception):
            fn()
    _close_host_transport_locked(host)
    if fw3 is not None:
        with contextlib.suppress(Exception):
            fw3.close_all()
        fw3.clear_stop()
    host._fw2.clear_stop()
    host._stopping = False
def _open_tx_recording(tx: _Tx, opened_box: list[bool]) -> None:
    tx.open()
    opened_box[0] = True
def _rollback_failed_start(host: _Host, tx: _Tx, opened: bool) -> None:
    host._running = False
    with contextlib.suppress(Exception):
        host._fast_hid_pump.stop()
    with contextlib.suppress(Exception):
        _ac.on_engine_stop(host)
    if opened:
        host._was_connected = False
        _close_quietly(tx)
async def start_engine_lifecycle(host: _Host, hz: float) -> None:
    """Open transport if needed and start pump + poll loop with rollback on failure."""
    clean_hz = validate_poll_hz(hz)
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
        host._audio.clear_stop()
        if hasattr(host, "_suspended"):
            host._suspended = False
        if (fw3 := getattr(host, "_fw3", None)) is not None:
            fw3.clear_stop()
        tx, opened_box = host._transport, [False]
        try:
            if not tx.is_connected:
                await asyncio.to_thread(_open_tx_recording, tx, opened_box)
            host._was_connected, host._running, host._stopping = tx.is_connected, True, False
            host._on_fw2_transport_reset(tx)
            await host._flush_output_async_safe(note="start")
            await asyncio.to_thread(host._fast_hid_pump.start)
            await asyncio.to_thread(_ac.on_engine_start, host)
            host._loop_task = asyncio.create_task(host._run_loop(1.0 / max(1.0, clean_hz)))
        except BaseException:
            _rollback_failed_start(host, tx, opened_box[0])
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
        host._audio.clear_stop()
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
            _po.sync_effective_profile_overrides(host)
        old_tx = host._swap_transport(new_tx)
        with host._flush_lock:
            if host._transport is new_tx:
                host._was_connected = new_tx.is_connected
                host._last_input_rx_monotonic = time.monotonic()
    return old_tx, mode, will_yield
async def _discover_hotplug_candidate(
    host: _Host, enumerate_fn: Callable[[], list[DeviceInfo]],
    transport_cls: Callable[[DeviceInfo], Any],
    *, require_mode: ConnectionMode | None, exclude_paths: Collection[str],
    preferred_serial: str, preferred_mac: str,
) -> tuple[_Tx | None, threading.Event]:
    evict = getattr(getattr(getattr(host, "_fw3", None), "_multi_pad", None),
                    "evict_secondary_path", None)
    seen = [False]
    def _enum() -> list[DeviceInfo]:
        res = enumerate_fn()
        cand = _ac.filter_hotplug_candidates(
            res, require_mode=require_mode, exclude_paths=exclude_paths)
        seen[0] = seen[0] or bool(cand)
        return res
    def _open(dev: DeviceInfo) -> Any:
        if callable(evict) and dev.path:
            evict(dev.path)
        return transport_cls(dev)
    new_tx, evt = await discover_hid_cancellable(
        _enum, _open, host._active_hotplug_cancels, require_mode=require_mode,
        exclude_paths=exclude_paths, preferred_serial=preferred_serial, preferred_mac=preferred_mac)
    if new_tx is not None or (not evt.is_set() and require_mode is None):
        host._hid_open_blocked = (val := False if new_tx is not None else seen[0])
        if hasattr(host._transport, "_hid_open_blocked"):
            host._transport._hid_open_blocked = val
    return new_tx, evt
async def try_hotplug_reconnect(
    host: _Host, enumerate_fn: Callable[[], list[DeviceInfo]],
    transport_cls: Callable[[DeviceInfo], Any],
    *, require_mode: ConnectionMode | None = None, exclude_paths: Collection[str] = (),
    preferred_serial: str = "", preferred_mac: str = "",
) -> bool:
    """Discover, open, swap, and resync a hot-plugged physical DualSense transport."""
    new_tx, cancel_evt = await _discover_hotplug_candidate(
        host, enumerate_fn, transport_cls, require_mode=require_mode,
        exclude_paths=exclude_paths, preferred_serial=preferred_serial, preferred_mac=preferred_mac)
    if new_tx is None:
        return False
    if not host._running or cancel_evt.is_set():
        await _close_async_safe(new_tx)
        return False
    try:
        old_tx, mode, will_yield = _commit_hotplug_swap(host, new_tx)
    except BaseException:
        if host._transport is not new_tx:
            _close_quietly(new_tx)
        raise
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
            _po.sync_effective_profile_overrides(host)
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
    tx = host._transport
    tx, connected, did_disconnect = _po.handle_physical_disconnect_locked(host, tx, tx.is_connected)
    if did_disconnect:
        if callable(set_hp := getattr(host._live_haptics, "set_headphones_connected", None)):
            with contextlib.suppress(Exception):
                set_hp(False)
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
    step_s = _po.validate_loop_interval_s(interval_s)
    detect_counter, next_tick = 0, time.perf_counter()
    try:
        while host._running:
            try:
                await host._maybe_handle_hotplug()
                if not host._policy.yield_active and (
                    not host._fast_hid_pump.is_running or "_poll_physical_input" in host.__dict__
                ):
                    await host._poll_physical_input()
                g_chg, g_mute = False, False
                pg_async = getattr(host, "_poll_game_step_async", None)
                if detect_counter % 15 == 0 and callable(pg_async):
                    g_chg, g_mute = await pg_async(defer_speaker_mute=True)
                needs_flush, needs_mute = host._sync_arbiter_step_ex(
                    poll_game=(detect_counter % 15 == 0 and not callable(pg_async)),
                    read_transport=host.is_mock, defer_speaker_mute=True)
                needs_flush, needs_mute = needs_flush or g_chg, needs_mute or g_mute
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
            next_tick += step_s
            delay = next_tick - (now_t := time.perf_counter())
            if delay <= -3.0 * step_s:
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
    *, cancel_event: threading.Event | None = None, require_mode: ConnectionMode | None = None,
    exclude_paths: Collection[str] = (), preferred_serial: str = "", preferred_mac: str = "",
) -> _Tx | None:
    """Enumerate DualSense HID devices and open the first available physical interface."""
    if cancel_event is not None and cancel_event.is_set():
        return None
    for dev in _ac.filter_hotplug_candidates(
        enumerate_fn(), require_mode=require_mode, exclude_paths=exclude_paths,
        preferred_serial=preferred_serial, preferred_mac=preferred_mac,
    ):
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
__all__ = [
    "CoalescedAsyncFlusher", "EngineLifecycleHost", "FastHidInputPump", "cancel_task_safely",
    "consume_prelock_stop_cancel", "discover_and_open_hid_transport", "discover_hid_cancellable",
    "maybe_handle_hotplug", "poll_physical_input", "read_transport_latest", "run_engine_loop",
    "run_teardown_steps", "start_engine_lifecycle", "stop_engine_lifecycle",
    "try_hotplug_reconnect",
]
