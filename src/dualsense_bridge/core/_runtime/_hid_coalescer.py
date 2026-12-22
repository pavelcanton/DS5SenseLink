"""Start-cancellation handoff & idle WebSocket broadcast coalescer helpers (Layer 3)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
import time
from collections.abc import Callable, Collection
from typing import Any, Protocol

from dualsense_bridge.core._runtime import _auto_chains as _ac
from dualsense_bridge.core._runtime._yield_policy import CoalescedAsyncFlusher
from dualsense_bridge.protocol.reports import InputState
from dualsense_bridge.transport.base import ConnectionMode, ControllerTransport, DeviceInfo

logger = logging.getLogger(__name__)
_WS_IDLE_HEARTBEAT_S: float = 1.0
_WS_FULL_DIFF_CHECK_S: float = 0.25
_Tx = ControllerTransport
_OptF = float | None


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
    _fast_hid_pump: Any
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
    def _sync_arbiter_step_ex(
        self, *, poll_game: bool = True, read_transport: bool = True,
        defer_speaker_mute: bool = False,
    ) -> tuple[bool, bool]: ...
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


def _close_quietly(tx: ControllerTransport | None) -> None:
    if tx is not None:
        with contextlib.suppress(OSError, RuntimeError):
            tx.close()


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


class _StartHandoff:
    """Synchronized cancellation handoff for start_engine_lifecycle worker threads."""

    __slots__ = ("cancelled", "lock", "opened")

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.cancelled = False
        self.opened = False


def _harvest_future_exc(fut: asyncio.Future[Any]) -> None:
    if fut.done() and not fut.cancelled():
        with contextlib.suppress(BaseException):
            _ = fut.exception()


def _open_tx_handoff(tx: ControllerTransport, handoff: _StartHandoff) -> bool:
    with handoff.lock:
        if handoff.cancelled:
            return False
    tx.open()
    with handoff.lock:
        if handoff.cancelled:
            should_close = True
        else:
            handoff.opened = True
            should_close = False
    if should_close:
        _close_quietly(tx)
        return False
    return True


def _start_pump_handoff(pump: Any, handoff: _StartHandoff) -> None:
    with handoff.lock:
        if handoff.cancelled:
            return
    pump.start()
    with handoff.lock:
        should_stop = handoff.cancelled
    if should_stop:
        with contextlib.suppress(Exception):
            pump.stop()


def _start_chains_handoff(host: Any, handoff: _StartHandoff) -> None:
    with handoff.lock:
        if handoff.cancelled:
            return
    _ac.on_engine_start(host)
    with handoff.lock:
        should_stop = handoff.cancelled
    if should_stop:
        with contextlib.suppress(Exception):
            _ac.on_engine_stop(host)


async def _drain_start_fut(fut: asyncio.Future[Any] | None, *, timeout_s: float = 2.0) -> None:
    if fut is None or fut.done():
        return
    deadline = time.monotonic() + timeout_s
    while not fut.done():
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return
        try:
            await asyncio.wait_for(asyncio.shield(fut), timeout=rem)
        except asyncio.CancelledError:
            continue
        except BaseException:
            return


def _stable_input_key(inp: Any) -> Any:
    if not isinstance(inp, InputState):
        return inp
    g = tuple(v // 64 for v in inp.gyro)
    a = tuple(v // 128 for v in inp.accel)
    return (
        inp.lx, inp.ly, inp.rx, inp.ry, inp.l2, inp.r2, inp.dpad,
        inp.buttons_0, inp.buttons_1, inp.buttons_2, inp.touch_0, inp.touch_1,
        inp.r2_feedback_status, inp.l2_feedback_status,
        inp.battery_percent, inp.battery_status,
        inp.headphones_connected, inp.mic_connected, inp.mic_muted,
        inp.usb_data, inp.usb_power, inp.dock_detected, g, a,
    )


def _dict_eq_skip(a: Any, b: Any, skip: frozenset[str]) -> bool:
    if not isinstance(a, dict) or not isinstance(b, dict) or len(a) != len(b):
        return bool(a == b)
    for k, v in b.items():
        if k in skip:
            continue
        if k not in a or a[k] != v:
            return False
    return True


def _power_guardian_eq(a: Any, b: Any) -> bool:
    if not isinstance(a, dict) or not isinstance(b, dict) or len(a) != len(b):
        return bool(a == b)
    for k, v in b.items():
        if k not in a:
            return False
        if k == "last_decision":
            if not _dict_eq_skip(a[k], v, frozenset({"idle_seconds"})):
                return False
        elif a[k] != v:
            return False
    return True


def _health_lab_eq(a: Any, b: Any) -> bool:
    if not isinstance(a, dict) or not isinstance(b, dict) or len(a) != len(b):
        return bool(a == b)
    for k, v in b.items():
        if k == "sample_count":
            continue
        if k not in a:
            return False
        if k == "sticks" and isinstance(a[k], dict) and isinstance(v, dict):
            if len(a[k]) != len(v) or any(
                sk not in a[k] or not _dict_eq_skip(a[k][sk], sv, frozenset({"rest_samples"}))
                for sk, sv in v.items()
            ):
                return False
        elif k == "imu_sample":
            if not _dict_eq_skip(a[k], v, frozenset({"sensor_timestamp_us"})):
                return False
        elif a[k] != v:
            return False
    return True


def _input_dict_eq(a: Any, b: Any) -> bool:
    return _dict_eq_skip(a, b, frozenset({"seq", "sensor_timestamp", "gyro", "accel"})) and (
        not isinstance(a, dict) or not isinstance(b, dict)
        or (
            tuple(int(v) // 64 for v in a.get("gyro", ()))
            == tuple(int(v) // 64 for v in b.get("gyro", ()))
            and tuple(int(v) // 128 for v in a.get("accel", ()))
            == tuple(int(v) // 128 for v in b.get("accel", ()))
        )
    )


def _snapshots_equal_ignoring_volatile(a: dict[str, Any] | None, b: dict[str, Any]) -> bool:
    if a is None or len(a) != len(b):
        return False
    for key, val in b.items():
        if key == "timestamp":
            continue
        if key not in a:
            return False
        if key == "input":
            if not _input_dict_eq(a[key], val):
                return False
        elif key == "power_guardian":
            if not _power_guardian_eq(a[key], val):
                return False
        elif key == "health_lab":
            if not _health_lab_eq(a[key], val):
                return False
        elif a[key] != val:
            return False
    return True


class _LoopBroadcastCoalescer:
    """Coalesce idle 25 Hz WS broadcasts to immediate dirty diffs + 1 Hz heartbeat."""

    __slots__ = ("_last_bc_mono", "_last_check_mono", "_last_fast_sig", "_last_snap", "_prev_subs")

    def __init__(self) -> None:
        self._last_snap: dict[str, Any] | None = None
        self._last_fast_sig: tuple[Any, ...] | None = None
        self._prev_subs: frozenset[Any] = frozenset()
        self._last_bc_mono: float = 0.0
        self._last_check_mono: float = 0.0

    def reset(self) -> None:
        self._last_snap = None
        self._last_fast_sig = None
        self._prev_subs = frozenset()
        self._last_bc_mono = 0.0
        self._last_check_mono = 0.0

    @staticmethod
    def _fast_signature(host: Any, pre: Any) -> tuple[Any, ...] | None:
        try:
            tx, pol = host._transport, host._policy
            lh = getattr(host, "_live_haptics", None)
            live_st = lh.get_status() if (lh is not None and hasattr(lh, "get_status")) else None
            ec = getattr(host, "_easy_ctrl", None)
            easy_st = ec.get_status() if (ec is not None and hasattr(ec, "get_status")) else None
            return (
                id(tx), bool(tx.is_connected), getattr(host, "_tx_count", 0),
                _stable_input_key(getattr(host, "_latest_input", None)), pre, live_st,
                bool(pol.yield_active), bool(getattr(pol, "manual_pause", False)),
                getattr(pol, "active_game", None), getattr(pol, "_foreground_exe", None),
                easy_st,
            )
        except Exception:
            return None

    def maybe_broadcast(
        self, host: Any, *, needs_flush: bool, pre: Any,
        heartbeat_s: float = _WS_IDLE_HEARTBEAT_S,
        diff_check_s: float = _WS_FULL_DIFF_CHECK_S,
    ) -> None:
        bc = host._broadcaster
        if not bc:
            if self._last_snap is not None or self._prev_subs:
                self.reset()
            return
        now_m = time.monotonic()
        q_snap_fn = getattr(bc, "queues_snapshot", None)
        cur_subs = frozenset(q_snap_fn()) if callable(q_snap_fn) else frozenset()
        new_sub = bool(cur_subs - self._prev_subs) or (self._last_snap is None)
        self._prev_subs = cur_subs
        fast_sig = None if needs_flush else self._fast_signature(host, pre)
        due_hb = (now_m - self._last_bc_mono) >= heartbeat_s
        due_check = (now_m - self._last_check_mono) >= diff_check_s
        if not (new_sub or needs_flush or due_hb or due_check
                or fast_sig is None or fast_sig != self._last_fast_sig):
            return
        snap = host.get_snapshot(_pre_resolved=pre)
        self._last_check_mono = now_m
        self._last_fast_sig = fast_sig
        if new_sub or due_hb or not _snapshots_equal_ignoring_volatile(self._last_snap, snap):
            host._broadcast(snap, owned=False)
            self._last_snap = snap
            self._last_bc_mono = now_m
