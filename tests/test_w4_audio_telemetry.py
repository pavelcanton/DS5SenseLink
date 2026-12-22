"""Wave 4.2A TDD test suite for lane42b_audio_telemetry (all 20 Spec IDs)."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import math
import socket
import struct
import threading
import time
import zlib
from collections.abc import Callable, Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio import _com_primitives as cp
from dualsense_bridge.audio import _session_probe as sp
from dualsense_bridge.audio import _wasapi_capture as wcap
from dualsense_bridge.audio import _win32_timer as wt
from dualsense_bridge.audio import haptics as hap
from dualsense_bridge.audio import live_stream as ls
from dualsense_bridge.audio import process_loopback as pl
from dualsense_bridge.audio import wasapi_com as wc
from dualsense_bridge.audio import wasapi_ctypes as wct
from dualsense_bridge.core._runtime._process_follow import TrackedProcessCapture
from dualsense_bridge.protocol.reports import InputState
from dualsense_bridge.telemetry.dsu_server import (
    DSU_MSG_PAD_DATA,
    DSU_MSG_PORTS_INFO,
    DSU_MSG_VERSION,
    DSU_PROTOCOL_VERSION,
    DsuMotionServer,
    _DsuDatagramProtocol,
)
from dualsense_bridge.telemetry.models import TelemetryFrame
from dualsense_bridge.telemetry.parsers import parse_forza_packet
from dualsense_bridge.telemetry.receivers import TelemetryManager

# =============================================================================
# Helpers (independent oracles & deterministic fakes — zero skips/suppressions)
# =============================================================================


def _build_dsuc(
    msg_type: int,
    payload: bytes,
    *,
    magic: bytes = b"DSUC",
    version: int = DSU_PROTOCOL_VERSION,
    declared_len: int | None = None,
    corrupt_crc: bool = False,
) -> bytes:
    body_len = (4 + len(payload)) if declared_len is None else declared_len
    buf = bytearray(20 + len(payload))
    struct.pack_into("<4sHHIII", buf, 0, magic, version, body_len, 0, 0x11223344, msg_type)
    buf[20:] = payload
    crc = zlib.crc32(buf) & 0xFFFFFFFF
    if corrupt_crc:
        crc ^= 0xDEADBEEF
    struct.pack_into("<I", buf, 8, crc)
    return bytes(buf)


def _encode_forza_dash(pkt_len: int, gear_byte: int) -> bytes:
    buf = bytearray(pkt_len)
    struct.pack_into("<i", buf, 0, 1)  # is_race_on = 1
    struct.pack_into("<3f", buf, 8, 8000.0, 900.0, 4200.0)
    if pkt_len >= 311:
        dash_base = 244 if pkt_len == 324 else 232
        struct.pack_into("<f", buf, dash_base + 12, 30.0)
        struct.pack_into("<5B", buf, dash_base + 71, 180, 0, 0, 0, gear_byte)
    return bytes(buf)


def _find_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@contextlib.contextmanager
def _isolated_timer_globals() -> Iterator[None]:
    with wt._TIMER_LOCK:
        saved = (
            wt._TIMER_REFCOUNT,
            wt._TIMER_WINMM_DLL,
            wt._TIMER_K32_DLL,
            wt._TIMER_POWER_OPTED_OUT,
            wt._TIMER_ATEXIT_REGISTERED,
        )
        wt._TIMER_REFCOUNT = 0
        wt._TIMER_WINMM_DLL = None
        wt._TIMER_K32_DLL = None
        wt._TIMER_POWER_OPTED_OUT = False
        wt._TIMER_ATEXIT_REGISTERED = True
    try:
        yield
    finally:
        with wt._TIMER_LOCK:
            (
                wt._TIMER_REFCOUNT,
                wt._TIMER_WINMM_DLL,
                wt._TIMER_K32_DLL,
                wt._TIMER_POWER_OPTED_OUT,
                wt._TIMER_ATEXIT_REGISTERED,
            ) = saved


@allow_mock("WAIVER-092")
def _wait_until(pred: Callable[[], bool], timeout_s: float = 1.5) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.005)
    return pred()


class _LoopThread:
    """Dedicated background asyncio loop thread for deterministic cross-loop tests."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        assert self._ready.wait(timeout=2.0)

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self._ready.set()
        self.loop.run_forever()

    def submit(self, coro: Any) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, self.loop)

    def close(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(timeout=2.0)
        self.loop.close()


class _FakeFunc:
    def __init__(self, fn: Callable[..., Any]) -> None:
        self._fn = fn
        self.argtypes: list[Any] = []
        self.restype: Any = None

    def __call__(self, *args: Any) -> Any:
        return self._fn(*args)


def _byref_obj(ptr: Any) -> Any:
    return ptr._obj


def _make_watcher_ole32(
    *,
    co_hr: int = 0,
    block_evt: threading.Event | None = None,
    entered_evt: threading.Event | None = None,
) -> SimpleNamespace:
    state = SimpleNamespace(create_calls=0, uninit_calls=0)

    def _co_init(_res: Any, _flags: int) -> int:
        if entered_evt is not None:
            entered_evt.set()
        if block_evt is not None:
            block_evt.wait(timeout=2.0)
        return co_hr

    def _co_uninit() -> None:
        state.uninit_calls += 1

    def _co_create(_clsid: Any, _unk: Any, _ctx: int, _iid: Any, out_ptr: Any) -> int:
        state.create_calls += 1
        _byref_obj(out_ptr).value = 0x5000
        return 0

    return SimpleNamespace(
        state=state,
        CoInitializeEx=_co_init,
        CoUninitialize=_co_uninit,
        CoCreateInstance=_co_create,
    )


def _make_barrier_k32(
    in_wait: threading.Event,
    release_wait: threading.Event,
    log: list[str],
) -> SimpleNamespace:
    def _wait(_evt: int, _ms: int) -> int:
        in_wait.set()
        release_wait.wait(timeout=2.0)
        log.append("wait_exit")
        return 0

    def _set_evt(_evt: int) -> int:
        log.append("set_event")
        release_wait.set()
        return 1

    def _close_h(_evt: int) -> int:
        log.append("close_handle")
        return 1

    return SimpleNamespace(
        WaitForSingleObject=_wait,
        SetEvent=_set_evt,
        CloseHandle=_close_h,
    )


# =============================================================================
# BUG-064 & BUG-058: DsuMotionServer cross-loop races, shutdown window, CRC stats
# =============================================================================


@allow_mock("WAIVER-093")
@pytest.mark.unit
def test_bug064_bug058_dsu_cross_loop_start_stop_race(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """start() paused in create_datagram_endpoint + stop() on Loop B leaves no live socket."""
    lt_a = _LoopThread()
    lt_b = _LoopThread()
    port = _find_free_udp_port()
    srv = DsuMotionServer(host="127.0.0.1", port=port)
    created_transports: list[asyncio.DatagramTransport] = []
    try:
        entered_bind = threading.Event()
        release_bind = threading.Event()
        orig_create = lt_a.loop.create_datagram_endpoint

        async def _paused_create(
            proto_factory: Callable[[], asyncio.DatagramProtocol], **kwargs: Any
        ) -> tuple[asyncio.DatagramTransport, asyncio.DatagramProtocol]:
            entered_bind.set()
            await asyncio.to_thread(release_bind.wait, 2.0)
            tx, proto = await orig_create(proto_factory, **kwargs)
            created_transports.append(tx)
            return tx, proto

        monkeypatch.setattr(lt_a.loop, "create_datagram_endpoint", _paused_create)
        fut_start = lt_a.submit(srv.start())
        assert entered_bind.wait(timeout=2.0)

        # Loop B calls stop() while Loop A is suspended in create_datagram_endpoint;
        # per CONCURRENCY-009, stop() waits for in-flight bind to close before returning.
        fut_stop = lt_b.submit(srv.stop())
        time.sleep(0.05)
        assert not fut_stop.done()
        release_bind.set()
        fut_stop.result(timeout=2.0)
        fut_start.result(timeout=2.0)

        assert srv.get_status()["running"] is False
        assert srv._transport is None
        assert len(created_transports) == 1
        assert created_transports[0].is_closing() is True
    finally:
        for tx in created_transports:
            with contextlib.suppress(Exception):
                lt_a.loop.call_soon_threadsafe(tx.close)
        lt_b.submit(srv.stop()).result(timeout=2.0)
        lt_a.close()
        lt_b.close()


@allow_mock("WAIVER-093")
@pytest.mark.unit
def test_bug064_bug058_dsu_shutdown_window_no_ghost_subscribers_and_self_peer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """stop() marks protocol unready immediately & clears clients/bound_port AFTER close waits."""
    lt_a = _LoopThread()
    lt_b = _LoopThread()
    port = _find_free_udp_port()
    srv = DsuMotionServer(host="127.0.0.1", port=port)
    try:
        bound_port = lt_a.submit(srv.start()).result(timeout=2.0)
        assert bound_port == port
        sub_pkt = _build_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0, 0, b"\x00" * 6))

        tx = srv._transport
        assert tx is not None
        proto = tx.get_protocol()
        assert isinstance(proto, _DsuDatagramProtocol)
        orig_close = tx.close
        self_peer_accepted = [False]

        def _delayed_close() -> None:
            # Shutdown-window subscribe + self-peer packet arrive BEFORE connection_lost fires
            proto.datagram_received(sub_pkt, ("127.0.0.1", 51234))
            if srv._handle_datagram(
                _build_dsuc(DSU_MSG_VERSION, b""), ("127.0.0.1", bound_port)
            ):
                self_peer_accepted[0] = True
            orig_close()

        monkeypatch.setattr(tx, "close", _delayed_close)
        lt_b.submit(srv.stop()).result(timeout=2.0)

        assert self_peer_accepted[0] is False
        assert srv.get_status()["active_clients"] == 0
        assert srv.get_status()["running"] is False

        # Restart and push state: 0 ghost broadcasts to 51234
        lt_a.submit(srv.start()).result(timeout=2.0)
        assert srv.get_status()["active_clients"] == 0
        assert srv.push_input_state(InputState()) == 0
        assert srv.get_status()["packets_sent"] == 0
    finally:
        lt_b.submit(srv.stop()).result(timeout=2.0)
        lt_a.close()
        lt_b.close()


@pytest.mark.unit
def test_bug064_dsu_bad_crc_vs_malformed_counters() -> None:
    """Valid-CRC malformed packets increment malformed_dropped, NOT bad_crc_dropped."""
    srv = DsuMotionServer()
    peer = ("127.0.0.1", 41234)
    malformed_cases = (
        _build_dsuc(DSU_MSG_VERSION, b"", magic=b"DSUS"),
        _build_dsuc(DSU_MSG_VERSION, b"", version=999),
        _build_dsuc(DSU_MSG_VERSION, b"", declared_len=0),
        _build_dsuc(DSU_MSG_VERSION, b"\x01"),
        _build_dsuc(DSU_MSG_PORTS_INFO, b"\x01\x02"),
        _build_dsuc(DSU_MSG_PORTS_INFO, struct.pack("<i", 9)),
        _build_dsuc(DSU_MSG_PAD_DATA, b"\x00" * 4),
        _build_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x04, 0, b"\x00" * 6)),
        _build_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 4, b"\x00" * 6)),
        b"short",
    )
    for raw in malformed_cases:
        assert srv._handle_datagram(raw, peer) == []
    st = srv.get_status()
    assert st["bad_crc_dropped"] == 0
    assert st["malformed_dropped"] == len(malformed_cases)

    bad_crc_pkt = _build_dsuc(DSU_MSG_VERSION, b"", corrupt_crc=True)
    assert srv._handle_datagram(bad_crc_pkt, peer) == []
    st2 = srv.get_status()
    assert st2["bad_crc_dropped"] == 1
    assert st2["malformed_dropped"] == len(malformed_cases)


# =============================================================================
# PROTO-005: DsuMotionServer out-of-order sensor timestamp & u32 wraparound
# =============================================================================


@pytest.mark.unit
def test_proto005_dsu_out_of_order_sensor_timestamp_and_u32_wraparound() -> None:
    """Backward OOO sensor_timestamp does not rewind last_raw_sensor_ts; wraparound preserved."""
    srv = DsuMotionServer()
    srv.push_input_state(InputState(sensor_timestamp=10_000), connected=True)
    srv.push_input_state(InputState(sensor_timestamp=9_900), connected=True)
    srv.push_input_state(InputState(sensor_timestamp=10_050), connected=True)
    slot0 = srv._slots[0]
    assert slot0.unwrapped_sensor_ticks == 10_050
    assert slot0.last_raw_sensor_ts == 10_050

    # 32-bit wraparound on slot 1: 0xFFFFFFF0 -> 0x00000020 == +0x30
    srv.push_input_state(InputState(sensor_timestamp=0xFFFFFFF0), connected=True, slot_id=1)
    srv.push_input_state(InputState(sensor_timestamp=0x00000020), connected=True, slot_id=1)
    assert srv._slots[1].unwrapped_sensor_ticks == 0x100000020

    # Disconnect/reconnect re-anchoring on slot 2
    srv.push_input_state(InputState(sensor_timestamp=50_000), connected=True, slot_id=2)
    srv.push_input_state(InputState(sensor_timestamp=1_000), connected=False, slot_id=2)
    srv.push_input_state(InputState(sensor_timestamp=1_000), connected=True, slot_id=2)
    srv.push_input_state(InputState(sensor_timestamp=1_100), connected=True, slot_id=2)
    assert srv._slots[2].unwrapped_sensor_ticks == 50_100


# =============================================================================
# BUG-057: TelemetryManager foreign-loop stop, cancel cleanup, poll_hz, eager
# =============================================================================


@allow_mock("WAIVER-092")
@pytest.mark.unit
def test_bug057_telemetry_manager_foreign_loop_stop_waits_for_poll_exit() -> None:
    """Foreign-loop stop() waits for in-flight poll_once() exit so 0 post-stop frames emit."""
    lt_a = _LoopThread()
    lt_b = _LoopThread()
    in_poll = threading.Event()
    release_poll = threading.Event()
    poll_calls = [0]
    frames_after_stop: list[TelemetryFrame] = []
    stop_returned = threading.Event()

    def _blocking_shm(_name: str, _size: int) -> bytes | None:
        poll_calls[0] += 1
        # Let tick #1 finish so run_coroutine_threadsafe(start()).result() delivers first;
        # block deterministically on tick #2+ when Loop A is in steady polling.
        if poll_calls[0] >= 4 and not in_poll.is_set():
            in_poll.set()
            release_poll.wait(timeout=2.0)
        return None

    def _on_frame(frame: TelemetryFrame, _cmd: Any) -> None:
        if stop_returned.is_set():
            frames_after_stop.append(frame)

    mgr = TelemetryManager(
        on_frame=_on_frame,
        forza_port=-1,
        f1_port=-1,
        beamng_port=-1,
        codemasters_port=-1,
        shm_reader=_blocking_shm,
    )
    try:
        lt_a.submit(mgr.start(poll_hz=60.0)).result(timeout=2.0)
        assert in_poll.wait(timeout=2.0)

        stop_fut = lt_b.submit(mgr.stop())
        # While Loop A is still blocked inside poll_once(), stop() MUST NOT have finished yet
        time.sleep(0.05)
        assert not stop_fut.done()

        release_poll.set()
        stop_fut.result(timeout=2.0)
        stop_returned.set()

        assert mgr.is_running is False
        assert frames_after_stop == []
    finally:
        release_poll.set()
        lt_b.submit(mgr.stop()).result(timeout=2.0)
        lt_a.close()
        lt_b.close()


@pytest.mark.unit
def test_bug057_telemetry_manager_restart_cancel_cleans_up_sockets() -> None:
    """Cancelling start() while shutting down old_task still runs _cleanup_resources()."""
    async def _run() -> None:
        mgr = TelemetryManager(forza_port=0, f1_port=-1, beamng_port=-1, codemasters_port=-1)
        await mgr.start(poll_hz=60.0, sources=frozenset({"forza"}))
        assert "forza" in mgr.bound_ports
        old_task = mgr._task
        assert old_task is not None

        entered_wait = asyncio.Event()
        orig_wait = asyncio.sleep

        async def _slow_loop(_interval: float) -> None:
            try:
                await orig_wait(10.0)
            except asyncio.CancelledError:
                entered_wait.set()
                await orig_wait(5.0)
                raise

        old_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await old_task
        stub_task = asyncio.create_task(_slow_loop(0.01))
        await asyncio.sleep(0)
        mgr._task = stub_task
        mgr._running = True

        restart_task = asyncio.create_task(
            mgr.start(poll_hz=60.0, sources=frozenset({"forza", "ac_acc"}))
        )
        await asyncio.wait_for(entered_wait.wait(), timeout=2.0)
        restart_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await restart_task

        assert mgr.bound_ports == {}
        assert len(mgr._sockets) == 0
        stub_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await stub_task

    asyncio.run(_run())


@pytest.mark.unit
def test_bug057_telemetry_manager_poll_hz_change_and_eager_task_factory() -> None:
    """poll_hz change restarts poll loop with new cadence; eager_task_factory stays running."""
    eager_factory = getattr(asyncio, "eager_task_factory", None)

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        if eager_factory is not None:
            loop.set_task_factory(eager_factory)
        mgr = TelemetryManager(forza_port=0, f1_port=-1, beamng_port=-1, codemasters_port=-1)
        try:
            st1 = await mgr.start(poll_hz=10.0, sources=frozenset({"forza"}))
            assert st1["running"] is True
            assert mgr.is_running is True
            t1 = mgr._task
            assert t1 is not None and not t1.done()

            # Same sources, different poll_hz -> MUST restart with new task & cadence
            st2 = await mgr.start(poll_hz=120.0, sources=frozenset({"forza"}))
            assert st2["running"] is True
            t2 = mgr._task
            assert t2 is not None and t2 is not t1 and not t2.done()
            assert t1.done()
        finally:
            await mgr.stop()
            assert mgr.bound_ports == {}

    asyncio.run(_run())


# =============================================================================
# PROTO-011: Forza Dash gear byte normalization (0->-1, 11->0, 1..10 unchanged)
# =============================================================================


@pytest.mark.unit
@pytest.mark.parametrize("pkt_len", (311, 324, 331))
def test_proto011_forza_dash_gear_normalization(pkt_len: int) -> None:
    """Forza Dash packets normalize 0->-1 (Reverse), 11->0 (Neutral), 1..10 unchanged."""
    rev = parse_forza_packet(_encode_forza_dash(pkt_len, 0))
    neu = parse_forza_packet(_encode_forza_dash(pkt_len, 11))
    assert rev is not None and rev.gear == -1
    assert neu is not None and neu.gear == 0
    for g in range(1, 11):
        fwd = parse_forza_packet(_encode_forza_dash(pkt_len, g))
        assert fwd is not None and fwd.gear == g

    # Sled-only (232B) default gear=1 remains untouched
    sled = parse_forza_packet(_encode_forza_dash(232, 0))
    assert sled is not None and sled.gear == 1


# =============================================================================
# BUG-016 & HW-013: _session_probe.py watcher lifecycle, _out_ptr, CoInitializeEx
# =============================================================================


@allow_mock("WAIVER-092", "WAIVER-093")
@pytest.mark.unit
def test_bug016_hijack_watcher_timeout_concurrent_start_and_post_stop_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Timeout abandons/cleans up cleanly; concurrent start waits; stop blocks post-stop cbs."""
    with sp._PIN_LOCK:
        sp._PINNED.clear()

    # 1. Startup timeout -> abandons session, unregisters & unpins upon COM return, retry succeeds
    entered = threading.Event()
    release_com = threading.Event()
    unreg_calls: list[int] = []
    reg_ptrs: list[int] = []

    def _vtable(ptr: int, slot: int, _rt: Any, *_at: Any) -> Callable[..., int]:
        if ptr == 0x5000 and slot == 6:
            def _reg(_p: int, cli_ptr: int) -> int:
                reg_ptrs.append(cli_ptr)
                return 0
            return _reg
        if ptr == 0x5000 and slot == 7:
            def _unreg(_p: int, cli_ptr: int) -> int:
                unreg_calls.append(cli_ptr)
                return 0
            return _unreg
        return lambda *_a: 0

    ole_slow = _make_watcher_ole32(block_evt=release_com, entered_evt=entered)
    w = sp.DefaultAudioHijackWatcher(
        _platform="win32",
        _ole32_loader=lambda: ole_slow,
        _vtable_resolver=_vtable,
        _releaser=lambda _p: None,
    )
    monkeypatch.setattr(w, "_start_timeout_s", 0.05, raising=False)
    assert w.start() is False
    release_com.set()
    assert _wait_until(lambda: len(unreg_calls) == 1 and len(sp._PINNED) == 0, timeout_s=2.0)

    # Retry start after timeout succeeds cleanly
    ole_fast = _make_watcher_ole32()
    w._ole32 = lambda: ole_fast
    assert w.start() is True
    w.stop()
    assert _wait_until(lambda: len(sp._PINNED) == 0, timeout_s=2.0)

    # 2. Concurrent start()+start() -> second caller waits on ready_evt (not false False)
    entered2 = threading.Event()
    release2 = threading.Event()
    ole_conc = _make_watcher_ole32(block_evt=release2, entered_evt=entered2)
    w2 = sp.DefaultAudioHijackWatcher(
        _platform="win32",
        _ole32_loader=lambda: ole_conc,
        _vtable_resolver=_vtable,
        _releaser=lambda _p: None,
    )
    results: list[bool] = []
    t1 = threading.Thread(target=lambda: results.append(w2.start()), daemon=True)
    t1.start()
    assert entered2.wait(timeout=2.0)
    t2 = threading.Thread(target=lambda: results.append(w2.start()), daemon=True)
    t2.start()
    time.sleep(0.04)
    release2.set()
    t1.join(timeout=2.0)
    t2.join(timeout=2.0)
    assert results == [True, True]
    w2.stop()
    assert _wait_until(lambda: len(sp._PINNED) == 0, timeout_s=2.0)

    # 3. Post-stop callback suppression & in-callback stop()+restart isolation
    seen_old: list[str] = []
    seen_new: list[str] = []
    reg_ptrs.clear()
    w3 = sp.DefaultAudioHijackWatcher(
        _platform="win32",
        _ole32_loader=lambda: _make_watcher_ole32(),
        _vtable_resolver=_vtable,
        _releaser=lambda _p: None,
    )

    def _on_first(kind: str) -> None:
        seen_old.append(kind)
        w3.stop()
        assert w3.start(on_change=seen_new.append) is True

    assert w3.start(on_change=_on_first) is True
    first_ptr = reg_ptrs[0]
    first_cli = sp._get_cli(first_ptr)
    assert first_cli is not None
    # Synchronous in-callback stop() + restart() MUST NOT deadlock
    first_cli.signal("default_device_changed")
    assert seen_old == ["default_device_changed"]
    assert first_cli._active is False
    assert len(reg_ptrs) == 2

    # Late notification on old COM object must not fire callbacks or mutate changed_event
    w3.changed_event.clear()
    first_cli.signal("device_state_changed")
    assert seen_old == ["default_device_changed"]
    assert seen_new == []
    assert not w3.changed_event.is_set()

    # Stop new session -> late notification on new COM object must also be suppressed
    second_cli = sp._get_cli(reg_ptrs[1])
    assert second_cli is not None
    w3.stop()
    w3.changed_event.clear()
    second_cli.signal("default_device_changed")
    assert seen_new == []
    assert not w3.changed_event.is_set()
    assert _wait_until(lambda: len(sp._PINNED) == 0, timeout_s=2.0)


@pytest.mark.unit
def test_hw013_session_probe_out_ptr_releases_failed_nonnull_and_coinit_abort() -> None:
    """_out_ptr releases non-null out on failed HR; fatal CoInitializeEx aborts cleanly."""
    released: list[int | None] = []

    def _failing_res(_ptr: int, _slot: int, _rt: Any, *_at: Any) -> Callable[..., int]:
        def _call(_p: int, out_v: Any) -> int:
            _byref_obj(out_v).value = 0xDEADBEEF
            return -0x7FFF_BFFB  # E_FAIL
        return _call

    out_ptr_fn: Callable[..., int | None] = sp._out_ptr
    got = out_ptr_fn(_failing_res, 0x1000, 5, (), rel=released.append)
    assert got is None
    assert released == [0xDEADBEEF]

    # Fatal CoInitializeEx HRESULT (E_OUTOFMEMORY 0x8007000E, != RPC_E_CHANGED_MODE)
    ole_fatal = _make_watcher_ole32(co_hr=-0x7FF8_FFF2)

    def _first(_h: int, entry_p: Any) -> int:
        e = _byref_obj(entry_p)
        e.th32ProcessID = 1234
        e.szExeFile = "game.exe"
        return 1

    fake_k32 = SimpleNamespace(
        CreateToolhelp32Snapshot=lambda _f, _p: 100,
        Process32FirstW=_first,
        Process32NextW=lambda _h, _e: 0,
        CloseHandle=lambda _h: 1,
    )

    sessions = sp.list_active_audio_sessions(
        _platform="win32",
        _ole32_loader=lambda: ole_fatal,
        _k32_loader=lambda: fake_k32,
        _releaser=lambda _p: None,
    )
    assert sessions == ()
    assert ole_fatal.state.create_calls == 0

    ole_fatal2 = _make_watcher_ole32(co_hr=-0x7FF8_FFF2)
    w = sp.DefaultAudioHijackWatcher(
        _platform="win32",
        _ole32_loader=lambda: ole_fatal2,
        _releaser=lambda _p: None,
    )
    assert w.start() is False
    assert ole_fatal2.state.create_calls == 0


# =============================================================================
# BUG-015: set_dualsense_endpoint_volume COM errors, GetMute fail, float32 idem
# =============================================================================


@pytest.mark.unit
def test_bug015_set_dualsense_endpoint_volume_com_failures_unmute_and_idempotency() -> None:
    """Tracks Activate/SetMute/SetVolume failures, unmutes on GetMute fail, float32 idempotent."""
    e_accessdenied = -0x7FF8_FFFB  # 0x80070005
    e_fail = -0x7FFF_BFFB

    def _make_vol_ole() -> SimpleNamespace:
        def _co_create(_c: Any, _u: Any, _ctx: int, _i: Any, out: Any) -> int:
            _byref_obj(out).value = 0x1000
            return 0

        return SimpleNamespace(
            CoInitializeEx=lambda _r, _f: 0,
            CoUninitialize=lambda: None,
            CoCreateInstance=_co_create,
        )

    def _desc(_ole: Any, _dev: int) -> wc.WasapiEndpointDescriptor:
        return wc.WasapiEndpointDescriptor("ep1", "DualSense", "USB\\VID_054C&PID_0CE6", True)

    def _make_vtable(
        *,
        act_hr: int = 0,
        get_mute_hr: int = 0,
        set_mute_hr: int = 0,
        set_vol_hr: int = 0,
        vol_box: list[float],
        mute_box: list[bool],
        counters: dict[str, int],
    ) -> Callable[..., Any]:
        def _res(ptr: int, slot: int, _rt: Any, *_at: Any) -> Callable[..., int]:
            if ptr == 0x1000 and slot == 3:
                def _enum(_p: int, _fl: int, _st: int, out: Any) -> int:
                    _byref_obj(out).value = 0x2000
                    return 0
                return _enum
            if ptr == 0x2000 and slot == 3:
                def _cnt(_p: int, out: Any) -> int:
                    _byref_obj(out).value = 1
                    return 0
                return _cnt
            if ptr == 0x2000 and slot == 4:
                def _item(_p: int, _idx: int, out: Any) -> int:
                    _byref_obj(out).value = 0x3000
                    return 0
                return _item
            if ptr == 0x3000 and slot == 3:
                def _act(_p: int, _iid: Any, _ctx: int, _par: Any, out: Any) -> int:
                    _byref_obj(out).value = 0 if act_hr != 0 else 0x4000
                    return act_hr
                return _act
            if ptr == 0x4000 and slot == 9:
                def _gv(_p: int, out: Any) -> int:
                    _byref_obj(out).value = ctypes.c_float(vol_box[0]).value
                    return 0
                return _gv
            if ptr == 0x4000 and slot == 15:
                def _gm(_p: int, out: Any) -> int:
                    _byref_obj(out).value = 1 if mute_box[0] else 0
                    return get_mute_hr
                return _gm
            if ptr == 0x4000 and slot == 14:
                def _sm(_p: int, val: Any, _ctx: Any) -> int:
                    counters["set_mute"] += 1
                    if set_mute_hr == 0:
                        mute_box[0] = bool(val.value)
                    return set_mute_hr
                return _sm
            if ptr == 0x4000 and slot == 7:
                def _sv(_p: int, val: Any, _ctx: Any) -> int:
                    counters["set_vol"] += 1
                    if set_vol_hr == 0:
                        vol_box[0] = float(ctypes.c_float(val.value).value)
                    return set_vol_hr
                return _sv
            return lambda *_a: 0
        return _res

    # 1. Activate E_ACCESSDENIED -> ok=False, error!=None
    c1 = {"set_mute": 0, "set_vol": 0}
    r1 = wc.set_dualsense_endpoint_volume(
        "render", target_scalar=0.9, unmute=True, _platform="win32",
        _ole32_loader=_make_vol_ole, _releaser=lambda _p: None, _describe_fn=_desc,
        _vtable_resolver=_make_vtable(
            act_hr=e_accessdenied, vol_box=[0.2], mute_box=[True], counters=c1
        ),
    )
    assert r1["ok"] is False and isinstance(r1["error"], str) and "80070005" in r1["error"]

    # 2. SetMute E_ACCESSDENIED -> ok=False, error!=None
    c2 = {"set_mute": 0, "set_vol": 0}
    r2 = wc.set_dualsense_endpoint_volume(
        "render", target_scalar=0.5, unmute=True, _platform="win32",
        _ole32_loader=_make_vol_ole, _releaser=lambda _p: None, _describe_fn=_desc,
        _vtable_resolver=_make_vtable(
            set_mute_hr=e_accessdenied, vol_box=[0.9], mute_box=[True], counters=c2
        ),
    )
    assert r2["ok"] is False and isinstance(r2["error"], str) and "80070005" in r2["error"]

    # 3. SetMasterVolumeLevelScalar E_ACCESSDENIED -> ok=False, error!=None
    c3 = {"set_mute": 0, "set_vol": 0}
    r3 = wc.set_dualsense_endpoint_volume(
        "render", target_scalar=0.9, unmute=True, _platform="win32",
        _ole32_loader=_make_vol_ole, _releaser=lambda _p: None, _describe_fn=_desc,
        _vtable_resolver=_make_vtable(
            set_vol_hr=e_accessdenied, vol_box=[0.2], mute_box=[False], counters=c3
        ),
    )
    assert r3["ok"] is False and isinstance(r3["error"], str) and "80070005" in r3["error"]

    # 4. GetMute E_FAIL -> still attempts SetMute(0) when unmute=True
    c4 = {"set_mute": 0, "set_vol": 0}
    m4 = [True]
    r4 = wc.set_dualsense_endpoint_volume(
        "render", target_scalar=0.5, unmute=True, _platform="win32",
        _ole32_loader=_make_vol_ole, _releaser=lambda _p: None, _describe_fn=_desc,
        _vtable_resolver=_make_vtable(
            get_mute_hr=e_fail, vol_box=[0.9], mute_box=m4, counters=c4
        ),
    )
    assert r4["ok"] is True and c4["set_mute"] == 1 and m4[0] is False

    # 5. 3x calls with float32-imprecise target_scalar=0.9 -> 1 write, calls 2..3 changed=False
    c5 = {"set_mute": 0, "set_vol": 0}
    v5 = [0.2]
    m5 = [False]
    vt5 = _make_vtable(vol_box=v5, mute_box=m5, counters=c5)
    res_a = wc.set_dualsense_endpoint_volume(
        "render", target_scalar=0.9, unmute=True, _platform="win32",
        _ole32_loader=_make_vol_ole, _releaser=lambda _p: None, _describe_fn=_desc,
        _vtable_resolver=vt5,
    )
    res_b = wc.set_dualsense_endpoint_volume(
        "render", target_scalar=0.9, unmute=True, _platform="win32",
        _ole32_loader=_make_vol_ole, _releaser=lambda _p: None, _describe_fn=_desc,
        _vtable_resolver=vt5,
    )
    res_c = wc.set_dualsense_endpoint_volume(
        "render", target_scalar=0.9, unmute=True, _platform="win32",
        _ole32_loader=_make_vol_ole, _releaser=lambda _p: None, _describe_fn=_desc,
        _vtable_resolver=vt5,
    )
    assert res_a["ok"] is True and res_a["changed"] is True and res_a["updated"] == 1
    assert res_b["ok"] is True and res_b["changed"] is False and res_b["updated"] == 0
    assert res_c["ok"] is True and res_c["changed"] is False and res_c["updated"] == 0
    assert c5["set_vol"] == 1


# =============================================================================
# BUG-014: _extract_capture_pid unwraps _inner with cycle guard
# =============================================================================


@pytest.mark.unit
def test_bug014_extract_capture_pid_unwraps_inner_and_guards_cycles() -> None:
    """_extract_capture_pid unwraps TrackedProcessCapture._inner and prevents cycles."""
    inner = pl.Win32ProcessLoopbackCapture(4242, os_build=22631, _platform="win32")
    wrapped = TrackedProcessCapture(
        inner, 1, lambda _g, _e: None, lambda e: str(e)
    )
    assert wcap._extract_capture_pid(wrapped) == 4242

    # Cyclic _inner terminates safely without RecursionError
    node_a = SimpleNamespace(_inner=None)
    node_b = SimpleNamespace(_inner=node_a)
    node_a._inner = node_b
    assert wcap._extract_capture_pid(node_a) is None

    # Bool / non-positive remain rejected
    bad_bool = SimpleNamespace(_inner=SimpleNamespace(target_pid=True))
    bad_zero = SimpleNamespace(_inner=SimpleNamespace(target_pid=0))
    assert wcap._extract_capture_pid(bad_bool) is None
    assert wcap._extract_capture_pid(bad_zero) is None

    # _open_capture_with_deny_guard extracts PID 4242 through TrackedProcessCapture
    class _DenyInner:
        target_pid = 4242

        @property
        def endpoint_name(self) -> str:
            return "Process Loopback (PID 4242)"

        def open(self) -> None:
            raise PermissionError("0x80070005")

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            del timeout_ms
            return []

        def close(self) -> None:
            pass

    class _FallbackCap:
        opened = 0

        @property
        def endpoint_name(self) -> str:
            return "System Loopback"

        def open(self) -> None:
            self.opened += 1

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            del timeout_ms
            return []

        def close(self) -> None:
            pass

    seen_pids: list[int | None] = []
    cache = wcap._DeniedPidCache()
    fb = _FallbackCap()

    def _custom_fac() -> Any:
        return TrackedProcessCapture(_DenyInner(), 1, lambda _g, _e: None, lambda e: str(e))

    with pytest.raises(PermissionError):
        wcap._open_capture_with_deny_guard(
            _custom_fac, lambda: fb, cache, _FallbackCap, seen_pids.append
        )
    assert seen_pids == [4242]
    cache.record(4242)
    cap2, reverted = wcap._open_capture_with_deny_guard(
        _custom_fac, lambda: fb, cache, _FallbackCap, seen_pids.append
    )
    assert reverted is True and cap2 is fb and fb.opened == 1


# =============================================================================
# SEC-006: WASAPI endpoint scrubbing, extended paths/GUIDs, Toolhelp32 cap+BiDi
# =============================================================================


@allow_mock("WAIVER-093")
@pytest.mark.unit
def test_sec006_audio_pii_scrubbing_and_toolhelp_cap(monkeypatch: pytest.MonkeyPatch) -> None:
    """Endpoint names, MMDevice GUIDs, extended paths, and Toolhelp32 BiDi/loop cap."""
    samples = (
        (
            r"Fail {0.0.0.00000000}.{12345678-1234-1234-1234-123456789abc} err",
            ("12345678-1234",),
            ("<endpoint-id>",),
        ),
        (
            r"Open \\?\GlobalRoot\Device\HarddiskVolume1\Users\Alice\clip.wav failed",
            ("GlobalRoot", "HarddiskVolume1", "Alice", "clip.wav"),
            ("<path>",),
        ),
        (
            r"Share \\?\UNC\fileserver\Users\Alice Smith\Secret Audio\clip.wav denied",
            ("fileserver", "Alice", "Secret", "clip.wav"),
            ("<path>",),
        ),
        (
            r"Pipe \\.\pipe\alice_secret_pipe broken",
            ("alice_secret_pipe",),
            ("<path>",),
        ),
        (
            r"Ext \\?\C:\Users\Alice Marie Smith\My Very Long Audio Folder\clip.wav bad",
            ("Alice", "Marie", "Smith", "clip.wav"),
            ("<path>",),
        ),
        (
            r"Multi C:\Users\Alice Marie Jane Smith\My Cool Audio Project Track.wav bad",
            ("Alice", "Marie", "Project", "Track.wav"),
            ("<path>",),
        ),
    )
    for raw, forbidden, required in samples:
        got = cp.sanitize_audio_error(raw)
        for tok in forbidden:
            assert tok not in got, f"Leaked {tok!r} in {got!r}"
        for tok in required:
            assert tok in got, f"Missing {tok!r} in {got!r}"

    # 2. WASAPI capture & render endpoint_name scrubbed via _scrub_endpoint_label
    dirty_name = (
        "Headset AA:BB:CC:DD:EE:FF \u202e\u2066\x85 "
        "{0.0.0.00000000}.{abcdef01-2345-6789-abcd-ef0123456789}"
    )
    cap = wct.Win32WasapiLoopbackCapture()

    def _get_default(_a: int, _fl: int, _r: int, out: Any) -> int:
        _byref_obj(out).value = 0x99
        return 0

    monkeypatch.setattr(wct, "_vtable_func", lambda _p, _s, _rt, *_at: _get_default)
    monkeypatch.setattr(
        wct,
        "_describe_imm_device",
        lambda _ole, _dev: wc.WasapiEndpointDescriptor("ep", dirty_name, "USB\\OTHER", False),
    )
    dev_addr = cap._pick_capture_device(object(), 0x10)
    assert dev_addr == 0x99
    assert "AA:BB" not in cap.endpoint_name
    assert "\u202e" not in cap.endpoint_name and "\u2066" not in cap.endpoint_name
    assert "\x85" not in cap.endpoint_name and "abcdef01" not in cap.endpoint_name
    assert "<mac>" in cap.endpoint_name and "<endpoint-id>" in cap.endpoint_name

    # Render endpoint scrubbing
    ren = wct.Win32WasapiDualSenseRender()
    ren._ole32 = SimpleNamespace(CoTaskMemFree=lambda _p: None)
    monkeypatch.setattr(ren, "_get_device_ptr", lambda _e, _id: 0x55)
    monkeypatch.setattr(wct, "_activate_audio_client", lambda _d: 0x66)
    fmt4 = wc.WasapiRenderFormat(4, 48_000, 32, "float32")
    monkeypatch.setattr(wct, "_extract_mix_format", lambda _c, _o: (0x77, fmt4))
    monkeypatch.setattr(ren, "_init_render_client", lambda _d, _c, _m: (0x66, None, 0, False))
    monkeypatch.setattr(ren, "_read_render_buffer_size", lambda _c: 960)
    monkeypatch.setattr(wct, "_get_audio_service", lambda _c, _iid: 0x88)
    monkeypatch.setattr(
        ren, "_resolve_render_vtable", lambda _c, _r: (object(), object(), object())
    )
    monkeypatch.setattr(wct, "_vtable_func", lambda _p, _s, _rt, *_at: (lambda *_a: 0))
    monkeypatch.setattr(wct, "com_release", lambda _p: None)
    ren._open_candidate_device(
        0x10, wc.WasapiEndpointDescriptor("ep_ds", dirty_name, "VID_054C&PID_0CE6", True)
    )
    assert "AA:BB" not in ren.endpoint_name
    assert "\u202e" not in ren.endpoint_name and "\x85" not in ren.endpoint_name
    assert "abcdef01" not in ren.endpoint_name

    # 3. enumerate_audio_candidate_processes strips BiDi/C1/ZWSP/BOM and enforces iteration cap
    calls = [0]

    def _p_first(_h: int, entry_p: Any) -> int:
        calls[0] += 1
        e = _byref_obj(entry_p)
        e.th32ProcessID = 1000 + calls[0]
        e.szExeFile = "Game\u202e\u2066\x85\u200b\ufeff.exe"
        return 1

    def _p_next(_h: int, entry_p: Any) -> int:
        calls[0] += 1
        if calls[0] > 50_000:
            return 0
        e = _byref_obj(entry_p)
        e.th32ProcessID = 1000 + calls[0]
        e.szExeFile = "LoopGame.exe"
        return 1

    inf_k32 = SimpleNamespace(
        CreateToolhelp32Snapshot=lambda _f, _p: 777,
        Process32FirstW=_p_first,
        Process32NextW=_p_next,
        CloseHandle=lambda _h: 1,
    )

    cands = pl.enumerate_audio_candidate_processes(
        limit=10, _platform="win32", _k32_loader=lambda: inf_k32
    )
    assert len(cands) == 10
    assert any(c.exe_name == "Game.exe" for c in cands)
    assert all("\u202e" not in c.exe_name and "\x85" not in c.exe_name for c in cands)
    assert calls[0] <= 40_000


# =============================================================================
# BUG-017: _is_recoverable_device_error word boundaries & BT Win32 error 1117
# =============================================================================


@pytest.mark.unit
@pytest.mark.parametrize("code", (6, 21, 22, 31, 55, 121, 433, 995, 1117, 1167))
def test_bug017_recoverable_device_error_accepts_all_m3_codes(code: int) -> None:
    """All M3 disconnect/cancel/timeout Win32 error codes are recoverable."""
    err = OSError(f"WriteFile failed: Win32 error {code}")
    assert cp._is_recoverable_device_error(err) is True


@pytest.mark.unit
@pytest.mark.parametrize("code", (64, 65, 317, 550, 600, 4330, 11670))
def test_bug017_recoverable_device_error_rejects_prefix_collisions(code: int) -> None:
    """Prefix-colliding Win32 error codes MUST NOT match recoverable error markers."""
    err = OSError(f"WriteFile failed: Win32 error {code}")
    assert cp._is_recoverable_device_error(err) is False


@pytest.mark.unit
def test_bug017_bt_live_worker_recovers_on_win32_error_1117() -> None:
    """BT live haptics worker enters reconnect (not fatal stop) on Win32 error 1117."""
    primed = [0]
    sent_calls = [0]

    class _FlakyBtSink:
        def prime_bt_audio(self) -> bytes:
            primed[0] += 1
            return b"\x32"

        def send_bt_haptics(self, _tlv: bytes) -> bytes:
            sent_calls[0] += 1
            if sent_calls[0] == 1:
                raise OSError("HID write failed: Win32 error 1117 (I/O device error)")
            return b"\x32"

    class _FastCap:
        endpoint_name = "FastCap"

        def open(self) -> None:
            pass

        @allow_mock("WAIVER-092")
        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            del timeout_ms
            time.sleep(0.002)
            return [(0.3, -0.3)] * 512

        def close(self) -> None:
            pass

    w = ls.LiveAudioHapticsWorker(capture_factory=_FastCap)
    w._reconnect_backoff_min_s = 0.02
    w._reconnect_backoff_max_s = 0.05
    try:
        w.start(sink_mode="bt_0x32", connection_mode="bluetooth", bt_sink=_FlakyBtSink())
        assert _wait_until(lambda: sent_calls[0] >= 2 and w.get_status().running, timeout_s=2.0)
        assert primed[0] >= 2
    finally:
        w.stop()


# =============================================================================
# BUG-018 & HW-012: cross-thread close() sync & planar render validation/96kHz
# =============================================================================


@allow_mock("WAIVER-093")
@pytest.mark.unit
def test_bug018_cross_thread_close_during_capture_and_render_io(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent close() waits for active WaitForSingleObject before CloseHandle/com_release."""
    # 1. Win32WasapiLoopbackCapture
    events_log: list[str] = []
    in_wait = threading.Event()
    release_wait = threading.Event()
    vtable_after_release = [False]
    released_com = threading.Event()

    def _fake_com_release(ptr: int | None) -> None:
        if ptr:
            released_com.set()
            events_log.append(f"com_release:{ptr}")

    def _fake_stop_rel(client: int | None, service: int | None, _lbl: str) -> None:
        _fake_com_release(service)
        _fake_com_release(client)

    monkeypatch.setattr(wct, "com_release", _fake_com_release)
    monkeypatch.setattr(wct, "_stop_and_release_client", _fake_stop_rel)

    cap = wct.Win32WasapiLoopbackCapture()
    cap._client = 0x101
    cap._capture = 0x102
    cap._event = 0x103
    cap._k32 = _make_barrier_k32(in_wait, release_wait, events_log)

    def _get_next(_p: int, out: Any) -> int:
        if released_com.is_set():
            vtable_after_release[0] = True
        _byref_obj(out).value = 0
        return 0

    cap._fn_get_next = _get_next
    cap._fn_get_buf = lambda *_a: 0
    cap._fn_rel_buf = lambda *_a: 0

    read_exc: list[BaseException] = []
    read_res: list[Any] = []

    def _reader() -> None:
        try:
            read_res.append(cap.read_stereo_frames(timeout_ms=500))
        except BaseException as exc:
            read_exc.append(exc)

    th_r = threading.Thread(target=_reader, daemon=True)
    th_r.start()
    assert in_wait.wait(timeout=2.0)
    cap.close()
    th_r.join(timeout=2.0)

    assert read_exc == []
    assert read_res == [[]]
    assert vtable_after_release[0] is False
    assert events_log.index("wait_exit") < events_log.index("close_handle")
    assert events_log.index("wait_exit") < events_log.index("com_release:258")

    # 2. Win32ProcessLoopbackCapture
    pl_log: list[str] = []
    pl_in_wait = threading.Event()
    pl_rel_wait = threading.Event()

    pl_cap = pl.Win32ProcessLoopbackCapture(
        1234, _platform="win32", _releaser=lambda p: pl_log.append(f"rel:{p}")
    )
    pl_cap._client = 0x201
    pl_cap._capture = 0x202
    pl_cap._event = 0x203
    pl_cap._k32 = _make_barrier_k32(pl_in_wait, pl_rel_wait, pl_log)

    def _pl_get_next(_p: int, out: Any) -> int:
        _byref_obj(out).value = 0
        return 0

    pl_cap._fn_get_next = _pl_get_next
    pl_cap._fn_get_buf = lambda *_a: 0
    pl_cap._fn_rel_buf = lambda *_a: 0
    pl_cap._vtable_resolver = lambda _p, _s, _rt, *_at: (lambda *_a: 0)

    pl_exc: list[BaseException] = []

    def _pl_runner() -> None:
        try:
            assert pl_cap.read_stereo_frames(timeout_ms=500) == []
        except BaseException as exc:
            pl_exc.append(exc)

    th_pl = threading.Thread(target=_pl_runner, daemon=True)
    th_pl.start()
    assert pl_in_wait.wait(timeout=2.0)
    pl_cap.close()
    th_pl.join(timeout=2.0)
    assert pl_exc == []
    assert pl_log.index("wait_exit") < pl_log.index("close_handle")

    # 3. Win32WasapiDualSenseRender
    ren_log: list[str] = []
    ren_in_wait = threading.Event()
    ren_rel_wait = threading.Event()

    ren = wct.Win32WasapiDualSenseRender()
    ren._client = 0x301
    ren._render = 0x302
    ren._event = 0x303
    ren._k32 = _make_barrier_k32(ren_in_wait, ren_rel_wait, ren_log)
    ren._fmt = wc.WasapiRenderFormat(4, 48_000, 32, "float32")
    ren._buf_frames = 480
    ren._period_frames = 240
    ren._event_driven = True

    def _ren_pad(_c: int, out: Any) -> int:
        _byref_obj(out).value = 480
        return 0

    ren._fn_get_pad = _ren_pad
    ren._fn_get_buf = lambda *_a: 0
    ren._fn_rel_buf = lambda *_a: 0

    def _ren_stop_rel(_c: int | None, _s: int | None, _l: str) -> None:
        ren_log.append("com_release")

    monkeypatch.setattr(wct, "_stop_and_release_client", _ren_stop_rel)

    ren_exc: list[BaseException] = []

    def _ren_runner() -> None:
        try:
            assert ren.write_frames_planar([0.1, 0.2], [0.1, 0.2]) == 0
        except BaseException as exc:
            ren_exc.append(exc)

    th_ren = threading.Thread(target=_ren_runner, daemon=True)
    th_ren.start()
    assert ren_in_wait.wait(timeout=2.0)
    ren.close()
    th_ren.join(timeout=2.0)
    assert ren_exc == []
    assert ren_log.index("wait_exit") < ren_log.index("close_handle")
    assert ren_log.index("wait_exit") < ren_log.index("com_release")


@allow_mock("WAIVER-093")
@pytest.mark.unit
def test_bug018_hw012_planar_render_validation_zero_frames_96khz_and_memmove_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Validate ch bounds, pre-GetBuffer speaker_gain, req<=0, 96kHz max_pad, memmove guard."""
    # 1. pack_render_planar_f32_vcm_only ch validation
    bad_channels: tuple[Any, ...] = (0, 2, 3, 64, True, False)
    for bad_ch in bad_channels:
        with pytest.raises(ValueError, match="ch"):
            wct.pack_render_planar_f32_vcm_only([0.1], [0.1], bad_ch)

    # 2. write_frames_planar validates speaker_gain BEFORE GetCurrentPadding/GetBuffer
    com_calls = {"pad": 0, "get_buf": 0, "rel_buf": 0}
    ren = wct.Win32WasapiDualSenseRender()
    ren._client = 0x10
    ren._render = 0x20
    ren._fmt = wc.WasapiRenderFormat(4, 96_000, 32, "float32")
    ren._buf_frames = 4096
    ren._period_frames = 0
    ren._event_driven = True

    def _pad(_c: int, out: Any) -> int:
        com_calls["pad"] += 1
        _byref_obj(out).value = 0
        return 0

    buf_mem = (ctypes.c_ubyte * 64)()

    def _get_buf(_r: int, _n: int, out: Any) -> int:
        com_calls["get_buf"] += 1
        _byref_obj(out).value = ctypes.addressof(buf_mem)
        return 0

    def _rel_buf(_r: int, _n: int, _f: int) -> int:
        com_calls["rel_buf"] += 1
        return 0

    ren._fn_get_pad = _pad
    ren._fn_get_buf = _get_buf
    ren._fn_rel_buf = _rel_buf

    bad_gains: tuple[Any, ...] = (True, "bad")
    for bg in bad_gains:
        with pytest.raises(ValueError, match="speaker_gain"):
            ren.write_frames_planar([0.2], [0.2], speaker_gain=bg)
    assert com_calls == {"pad": 0, "get_buf": 0, "rel_buf": 0}

    # 3. req <= 0 short-circuits with 0 COM calls in write_frames_planar & _acquire_render
    assert ren.write_frames_planar([0.2], []) == 0
    assert ren.write_frames_planar([0.2], [0.2], stereo_l=[], stereo_r=[], speaker_gain=0.5) == 0
    assert ren._acquire_render_avail_frames(0) == 0
    assert com_calls == {"pad": 0, "get_buf": 0, "rel_buf": 0}

    # 4. 96 kHz event-driven fallback max_pad scales to ~20ms (1920 frames, not hardcoded 480)
    avail_96k = ren._acquire_render_avail_frames(3000)
    assert avail_96k >= 1920

    # 5. memmove byte-length mismatch guard prevents ctypes.memmove call
    memmove_called = [False]
    monkeypatch.setattr(wct, "pack_render_planar_f32", lambda *_a, **_kw: b"\x00\x01")

    def _mark_memmove(*_a: Any) -> None:
        memmove_called[0] = True

    monkeypatch.setattr(ctypes, "memmove", _mark_memmove)
    with pytest.raises(OSError, match="mismatch"):
        ren.write_frames_planar([0.25], [0.25])
    assert memmove_called[0] is False


# =============================================================================
# BUG-019: LiveAudioHapticsWorker stale ctx.wake after pause-resume / unpause
# =============================================================================


@allow_mock("WAIVER-092")
@pytest.mark.unit
def test_bug019_live_worker_no_busy_spin_after_pause_resume_and_idempotent_unpause() -> None:
    """Pause->resume and idempotent set_paused(False) keep empty capture & silent mix paced."""
    empty_reads = [0]
    post_mix_calls = [0]

    class _EmptyCap:
        endpoint_name = "EmptyCap"

        def open(self) -> None:
            pass

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            del timeout_ms
            empty_reads[0] += 1
            return []

        def close(self) -> None:
            pass

    def _detent_mix(frames: list[tuple[float, float]]) -> list[tuple[float, float]]:
        post_mix_calls[0] += 1
        return [(0.1, 0.1)] * len(frames)

    w = ls.LiveAudioHapticsWorker(capture_factory=_EmptyCap, vcm_post_mixer=_detent_mix)
    try:
        w.start(sink_mode="mock")
        assert _wait_until(lambda: empty_reads[0] >= 2, timeout_s=1.0)

        # Pause -> Resume
        w.set_paused(True, "test_pause")
        time.sleep(0.03)
        w.set_paused(False)
        time.sleep(0.02)
        reads_before, mix_before = empty_reads[0], post_mix_calls[0]
        time.sleep(0.15)
        reads_delta = empty_reads[0] - reads_before
        mix_delta = post_mix_calls[0] - mix_before
        assert reads_delta <= 45, f"Busy-spin after pause-resume: {reads_delta} reads in 150ms"
        assert mix_delta <= 25, f"Unpaced silent post-mix burst: {mix_delta} calls in 150ms"

        # Idempotent set_paused(False) while already unpaused
        w.set_paused(False)
        reads_before2, mix_before2 = empty_reads[0], post_mix_calls[0]
        time.sleep(0.15)
        reads_delta2 = empty_reads[0] - reads_before2
        mix_delta2 = post_mix_calls[0] - mix_before2
        assert reads_delta2 <= 45, f"Busy-spin after set_paused(False): {reads_delta2} reads"
        assert mix_delta2 <= 25, f"Unpaced post-mix after set_paused(False): {mix_delta2} calls"
    finally:
        w.stop()


# =============================================================================
# BUG-020: Sink open/write errors must not blacklist custom capture PID
# =============================================================================


@pytest.mark.unit
@pytest.mark.parametrize(
    "sink_exc",
    (
        PermissionError("USB render denied 0x80070005"),
        ValueError("USB render format rejected"),
    ),
)
def test_bug020_sink_errors_do_not_blacklist_custom_capture_pid(sink_exc: Exception) -> None:
    """USB render open/write errors leave _denied_pids & _capture_factory untouched."""
    denied_cb_calls: list[tuple[int | None, str]] = []

    class _OkPidCap:
        target_pid = 4242
        endpoint_name = "Process Loopback (PID 4242)"

        def open(self) -> None:
            pass

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            del timeout_ms
            return [(0.2, 0.2)] * 64

        def close(self) -> None:
            pass

    class _FailRender:
        endpoint_name = "FailRender"

        def open(self) -> object:
            raise sink_exc

        def write_frames(
            self,
            stereo_frames: list[tuple[float, float]],
            vcm_frames: list[tuple[float, float]],
            *,
            speaker_gain: float = 0.0,
        ) -> int:
            del stereo_frames, vcm_frames, speaker_gain
            return 0

        def close(self) -> None:
            pass

    def _default_fac() -> ls.CaptureSource:
        return hap.MockLoopbackCapture(frame_count=64)

    def _custom_fac() -> ls.CaptureSource:
        return _OkPidCap()

    w = ls.LiveAudioHapticsWorker(
        capture_factory=_default_fac,
        usb_render_factory=_FailRender,
    )
    w.set_on_capture_access_denied(lambda pid, err: denied_cb_calls.append((pid, err)))
    w.set_capture_factory(_custom_fac)
    try:
        w.start(sink_mode="usb_4ch", connection_mode="usb", connected=True)
        assert _wait_until(lambda: not w.get_status().running, timeout_s=1.5)
        assert w.is_pid_denied(4242) is False
        assert denied_cb_calls == []
        assert w._capture_factory is _custom_fac
    finally:
        w.stop()
        assert w._last_capture_pid is None


# =============================================================================
# BUG-021 & MATH-003: USB planar post-read pause check, mixer safety, RMS mismatch
# =============================================================================


@allow_mock("WAIVER-092")
@pytest.mark.unit
def test_bug021_usb_planar_post_read_pause_recheck_and_mixer_safety() -> None:
    """Post-read pause check prevents post-pause planar writes; planar_mixer validated/isolated."""
    bad_mixer_int: Any = 123
    bad_mixer_str: Any = "not_callable"
    with pytest.raises(TypeError, match="vcm_planar_mixer"):
        ls.LiveAudioHapticsWorker(
            vcm_post_mixer=lambda x: x,
            trusted_vcm_post_mixer=True,
            vcm_planar_mixer=bad_mixer_int,
        )
    w_val = ls.LiveAudioHapticsWorker()
    with pytest.raises(TypeError, match="vcm_planar_mixer"):
        w_val.set_vcm_post_mixer(lambda x: x, trusted=True, planar_mixer=bad_mixer_str)

    # Raising & bad-shape planar_mixer degrade cleanly in _run_planar_dsp_and_meters
    proc = hap.AudioToHapticsProcessor()

    def _boom_mix(_vl: list[float], _vr: list[float]) -> tuple[list[float], list[float]]:
        raise RuntimeError("detent boom")

    vl_b, vr_b, *_ = hap._run_planar_dsp_and_meters(proc, [0.3] * 16, [0.3] * 16, _boom_mix)
    assert len(vl_b) == 16 and len(vr_b) == 16

    def _bad_shape(_vl: list[float], _vr: list[float]) -> tuple[list[float], list[float]]:
        return [0.1], [0.1, 0.2]

    vl_s, vr_s, *_ = hap._run_planar_dsp_and_meters(proc, [0.3] * 16, [0.3] * 16, _bad_shape)
    assert len(vl_s) == 16 and len(vr_s) == 16

    # Barrier test: pause worker during read_stereo_planar -> 0 planar writes after pause
    in_read = threading.Event()
    release_read = threading.Event()
    writes_after_pause = [0]
    paused_flag = threading.Event()

    class _BarrierPlanarCap:
        endpoint_name = "BarrierPlanarCap"

        def open(self) -> None:
            pass

        def read_stereo_planar(self, timeout_ms: int = 10) -> tuple[list[float], list[float]]:
            del timeout_ms
            in_read.set()
            release_read.wait(timeout=2.0)
            return [0.4] * 32, [-0.4] * 32

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            del timeout_ms
            return []

        def close(self) -> None:
            pass

    class _PlanarRender:
        endpoint_name = "PlanarRender"
        render_format = wc.WasapiRenderFormat(4, 48_000, 32, "float32")

        def open(self) -> object:
            return self.render_format

        def write_frames_planar(self, vl: list[float], vr: list[float]) -> int:
            if paused_flag.is_set():
                writes_after_pause[0] += 1
            return min(len(vl), len(vr))

        def write_frames(
            self,
            stereo_frames: list[tuple[float, float]],
            vcm_frames: list[tuple[float, float]],
            *,
            speaker_gain: float = 0.0,
        ) -> int:
            del stereo_frames, speaker_gain
            if paused_flag.is_set():
                writes_after_pause[0] += 1
            return len(vcm_frames)

        def close(self) -> None:
            pass

    w = ls.LiveAudioHapticsWorker(
        capture_factory=_BarrierPlanarCap,
        usb_render_factory=_PlanarRender,
    )
    try:
        w.start(sink_mode="usb_4ch", connection_mode="usb", connected=True)
        assert in_read.wait(timeout=2.0)
        w.set_paused(True, "native_usb_yield")
        paused_flag.set()
        release_read.set()
        time.sleep(0.08)
        assert writes_after_pause[0] == 0
    finally:
        release_read.set()
        w.stop()


@pytest.mark.unit
def test_math003_compute_rms_peak_planar_length_mismatch() -> None:
    """_compute_rms_peak_planar raises ValueError on any unequal left/right length."""
    for left, right in (([0.5, 0.5], [0.5]), ([], [0.5]), ([0.5], [])):
        with pytest.raises(ValueError, match="length"):
            hap._compute_rms_peak_planar(left, right)
    assert hap._compute_rms_peak_planar([], []) == (0.0, 0.0, 0.0, 0.0)


# =============================================================================
# BUG-022: reconfigure_transport usb->mock under usb_4ch & racing start()
# =============================================================================


@allow_mock("WAIVER-093")
@pytest.mark.unit
def test_bug022_reconfigure_transport_usb_to_mock_and_racing_start_convergence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """usb->mock under usb_4ch closes render & reconnects; >3 racing transitions converge."""
    closed_evt = threading.Event()
    opened_evt = threading.Event()

    class _FakeDefaultUsbRender:
        endpoint_name = "DualSense 4-ch WASAPI"
        render_format = wc.WasapiRenderFormat(4, 48_000, 32, "float32")

        def open(self) -> object:
            opened_evt.set()
            return self.render_format

        def write_frames(
            self,
            stereo_frames: list[tuple[float, float]],
            vcm_frames: list[tuple[float, float]],
            *,
            speaker_gain: float = 0.0,
        ) -> int:
            del stereo_frames, speaker_gain
            return len(vcm_frames)

        def close(self) -> None:
            closed_evt.set()

    monkeypatch.setattr(ls, "Win32WasapiDualSenseRender", _FakeDefaultUsbRender)
    w = ls.LiveAudioHapticsWorker(capture_factory=lambda: hap.MockLoopbackCapture(frame_count=32))
    w._reconnect_backoff_min_s = 0.05
    try:
        w.start(sink_mode="usb_4ch", connection_mode="usb", connected=True)
        assert opened_evt.wait(timeout=2.0)
        assert _wait_until(lambda: not w.get_status().reconnecting, timeout_s=1.0)

        w.reconfigure_transport(connection_mode="mock", bt_sink=None, connected=True)
        assert closed_evt.wait(timeout=2.0)
        assert _wait_until(lambda: w.get_status().reconnecting is True, timeout_s=1.5)
    finally:
        w.stop()

    # 4+ concurrent transport transitions during start() -> converges to usb_4ch
    resolve_calls = [0]
    w2 = ls.LiveAudioHapticsWorker(
        capture_factory=lambda: hap.MockLoopbackCapture(frame_count=32),
        usb_render_factory=_FakeDefaultUsbRender,
    )
    orig_resolve = w2._resolve_start_mode

    def _racing_resolve(
        mode: ls.LiveSinkMode, conn: str, bt: ls.BtHapticsSink | None, ok: bool
    ) -> ls.ResolvedSinkMode:
        resolve_calls[0] += 1
        res = orig_resolve(mode, conn, bt, ok)
        if resolve_calls[0] <= 4:
            nxt = "usb" if resolve_calls[0] == 4 else ("mock" if resolve_calls[0] % 2 else "usb")
            w2.reconfigure_transport(connection_mode=nxt, bt_sink=None, connected=True)
        return res

    monkeypatch.setattr(w2, "_resolve_start_mode", _racing_resolve)
    try:
        w2.start(sink_mode="auto", connection_mode="mock", connected=True)
        assert _wait_until(lambda: w2.get_status().sink_mode == "usb_4ch", timeout_s=2.0)
    finally:
        w2.stop()


# =============================================================================
# MATH-001: LiveAudioHapticsWorker enforces 48 kHz & golden Butterworth vector
# =============================================================================


@pytest.mark.unit
def test_math001_live_worker_enforces_48khz_config_and_golden_dsp_crossover() -> None:
    """LiveAudioHapticsWorker rejects non-48kHz configs; offline processor supports custom SR."""
    with pytest.raises(ValueError, match="48000"):
        ls.LiveAudioHapticsWorker(config=hap.HapticsConfig(sample_rate=44_100))

    w = ls.LiveAudioHapticsWorker()
    with pytest.raises(ValueError, match="48000"):
        w.update_config(hap.HapticsConfig(sample_rate=96_000))
    assert w._config.sample_rate == 48_000

    # Standalone offline processor continues supporting custom sample rates
    offline = hap.AudioToHapticsProcessor(hap.HapticsConfig(sample_rate=44_100))
    vl_off, vr_off = offline.process_to_vcm_planar([0.2] * 32, [0.2] * 32)
    assert len(vl_off) == 32 and len(vr_off) == 32

    # Golden analytical 2nd-order Butterworth LPF vector at 48 kHz, fc=160 Hz, gain=1.0
    fc = 160.0
    sr = 48_000
    for freq_hz in (120.0, 160.0, 640.0):
        proc = hap.AudioToHapticsProcessor(
            hap.HapticsConfig(sample_rate=sr, crossover_hz=fc, haptics_gain=1.0)
        )
        n_total = 24_000
        tone = [0.05 * math.sin(2.0 * math.pi * freq_hz * i / sr) for i in range(n_total)]
        out_l, _ = proc.process_to_vcm_planar(tone, tone)
        steady = out_l[n_total // 2 :]
        rms_out = math.sqrt(sum(v * v for v in steady) / len(steady))
        rms_in = 0.05 / math.sqrt(2.0)
        expected_gain = 1.0 / math.sqrt(1.0 + (freq_hz / fc) ** 4)
        assert (rms_out / rms_in) == pytest.approx(expected_gain, rel=0.03)


# =============================================================================
# HW-011: Win32 timer timeEndPeriod(1) unwind & EXECUTION_SPEED preservation
# =============================================================================


@allow_mock("WAIVER-093")
@pytest.mark.unit
def test_hw011_win32_timer_unwind_and_preserve_execution_speed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Non-OSError during kernel32 setup unwinds timeEndPeriod(1); EXECUTION_SPEED preserved."""
    monkeypatch.setattr("sys.platform", "win32")

    class _FakeWinmm:
        def __init__(self) -> None:
            self.begin_calls = 0
            self.end_calls = 0
            self.timeBeginPeriod = _FakeFunc(self._begin)
            self.timeEndPeriod = _FakeFunc(self._end)

        def _begin(self, _ms: int) -> int:
            self.begin_calls += 1
            return 0

        def _end(self, _ms: int) -> int:
            self.end_calls += 1
            return 0

    class _StatefulK32:
        def __init__(self, ctrl_mask: int, state_mask: int) -> None:
            self.ctrl_mask = ctrl_mask
            self.state_mask = state_mask
            self.history: list[tuple[int, int]] = []
            self.GetCurrentProcess = _FakeFunc(lambda: 0x10)
            self.GetProcessInformation = _FakeFunc(self._get_info)
            self.SetProcessInformation = _FakeFunc(self._set_info)

        def _get_info(self, _proc: Any, _cls: int, ptr: Any, _sz: int) -> int:
            st = _byref_obj(ptr)
            st.ControlMask = self.ctrl_mask
            st.StateMask = self.state_mask
            return 1

        def _set_info(self, _proc: Any, _cls: int, ptr: Any, _sz: int) -> int:
            st = _byref_obj(ptr)
            self.ctrl_mask = int(st.ControlMask)
            self.state_mask = int(st.StateMask)
            self.history.append((self.ctrl_mask, self.state_mask))
            return 1

    # 1. RuntimeError on kernel32 loader unwinds timeEndPeriod(1)
    with _isolated_timer_globals():
        winmm_err = _FakeWinmm()

        def _boom_loader(name: str) -> Any:
            if name == "winmm":
                return winmm_err
            raise RuntimeError("injected kernel32 failure")

        with pytest.raises(RuntimeError, match="injected kernel32 failure"):
            wt.acquire_high_res_timer_1ms(_dll_loader=_boom_loader)
        assert winmm_err.begin_calls == 1
        assert winmm_err.end_calls == 1
        assert wt._TIMER_REFCOUNT == 0

    # 2. Prior PROCESS_POWER_THROTTLING_EXECUTION_SPEED (0x1) preserved on acquire & release
    exec_speed = 0x00000001
    ignore_timer = wt._PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION
    with _isolated_timer_globals():
        winmm_ok = _FakeWinmm()
        k32 = _StatefulK32(ctrl_mask=exec_speed, state_mask=exec_speed)

        def _ok_loader(name: str) -> Any:
            return winmm_ok if name == "winmm" else k32

        assert wt.acquire_high_res_timer_1ms(_dll_loader=_ok_loader) is True
        assert k32.ctrl_mask == (exec_speed | ignore_timer)
        assert k32.state_mask == exec_speed

        wt.release_high_res_timer_1ms()
        assert k32.ctrl_mask == exec_speed
        assert k32.state_mask == exec_speed
        assert winmm_ok.end_calls == 1
