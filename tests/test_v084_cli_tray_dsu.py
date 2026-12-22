"""v0.8.4 Batch E2 regression tests: CLI, Tray, FW2/FW3, DSU, Telemetry & Legal (14 defects)."""

from __future__ import annotations

import asyncio
import ctypes
import gc
import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import threading
import time
import zlib
from ctypes import wintypes
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import patch

import pytest

from dualsense_bridge import _cli_runtime, cli
from dualsense_bridge.audio.endpoint_volume import MockAudioEndpointController
from dualsense_bridge.core._runtime import _power_events as _pe
from dualsense_bridge.core._runtime._fs_guard import CrossLoopAsyncGate
from dualsense_bridge.core._runtime._fw2_runtime import Fw2RuntimeCoordinator
from dualsense_bridge.core._runtime._fw3_runtime import Fw3RuntimeCoordinator
from dualsense_bridge.core._runtime._tray_icon import TrayHotkeyManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.win32_tray import NullTrayBackend, WindowsTrayController
from dualsense_bridge.legal import LEGAL_DOCUMENT_NAMES
from dualsense_bridge.protocol.constants import DUALSENSE_PID, MuteLedMode
from dualsense_bridge.protocol.reports import InputState
from dualsense_bridge.telemetry import dsu_server as dsu_mod
from dualsense_bridge.telemetry.dsu_server import (
    DSU_MSG_PAD_DATA,
    DSU_MSG_PORTS_INFO,
    DSU_MSG_VERSION,
    DSU_PROTOCOL_VERSION,
    DsuMotionServer,
)
from dualsense_bridge.telemetry.receivers import TelemetryManager
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _build_dsuc(msg_type: int, payload: bytes, client_id: int = 0x11223344) -> bytes:
    body_len = 4 + len(payload)
    buf = bytearray(20 + len(payload))
    struct.pack_into(
        "<4sHHIII", buf, 0, b"DSUC", DSU_PROTOCOL_VERSION, body_len, 0, client_id, msg_type
    )
    buf[20:] = payload
    struct.pack_into("<I", buf, 8, zlib.crc32(buf) & 0xFFFFFFFF)
    return bytes(buf)


def _encode_forza_dash(*, is_race_on: int = 1, brake: int = 200) -> bytes:
    buf = bytearray(311)
    struct.pack_into("<i", buf, 0, is_race_on)
    struct.pack_into("<f", buf, 8, 8000.0)
    struct.pack_into("<f", buf, 16, 6500.0)
    struct.pack_into("<f", buf, 244, 45.0)
    buf[303] = 180
    buf[304] = brake
    buf[307] = 3
    return bytes(buf)


async def _measure_loop_heartbeat(coro: Any) -> tuple[Any, float]:
    stop = False
    max_gap_ms = 0.0

    async def _hb() -> None:
        nonlocal max_gap_ms
        last = time.perf_counter()
        while not stop:
            await asyncio.sleep(0.005)
            now = time.perf_counter()
            gap_ms = (now - last) * 1000.0
            if gap_ms > max_gap_ms:
                max_gap_ms = gap_ms
            last = now

    hb_task = asyncio.create_task(_hb())
    try:
        res = await coro
    finally:
        stop = True
        await hb_task
    return res, max_gap_ms


# ---------------------------------------------------------------------------
# 1. BUG-001: Fw3RuntimeCoordinator.scan_controllers when stopping is True
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_bug001_scan_controllers_after_begin_stop_no_unbound_local_or_hid_open() -> None:
    opened: list[DeviceInfo] = []
    enum_calls = [0]
    devs = [
        DeviceInfo(
            path="p0", vid=0x054C, pid=DUALSENSE_PID, product_name="P0", connection_mode="usb"
        ),
        DeviceInfo(
            path="p1", vid=0x054C, pid=DUALSENSE_PID, product_name="P1", connection_mode="usb"
        ),
    ]

    def _enum() -> list[DeviceInfo]:
        enum_calls[0] += 1
        return list(devs)

    def _open(dev: DeviceInfo) -> MockDualSenseTransport:
        opened.append(dev)
        tx = MockDualSenseTransport(wire_mode="usb")
        tx.open()
        return tx

    fw3 = Fw3RuntimeCoordinator(transport_factory=_open, device_enumerator=_enum)
    fw3.begin_stop()
    status = fw3.scan_controllers(primary_device_path="p0", is_yielding=lambda: False)
    assert isinstance(status, dict)
    assert "slots" in status
    assert opened == []
    assert enum_calls[0] == 0

    fw3.clear_stop()
    status_y = fw3.scan_controllers(primary_device_path="p0", yield_active=True)
    assert isinstance(status_y, dict) and opened == []


# ---------------------------------------------------------------------------
# 2. CONCURRENCY-009: DsuMotionServer.stop() sync with in-flight start()
# ---------------------------------------------------------------------------
@pytest.mark.integration
def test_concurrency009_dsu_stop_waits_for_inflight_start_immediate_rebind() -> None:
    async def _run() -> None:
        # Part A: live start()/stop() concurrent race repeated 5x -> zero WinError 10048
        for _ in range(5):
            port = _free_udp_port()
            srv = DsuMotionServer(host="127.0.0.1", port=port)
            srv2 = DsuMotionServer(host="127.0.0.1", port=port)
            try:
                t_start = asyncio.create_task(srv.start())
                t_stop = asyncio.create_task(srv.stop())
                await t_stop
                p2 = await srv2.start()
                assert p2 == port
                res = await t_start
                assert res == 0
            finally:
                await srv2.stop()
                await srv.stop()

        # Part B: deterministic barrier inside _bind_and_validate_socket
        port = _free_udp_port()
        srv = DsuMotionServer(host="127.0.0.1", port=port)
        srv2 = DsuMotionServer(host="127.0.0.1", port=port)
        orig_bind = srv._bind_and_validate_socket
        bound_evt = asyncio.Event()
        release_evt = asyncio.Event()

        async def _gated_bind(loop: asyncio.AbstractEventLoop) -> Any:
            res = await orig_bind(loop)
            bound_evt.set()
            await release_evt.wait()
            return res

        object.__setattr__(srv, "_bind_and_validate_socket", _gated_bind)
        try:
            t_start = asyncio.create_task(srv.start())
            await asyncio.wait_for(bound_evt.wait(), timeout=2.0)
            t_stop = asyncio.create_task(srv.stop())
            await asyncio.sleep(0.02)
            assert not t_stop.done(), "stop() must wait while start() still holds UDP socket"
            release_evt.set()
            await asyncio.wait_for(t_stop, timeout=2.0)
            assert await srv2.start() == port
            assert await t_start == 0
        finally:
            await srv2.stop()
            await srv.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. CONCURRENCY-011: Non-blocking join_thread_async, tray/power stop & open_transport
# ---------------------------------------------------------------------------
@pytest.mark.integration
def test_concurrency011_nonblocking_join_tray_power_and_open_transport() -> None:
    async def _run() -> None:
        loop_tid = threading.get_ident()

        # (a) join_thread_async cancellation keeps heartbeat stall < 50ms and completes join
        def _slow_worker() -> None:
            time.sleep(0.16)

        th = threading.Thread(target=_slow_worker, daemon=True)
        th.start()

        async def _join_cancel() -> None:
            t = asyncio.create_task(_pe.join_thread_async(th, 1.5))
            await asyncio.sleep(0.02)
            t.cancel()
            with pytest.raises(asyncio.CancelledError):
                await t

        _, stall_join = await _measure_loop_heartbeat(_join_cancel())
        assert not th.is_alive(), "join_thread_async must not drop thread cleanup"
        assert stall_join < 50.0, f"join_thread_async stalled loop for {stall_join:.1f}ms"

        # (b) cleanup_partial_tray_bundle offloads tray.stop() off event loop
        tray_stop_tids: list[int] = []

        class _SlowTray:
            def stop(self) -> None:
                tray_stop_tids.append(threading.get_ident())
                time.sleep(0.16)

        fake_eng = SimpleNamespace(
            get_auto_chains=lambda: SimpleNamespace(set_tray_notifier=lambda _n: None)
        )
        _, stall_tray = await _measure_loop_heartbeat(
            _cli_runtime.cleanup_partial_tray_bundle(
                cast(Any, fake_eng), (cast(Any, _SlowTray()), None, set())
            )
        )
        assert tray_stop_tids and tray_stop_tids[0] != loop_tid
        assert stall_tray < 50.0, f"cleanup_partial_tray_bundle stalled loop for {stall_tray:.1f}ms"

        # (c) teardown_serve offloads power_watcher.stop() off event loop
        pw_stop_tids: list[int] = []

        class _SlowPowerWatcher:
            def stop(self) -> None:
                pw_stop_tids.append(threading.get_ident())
                time.sleep(0.16)

        _, stall_pw = await _measure_loop_heartbeat(
            _cli_runtime.teardown_serve(
                None, None, None, None, power_watcher=_SlowPowerWatcher()
            )
        )
        assert pw_stop_tids and pw_stop_tids[0] != loop_tid
        assert stall_pw < 50.0, f"teardown_serve power_watcher stalled loop for {stall_pw:.1f}ms"

        # (d) _setup_serve_runtime offloads open_transport() + closes late transport on cancel
        open_tids: list[int] = []
        open_in_progress = threading.Event()
        open_finished = threading.Event()

        def _slow_open(*, prefer_mock: bool = False, mock_wire_mode: str = "usb") -> Any:
            _ = (prefer_mock, mock_wire_mode)
            open_tids.append(threading.get_ident())
            open_in_progress.set()
            try:
                time.sleep(0.24)
                tx = MockDualSenseTransport(wire_mode="usb")
                tx.open()
                return tx
            finally:
                open_finished.set()

        ticks_during_open = 0
        max_open_gap_ms = 0.0

        async def _hb_during_open() -> None:
            nonlocal ticks_during_open, max_open_gap_ms
            prev = time.perf_counter()
            while not open_finished.is_set():
                await asyncio.sleep(0.01)
                now = time.perf_counter()
                if open_in_progress.is_set() and not open_finished.is_set():
                    ticks_during_open += 1
                    gap = (now - prev) * 1000.0
                    if gap > max_open_gap_ms:
                        max_open_gap_ms = gap
                prev = now

        with patch("dualsense_bridge.cli.open_transport", side_effect=_slow_open):
            hb = asyncio.create_task(_hb_during_open())
            try:
                tx, eng, dsx, runner = await cli._setup_serve_runtime(
                    prefer_mock=True, wire_mode="usb", udp_port=0, dsu_port=0
                )
            finally:
                open_finished.set()
                await hb
            try:
                assert open_tids and open_tids[0] != loop_tid
                assert ticks_during_open >= 5, (
                    f"Event loop did not tick during open_transport ({ticks_during_open} ticks)"
                )
                assert max_open_gap_ms < 80.0, (
                    f"open_transport stalled loop for {max_open_gap_ms:.1f}ms"
                )
            finally:
                await cli._teardown_serve(runner, dsx, eng, tx)

        # Cancel mid-open_transport must close late-opened transport (zero handle leak)
        started_open = threading.Event()
        release_open = threading.Event()
        closed_late = threading.Event()

        class _TrackedTx(MockDualSenseTransport):
            def close(self) -> None:
                super().close()
                closed_late.set()

        def _gated_open(*, prefer_mock: bool = False, mock_wire_mode: str = "usb") -> Any:
            _ = (prefer_mock, mock_wire_mode)
            started_open.set()
            release_open.wait(timeout=2.0)
            tx = _TrackedTx(wire_mode="usb")
            tx.open()
            return tx

        with patch("dualsense_bridge.cli.open_transport", side_effect=_gated_open):
            t_setup = asyncio.create_task(
                cli._setup_serve_runtime(
                    prefer_mock=True, wire_mode="usb", udp_port=0, dsu_port=0
                )
            )
            await asyncio.to_thread(started_open.wait, 2.0)
            t_setup.cancel()
            with pytest.raises(asyncio.CancelledError):
                await t_setup
            release_open.set()
            assert await asyncio.to_thread(closed_late.wait, 2.0) is True

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. CONCURRENCY-012: receivers._await_task_shutdown base_canc handling
# ---------------------------------------------------------------------------
@pytest.mark.integration
def test_concurrency012_receivers_cancel_in_finally_and_second_external_cancel(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p12", explicit_mock=True)
        await eng.start_telemetry()
        eng.simulate_telemetry("forza", is_race_on=True, brake=0.9)
        assert "TELEMETRY" in eng.get_snapshot()["arbitration"]["active_layers"]

        after_stop_ran = False
        started = asyncio.Event()

        async def _worker() -> None:
            nonlocal after_stop_ran
            try:
                started.set()
                await asyncio.Event().wait()
            finally:
                await eng.stop_telemetry()
                after_stop_ran = True

        task = asyncio.create_task(_worker())
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert after_stop_ran is True
        assert "TELEMETRY" not in eng.get_snapshot()["arbitration"]["active_layers"]
        await eng.stop()

        # Genuine second external cancellation arriving while awaiting child MUST re-raise!
        child_in_cleanup = asyncio.Event()
        release_child = asyncio.Event()

        async def _stubborn_child() -> None:
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                child_in_cleanup.set()
                await release_child.wait()
                raise

        from dualsense_bridge.telemetry.receivers import _await_task_shutdown

        child = asyncio.create_task(_stubborn_child())
        await asyncio.sleep(0)
        outer_cancelled_during_await = False

        async def _outer() -> None:
            nonlocal outer_cancelled_during_await
            try:
                await _await_task_shutdown(child)
            except asyncio.CancelledError:
                outer_cancelled_during_await = True
                raise

        outer = asyncio.create_task(_outer())
        await child_in_cleanup.wait()
        outer.cancel()
        with pytest.raises(asyncio.CancelledError):
            await outer
        assert outer_cancelled_during_await is True
        release_child.set()
        with pytest.raises(asyncio.CancelledError):
            await child

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 5. CONCURRENCY-019: remove_runtime_state PID ownership & WinError 32 retry
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_concurrency019_remove_runtime_state_pid_ownership_and_winerr32_retry(
    tmp_path: pathlib.Path,
) -> None:
    # Foreign PID must NOT be unlinked
    rt_path = _cli_runtime.write_runtime_state(
        "127.0.0.1", 19999, pid=os.getpid() + 12345, data_dir=tmp_path
    )
    assert rt_path is not None and rt_path.is_file()
    _cli_runtime.remove_runtime_state(data_dir=tmp_path)
    assert rt_path.is_file(), "remove_runtime_state deleted another PID's runtime.json"

    # Own PID under transient 80ms WinError 32 exclusive lock -> retries & unlinks cleanly
    rt_own = _cli_runtime.write_runtime_state(
        "127.0.0.1", 18765, pid=os.getpid(), data_dir=tmp_path
    )
    assert rt_own is not None and rt_own.is_file()
    if sys.platform == "win32":
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
            wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        ]
        k32.CreateFileW.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = wintypes.BOOL
        handle = k32.CreateFileW(str(rt_own), 0x80000000, 0, None, 3, 0x80, None)
        assert handle and handle != ctypes.c_void_p(-1).value
        def _release_lock() -> None:
            time.sleep(0.08)
            k32.CloseHandle(ctypes.c_void_p(handle))

        rel_th = threading.Thread(target=_release_lock, daemon=True)
        rel_th.start()
        try:
            _cli_runtime.remove_runtime_state(data_dir=tmp_path)
        finally:
            rel_th.join(timeout=2.0)
        assert not rt_own.exists(), "remove_runtime_state left stale runtime.json after WinError 32"
    else:
        _cli_runtime.remove_runtime_state(data_dir=tmp_path)
        assert not rt_own.exists()


# ---------------------------------------------------------------------------
# 6. CONCURRENCY-020: TelemetryManager 60Hz poll offloaded off event loop
# ---------------------------------------------------------------------------
@pytest.mark.integration
def test_concurrency020_telemetry_poll_offloaded_under_slow_flush_lock() -> None:
    async def _run() -> None:
        loop_tid = threading.get_ident()
        flush_lock = threading.Lock()
        cb_tids: list[int] = []
        seq_seen: list[int] = []
        frame_evt = threading.Event()

        def _on_frame(frame: Any, _cmd: Any) -> None:
            cb_tids.append(threading.get_ident())
            with flush_lock:
                seq_seen.append(int(round(frame.brake * 100)))
                frame_evt.set()

        def _slow_shm(_name: str, _size: int) -> bytes | None:
            time.sleep(0.02)
            return None

        mgr = TelemetryManager(
            on_frame=_on_frame,
            forza_port=0,
            f1_port=-1,
            beamng_port=-1,
            codemasters_port=-1,
            shm_reader=_slow_shm,
        )
        await mgr.start(poll_hz=60.0)
        try:
            # Hold simulated engine._flush_lock for 160ms while Forza UDP arrives
            def _hold_lock() -> None:
                with flush_lock:
                    time.sleep(0.16)

            blocker = threading.Thread(target=_hold_lock, daemon=True)
            blocker.start()
            await asyncio.sleep(0.01)

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(
                    _encode_forza_dash(is_race_on=1, brake=220),
                    ("127.0.0.1", mgr.bound_ports["forza"]),
                )

            _, max_lag_ms = await _measure_loop_heartbeat(asyncio.to_thread(frame_evt.wait, 2.0))
            blocker.join(timeout=2.0)

            assert cb_tids and all(tid != loop_tid for tid in cb_tids)
            assert max_lag_ms < 50.0, f"Event loop stalled {max_lag_ms:.1f}ms during telemetry poll"
            assert seq_seen and seq_seen[0] == int(round((220 / 255.0) * 100))
        finally:
            await mgr.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 7. CONCURRENCY-024: CrossLoopAsyncGate & unharvested poll task exceptions
# ---------------------------------------------------------------------------
@pytest.mark.integration
def test_concurrency024_cross_loop_async_gate_and_unharvested_poll_exception() -> None:
    mgr = TelemetryManager(
        forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1,
        shm_reader=lambda _n, _s: None,
    )
    fw2 = Fw2RuntimeCoordinator(MockAudioEndpointController())
    assert isinstance(mgr._get_lifecycle_lock(), CrossLoopAsyncGate)
    assert isinstance(fw2._get_dsu_lock(), CrossLoopAsyncGate)

    for label, get_lock in (
        ("TelemetryManager", mgr._get_lifecycle_lock),
        ("Fw2", fw2._get_dsu_lock),
    ):
        locks_seen: list[int] = []
        active = [0]
        overlap = [False]
        barrier = threading.Barrier(2)

        def _runner(
            _get_lock: Any = get_lock,
            _locks: list[int] = locks_seen,
            _act: list[int] = active,
            _ov: list[bool] = overlap,
            _bar: threading.Barrier = barrier,
        ) -> None:
            async def _coro() -> None:
                lk = _get_lock()
                _locks.append(id(lk))
                _bar.wait(timeout=3.0)
                for _ in range(5):
                    async with lk:
                        _act[0] += 1
                        if _act[0] > 1:
                            _ov[0] = True
                        await asyncio.sleep(0.015)
                        _act[0] -= 1

            asyncio.run(_coro())

        t1 = threading.Thread(target=_runner)
        t2 = threading.Thread(target=_runner)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        assert len(set(locks_seen)) == 1, f"{label} returned distinct locks across loops"
        assert overlap[0] is False, f"{label} allowed concurrent cross-loop overlap"

    # Unhandled exception inside _poll_loop must be harvested by _on_poll_done (0 loop warnings)
    async def _check_harvest() -> list[dict[str, Any]]:
        unhandled: list[dict[str, Any]] = []
        loop = asyncio.get_running_loop()
        loop.set_exception_handler(lambda _lp, ctx: unhandled.append(dict(ctx)))
        mgr_err = TelemetryManager(
            forza_port=-1, f1_port=-1, beamng_port=-1, codemasters_port=-1,
            shm_reader=lambda _n, _s: None,
        )

        async def _boom(_interval_s: float) -> None:
            raise RuntimeError("boom in poll loop")

        object.__setattr__(mgr_err, "_poll_loop", _boom)
        await mgr_err.start(poll_hz=60.0)
        await asyncio.sleep(0.05)
        gc.collect()
        await asyncio.sleep(0.02)
        await mgr_err.stop()
        return unhandled

    errors = asyncio.run(_check_harvest())
    assert errors == [], f"Unexpected unharvested task exceptions: {errors}"


# ---------------------------------------------------------------------------
# 8. PERF-002: push_secondary_dsu_slots zero flood on disconnected slots
# ---------------------------------------------------------------------------
@pytest.mark.integration
def test_perf002_push_secondary_dsu_slots_zero_flood_when_disconnected() -> None:
    async def _run() -> None:
        port = _free_udp_port()
        dsu = DsuMotionServer(host="127.0.0.1", port=port, client_ttl_s=10.0)
        await dsu.start()
        cli_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        cli_sock.settimeout(0.2)
        try:
            cli_sock.bind(("127.0.0.1", 0))
            # Subscribe with flags=0 (all slots)
            sub_pkt = _build_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0, 0, bytes(6)))
            cli_sock.sendto(sub_pkt, ("127.0.0.1", port))
            await asyncio.sleep(0.03)
            assert dsu.get_status()["active_clients"] == 1

            before = dsu.get_status()["packets_sent"]
            for _ in range(10):
                _pe.push_secondary_dsu_slots(dsu, {})
            await asyncio.sleep(0.02)
            assert dsu.get_status()["packets_sent"] - before == 0

            # Connect slot 1 -> emits active frame
            _pe.push_secondary_dsu_slots(dsu, {1: (InputState(l2=210), "usb", True)})
            await asyncio.sleep(0.02)
            after_conn = dsu.get_status()["packets_sent"]
            assert after_conn == before + 1
            assert dsu.get_status()["connected_slots"] == [1]

            # Disconnect slot 1 -> emits ONE connected->disconnected transition frame
            _pe.push_secondary_dsu_slots(dsu, {})
            await asyncio.sleep(0.02)
            after_disc = dsu.get_status()["packets_sent"]
            assert after_disc == after_conn + 1
            assert dsu.get_status()["connected_slots"] == []

            # Next 10 ticks while still disconnected -> delta MUST be 0
            for _ in range(10):
                _pe.push_secondary_dsu_slots(dsu, {})
            await asyncio.sleep(0.02)
            assert dsu.get_status()["packets_sent"] - after_disc == 0
        finally:
            cli_sock.close()
            await dsu.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 9. PERF-004: Zero eager doctor._scrub / aiohttp / pydantic on CLI --version
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_perf004_cli_cold_start_loads_zero_heavy_modules() -> None:
    forbidden = (
        "dualsense_bridge.doctor",
        "dualsense_bridge.doctor._scrub",
        "aiohttp",
        "pydantic",
        "pydantic_core",
    )
    probe_cli = (
        "import json, sys, dualsense_bridge.cli as c\n"
        "try:\n"
        "    c.main(['--version'])\n"
        "except SystemExit as e:\n"
        "    assert e.code == 0\n"
        "pfx = ('dualsense_bridge', 'aiohttp', 'pydantic')\n"
        "mods = sorted(m for m in sys.modules if m.startswith(pfx))\n"
        "print(json.dumps(mods))\n"
    )
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-c", probe_cli],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    loaded = json.loads(proc.stdout.strip().splitlines()[-1])
    for bad in (*forbidden, "dualsense_bridge._cli_runtime"):
        assert bad not in loaded, f"Eagerly loaded {bad!r} during cli --version: {loaded}"

    # Direct import of _cli_runtime also must not eagerly import doctor._scrub / aiohttp / pydantic
    probe_rt = (
        "import json, sys, dualsense_bridge._cli_runtime\n"
        "pfx = ('dualsense_bridge', 'aiohttp', 'pydantic')\n"
        "mods = sorted(m for m in sys.modules if m.startswith(pfx))\n"
        "print(json.dumps(mods))\n"
    )
    proc_rt = subprocess.run(  # noqa: S603
        [sys.executable, "-c", probe_rt],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
        timeout=20,
    )
    loaded_rt = json.loads(proc_rt.stdout.strip().splitlines()[-1])
    for bad in forbidden:
        assert bad not in loaded_rt, f"Eagerly loaded {bad!r} during _cli_runtime import"


# ---------------------------------------------------------------------------
# 10. LEGAL-001: CLI licenses subcommand & --licenses flag (stdlib-only + frozen)
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_legal001_cli_licenses_command_and_flag(
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Subcommand plain text
    assert cli.main(["licenses"]) == 0
    out_text = capsys.readouterr().out
    for marker in (
        "LICENSE",
        "NOTICE",
        "THIRD_PARTY_LICENSES.txt",
        "MIT License",
        "propcache",
        "yarl",
        "OpenSSL",
        "aiohttp",
    ):
        assert marker in out_text, f"`licenses` output missing {marker!r}"

    # Subcommand --json
    assert cli.main(["licenses", "--json"]) == 0
    docs = json.loads(capsys.readouterr().out)
    assert sorted(docs.keys()) == sorted(LEGAL_DOCUMENT_NAMES)

    # Top-level --licenses flag exits cleanly with code 0
    with pytest.raises(SystemExit) as exc_lic:
        cli.main(["--licenses"])
    assert exc_lic.value.code == 0
    out_flag = capsys.readouterr().out
    assert "LICENSE" in out_flag and "NOTICE" in out_flag and "THIRD_PARTY_LICENSES.txt" in out_flag

    # Subprocess check: zero heavy imports for both `licenses` and `--licenses`
    for argv_expr in ("['licenses']", "['--licenses']"):
        probe = (
            "import json, sys, dualsense_bridge.cli as c\n"
            f"try:\n    c.main({argv_expr})\nexcept SystemExit as e:\n    assert e.code == 0\n"
            "bad = [m for m in ('dualsense_bridge.doctor','dualsense_bridge.doctor._scrub',"
            "'aiohttp','pydantic','pydantic_core') if m in sys.modules]\n"
            "print(json.dumps(bad))\n"
        )
        proc = subprocess.run(  # noqa: S603
            [sys.executable, "-c", probe],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
            timeout=20,
        )
        assert json.loads(proc.stdout.strip().splitlines()[-1]) == []

    # Frozen _MEIPASS reading works directly via CLI
    fake_mei = tmp_path / "_MEI_CLI_LIC"
    fake_mei.mkdir()
    (fake_mei / "LICENSE").write_text("CLI_FROZEN_LICENSE", encoding="utf-8")
    (fake_mei / "NOTICE").write_text("CLI_FROZEN_NOTICE", encoding="utf-8")
    (fake_mei / "THIRD_PARTY_LICENSES.txt").write_text("CLI_FROZEN_TPL", encoding="utf-8")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_mei), raising=False)
    monkeypatch.setattr("multiprocessing.freeze_support", lambda: None)
    assert cli.main(["licenses"]) == 0
    frozen_out = capsys.readouterr().out
    assert "CLI_FROZEN_LICENSE" in frozen_out
    assert "CLI_FROZEN_NOTICE" in frozen_out
    assert "CLI_FROZEN_TPL" in frozen_out


# ---------------------------------------------------------------------------
# 11. PERF-007: DsuMotionServer O(1) per-IP cap & batched broadcast lock
#     (also verifies C3B-0022 VersionResponse padding & C3B-0023 face buttons intact)
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_perf007_dsu_o1_per_ip_scaling_and_batched_broadcast_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    srv = DsuMotionServer(
        host="127.0.0.1", port=26761, max_clients=128, max_clients_per_ip=128, client_ttl_s=10.0
    )
    orig_canon = dsu_mod._canonical_peer_ip
    canon_calls = [0]

    def _counting_canon(h: str) -> str:
        canon_calls[0] += 1
        return orig_canon(h)

    monkeypatch.setattr(dsu_mod, "_canonical_peer_ip", _counting_canon)
    payload = struct.pack("<BB6s", 0, 0, bytes(6))

    t0 = time.perf_counter()
    for i in range(100):
        srv._handle_pad_subscribe(payload, ("127.0.0.1", 40000 + i))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert len(srv._clients) == 100
    assert srv._clients_per_ip == {"127.0.0.1": 100}
    assert canon_calls[0] == 100, f"Expected O(C)=100 canonical IP calls, got {canon_calls[0]}"
    assert elapsed_ms < 50.0, f"100 subscribes took {elapsed_ms:.2f}ms"
    monkeypatch.undo()

    # Per-IP cap + IPv4-mapped IPv6 canonicalization + TTL eviction with zero counter drift
    now_clock = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now_clock[0])
    srv_cap = DsuMotionServer(
        host="0.0.0.0", port=26762, allow_non_loopback=True,
        max_clients=16, max_clients_per_ip=2, client_ttl_s=5.0,
    )
    srv_cap._handle_pad_subscribe(payload, ("192.0.2.10", 50001))
    srv_cap._handle_pad_subscribe(payload, ("::ffff:192.0.2.10", 50002))
    srv_cap._handle_pad_subscribe(payload, ("192.0.2.10", 50003))  # rejected (cap=2)
    assert len(srv_cap._clients) == 2
    assert srv_cap._clients_per_ip == {"192.0.2.10": 2}
    assert srv_cap.get_status()["clients_rejected"] == 1

    # Advance past TTL -> eviction clears counter cleanly; same IP can subscribe again
    now_clock[0] = 106.0
    assert srv_cap.get_status()["active_clients"] == 0
    assert srv_cap._clients_per_ip == {}
    srv_cap._handle_pad_subscribe(payload, ("192.0.2.10", 50004))
    assert srv_cap._clients_per_ip == {"192.0.2.10": 1}
    monkeypatch.undo()

    # _broadcast_on_loop batches _packets_sent under ONE _state_lock acquisition
    lock_acquires = [0]
    real_lock = srv._state_lock

    class _CountingLock:
        def __enter__(self) -> None:
            lock_acquires[0] += 1
            real_lock.acquire()

        def __exit__(self, *_a: object) -> None:
            real_lock.release()

    sent_targets: list[Any] = []

    class _FakeTx:
        def is_closing(self) -> bool:
            return False

        def sendto(self, _data: bytes, addr: Any) -> None:
            sent_targets.append(addr)

    object.__setattr__(srv, "_state_lock", _CountingLock())
    targets: list[tuple[str, int] | tuple[str, int, int, int]] = [
        ("127.0.0.1", 51000 + i) for i in range(16)
    ]
    sent = srv._broadcast_on_loop(cast(Any, _FakeTx()), b"pkt", targets)
    assert sent == 16
    assert len(sent_targets) == 16
    assert lock_acquires[0] == 1, f"Expected 1 lock acquire per broadcast, got {lock_acquires[0]}"
    assert srv._packets_sent == 16

    # Regression guard for rejected FPs C3B-0022 & C3B-0023
    ver_replies = srv._handle_datagram(_build_dsuc(DSU_MSG_VERSION, b""), ("127.0.0.1", 55555))
    assert len(ver_replies) == 1 and ver_replies[0][20:] == struct.pack("<HH", 1001, 0)
    _, dsu_b2, _, _, _ = dsu_mod._encode_dsu_buttons(InputState(buttons_0=0xF0))
    assert (dsu_b2 & 0xF0) == 0xF0


# ---------------------------------------------------------------------------
# 12. PROTO-001: Entering HID yield disconnects DSU slots 0..3
# ---------------------------------------------------------------------------
@pytest.mark.integration
def test_proto001_enter_yield_disconnects_dsu_primary_and_secondary_slots(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        devs = [
            DeviceInfo(path=f"mock://pad{i}", vid=0x054C, pid=DUALSENSE_PID,
                       product_name=f"Pad{i}", connection_mode="usb")
            for i in range(4)
        ]

        def _make_tx(dev: DeviceInfo) -> MockDualSenseTransport:
            tx = MockDualSenseTransport(wire_mode="usb")
            tx.open()
            object.__setattr__(tx, "_device_info", dev)
            return tx

        primary = _make_tx(devs[0])
        eng = DualSenseWorkbenchEngine(
            primary,
            profile_dir=tmp_path / "proto001",
            explicit_mock=True,
            multi_pad_transport_factory=_make_tx,
            multi_pad_enumerator=lambda: list(devs),
        )
        port = _free_udp_port()
        try:
            await eng.start_dsu(host="127.0.0.1", port=port)
            eng.scan_controllers()
            eng.tick()
            eng._poll_secondary_slots_for_dsu()

            assert eng.get_dsu_status()["connected_slots"] == [0, 1, 2, 3]
            dsu = eng._fw2._dsu

            def _query_port_states() -> dict[int, int]:
                req = _build_dsuc(DSU_MSG_PORTS_INFO, struct.pack("<i4B", 4, 0, 1, 2, 3))
                replies = dsu._handle_datagram(req, ("127.0.0.1", 54321))
                return {r[20]: r[21] for r in replies}

            assert _query_port_states() == {0: 2, 1: 2, 2: 2, 3: 2}

            # Enter HID yield -> Multi-Pad slots 1..3 close AND DSU slots 0..3 transition to state=0
            eng._policy.force_set_yield_active(True)
            eng._on_enter_yield()
            assert eng.get_dsu_status()["connected_slots"] == []
            assert _query_port_states() == {0: 0, 1: 0, 2: 0, 3: 0}

            # Subsequent tick while still in yield must NOT resurrect slot 0 as connected
            eng.tick(poll_game=False)
            assert eng.get_dsu_status()["connected_slots"] == []
            assert _query_port_states() == {0: 0, 1: 0, 2: 0, 3: 0}
        finally:
            await eng.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 13. BUG-025: wait_s validation in TrayHotkeyManager & WindowsTrayController
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_bug025_hotkey_status_wait_s_validation() -> None:
    mgr = TrayHotkeyManager()
    # Unset _sync_done so Event.wait would be reached if validation were missing
    mgr._sync_done.clear()
    ctrl = WindowsTrayController(backend=NullTrayBackend())

    bad_values: tuple[Any, ...] = (
        True, False, float("nan"), float("inf"), float("-inf"), -0.001, -5, "0.5", None, 10**400,
    )
    for bad in bad_values:
        with pytest.raises(ValueError):
            mgr.get_status(wait_s=bad)
        with pytest.raises(ValueError):
            ctrl.get_hotkey_status(wait_s=bad)

    # Valid finite >= 0.0 values (including 0.0 non-blocking poll) succeed cleanly
    assert isinstance(mgr.get_status(wait_s=0.0), dict)
    assert isinstance(mgr.get_status(wait_s=0), dict)
    assert isinstance(mgr.get_status(wait_s=0.005), dict)
    assert isinstance(ctrl.get_hotkey_status(wait_s=0.0), dict)
    assert isinstance(ctrl.get_hotkey_status(wait_s=0.005), dict)


# ---------------------------------------------------------------------------
# 14. BUG-028: coerce_mute_led catches out-of-range ints -> returns None
# ---------------------------------------------------------------------------
@pytest.mark.unit
def test_bug028_coerce_mute_led_out_of_range_returns_none() -> None:
    assert _pe.coerce_mute_led(0) is MuteLedMode.OFF
    assert _pe.coerce_mute_led(1) is MuteLedMode.ON
    assert _pe.coerce_mute_led(2) is MuteLedMode.PULSE
    assert _pe.coerce_mute_led(MuteLedMode.ON) is MuteLedMode.ON

    for invalid in (99, -1, 3, 255, True, False, "1", None, 1.5):
        assert _pe.coerce_mute_led(invalid) is None
