"""Stage 2A Tier-1 regression tests for lane P41D_PROTO_TRANS_DSU_WEB_SPEC (16 specs)."""

from __future__ import annotations

import asyncio
import ctypes
import importlib.machinery
import importlib.util
import json
import math
import os
import pathlib
import socket
import struct
import threading
import types
import zlib
from collections.abc import Callable
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.protocol.calibration import (
    DEFAULT_ACCEL_SCALE_G_PER_LSB,
    DEFAULT_GYRO_SCALE_DPS_PER_LSB,
    ImuCalibration,
    build_feature_calibration_report,
    calibrate_input_state,
    parse_feature_calibration,
)
from dualsense_bridge.protocol.constants import (
    DUALSENSE_PID,
    SONY_VID,
    ValidFlag0,
    ValidFlag2,
)
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    _parse_semver_prefix,
    build_bt_output_report,
    build_common_output_payload,
    build_usb_output_report,
    compute_ds5_dongle_warnings,
    parse_ds5_dongle_version,
)
from dualsense_bridge.telemetry.dsu_server import (
    DSU_DEFAULT_SERVER_ID,
    DSU_MSG_PAD_DATA,
    DSU_MSG_PORTS_INFO,
    DSU_MSG_VERSION,
    DSU_PROTOCOL_VERSION,
    DsuMotionServer,
)
from dualsense_bridge.transport._win32_api import _HiddAttributes, _Win32HidLibs
from dualsense_bridge.transport._win32_session import (
    _close_one_retiring_session,
    _finish_session_io,
    _HidSession,
)
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.transport.win32_hid import Win32HidTransport
from dualsense_bridge.web.http_utils import (
    APP_CSRF_TOKEN_KEY,
    CSRF_TOKEN_HEADER,
    sanitize_error_message,
)
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC_PATH = REPO_ROOT / "dualsense_bridge.spec"
LOCKFILE_PATH = REPO_ROOT / "requirements.lock"


def _oracle_dsuc(msg_type: int, payload: bytes = b"", client_id: int = 0x11223344) -> bytes:
    """Independently build a valid IEEE CRC-32 signed DSUC client request packet."""
    body_len = 4 + len(payload)
    buf = bytearray(20 + len(payload))
    struct.pack_into(
        "<4sHHIII", buf, 0, b"DSUC", DSU_PROTOCOL_VERSION, body_len, 0, client_id, msg_type
    )
    buf[20:] = payload
    crc = zlib.crc32(buf) & 0xFFFFFFFF
    struct.pack_into("<I", buf, 8, crc)
    return bytes(buf)


def _oracle_crc32_dsu(pkt: bytes) -> int:
    """Independently compute DSU IEEE CRC-32 with header CRC field [8:12] zeroed."""
    raw = bytearray(pkt)
    raw[8:12] = b"\x00\x00\x00\x00"
    return zlib.crc32(raw) & 0xFFFFFFFF


def _pick_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _make_hid_stub(*, vid: int = SONY_VID, pid: int = DUALSENSE_PID) -> types.SimpleNamespace:
    """Plain Win32 hid.dll stub exposing configurable VID/PID attributes."""

    def _get_attrs(_handle: int, attrs_ptr: Any) -> bool:
        attrs = ctypes.cast(attrs_ptr, ctypes.POINTER(_HiddAttributes)).contents
        attrs.VendorID = vid
        attrs.ProductID = pid
        return True

    return types.SimpleNamespace(
        HidD_GetAttributes=_get_attrs,
        HidD_GetPreparsedData=lambda _h, _p: False,
        HidD_FreePreparsedData=lambda _p: True,
        HidP_GetCaps=lambda _p, _c: 0,
        HidD_SetNumInputBuffers=lambda _h, _n: True,
    )


class _ReapedSemTimeoutKernel32:
    """Plain Win32 kernel32 test double simulating immediate vs reaped ERROR_SEM_TIMEOUT(121)."""

    def __init__(self, mode_seq: list[str]) -> None:
        self._modes = list(mode_seq)
        self._last_error = 0
        self._next_handle = 100
        self.closed_handles: list[int] = []
        self.write_calls = 0
        self.ioctl_calls = 0

    def get_last_error(self) -> int:
        return self._last_error

    def _next_mode(self) -> str:
        return self._modes.pop(0) if self._modes else "reaped_121"

    def _create_file(self, *_args: Any) -> int:
        self._next_handle += 1
        return self._next_handle

    def _create_event(self, *_args: Any) -> int:
        self._next_handle += 1
        return self._next_handle

    def _close_handle(self, handle: int) -> bool:
        self.closed_handles.append(int(handle))
        return True

    def _reset_event(self, _event: int) -> bool:
        return True

    def _device_io_control(self, *_args: Any) -> bool:
        self.ioctl_calls += 1
        self._last_error = 1  # ERROR_INVALID_FUNCTION (non-disconnect)
        return False

    def _read_file(self, *_args: Any) -> bool:
        mode = self._next_mode()
        if mode == "imm_121":
            self._last_error = 121
            return False
        self._last_error = 997  # ERROR_IO_PENDING
        return False

    def _write_file(self, *_args: Any) -> bool:
        self.write_calls += 1
        mode = self._next_mode()
        if mode == "imm_121":
            self._last_error = 121
            return False
        self._last_error = 997  # ERROR_IO_PENDING
        return False

    def _wait_for_single_object(self, _event: int, _timeout_ms: int) -> int:
        return 258  # WAIT_TIMEOUT

    def _cancel_io_ex(self, _handle: int, _ol: Any) -> bool:
        return True

    def _get_overlapped_result(self, _handle: int, _ol: Any, _xfer: Any, wait: bool) -> bool:
        if wait:
            self._last_error = 121  # ERROR_SEM_TIMEOUT observed during cancel/reap
            return False
        self._last_error = 996
        return False

    def as_dll(self) -> types.SimpleNamespace:
        return types.SimpleNamespace(
            CreateFileW=self._create_file,
            CreateEventW=self._create_event,
            CloseHandle=self._close_handle,
            ResetEvent=self._reset_event,
            DeviceIoControl=self._device_io_control,
            ReadFile=self._read_file,
            WriteFile=self._write_file,
            WaitForSingleObject=self._wait_for_single_object,
            CancelIoEx=self._cancel_io_ex,
            GetOverlappedResult=self._get_overlapped_result,
        )


class _RecordingKernel32:
    """Plain Win32 kernel32 test double for retiring-session BaseException interruption tests."""

    def __init__(
        self,
        *,
        on_cancel: Callable[[int], None] | None = None,
        interrupt_on_handle: int | None = None,
    ) -> None:
        self._on_cancel = on_cancel
        self._interrupt_on_handle = interrupt_on_handle
        self.closed_handles: list[int] = []
        self._interrupted_once = False

    def _cancel_io_ex(self, handle: int, _ol: Any) -> bool:
        if self._on_cancel is not None:
            self._on_cancel(int(handle))
        return True

    def _close_handle(self, handle: int) -> bool:
        h = int(handle)
        self.closed_handles.append(h)
        if self._interrupt_on_handle == h and not self._interrupted_once:
            self._interrupted_once = True
            raise KeyboardInterrupt("simulated CloseHandle interrupt")
        return True

    def as_dll(self) -> types.SimpleNamespace:
        return types.SimpleNamespace(
            CancelIoEx=self._cancel_io_ex,
            CloseHandle=self._close_handle,
        )


class _FakeAnalysis:
    """Lightweight capture object matching PyInstaller Analysis.datas TOC structure."""

    def __init__(self, scripts: list[str], **kwargs: Any) -> None:
        self.scripts = scripts
        self.pure: list[Any] = []
        self.binaries: list[Any] = list(kwargs.get("binaries", []))
        self.raw_datas: list[tuple[str, str]] = list(kwargs.get("datas", []))
        self.datas: list[tuple[str, str, str]] = [
            (
                (
                    pathlib.Path(src).name
                    if dest in ("", ".")
                    else f"{dest.replace(chr(92), '/').rstrip('/')}/{pathlib.Path(src).name}"
                ),
                src,
                "DATA",
            )
            for src, dest in self.raw_datas
        ]


# ---------------------------------------------------------------------------
# BUG-062: _parse_semver_prefix digit bound & malformed/4-part rejection
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug062_semver_prefix_digit_bound_and_malformed_rejection() -> None:
    """BUG-062: bound integer digits and reject malformed or 4-part firmware strings."""
    assert compute_ds5_dongle_warnings(firmware_version="9" * 4301) == ()
    assert compute_ds5_dongle_warnings(firmware_version="9" * 5000) == ()
    assert _parse_semver_prefix("9" * 5000) is None

    for bad_ver in ("0.8.0.beta", "0.8.0.rc1", "0.7.0.garbage", "0.7.0.", "vvv0.7.0", "0.7.0+"):
        roundtripped = parse_ds5_dongle_version(b"\xf8" + bad_ver.encode("ascii") + b"\x00")
        assert _parse_semver_prefix(roundtripped) is None, f"Unexpectedly accepted {bad_ver!r}"
        assert compute_ds5_dongle_warnings(firmware_version=roundtripped) == ()

    assert "DONGLE_OUTDATED_FW" in compute_ds5_dongle_warnings(firmware_version="0.8.0-rc1")
    assert "DONGLE_OUTDATED_FW" in compute_ds5_dongle_warnings(firmware_version="0.7.9")
    assert compute_ds5_dongle_warnings(firmware_version="v0.8.0+build42") == ()
    assert compute_ds5_dongle_warnings(firmware_version="0.8.1") == ()


# ---------------------------------------------------------------------------
# BUG-064: _execute_overlapped_io preserves reaped ERROR_SEM_TIMEOUT(121)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug064_overlapped_reaped_sem_timeout_triggers_auto_disconnect() -> None:
    """BUG-064: reaped ERROR_SEM_TIMEOUT(121) advances 5-timeout auto-disconnect streak."""
    dev = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6#bug064", SONY_VID, DUALSENSE_PID, "DS5", "usb")

    # (a) 5 consecutive reaped 121 reads MUST auto-disconnect on the 5th read
    k32_a = _ReapedSemTimeoutKernel32(["reaped_121"] * 6)
    libs_a = _Win32HidLibs(
        setupapi=None,
        hid=_make_hid_stub(),
        kernel32=k32_a.as_dll(),
        get_last_error=k32_a.get_last_error,
    )
    tx_a = Win32HidTransport(dev, libs=libs_a)
    tx_a.open()
    for step in range(4):
        assert tx_a.read_input(timeout_ms=5) is None
        assert tx_a.is_connected is True, f"Disconnected too early at read {step + 1}"
    assert tx_a.read_input(timeout_ms=5) is None
    assert tx_a.is_connected is False

    # (b) 4 immediate 121 reads + 1 reaped 121 read MUST disconnect on the 5th read
    k32_b = _ReapedSemTimeoutKernel32(["imm_121"] * 4 + ["reaped_121"])
    libs_b = _Win32HidLibs(
        setupapi=None,
        hid=_make_hid_stub(),
        kernel32=k32_b.as_dll(),
        get_last_error=k32_b.get_last_error,
    )
    tx_b = Win32HidTransport(dev, libs=libs_b)
    tx_b.open()
    for _ in range(4):
        assert tx_b.read_input(timeout_ms=5) is None
        assert tx_b.is_connected is True
    assert tx_b.read_input(timeout_ms=5) is None
    assert tx_b.is_connected is False

    # (c) 5 consecutive reaped 121 writes report Win32 error 121 and disconnect on 5th write
    k32_c = _ReapedSemTimeoutKernel32(["reaped_121"] * 6)
    libs_c = _Win32HidLibs(
        setupapi=None,
        hid=_make_hid_stub(),
        kernel32=k32_c.as_dll(),
        get_last_error=k32_c.get_last_error,
    )
    tx_c = Win32HidTransport(dev, libs=libs_c)
    tx_c.open()
    for step in range(5):
        with pytest.raises(OSError, match="Win32 error 121"):
            tx_c.send_output(OutputCommand())
        if step < 4:
            assert tx_c.is_connected is True
    assert tx_c.is_connected is False


# ---------------------------------------------------------------------------
# BUG-065: _close_one_retiring_session closes idle handles after drain abort
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_bug065_retiring_session_closes_idle_handles_on_drain_interrupt() -> None:
    """BUG-065: BaseException mid-drain still closes idle Win32 handles and prunes session."""
    io_cond = threading.Condition(threading.Lock())
    retiring: list[_HidSession] = []
    reader_finished = threading.Event()
    session_box: list[_HidSession] = []

    def _on_cancel(_h: int) -> None:
        sess = session_box[0]

        def _finish_reader() -> None:
            _finish_session_io(sess, is_read=True, io_cond=io_cond, retiring_sessions=retiring)
            reader_finished.set()

        t = threading.Thread(target=_finish_reader)
        t.start()
        assert reader_finished.wait(timeout=2.0)
        t.join(timeout=2.0)
        raise KeyboardInterrupt("simulated interrupt after final reader exited")

    k32 = _RecordingKernel32(on_cancel=_on_cancel)
    session = _HidSession(
        handle=101,
        read_event=102,
        write_event=103,
        hid=None,
        kernel32=k32.as_dll(),
        get_last_error=lambda: 0,
        active_reads=1,
        retiring=True,
        closing=True,
    )
    session_box.append(session)
    retiring.append(session)

    with pytest.raises(KeyboardInterrupt):
        _close_one_retiring_session(session, io_cond, retiring, drain_timeout_s=0.5)

    assert session.active_reads == 0
    assert session.closing is False
    assert set(k32.closed_handles) == {101, 102, 103}
    assert len(k32.closed_handles) == 3
    assert session.closed_slots == {"handle", "read_event", "write_event"}
    assert session not in retiring


# ---------------------------------------------------------------------------
# CONCURRENCY-042: BaseException mid-CloseHandle still closes remaining slots
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_concurrency042_retiring_session_closes_remaining_slots_on_closehandle_interrupt() -> None:
    """CONCURRENCY-042: BaseException on first CloseHandle still reaps remaining safe slots."""
    io_cond = threading.Condition(threading.Lock())
    k32 = _RecordingKernel32(interrupt_on_handle=201)
    session = _HidSession(
        handle=201,
        read_event=202,
        write_event=203,
        hid=None,
        kernel32=k32.as_dll(),
        get_last_error=lambda: 0,
        retiring=True,
        closing=True,
    )
    retiring = [session]

    with pytest.raises(KeyboardInterrupt):
        _close_one_retiring_session(session, io_cond, retiring, drain_timeout_s=0.5)

    assert session.closing is False
    assert k32.closed_handles.count(201) == 1
    assert set(k32.closed_handles) == {201, 202, 203}
    assert session.closed_slots == {"handle", "read_event", "write_event"}
    assert session not in retiring

    # Quarantined slot MUST never be closed even on interruption
    k32_q = _RecordingKernel32(interrupt_on_handle=302)
    sess_q = _HidSession(
        handle=301,
        read_event=302,
        write_event=303,
        hid=None,
        kernel32=k32_q.as_dll(),
        get_last_error=lambda: 0,
        retiring=True,
        closing=True,
        quarantined_slots={"handle"},
    )
    retiring_q = [sess_q]
    with pytest.raises(KeyboardInterrupt):
        _close_one_retiring_session(sess_q, io_cond, retiring_q, drain_timeout_s=0.5)
    assert 301 not in k32_q.closed_handles
    assert set(k32_q.closed_handles) == {302, 303}
    assert sess_q not in retiring_q


# ---------------------------------------------------------------------------
# CONCURRENCY-009: DsuMotionServer cross-loop start()/stop() serialization
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_concurrency009_dsu_cross_loop_start_stop_serialized_no_10048() -> None:
    """CONCURRENCY-009: concurrent cross-loop start()/stop() serialize with 0 WinError 10048."""
    port = _pick_free_udp_port()
    srv = DsuMotionServer(host="127.0.0.1", port=port, max_clients=16, client_ttl_s=10.0)
    errors: list[BaseException] = []
    ports_seen: list[int] = []
    ports_lock = threading.Lock()
    rounds = 8
    round_barriers = [threading.Barrier(2) for _ in range(rounds)]

    def _worker(idx: int) -> None:
        async def _run() -> None:
            for r in range(rounds):
                round_barriers[r].wait(timeout=5.0)
                bound = await srv.start()
                with ports_lock:
                    ports_seen.append(bound)
                if idx == 0:
                    srv._handle_datagram(
                        _oracle_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0, 0, b"\x00" * 6)),
                        ("127.0.0.1", 51000 + r),
                    )
                await srv.stop()

        try:
            asyncio.run(_run())
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)
        assert not t.is_alive()

    assert errors == [], f"Cross-loop lifecycle errors: {errors!r}"
    assert len(ports_seen) == rounds * 2
    assert all(p in (0, port) for p in ports_seen), f"Invalid bound ports observed: {ports_seen!r}"
    assert port in ports_seen

    # Concurrent cross-loop start() + start() MUST both return port with zero WinError 10048
    ss_barriers = [threading.Barrier(2) for _ in range(4)]
    ss_ports: list[int] = []
    ss_errors: list[BaseException] = []

    def _start_only_worker() -> None:
        async def _run_s() -> None:
            for r in range(4):
                await asyncio.to_thread(ss_barriers[r].wait, timeout=5.0)
                p = await srv.start()
                with ports_lock:
                    ss_ports.append(p)

        try:
            asyncio.run(_run_s())
        except BaseException as exc:
            ss_errors.append(exc)

    ss_threads = [threading.Thread(target=_start_only_worker) for _ in range(2)]
    for t in ss_threads:
        t.start()
    for t in ss_threads:
        t.join(timeout=15.0)
        assert not t.is_alive()
    assert ss_errors == [], f"Cross-loop start/start errors: {ss_errors!r}"
    assert ss_ports == [port] * 8
    asyncio.run(srv.stop())

    # Cross-loop cancellation storm: cancelling start() mid-bind MUST NEVER cause WinError 10048/6
    cancel_errors: list[BaseException] = []
    loop_exceptions: list[dict[str, Any]] = []
    cancel_barriers = [threading.Barrier(3) for _ in range(10)]

    def _cancel_worker(idx: int) -> None:
        async def _run_c() -> None:
            loop = asyncio.get_running_loop()
            loop.set_exception_handler(lambda _lp, ctx: loop_exceptions.append(dict(ctx)))
            for r in range(10):
                await asyncio.to_thread(cancel_barriers[r].wait, timeout=5.0)
                task = asyncio.create_task(srv.start())
                if idx == 0:
                    loop.call_soon(task.cancel)
                await asyncio.wait([task])
                if not task.cancelled():
                    task.result()
                if idx == 1:
                    await srv.stop()

        try:
            asyncio.run(_run_c())
        except BaseException as exc:
            cancel_errors.append(exc)

    c_threads = [threading.Thread(target=_cancel_worker, args=(i,)) for i in range(3)]
    for t in c_threads:
        t.start()
    for t in c_threads:
        t.join(timeout=20.0)
        assert not t.is_alive()
    assert cancel_errors == [], f"Cross-loop cancel storm errors: {cancel_errors!r}"
    assert loop_exceptions == [], f"Unhandled Proactor loop exceptions: {loop_exceptions!r}"
    asyncio.run(srv.stop())

    # Stopped-before-closed foreign loop waiting on _CrossLoopAsyncLock MUST NOT deadlock
    lock = srv._get_lifecycle_lock()
    loop_owner = asyncio.new_event_loop()
    loop_dead = asyncio.new_event_loop()
    loop_third = asyncio.new_event_loop()
    t_owner = threading.Thread(target=loop_owner.run_forever)
    t_dead = threading.Thread(target=loop_dead.run_forever)
    t_third = threading.Thread(target=loop_third.run_forever)
    t_owner.start()
    t_dead.start()
    t_third.start()
    try:
        asyncio.run_coroutine_threadsafe(lock.acquire(), loop_owner).result(timeout=2.0)
        queued = threading.Event()

        async def _enqueue_dead() -> None:
            task = asyncio.create_task(lock.acquire())
            loop_dead.call_soon(queued.set)
            await task

        fut_dead = asyncio.run_coroutine_threadsafe(_enqueue_dead(), loop_dead)
        assert queued.wait(timeout=2.0)
        assert len(lock._waiters) == 1
        # Stop foreign loop WITHOUT closing it, then release on owner loop
        loop_dead.call_soon_threadsafe(loop_dead.stop)
        t_dead.join(timeout=2.0)
        assert not loop_dead.is_running() and not loop_dead.is_closed()
        loop_owner.call_soon_threadsafe(lock.release)
        # Third live loop MUST acquire without deadlocking
        asyncio.run_coroutine_threadsafe(lock.acquire(), loop_third).result(timeout=2.0)
        loop_third.call_soon_threadsafe(lock.release)
        fut_dead.cancel()
    finally:
        loop_owner.call_soon_threadsafe(loop_owner.stop)
        loop_third.call_soon_threadsafe(loop_third.stop)
        t_owner.join(timeout=2.0)
        t_third.join(timeout=2.0)
        loop_owner.close()
        loop_dead.close()
        loop_third.close()

    # Verify stop() vs cross-loop start() clears pre-stop subscribers deterministically
    loop_a = asyncio.new_event_loop()
    loop_b = asyncio.new_event_loop()
    t_loop_a = threading.Thread(target=loop_a.run_forever)
    t_loop_b = threading.Thread(target=loop_b.run_forever)
    t_loop_a.start()
    t_loop_b.start()
    try:
        assert asyncio.run_coroutine_threadsafe(srv.start(), loop_a).result(timeout=5.0) == port
        srv._handle_datagram(
            _oracle_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0, 0, b"\x00" * 6)),
            ("127.0.0.1", 52222),
        )
        assert srv.get_status()["active_clients"] == 1

        race_barrier = threading.Barrier(2)
        race_errors: list[BaseException] = []

        def _do_stop() -> None:
            try:
                race_barrier.wait(timeout=5.0)
                asyncio.run_coroutine_threadsafe(srv.stop(), loop_a).result(timeout=5.0)
            except BaseException as exc:
                race_errors.append(exc)

        def _do_start() -> None:
            try:
                race_barrier.wait(timeout=5.0)
                p = asyncio.run_coroutine_threadsafe(srv.start(), loop_b).result(timeout=5.0)
                assert p in (0, port)
            except BaseException as exc:
                race_errors.append(exc)

        t_stop = threading.Thread(target=_do_stop)
        t_start = threading.Thread(target=_do_start)
        t_stop.start()
        t_start.start()
        t_stop.join(timeout=10.0)
        t_start.join(timeout=10.0)
        assert not t_stop.is_alive() and not t_start.is_alive()
        assert race_errors == [], f"Cross-loop stop/start race errors: {race_errors!r}"

        st_mid = srv.get_status()
        assert st_mid["active_clients"] == 0
        if not st_mid["running"]:
            assert srv._bound_host is None and srv._bound_port is None

        asyncio.run_coroutine_threadsafe(srv.stop(), loop_b).result(timeout=5.0)
        final_st = srv.get_status()
        assert final_st["running"] is False and final_st["active_clients"] == 0
        assert srv._bound_host is None and srv._bound_port is None
    finally:
        loop_a.call_soon_threadsafe(loop_a.stop)
        loop_b.call_soon_threadsafe(loop_b.stop)
        t_loop_a.join(timeout=5.0)
        t_loop_b.join(timeout=5.0)
        loop_a.close()
        loop_b.close()

    # Verify UDP port is genuinely released and re-bindable
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe_sock:
        probe_sock.bind(("127.0.0.1", port))


# ---------------------------------------------------------------------------
# SEC-015: Win32HidTransport.open canonical HID path + Sony VID/PID validation
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_sec015_win32_hid_open_rejects_non_hid_paths_and_non_sony_device(
    tmp_path: pathlib.Path,
) -> None:
    """SEC-015: reject non-HID paths before CreateFileW and non-Sony VID/PID before I/O."""
    sentinel_bytes = b"\xAA" * 704
    target_file = tmp_path / "regular_target.bin"
    target_file.write_bytes(sentinel_bytes)

    bad_paths = (
        "NUL",
        "CON",
        str(target_file),
        f"{target_file}:stream",
        r"\\127.0.0.1\C$\Windows",
        r"\\.\PhysicalDrive0",
        r"\\?\hid#vid_054c\..\escape",
        r"\\?\hid#vid_054c:ads",
        r"\\?\hid#NUL",
    )
    for bad_path in bad_paths:
        for mode in ("usb", "bluetooth"):
            dev = DeviceInfo(
                path=bad_path,
                vid=SONY_VID,
                pid=DUALSENSE_PID,
                product_name="probe",
                connection_mode=mode,
            )
            tx = Win32HidTransport(dev)
            with pytest.raises((ValueError, OSError)):
                tx.open()
            assert tx.is_connected is False
            tx.close()

    assert target_file.read_bytes() == sentinel_bytes

    # Valid HID path syntax but non-Sony HidD_GetAttributes MUST fail before any WriteFile/IOCTL
    k32 = _ReapedSemTimeoutKernel32([])
    non_sony_libs = _Win32HidLibs(
        setupapi=None,
        hid=_make_hid_stub(vid=0x1234, pid=0x5678),
        kernel32=k32.as_dll(),
        get_last_error=k32.get_last_error,
    )
    bt_dev = DeviceInfo(
        path=r"\\?\hid#bthenum_vid_1234&pid_5678#non_sony",
        vid=SONY_VID,
        pid=DUALSENSE_PID,
        product_name="spoof",
        connection_mode="bluetooth",
    )
    tx_non_sony = Win32HidTransport(bt_dev, libs=non_sony_libs)
    with pytest.raises(OSError, match="non-DualSense"):
        tx_non_sony.open()
    assert tx_non_sony.is_connected is False
    assert k32.write_calls == 0 and k32.ioctl_calls == 0
    assert len(k32.closed_handles) == 3


# ---------------------------------------------------------------------------
# SEC-016: HTTP error sanitizer scrubs Windows/UNC paths before USERNAME/HOST
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_sec016_http_error_sanitizer_scrubs_windows_and_unc_paths_before_env_pii() -> None:
    """SEC-016: active USERNAME/COMPUTERNAME inside paths must not leak trailing path segments."""
    orig_user = os.environ.get("USERNAME")
    orig_host = os.environ.get("COMPUTERNAME")
    os.environ["USERNAME"] = "AliceGamerSec016"
    os.environ["COMPUTERNAME"] = "HostBoxSec016"
    try:
        local_msg = sanitize_error_message(
            ValueError(r"Failed C:\Users\AliceGamerSec016\PrivateFolder\MySecretFile.dll")
        )
        assert local_msg == "Failed <path>"
        assert "PrivateFolder" not in local_msg
        assert "MySecretFile.dll" not in local_msg
        assert "AliceGamerSec016" not in local_msg

        unc_msg = sanitize_error_message(
            ValueError(r"Failed \\HostBoxSec016\PrivateShare\MySecretFile.dll")
        )
        assert unc_msg == "Failed <path>"
        assert "PrivateShare" not in unc_msg
        assert "MySecretFile.dll" not in unc_msg
        assert "HostBoxSec016" not in unc_msg

        plain_msg = sanitize_error_message(
            ValueError("User AliceGamerSec016 on HostBoxSec016 failed")
        )
        assert "AliceGamerSec016" not in plain_msg
        assert "HostBoxSec016" not in plain_msg
        assert "<user>" in plain_msg and "<host>" in plain_msg

        # Windows/UNC paths with MAC or secret KV tokens MUST scrub full path without tail leak
        mac_path_msg = sanitize_error_message(
            ValueError(r"Failed C:\Users\AA-BB-CC-DD-EE-FF\secretsub\dump.bin")
        )
        assert mac_path_msg == "Failed <path>"
        assert "secretsub" not in mac_path_msg and "dump.bin" not in mac_path_msg

        kv_path_msg = sanitize_error_message(
            ValueError(r"Failed \\HostBoxSec016\token=supersecret\secretsub\dump.bin")
        )
        assert kv_path_msg == "Failed <path>"
        assert "secretsub" not in kv_path_msg and "supersecret" not in kv_path_msg

        # Path followed by space-separated MAC or secret KV MUST redact both path and trailing PII
        path_mac = sanitize_error_message(
            ValueError(r"Failed C:\Users\AliceGamerSec016\config.json for aa:bb:cc:dd:ee:ff")
        )
        assert path_mac == "Failed <path> <mac>"
        assert "bb:cc" not in path_mac and "config.json" not in path_mac

        path_kv_mac = sanitize_error_message(
            ValueError(r"Failed C:\Users\AliceGamerSec016\config.json mac=aa:bb:cc:dd:ee:ff")
        )
        assert path_kv_mac == "Failed <path> mac=<redacted>"
        assert "bb:cc" not in path_kv_mac

        unc_mac = sanitize_error_message(
            ValueError(r"Error \\HostBoxSec016\AdminShare\dump.bin device aa:bb:cc:dd:ee:ff")
        )
        assert unc_mac == "Error <path> <mac>"
        assert "bb:cc" not in unc_mac and "dump.bin" not in unc_mac

        path_nexus = sanitize_error_message(
            ValueError(r"Failed C:\Users\AliceGamerSec016\config.json nexus_api_key: mynexuskey123")
        )
        assert path_nexus == "Failed <path> nexus_api_key: <redacted>"
        assert "mynexuskey123" not in path_nexus

        path_lt_pw = sanitize_error_message(
            ValueError(r"Failed C:\Users\AliceGamerSec016\config.json password=my<secret")
        )
        assert path_lt_pw == "Failed <path> password=<redacted>"
        assert "my<secret" not in path_lt_pw

        file_url_kv = sanitize_error_message(
            ValueError(r"Failed file:///C:/Program Files/My App/cfg.json api_key=abc123")
        )
        assert file_url_kv == "Failed <path> api_key=<redacted>"
        assert "Program Files" not in file_url_kv and "abc123" not in file_url_kv

        # Python dict reprs, quoted KVs/MACs, and parenthesized/bracketed/quoted Basic/Bearer
        dict_msg = sanitize_error_message(
            ValueError(
                r"Error loading C:\Users\AliceGamerSec016\profiles\p.json "
                "{'nexus_api_key': 'NexusSecret42'}"
            )
        )
        assert "NexusSecret42" not in dict_msg and "profiles" not in dict_msg
        assert "<redacted>" in dict_msg

        quoted_mac = sanitize_error_message(
            ValueError(r"Failed C:\Users\AliceGamerSec016\config.json for 'aa:bb:cc:dd:ee:ff'")
        )
        assert "bb:cc" not in quoted_mac and "<mac>" in quoted_mac

        for auth_raw, secret_tok in (
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json (Basic dXNlcjpzZWNyZXQ=)",
                "dXNlcjpzZWNyZXQ=",
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json [Basic dXNlcjpwYXNz=]",
                "dXNlcjpwYXNz=",
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json (Bearer eyJabc=def)",
                "eyJabc=def",
            ),
            (
                "Failed C:\\Users\\AliceGamerSec016\\cfg.json 'Bearer\tMyJwtSecretToken'",
                "MyJwtSecretToken",
            ),
        ):
            cleaned_auth = sanitize_error_message(ValueError(auth_raw))
            assert secret_tok not in cleaned_auth and "<redacted>" in cleaned_auth

        prefixed_ph = sanitize_error_message(ValueError("password=<path>realSecretPass"))
        assert "realSecretPass" not in prefixed_ph and "<redacted>" in prefixed_ph

        # Spaced Windows/UNC/Unicode paths before prose colons MUST scrub full path cleanly
        for raw_colon, exp_colon in (
            (
                r"Cannot open C:\Users\AliceGamerSec016\Private Folder: access denied",
                "Cannot open <path>: access denied",
            ),
            (
                r"Failed to load C:\Users\AliceGamerSec016\My Profiles\My Secret Profile.json: "
                "invalid JSON",
                "Failed to load <path>: invalid JSON",
            ),
            (
                "Ошибка чтения C:\\Users\\Иван Петров\\AppData\\Local\\DS5SenseLink"
                "\\profiles\\мой профиль.json: доступ запрещён",
                "Ошибка чтения <path>: доступ запрещён",
            ),
            (
                r"Error reading \\MyServer\Shared Docs\Quarterly Report.pdf: timeout",
                "Error reading <path>: timeout",
            ),
            (
                r"Refusing scan C:\Program Files: protected",
                "Refusing scan <path>: protected",
            ),
        ):
            assert sanitize_error_message(ValueError(raw_colon)) == exp_colon

        # Path followed by parenthesized/bracketed/quoted URLs, second paths, or IPv6 addresses
        for raw_after, forbidden_toks in (
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json "
                "(https://alice:SuperSecretPass@localhost:8080/api)",
                ("SuperSecretPass", "alice:", "cfg.json"),
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json [D:\PrivateDir\secret.json]",
                ("PrivateDir", "secret.json", "cfg.json"),
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json 'D:\PrivateDir\secret.json'",
                ("PrivateDir", "secret.json", "cfg.json"),
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json "
                "from 2001:0db8:85a3:0000:0000:8a2e:0370:7334",
                ("0db8", "8a2e", "7334", "cfg.json"),
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json "
                "from [2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8765",
                ("0db8", "8a2e", "7334", "cfg.json"),
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json "
                "from 2001:db8:3333:4444:5555:6666:1.2.3.4",
                ("3333", "6666", "1.2.3.4", "cfg.json"),
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json "
                "fe80:0:0:0:202:b3ff:fe1e:8329%eth0",
                ("b3ff", "fe1e", "eth0", "cfg.json"),
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json from ::ffff:192.0.2.1",
                ("192.0.2.1", "cfg.json"),
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json peer=aa:bb:cc:dd:ee:ff",
                ("bb:cc", "cfg.json"),
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json "
                "addr=2001:0db8:85a3:0000:0000:8a2e:0370:7334",
                ("0db8", "8a2e", "cfg.json"),
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json "
                "host=[2001:0db8:85a3:0000:0000:8a2e:0370:7334]:8765",
                ("0db8", "8a2e", "cfg.json"),
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json ip=fe80::1%eth0",
                ("fe80", "eth0", "cfg.json"),
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json "
                "url=https://user:SuperSecretPass@localhost:8080/api",
                ("SuperSecretPass", "user:", "cfg.json"),
            ),
            (
                r"Copy failed: src=C:\Users\AliceGamerSec016\a.json "
                r"dst=D:\PrivateDir\secret.json --out=E:\OtherPrivate\out.json",
                ("PrivateDir", "secret.json", "OtherPrivate", "out.json", "a.json"),
            ),
            (
                r"Failed C:\Users\AliceGamerSec016\cfg.json "
                "ws://user:WsSecretPass@127.0.0.1:8765/ws access_token: tok999 Cookie: sid=xyz",
                ("WsSecretPass", "tok999", "sid=xyz", "cfg.json"),
            ),
        ):
            cleaned_after = sanitize_error_message(ValueError(raw_after))
            for tok in forbidden_toks:
                assert tok not in cleaned_after, f"{tok!r} leaked in {cleaned_after!r}"
    finally:
        if orig_user is None:
            os.environ.pop("USERNAME", None)
        else:
            os.environ["USERNAME"] = orig_user
        if orig_host is None:
            os.environ.pop("COMPUTERNAME", None)
        else:
            os.environ["COMPUTERNAME"] = orig_host


# ---------------------------------------------------------------------------
# SEC-017: DsuMotionServer per-IP subscriber quota & reply rate limiting
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_sec017_dsu_server_per_ip_quota_and_reply_rate_limiting() -> None:
    """SEC-017: enforce per-IP subscriber quota and per-IP/global UDP reply rate caps."""
    srv = DsuMotionServer(
        host="0.0.0.0", port=26761, allow_non_loopback=True, max_clients=4, client_ttl_s=3600.0
    )
    for sid in range(4):
        srv.push_input_state(
            InputState(sensor_timestamp=3000 + sid * 300), connected=True, slot_id=sid
        )

    pad_req = _oracle_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0, 0, b"\x00" * 6))
    # One attacker IP trying to exhaust all 4 slots across distinct ports + IPv4-mapped IPv6
    for port_num in (50001, 50002, 50003, 50004):
        srv._handle_datagram(pad_req, ("192.0.2.10", port_num))
    srv._handle_datagram(pad_req, ("::ffff:192.0.2.10", 50005))

    st_after_flood = srv.get_status()
    assert st_after_flood["active_clients"] < 4
    assert st_after_flood["clients_rejected"] >= 1

    # Distinct legitimate peer MUST still be admitted and receive replies
    legit_replies = srv._handle_datagram(pad_req, ("192.0.2.200", 40000))
    assert len(legit_replies) == 4
    assert ("192.0.2.200", 40000) in srv._clients

    # Per-IP immediate reply burst cap for DSU_MSG_PORTS_INFO (4 replies per request)
    ports_req = _oracle_dsuc(DSU_MSG_PORTS_INFO, struct.pack("<i4B", 4, 0, 1, 2, 3))
    ports_replies = [
        len(srv._handle_datagram(ports_req, ("198.51.100.10", 40000))) for _ in range(30)
    ]
    assert 0 < sum(ports_replies) < 30 * 4
    assert ports_replies[-1] == 0

    # Per-IP immediate reply burst cap for DSU_MSG_PAD_DATA (4 replies per request)
    pad_replies = [
        len(srv._handle_datagram(pad_req, ("198.51.100.20", 40000))) for _ in range(30)
    ]
    assert 0 < sum(pad_replies) < 30 * 4
    assert pad_replies[-1] == 0

    # Global reply cap across many distinct IPs (400 reply packets attempted at once)
    srv_global = DsuMotionServer(
        host="0.0.0.0", port=26762, allow_non_loopback=True, max_clients=16, client_ttl_s=60.0
    )
    total_global_replies = 0
    for host_idx in range(1, 16):
        for _ in range(8):
            total_global_replies += len(
                srv_global._handle_datagram(ports_req, (f"203.0.113.{host_idx}", 41000))
            )
    assert 0 < total_global_replies < 15 * 8 * 4


# ---------------------------------------------------------------------------
# SEC-018: POST /api/mock/input rejects cold-standby explicit_mock=False
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_sec018_mock_input_endpoint_rejects_cold_standby_non_explicit_mock(
    tmp_path: pathlib.Path,
) -> None:
    """SEC-018: POST /api/mock/input requires explicit_mock=True, rejecting cold-standby."""

    async def _run() -> None:
        # (a) Cold-standby: MockDualSenseTransport with explicit_mock=False -> HTTP 400 MOCK_ONLY
        cold_tx = MockDualSenseTransport(wire_mode="usb")
        cold_tx.open()
        cold_eng = DualSenseWorkbenchEngine(
            cold_tx, profile_dir=tmp_path / "cold_profiles", os_build=19045, explicit_mock=False
        )
        cold_app = create_web_app(cold_eng)
        async with TestClient(TestServer(cold_app)) as client:
            try:
                origin = f"http://127.0.0.1:{client.server.port}"
                hdrs = {
                    CSRF_TOKEN_HEADER: cold_app[APP_CSRF_TOKEN_KEY],
                    "Origin": origin,
                    "Sec-Fetch-Site": "same-origin",
                }
                resp = await client.post(
                    "/api/mock/input",
                    json={"lx": 200, "battery_percent": 17},
                    headers=hdrs,
                )
                assert resp.status == 400
                body = await resp.json()
                assert body["ok"] is False and body["error_code"] == "MOCK_ONLY"
                snap = cold_eng.get_snapshot()
                assert snap["input"]["lx"] != 200 and snap["input"]["battery_percent"] != 17
            finally:
                await cold_eng.stop()

        # (b) Explicit --mock mode: explicit_mock=True -> HTTP 200 and updates input
        exp_tx = MockDualSenseTransport(wire_mode="usb")
        exp_tx.open()
        exp_eng = DualSenseWorkbenchEngine(
            exp_tx, profile_dir=tmp_path / "exp_profiles", os_build=19045, explicit_mock=True
        )
        exp_app = create_web_app(exp_eng)
        async with TestClient(TestServer(exp_app)) as client2:
            try:
                origin2 = f"http://127.0.0.1:{client2.server.port}"
                hdrs2 = {
                    CSRF_TOKEN_HEADER: exp_app[APP_CSRF_TOKEN_KEY],
                    "Origin": origin2,
                    "Sec-Fetch-Site": "same-origin",
                }
                resp2 = await client2.post(
                    "/api/mock/input",
                    json={"lx": 200, "battery_percent": 17},
                    headers=hdrs2,
                )
                assert resp2.status == 200
                body2 = await resp2.json()
                assert body2["ok"] is True
                assert body2["data"]["lx"] == 200 and body2["data"]["battery_percent"] == 17

                # (c) Turning off mock mode via /api/mock/mode resets simulated input to neutral
                resp_off = await client2.post(
                    "/api/mock/mode", json={"enabled": False}, headers=hdrs2
                )
                assert resp_off.status == 200
                off_body = await resp_off.json()
                assert off_body["data"]["explicit_mock"] is False
                assert off_body["data"]["snapshot"]["input"]["lx"] == 128
                assert off_body["data"]["snapshot"]["input"]["l2"] == 0

                # (d) Post-parse TOCTOU: explicit_mock flipped False mid-parse MUST reject 400
                from dualsense_bridge.web import http_utils as _hu

                exp_eng.set_explicit_mock(True)
                orig_parse = _hu.parse_json_object

                async def _flip_during_parse(req: Any) -> dict[str, Any]:
                    parsed = await orig_parse(req)
                    exp_eng.set_explicit_mock(False)
                    return dict(parsed)

                hu_any: Any = _hu
                hu_any.parse_json_object = _flip_during_parse
                try:
                    resp_race = await client2.post(
                        "/api/mock/input", json={"lx": 222}, headers=hdrs2
                    )
                finally:
                    hu_any.parse_json_object = orig_parse
                assert resp_race.status == 400
                race_body = await resp_race.json()
                assert race_body["error_code"] == "MOCK_ONLY"
                assert exp_eng.get_snapshot()["input"]["lx"] != 222
            finally:
                await exp_eng.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# LEGAL-001: dualsense_bridge.spec bundles mandatory licenses & NOTICE texts
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_legal001_spec_bundles_all_required_third_party_licenses_and_notices(
    tmp_path: pathlib.Path,
) -> None:
    """LEGAL-001: PyInstaller spec bundles MIT, Apache-2.0, NOTICE, BSD-3-Clause & PSF-2.0."""
    loader = importlib.machinery.SourceFileLoader("dsb_spec_legal001", str(SPEC_PATH))
    mod_spec = importlib.util.spec_from_loader("dsb_spec_legal001", loader)
    assert mod_spec is not None and mod_spec.loader is not None
    mod = importlib.util.module_from_spec(mod_spec)
    work_dir = tmp_path / "pyi_work"
    work_dir.mkdir()
    mod.__dict__.update(
        {
            "SPECPATH": str(REPO_ROOT),
            "workpath": str(work_dir),
            "Analysis": _FakeAnalysis,
            "PYZ": lambda *_a, **_kw: None,
            "EXE": lambda *_a, **_kw: None,
            "COLLECT": lambda *_a, **_kw: None,
        }
    )
    mod_spec.loader.exec_module(mod)

    analysis = mod.a
    dest_to_src: dict[str, pathlib.Path] = {
        dest.replace("\\", "/"): pathlib.Path(src) for dest, src, _kind in analysis.datas
    }
    assert "LICENSE" in dest_to_src, "Project MIT LICENSE missing from bundle datas"
    assert "NOTICE" in dest_to_src, "Consolidated NOTICE missing from bundle datas"
    assert "THIRD_PARTY_LICENSES.txt" in dest_to_src, "THIRD_PARTY_LICENSES.txt missing"

    # Every locked runtime package + pyinstaller + cpython must have bundled license metadata
    locked_pkgs = [
        line.split("==", 1)[0].strip().lower().replace("_", "-")
        for line in LOCKFILE_PATH.read_text(encoding="utf-8").splitlines()
        if "==" in line and not line.lstrip().startswith("#")
    ]
    assert len(locked_pkgs) >= 14
    dest_keys_lower = [k.lower() for k in dest_to_src]
    for pkg in (*locked_pkgs, "pyinstaller", "cpython"):
        assert any("licenses/" in k and pkg in k for k in dest_keys_lower), (
            f"Missing bundled license entry for {pkg!r}"
        )

    # Verify NOTICE files for propcache and yarl are bundled individually AND readable
    assert any("propcache" in k and k.endswith("/notice") for k in dest_keys_lower)
    assert any("yarl" in k and k.endswith("/notice") for k in dest_keys_lower)

    # Read actual bundled license/NOTICE contents and verify mandatory legal clauses
    combined_texts: list[str] = []
    top_docs = ("LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt")
    for dest, src_path in dest_to_src.items():
        if dest in top_docs or dest.startswith("licenses/"):
            assert src_path.is_file() and src_path.stat().st_size > 0, f"Missing/empty {src_path}"
            combined_texts.append(src_path.read_text(encoding="utf-8", errors="replace"))
    full_blob = "\n".join(combined_texts)
    notice_blob = dest_to_src["NOTICE"].read_text(encoding="utf-8")
    tpl_blob = dest_to_src["THIRD_PARTY_LICENSES.txt"].read_text(encoding="utf-8")

    for required_clause in (
        "Apache License",
        "Version 2.0, January 2004",
        "Andrew Svetlov",
        "PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2",
        "MIT License",
        "BSD",
        "OpenSSL",
        "Expat",
        "libffi",
        "PyInstaller",
        "llhttp",
    ):
        assert required_clause.lower() in full_blob.lower(), (
            f"Bundled license corpus missing {required_clause!r}"
        )
    assert "propcache" in notice_blob.lower() and "yarl" in notice_blob.lower()
    assert "openssl" in notice_blob.lower()
    for pkg in locked_pkgs:
        assert pkg in tpl_blob.lower(), f"THIRD_PARTY_LICENSES.txt missing section for {pkg!r}"


# ---------------------------------------------------------------------------
# MATH-001: partially invalid Feature 0x05 fails closed to DEFAULT scales
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_math001_partially_invalid_calibration_fails_closed_to_defaults() -> None:
    """MATH-001: partially invalid Feature 0x05 must fail closed on all 6 axes."""
    raw = build_feature_calibration_report(gyro_speed_pm=(0, 0), accel_x_pm=(1, 0))
    cal = parse_feature_calibration(raw)
    assert cal.is_valid is False
    assert cal.gyro_bias == (0.0, 0.0, 0.0)
    assert cal.gyro_scale == (DEFAULT_GYRO_SCALE_DPS_PER_LSB,) * 3
    assert cal.accel_bias == (0.0, 0.0, 0.0)
    assert cal.accel_scale == (DEFAULT_ACCEL_SCALE_G_PER_LSB,) * 3

    sample = calibrate_input_state(InputState(accel=(8192, 0, 0), gyro=(160, 0, 0)), cal)
    assert sample.calibrated is False
    assert sample.accel_g == (1.0, 0.0, 0.0)
    assert sample.gyro_dps == (10.0, 0.0, 0.0)


# ---------------------------------------------------------------------------
# MATH-002: calibrate_input_state & ImuCalibration.to_dict finite-float guard
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_math002_calibrate_input_state_and_to_dict_finite_float_invariants() -> None:
    """MATH-002: guard huge ints, cancelling huge ints, and NaN/Inf without OverflowError."""
    # Path A: huge integer bias
    cal_a = ImuCalibration(
        gyro_bias=(10**400, 0.0, 0.0),
        gyro_scale=(1.0, 1.0, 1.0),
        accel_bias=(0.0, 0.0, 0.0),
        accel_scale=(1.0, 1.0, 1.0),
        is_valid=True,
        speed_2x=1080,
    )
    smp_a = calibrate_input_state(InputState(), cal_a)
    assert smp_a.calibrated is False
    assert all(type(v) is float and math.isfinite(v) for v in (*smp_a.gyro_dps, *smp_a.accel_g))
    json.dumps(cal_a.to_dict(), allow_nan=False)

    # Path B & C: integer ImuCalibration with huge non-cancelling & cancelling raw ints
    cal_ints = ImuCalibration(
        gyro_bias=(0, 0, 0),
        gyro_scale=(1, 1, 1),
        accel_bias=(0, 0, 0),
        accel_scale=(1, 1, 1),
        is_valid=True,
        speed_2x=1080,
    )
    smp_b = calibrate_input_state(InputState(gyro=(10**400, 16, 0)), cal_ints)
    assert smp_b.calibrated is False
    assert smp_b.gyro_dps == (0.0, 16.0, 0.0)
    assert all(type(v) is float and math.isfinite(v) for v in (*smp_b.gyro_dps, *smp_b.accel_g))

    smp_c = calibrate_input_state(InputState(gyro=(10**400, 16, -(10**400))), cal_ints)
    assert smp_c.calibrated is False
    assert smp_c.gyro_dps == (0.0, 16.0, 0.0)
    assert all(type(v) is float and math.isfinite(v) for v in (*smp_c.gyro_dps, *smp_c.accel_g))

    # Path D: NaN/Inf in ImuCalibration with is_valid=True
    cal_d = ImuCalibration(
        gyro_bias=(math.nan, 0.0, 0.0),
        gyro_scale=(math.inf, 0.0625, 0.0625),
        accel_bias=(0.0, 0.0, 0.0),
        accel_scale=(DEFAULT_ACCEL_SCALE_G_PER_LSB,) * 3,
        is_valid=True,
        speed_2x=1080,
    )
    smp_d = calibrate_input_state(InputState(gyro=(16, 16, -16)), cal_d)
    assert smp_d.calibrated is False
    assert smp_d.gyro_dps == (0.0, 1.0, -1.0)
    assert all(type(v) is float and math.isfinite(v) for v in (*smp_d.gyro_dps, *smp_d.accel_g))
    d_dict = cal_d.to_dict()
    assert d_dict["is_valid"] is False
    json.dumps(d_dict, allow_nan=False)


# ---------------------------------------------------------------------------
# PROTO-001: DSU 0x100002 IMU axis sign transformation (-ax,-ay,-az,+gx,-gy,-gz)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_proto001_dsu_pad_data_transforms_dualsense_imu_axes_to_cemuhook_signs() -> None:
    """PROTO-001: DSU 0x100002 emits (-ax, -ay, -az, +gx, -gy, -gz) per Cemuhook convention."""
    srv = DsuMotionServer()
    pkt_diag = srv._build_pad_data_packet_locked(
        InputState(accel=(8192, 8192, 8192), gyro=(160, 160, 160), sensor_timestamp=3000),
        slot_id=0,
        connected=True,
    )
    axes_diag = struct.unpack_from("<6f", pkt_diag, 76)
    expected_diag = (-1.0, -1.0, -1.0, 10.0, -10.0, -10.0)
    for actual, exp in zip(axes_diag, expected_diag, strict=True):
        assert math.isclose(actual, exp, abs_tol=1e-5)

    # Flat face-up resting DualSense raw accel=(0, +8192, 0) -> DSU (0.0, -1.0, 0.0)
    pkt_flat = srv._build_pad_data_packet_locked(
        InputState(accel=(0, 8192, 0), gyro=(0, 0, 0), sensor_timestamp=6000),
        slot_id=0,
        connected=True,
    )
    axes_flat = struct.unpack_from("<6f", pkt_flat, 76)
    expected_flat = (0.0, -1.0, 0.0, 0.0, 0.0, 0.0)
    for actual, exp in zip(axes_flat, expected_flat, strict=True):
        assert math.isclose(actual, exp, abs_tol=1e-5)
    for offset in range(76, 100, 4):
        assert pkt_flat[offset : offset + 4] != b"\x00\x00\x00\x80"


# ---------------------------------------------------------------------------
# PROTO-002: DSU 0x100000 VersionResponse is 24 bytes with Cemu CRC-32
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_proto002_dsu_version_response_is_24_bytes_with_cemu_crc32() -> None:
    """PROTO-002: 0x100000 VersionResponse is 24 bytes (body_len=8, <HH=(1001, 0), full CRC)."""
    srv = DsuMotionServer(server_id=DSU_DEFAULT_SERVER_ID)
    req = _oracle_dsuc(DSU_MSG_VERSION, b"")
    replies = srv._handle_datagram(req, ("127.0.0.1", 50000))
    assert len(replies) == 1
    resp = replies[0]
    assert len(resp) == 24

    magic, ver, body_len, hdr_crc, srv_id, msg_type = struct.unpack_from("<4sHHIII", resp, 0)
    assert magic == b"DSUS"
    assert ver == DSU_PROTOCOL_VERSION
    assert body_len == 8
    assert srv_id == DSU_DEFAULT_SERVER_ID
    assert msg_type == DSU_MSG_VERSION
    assert struct.unpack("<HH", resp[20:24]) == (1001, 0)
    assert hdr_crc == _oracle_crc32_dsu(resp) == 0xC3014852


# ---------------------------------------------------------------------------
# PROTO-005: Explicit stop-rumble & suspend disarm emit v2 stop bits
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_proto005_explicit_stop_rumble_and_suspend_disarm_emit_v2_stop_bits(
    tmp_path: pathlib.Path,
) -> None:
    """PROTO-005: enable_rumble=True with (0, 0) emits v2 stop flags when preserving haptics."""
    for preserve in (None, True):
        stop_cmd = OutputCommand(
            enable_rumble=True, motor_left=0, motor_right=0, preserve_audio_haptics=preserve
        )
        usb = build_usb_output_report(stop_cmd)
        assert (usb[1] & 0x03) == int(ValidFlag0.HAPTICS_SELECT)
        assert (usb[39] & 0x04) == int(ValidFlag2.COMPATIBLE_VIBRATION2)
        assert usb[3] == 0 and usb[4] == 0

        bt = build_bt_output_report(stop_cmd, seq=1, report_id=0x31)
        assert (bt[3] & 0x03) == int(ValidFlag0.HAPTICS_SELECT)
        assert (bt[41] & 0x04) == int(ValidFlag2.COMPATIBLE_VIBRATION2)
        assert bt[5] == 0 and bt[6] == 0

        pay = build_common_output_payload(stop_cmd)
        assert (pay[0] & 0x03) == int(ValidFlag0.HAPTICS_SELECT)
        assert (pay[38] & 0x04) == int(ValidFlag2.COMPATIBLE_VIBRATION2)

        # Steady-state idle (enable_rumble=False, 0, 0) still leaves rumble bits 0x00/0x00
        idle_cmd = OutputCommand(
            enable_rumble=False, motor_left=0, motor_right=0, preserve_audio_haptics=preserve
        )
        usb_idle = build_usb_output_report(idle_cmd)
        assert (usb_idle[1] & 0x03) == 0x00 and (usb_idle[39] & 0x04) == 0x00

    # Legacy v1 stop still uses flag0=0x03, flag2=0x00
    v1_stop = build_usb_output_report(
        OutputCommand(enable_rumble=True, motor_left=0, motor_right=0, preserve_audio_haptics=False)
    )
    assert (v1_stop[1] & 0x03) == 0x03 and (v1_stop[39] & 0x04) == 0x00

    # End-to-end engine.disarm_for_suspend() after active v2 rumble sends real stop-rumble bits
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(
        tx, profile_dir=tmp_path / "suspend_profiles", os_build=19045, explicit_mock=True
    )
    try:
        eng.apply_manual_command(
            OutputCommand(motor_left=150, motor_right=100, enable_rumble=True)
        )
        assert eng.disarm_for_suspend() is True
        last_raw = tx.sent_reports[-1].raw_bytes
        assert (last_raw[1] & 0x03) == int(ValidFlag0.HAPTICS_SELECT)
        assert (last_raw[39] & 0x04) == int(ValidFlag2.COMPATIBLE_VIBRATION2)
        assert last_raw[3] == 0 and last_raw[4] == 0
    finally:
        tx.close()


# ---------------------------------------------------------------------------
# PROTO-006: DSU sensor_timestamp re-anchors on large backward reset
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_proto006_dsu_sensor_timestamp_reanchors_on_large_backward_reset() -> None:
    """PROTO-006: ignore small OOO jitter, but re-anchor large backward clock resets cleanly."""
    srv = DsuMotionServer()
    srv.push_input_state(InputState(sensor_timestamp=1_000_000_000), connected=True, slot_id=0)
    assert srv._slots[0].unwrapped_sensor_ticks == 1_000_000_000

    # Small OOO backward jitter (1000 ticks = ~333 us) is ignored without rewinding anchor
    srv.push_input_state(InputState(sensor_timestamp=999_999_000), connected=True, slot_id=0)
    assert srv._slots[0].unwrapped_sensor_ticks == 1_000_000_000
    assert srv._slots[0].last_raw_sensor_ts == 1_000_000_000

    # Large backward reset (controller reboot / clock reset to 300) re-anchors without regression
    srv.push_input_state(InputState(sensor_timestamp=300), connected=True, slot_id=0)
    assert srv._slots[0].unwrapped_sensor_ticks == 1_000_000_000
    assert srv._slots[0].last_raw_sensor_ts == 300

    # Subsequent forward ticks advance monotonically (+300 ticks = +100 us per step)
    srv.push_input_state(InputState(sensor_timestamp=600), connected=True, slot_id=0)
    pkt_600 = srv._build_pad_data_packet_locked(InputState(sensor_timestamp=600), slot_id=0)
    ts_600 = struct.unpack_from("<Q", pkt_600, 68)[0]
    assert srv._slots[0].unwrapped_sensor_ticks == 1_000_000_300
    assert ts_600 == 1_000_000_300 // 3

    srv.push_input_state(InputState(sensor_timestamp=900), connected=True, slot_id=0)
    pkt_900 = srv._build_pad_data_packet_locked(InputState(sensor_timestamp=900), slot_id=0)
    ts_900 = struct.unpack_from("<Q", pkt_900, 68)[0]
    assert srv._slots[0].unwrapped_sensor_ticks == 1_000_000_600
    assert ts_900 == ts_600 + 100

    # Normal 32-bit wraparound still advances cleanly on slot 1
    srv.push_input_state(InputState(sensor_timestamp=0xFFFFFE00), connected=True, slot_id=1)
    srv.push_input_state(InputState(sensor_timestamp=0x00000100), connected=True, slot_id=1)
    assert srv._slots[1].unwrapped_sensor_ticks == 0x100000100
