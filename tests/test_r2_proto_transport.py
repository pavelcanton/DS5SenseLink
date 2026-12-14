# ruff: noqa: N802
"""Round-2 adversarial regression suite for DualSense protocol/ and transport/ fixes."""

from __future__ import annotations

import ctypes
import math
import struct
import threading
import time
from collections import deque
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any, cast

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.protocol import calibration as calib_mod
from dualsense_bridge.protocol import crc32 as crc_mod
from dualsense_bridge.protocol import edge as edge_mod
from dualsense_bridge.protocol import reports as rep_mod
from dualsense_bridge.protocol import triggers as trig_mod
from dualsense_bridge.protocol.constants import (
    DUALSENSE_EDGE_PID,
    DUALSENSE_PID,
    SONY_VID,
    LedBrightness,
)
from dualsense_bridge.transport import (
    MockDualSenseTransport,
    _sanitize_transport_error,
    open_transport,
)
from dualsense_bridge.transport._win32_api import (
    _ORPHANED_IRP_PINS,
    _Overlapped,
    _Win32HidLibs,
)
from dualsense_bridge.transport._win32_enum import _enumerate_dualsense_with_libs
from dualsense_bridge.transport.base import DeviceInfo, _redact_path, _redact_serial
from dualsense_bridge.transport.win32_hid import Win32HidTransport

_BAD_TRIG = frozenset({0x01, 0x02, 0x06, 0x11, 0x12, 0xFC, 0xFD, 0xFE})
_OK_TRIG = frozenset({0x05, 0x21, 0x22, 0x23, 0x25, 0x26, 0x27})


def _oracle_crc32(data: bytes | bytearray) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = ((crc >> 1) ^ 0xEDB88320) if (crc & 1) else (crc >> 1)
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF
def _oracle_sign_bt(hdr: int, body: bytes | bytearray) -> bytes:
    return bytes(body) + struct.pack("<I", _oracle_crc32(bytes([hdr]) + bytes(body)))
def _oracle_verify_bt(hdr: int, frame: bytes) -> bool:
    return len(frame) >= 5 and _oracle_crc32(bytes([hdr]) + frame[:-4]) == int(
        struct.unpack_from("<I", frame, -4)[0]
    )
def _oracle_linux_calib(raw: bytes) -> tuple[tuple[float, ...], tuple[float, ...]]:
    f = struct.unpack_from("<17h", raw, 1)
    s2 = f[9] + f[10]
    g = tuple(s2 / (abs(f[3 + 2 * i] - f[i]) + abs(f[4 + 2 * i] - f[i])) for i in range(3))
    return g, tuple(2.0 / (f[11 + 2 * i] - f[12 + 2 * i]) for i in range(3))
def _make_usb_in(lx: int, *, b2: int = 0, profile: int = 0, stops: int = 0) -> bytes:
    buf = bytearray(64)
    buf[0], buf[1], buf[10], buf[55], buf[56] = 0x01, lx & 0xFF, b2 & 0xFF, profile, stops
    return bytes(buf)
def _make_bt_in(
    lx: int, *, subtype: int = 0x01, seq: int = 0, b2: int = 0, profile: int = 0, stops: int = 0
) -> bytes:
    body = bytearray(74)
    body[0], body[1] = 0x31, ((seq & 0x0F) << 4) | (subtype & 0x0F)
    body[2], body[8], body[11] = lx & 0xFF, seq & 0xFF, b2 & 0xFF
    body[56], body[57] = profile, stops
    return _oracle_sign_bt(0xA1, body)
def _make_bt_calib_05() -> bytes:
    body = bytearray(37)
    body[0] = 0x05
    struct.pack_into(
        "<17h", body, 1, 0, 0, 0, 8640, -8640, 8640, -8640, 8640, -8640,
        540, 540, 8192, -8192, 8192, -8192, 8192, -8192,
    )
    return _oracle_sign_bt(0xA3, body)
def _assert_wire_frame_safe(frame: bytes, *, is_bt: bool) -> None:
    if is_bt:
        exp_len = {0x31: 78, 0x32: 142}[frame[0]]
        assert len(frame) >= exp_len and _oracle_verify_bt(0xA2, frame[:exp_len])
        if frame[0] == 0x31 and frame[2] == 0x10:
            common = frame[3:50]
        elif frame[0] == 0x32 and frame[2:4] == b"\x90\x3f":
            common = frame[4:51]
        else:
            return
    else:
        assert len(frame) >= 48 and frame[0] == 0x02
        common = frame[1:48]
    if common[0] & 0x04:
        assert common[10] in _OK_TRIG and common[10] not in _BAD_TRIG
    if common[0] & 0x08:
        assert common[21] in _OK_TRIG and common[21] not in _BAD_TRIG


class _FakeK32:
    def __init__(self, *, handle_seq: list[int] | None = None, out_cap: int = 0) -> None:
        self._lock, self._seq, self._next_h = threading.Lock(), deque(handle_seq or []), 0x1000
        self.out_cap = out_cap
        self.open_handles: set[int] = set()
        self.closed_handles, self.double_closes = list[int](), list[int]()
        self.seen_handles, self.get_ol_waits = list[int](), list[bool]()
        self.cancel_calls: list[tuple[int, bool]] = []
        self.cancel_on_closed: list[int] = []
        self.ioctl_rids: list[int] = []
        self.last_error = self.reset_calls = self.read_calls = self.write_calls = 0
        self.ioctl_calls = self.write_err = self.ioctl_err = self.wait_result = 0
        self.pending_irp_active = self.handle_closed_during_io = False
        self.write_pending = self.ioctl_pending = False
        self.write_reported_len: int | None = None
        self.read_queue: deque[tuple[bytes, int]] = deque()
        self.written, self.feature_map = list[bytes](), {0x05: _make_bt_calib_05()}
        # Per-OVERLAPPED address state: (kind, ptr, sz, data, err, is_sync)
        self._ol_state: dict[int, tuple[str, Any, int, bytes, int, bool]] = {}
        self.on_wait: Callable[[int, int], int] | None = None
        self.on_get_ol: Callable[[int, Any, Any, bool], bool] | None = None
        self.on_cancel: Callable[[int, Any], bool] | None = None
        self.on_close: Callable[[int], bool] | None = None
        self.on_write_entry: Callable[[], None] | None = None
        self.on_ioctl_entry: Callable[[int], None] | None = None
    def _alloc(self, *_a: Any) -> int:
        with self._lock:
            h = self._seq.popleft() if self._seq else self._next_h
            self._next_h += 4
            self.open_handles.add(h)
            return h
    CreateFileW = CreateEventW = _alloc
    def _open_ok(self, h: int) -> bool:
        self.seen_handles.append(h)
        if h not in self.open_handles:
            self.handle_closed_during_io, self.last_error = True, 6
            return False
        return True
    def _copy(self, ptr: Any, data: bytes, sz: int, np: Any) -> bool:
        n = min(len(data), sz)
        if n:
            ctypes.memmove(ctypes.addressof(ptr._obj), data, n)
        np._obj.value = n
        return True
    @staticmethod
    def _ol_key(ol_p: Any) -> int:
        return int(ctypes.addressof(ol_p._obj))
    def _xfer(
        self,
        kind: str,
        h: int,
        ptr: Any,
        sz: int,
        np: Any,
        ol_p: Any,
        data: bytes,
        err: int,
        pend: bool,
    ) -> bool:
        assert np is None, "MSDN R2-05: lpNumberOfBytes* must be NULL for overlapped I/O"
        assert ol_p is not None
        if not self._open_ok(h):
            return False
        if kind == "write" and self.out_cap > 0 and sz > self.out_cap:
            self.last_error = 87
            return False
        key = self._ol_key(ol_p)
        if pend:
            self.pending_irp_active, self.last_error = True, 997
            self._ol_state[key] = (kind, ptr, sz, data, err, False)
            return False
        if err:
            self.last_error = err
            return False
        if kind == "write":
            self.written.append(data)
            reported = sz if self.write_reported_len is None else self.write_reported_len
            self._ol_state[key] = (kind, None, reported, data, 0, True)
            return True
        n = min(len(data), sz)
        if n:
            ctypes.memmove(ctypes.addressof(ptr._obj), data, n)
        self._ol_state[key] = (kind, ptr, n, data, 0, True)
        return True
    def CloseHandle(self, h: int) -> bool:
        return self.on_close(h) if self.on_close else self.default_close(h)
    def default_close(self, h: int) -> bool:
        with self._lock:
            self.seen_handles.append(h)
            if h not in self.open_handles:
                self.double_closes.append(h)
                self.last_error = 6
                return False
            self.open_handles.remove(h)
            self.closed_handles.append(h)
            return True
    def ResetEvent(self, ev: int) -> bool:
        with self._lock:
            self.reset_calls += 1
            return self._open_ok(ev)
    def ReadFile(self, h: int, bp: Any, sz: int, np: Any, ol_p: Any) -> bool:
        with self._lock:
            self.read_calls += 1
            data, err = self.read_queue.popleft() if self.read_queue else (b"", 997)
            return self._xfer(
                "read", h, bp, sz, np, ol_p, data, 0 if err == 997 else err, err == 997
            )
    def WriteFile(self, h: int, tx: Any, sz: int, np: Any, ol_p: Any) -> bool:
        if self.on_write_entry:
            self.on_write_entry()
        with self._lock:
            self.write_calls += 1
            raw = bytes(tx.raw[:sz])
            return self._xfer(
                "write", h, None, sz, np, ol_p, raw, self.write_err, self.write_pending
            )
    def DeviceIoControl(
        self, h: int, _c: int, _i: Any, _in: int, op: Any, on: int, rp: Any, ol_p: Any
    ) -> bool:
        rid = int(op._obj[0])
        if self.on_ioctl_entry:
            self.on_ioctl_entry(rid)
        with self._lock:
            self.ioctl_calls += 1
            self.ioctl_rids.append(rid)
            data = self.feature_map.get(rid, b"")
            return self._xfer(
                "ioctl", h, op, on, rp, ol_p, data, self.ioctl_err, self.ioctl_pending
            )
    def WaitForSingleObject(self, ev: int, tmo: int) -> int:
        with self._lock:
            self._open_ok(ev)
        return self.on_wait(ev, tmo) if self.on_wait else self.wait_result
    def CancelIoEx(self, h: int, ol_p: Any) -> bool:
        with self._lock:
            self.seen_handles.append(h)
            self.cancel_calls.append((h, ol_p is not None))
            if h not in self.open_handles:
                self.cancel_on_closed.append(h)
                self.handle_closed_during_io = True
        return self.on_cancel(h, ol_p) if self.on_cancel else True
    def GetOverlappedResult(self, h: int, ol_p: Any, np: Any, wait: bool) -> bool:
        w = bool(wait)
        with self._lock:
            self.seen_handles.append(h)
            self.get_ol_waits.append(w)
        return (
            self.on_get_ol(h, ol_p, np, w)
            if self.on_get_ol
            else self.finish_ol(ol_p, np, w)
        )
    def finish_ol(self, ol_p: Any, np: Any, wait: bool) -> bool:
        with self._lock:
            key = self._ol_key(ol_p)
            state = self._ol_state.pop(key, ("", None, 0, b"", 0, False))
            kind, bp, sz, data, err, is_sync = state
            if is_sync:
                np._obj.value = sz
                return True
            self.pending_irp_active = False
            if err or wait:
                self.last_error = err or 995
                return False
            if kind in ("read", "ioctl"):
                return self._copy(bp, data, sz, np)
            self.written.append(data)
            np._obj.value = sz if self.write_reported_len is None else self.write_reported_len
            return True
def _make_libs(
    *, in_l: int = 64, out_l: int = 48, feat_l: int = 64,
    paths: list[str] | None = None, handle_seq: list[int] | None = None, dev_info_h: int = 0x7000,
) -> tuple[_Win32HidLibs, list[int], _FakeK32, list[int]]:
    k32 = _FakeK32(handle_seq=handle_seq, out_cap=out_l)
    hid_seen, di_seen = list[int](), list[int]()
    plist, n_p = paths or [], len(paths or [])
    def _set_val(h: int, obj: Any, val: Any) -> int:
        hid_seen.append(h)
        obj.value = val
        return 1
    def _attrs(h: int, a: Any) -> int:
        hid_seen.append(h)
        a._obj.VendorID, a._obj.ProductID = SONY_VID, DUALSENSE_PID
        return 1
    def _caps(_p: Any, c: Any) -> int:
        c._obj.UsagePage, c._obj.Usage, c._obj.InputReportByteLength = 0x01, 0x05, in_l
        c._obj.OutputReportByteLength, c._obj.FeatureReportByteLength = out_l, feat_l
        return 0x00110000
    def _detail(di: int, _i: Any, det: Any, _s: int, need: Any, _d: Any) -> int:
        di_seen.append(di)
        enc = (plist[0] + "\x00").encode("utf-16-le")
        if det is None:
            need._obj.value = 4 + len(enc)
            return 0
        ctypes.memmove(ctypes.addressof(det) + 4, enc, len(enc))
        return 1
    def _rec(dst: list[int], h: int, ret: int = 1) -> int:
        dst.append(h)
        return ret
    hid = SimpleNamespace(
        HidD_GetHidGuid=lambda _g: None, HidD_GetAttributes=_attrs, HidP_GetCaps=_caps,
        HidD_GetProductString=lambda h, b, _s: _set_val(h, b, "DS5-UNIT"),
        HidD_GetSerialNumberString=lambda h, b, _s: _set_val(h, b, "DS5-UNIT"),
        HidD_GetPreparsedData=lambda h, p: _set_val(h, p._obj, 0x55550001),
        HidD_FreePreparsedData=lambda _p: 1,
        HidD_SetNumInputBuffers=lambda h, _n: _rec(hid_seen, h),
    )
    setup = SimpleNamespace(
        SetupDiGetClassDevsW=lambda *_a: dev_info_h,
        SetupDiEnumDeviceInterfaces=lambda di, _d, _g, i, _x: _rec(di_seen, di, int(i < n_p)),
        SetupDiGetDeviceInterfaceDetailW=_detail,
        SetupDiDestroyDeviceInfoList=lambda di: _rec(di_seen, di),
    )
    return _Win32HidLibs(setup, hid, k32, lambda: k32.last_error), hid_seen, k32, di_seen


def _usb_dev(path: str = r"\\?\hid#vid_054c&pid_0ce6#unit") -> DeviceInfo:
    return DeviceInfo(path, SONY_VID, DUALSENSE_PID, "DualSense USB", "usb")
def _bt_dev(path: str = r"\\?\hid#bthenum_vid_054c&pid_0ce6#unit") -> DeviceInfo:
    return DeviceInfo(path, SONY_VID, DUALSENSE_PID, "DualSense BT", "bluetooth")
def _open_usb(in_l: int = 64, out_l: int = 48) -> tuple[Win32HidTransport, _FakeK32]:
    libs, _, k32, _ = _make_libs(in_l=in_l, out_l=out_l, feat_l=64)
    tx = Win32HidTransport(_usb_dev(), libs=libs)
    tx.open()
    return tx, k32
def _capture_exc(fn: Callable[[], object], sink: list[BaseException]) -> None:
    try:
        fn()
    except BaseException as exc:
        sink.append(exc)


def _assert_ki_reaps(k32: _FakeK32, site: str, fn: Callable[[], object]) -> None:
    k32.cancel_calls.clear()
    k32.get_ol_waits.clear()
    if site == "wait":
        k32.on_wait = lambda _e, _t: (_ for _ in ()).throw(KeyboardInterrupt("wait"))
        k32.on_get_ol = None
    else:
        k32.on_wait = lambda _e, _t: 0
        k32.on_get_ol = lambda _h, ol_p, np, w: (
            (_ for _ in ()).throw(KeyboardInterrupt("poll"))
            if not w
            else k32.finish_ol(ol_p, np, True)
        )
    with pytest.raises(KeyboardInterrupt):
        fn()
    assert not k32.pending_irp_active and k32.cancel_calls[-1][1] and k32.get_ol_waits[-1]


@pytest.mark.unit
@pytest.mark.parametrize("inject_site", ["wait", "poll"])
def test_r2_overlapped_base_exception_and_invalid_timeout_reap_irp_no_uaf(inject_site: str) -> None:
    """[P0-1/P0-2] KeyboardInterrupt reaps IRP on Read/Write/IOCTL; bad args pre-reject."""
    tx, k32 = _open_usb()
    assert tx._session is not None
    sess = tx._session
    for bad in (True, False, 1.5, "5", None, float("nan")):
        br, brst = k32.read_calls, k32.reset_calls
        for bad_call in (
            lambda b=bad: tx.read_input(timeout_ms=cast(Any, b)),
            lambda b=bad: tx.read_latest_input(timeout_ms=cast(Any, b)),
            lambda b=bad: tx._read_raw_once(sess, cast(Any, b)),
            lambda b=bad: tx.read_latest_input(timeout_ms=4, max_drain=cast(Any, b)),
        ):
            with pytest.raises(TypeError):
                bad_call()
        assert k32.read_calls == br and k32.reset_calls == brst
    k32.read_queue.append((_make_usb_in(10), 997))
    _assert_ki_reaps(k32, inject_site, lambda: tx.read_input(timeout_ms=5))
    assert tx._session is not None and tx._session.active_reads == 0
    k32.write_pending = True
    _assert_ki_reaps(k32, inject_site, lambda: tx.send_output(rep_mod.OutputCommand(motor_left=20)))
    assert tx._session.write_lock.acquire(blocking=False)
    tx._session.write_lock.release()
    assert tx._session.active_writes == 0
    k32.write_pending, k32.ioctl_pending = False, True
    _assert_ki_reaps(k32, inject_site, lambda: tx._get_feature_report_overlapped(0x05, 41))
    assert tx._session.active_writes == 0
    k32.on_wait, k32.on_get_ol, k32.ioctl_pending = None, None, False
    tx.close()
    assert not k32.open_handles
def _verify_missed_writer_cancel() -> None:
    tx, k32 = _open_usb()
    w_ready, c1, c2 = threading.Event(), threading.Event(), threading.Event()
    k32.write_pending, cancel_n = True, 0
    def _on_cancel(_h: int, _ol: Any) -> bool:
        nonlocal cancel_n
        cancel_n += 1
        (c1 if cancel_n == 1 else c2).set()
        return True
    def _entry() -> None:
        w_ready.set()
        c1.wait(1.0)
    def _wait_c2(_e: int, _t: int) -> int:
        c2.wait(1.0)
        return 258
    k32.on_write_entry, k32.on_cancel, k32.on_wait = _entry, _on_cancel, _wait_c2
    errs, cmd = list[BaseException](), rep_mod.OutputCommand()
    tw = threading.Thread(target=lambda: _capture_exc(lambda: tx.send_output(cmd), errs))
    tw.start()
    assert w_ready.wait(1.0)
    tx.close()
    tw.join(2.0)
    assert not tw.is_alive() and cancel_n >= 2 and isinstance(errs[0], OSError)
    assert not k32.handle_closed_during_io and not k32.open_handles
@pytest.mark.unit
def test_r2_close_writer_missed_cancel_and_hung_write_drain_timeout_no_deadlock(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """[P1-1 + FIX-03] Hung write/read drain timeout skips active handles & reaps on exit."""
    _verify_missed_writer_cancel()
    # (a) Hung writer: close() skips active device/write handles, then writer exit reaps all 3
    tx, k32 = _open_usb()
    tx._close_drain_timeout_s = 0.05
    assert tx._session is not None
    orig_h, orig_r, orig_w = tx._session.handle, tx._session.read_event, tx._session.write_event
    in_wait, rel_w, k32.write_pending = threading.Event(), threading.Event(), True
    def _hung(_e: int, _t: int) -> int:
        in_wait.set()
        rel_w.wait(2.0)
        return 258
    k32.on_wait = _hung
    cmd = rep_mod.OutputCommand()
    tw = threading.Thread(target=lambda: _capture_exc(lambda: tx.send_output(cmd), []))
    tw.start()
    assert in_wait.wait(1.0)
    t0 = time.monotonic()
    closers = [threading.Thread(target=tx.close), threading.Thread(target=tx.close)]
    with caplog.at_level("ERROR"):
        for c in closers:
            c.start()
        for c in closers:
            c.join(1.0)
    elapsed = time.monotonic() - t0
    assert all(not c.is_alive() for c in closers) and elapsed < 0.6
    assert "skipping CloseHandle" in caplog.text and orig_r in k32.closed_handles
    # Active device/write handles MUST stay open while hung writer is still in flight (zero UAF)
    assert orig_h not in k32.closed_handles and orig_w not in k32.closed_handles
    rel_w.set()
    tw.join(2.0)
    # Once hung writer exits, deferred reap closes ALL remaining handles exactly once (zero leak!)
    assert not k32.open_handles and not k32.double_closes and not k32.handle_closed_during_io
    assert set(k32.closed_handles) == {orig_h, orig_r, orig_w}

    # (b) Hung reader: close() skips active device/read handles, then reader exit reaps all 3
    tx_r, k32_r = _open_usb()
    tx_r._close_drain_timeout_s = 0.05
    assert tx_r._session is not None
    rh, rr, rw = tx_r._session.handle, tx_r._session.read_event, tx_r._session.write_event
    r_in_wait, r_rel = threading.Event(), threading.Event()
    def _hung_read(_e: int, _t: int) -> int:
        r_in_wait.set()
        r_rel.wait(2.0)
        return 258
    k32_r.on_wait = _hung_read
    tr = threading.Thread(target=lambda: tx_r.read_input(timeout_ms=50))
    tr.start()
    assert r_in_wait.wait(1.0)
    tx_r.close()
    assert rw in k32_r.closed_handles and rh not in k32_r.closed_handles
    assert rr not in k32_r.closed_handles
    r_rel.set()
    tr.join(2.0)
    assert not k32_r.open_handles and not k32_r.double_closes
    assert not k32_r.handle_closed_during_io and set(k32_r.closed_handles) == {rh, rr, rw}
@allow_mock("WAIVER-047")
def _verify_concurrent_close_takeover() -> None:
    tx, k32 = _open_usb()
    in_cancel, go_ki = threading.Event(), threading.Event()
    def _ki_wait(_h: int, _o: Any) -> bool:
        in_cancel.set()
        go_ki.wait(1.0)
        k32.on_cancel = None
        raise KeyboardInterrupt("t1_ki")
    k32.on_cancel = _ki_wait
    e1, e2 = list[BaseException](), list[BaseException]()
    t1 = threading.Thread(target=lambda: _capture_exc(tx.close, e1))
    t2 = threading.Thread(target=lambda: _capture_exc(tx.close, e2))
    t1.start()
    assert in_cancel.wait(1.0)
    t2.start()
    time.sleep(0.015)
    go_ki.set()
    for t in (t1, t2):
        t.join(2.0)
    assert isinstance(e1[0], KeyboardInterrupt) and not e2 and not tx.is_connected
    assert tx._session is None and not k32.open_handles and not k32.double_closes
@pytest.mark.unit
def test_r2_close_base_exception_no_handle_orphan_and_partial_close_resilience() -> None:
    """[P1-2 + V3] KI mid-close recovers cleanly; post-CloseHandle KI never double-closes."""
    tx1, k32_1 = _open_usb()
    k32_1.on_cancel = lambda _h, _o: (_ for _ in ()).throw(KeyboardInterrupt("cancel"))
    with pytest.raises(KeyboardInterrupt):
        tx1.close()
    # BUG-029: finally closes all safe handles immediately even on KeyboardInterrupt in CancelIoEx
    assert not tx1.is_connected and tx1._session is None and not k32_1.open_handles
    assert not tx1._retiring_sessions and not k32_1.double_closes
    k32_1.on_cancel = None
    tx1.close()
    assert not tx1.is_connected and not k32_1.open_handles and not k32_1.double_closes
    assert not tx1._retiring_sessions

    # KI after default_close(h1) -> finally closes #2/#3 immediately, zero double-close!
    tx2, k32_2 = _open_usb()
    assert tx2._session is not None
    h2_first = tx2._session.handle
    n_close = 0

    def _ki_after_first_close(h: int) -> bool:
        nonlocal n_close
        n_close += 1
        res = k32_2.default_close(h)
        if n_close == 1:
            raise KeyboardInterrupt("post_close_h1")
        return res

    k32_2.on_close = _ki_after_first_close
    with pytest.raises(KeyboardInterrupt, match="post_close_h1"):
        tx2.close()
    assert not tx2.is_connected and tx2._session is None and tx2.raw_imu_calibration is None
    assert not tx2._retiring_sessions and not k32_2.open_handles
    assert h2_first not in k32_2.open_handles and not k32_2.double_closes
    assert tx2.read_input(timeout_ms=4) is None
    with pytest.raises(OSError):
        tx2.send_output(rep_mod.OutputCommand())
    assert not k32_2.handle_closed_during_io
    k32_2.on_close = None
    tx2.close()
    assert not k32_2.open_handles and len(k32_2.closed_handles) == 3 and not k32_2.double_closes
    assert not tx2._retiring_sessions

    # KI after default_close(h2) -> finally closes #3 immediately, zero double-close!
    tx2b, k32_2b = _open_usb()
    n_close_b = 0

    def _ki_after_second_close(h: int) -> bool:
        nonlocal n_close_b
        n_close_b += 1
        res = k32_2b.default_close(h)
        if n_close_b == 2:
            raise KeyboardInterrupt("post_close_h2")
        return res

    k32_2b.on_close = _ki_after_second_close
    with pytest.raises(KeyboardInterrupt, match="post_close_h2"):
        tx2b.close()
    assert not k32_2b.open_handles and tx2b._session is None and not k32_2b.double_closes
    k32_2b.on_close = None
    tx2b.close()
    assert not k32_2b.open_handles and len(k32_2b.closed_handles) == 3 and not k32_2b.double_closes

    tx3, k32_3 = _open_usb()
    assert tx3._session is not None
    h1, h2, h3 = tx3._session.handle, tx3._session.read_event, tx3._session.write_event
    k32_3.on_close = lambda h: (
        (_ for _ in ()).throw(OSError("h1")) if h == h1 else k32_3.default_close(h)
    )
    tx3.close()
    assert not tx3.is_connected and h2 in k32_3.closed_handles and h3 in k32_3.closed_handles
    _verify_concurrent_close_takeover()
@allow_mock("WAIVER-048")
def _verify_failover_and_metadata_guard(err_code: int, monkeypatch: pytest.MonkeyPatch) -> None:
    d_dead, d_good = _usb_dev(r"\\?\hid#dead"), _usb_dev(r"\\?\hid#good")
    libs_d, _, k32_d, _ = _make_libs()
    libs_g, _, _, _ = _make_libs()
    k32_d.ioctl_err = err_code
    orig_cls = Win32HidTransport
    monkeypatch.setattr(
        "dualsense_bridge.transport.enumerate_dualsense_hid_devices", lambda: [d_dead, d_good]
    )
    monkeypatch.setattr(
        "dualsense_bridge.transport.Win32HidTransport",
        lambda d: orig_cls(d, libs=libs_d if d.path == d_dead.path else libs_g),
    )
    chosen = open_transport()
    assert chosen.device_info.path == d_good.path and chosen.is_connected
    chosen.close()
    tx_s, _ = _open_usb()
    assert not hasattr(tx_s, "_query_device_metadata")
    tx_s.close()
    assert tx_s.device_info.mac_address == ""
@allow_mock("WAIVER-048")
@pytest.mark.unit
@pytest.mark.parametrize("err_code", [6, 55, 433, 1167, 31, 5])
@pytest.mark.parametrize("async_pending", [False, True])
def test_r2_feature_ioctl_hard_disconnect_closes_session_while_gen_failure_survives(
    err_code: int, async_pending: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[P1-3] Hard feature disconnect {6,55,433,1167} auto-closes; {31,5} stays alive."""
    hard = err_code in {6, 55, 433, 1167}
    tx_m, k32_m = _open_usb()
    k32_m.ioctl_err, k32_m.ioctl_pending = err_code, async_pending
    assert tx_m._get_feature_report_overlapped(0x05, 41) is None
    assert tx_m.is_connected is (not hard) and len(k32_m.open_handles) == (0 if hard else 3)
    tx_m.close()
    for is_bt in (False, True):
        libs_o, _, k32_o, _ = _make_libs(in_l=78 if is_bt else 64, out_l=547 if is_bt else 48)
        k32_o.ioctl_err, k32_o.ioctl_pending = err_code, async_pending
        tx_o = Win32HidTransport(_bt_dev() if is_bt else _usb_dev(), libs=libs_o)
        if hard:
            with pytest.raises(OSError):
                tx_o.open()
            assert not tx_o.is_connected and not k32_o.open_handles
        else:
            tx_o.open()
            assert tx_o.is_connected
            tx_o.close()
    if hard and not async_pending:
        _verify_failover_and_metadata_guard(err_code, monkeypatch)
@pytest.mark.unit
@pytest.mark.parametrize("size", [41, 64])
@pytest.mark.parametrize("bt_crc", [False, True])
def test_r2_calibration_inverted_spans_negative_speed_and_int16_min_boundaries(
    size: int, bt_crc: bool
) -> None:
    """[P1-4] Reject negative speed, inverted accel, same-side gyro; allow inverted gyro."""
    bad_cases: tuple[dict[str, Any], ...] = (
        {"gyro_speed_pm": (540, -539)}, {"gyro_speed_pm": (-539, 540)}, {"gyro_speed_pm": (0, 540)},
        {"accel_x_pm": (-8192, 8192)}, {"accel_y_pm": (100, 100)}, {"gyro_pitch_pm": (5400, 5000)},
        {"gyro_yaw_pm": (5400, 0)}, {"gyro_bias": (-32768, 0, 0), "gyro_pitch_pm": (32767, -32768)},
    )
    for kw in bad_cases:
        raw = calib_mod.build_feature_calibration_report(total_size=size, sign_bt_crc=bt_crc, **kw)
        assert (not bt_crc) or _oracle_verify_bt(0xA3, raw)
        cal = calib_mod.parse_feature_calibration(raw, verify_bt_crc=bt_crc)
        assert not cal.is_valid and all(math.isfinite(s) and s > 0 for s in cal.gyro_scale)
        if "gyro_speed_pm" in kw:
            assert cal.gyro_scale == (calib_mod.DEFAULT_GYRO_SCALE_DPS_PER_LSB,) * 3
        if "accel_x_pm" in kw:
            assert cal.accel_scale[0] == calib_mod.DEFAULT_ACCEL_SCALE_G_PER_LSB
    inv = calib_mod.build_feature_calibration_report(
        gyro_bias=(0, 10, -10), gyro_pitch_pm=(-5400, 5400), gyro_yaw_pm=(-5390, 5410),
        gyro_roll_pm=(5390, -5410), gyro_speed_pm=(540, 540), total_size=size, sign_bt_crc=bt_crc,
    )
    cal_i = calib_mod.parse_feature_calibration(inv, verify_bt_crc=bt_crc)
    eg, ea = _oracle_linux_calib(inv)
    assert cal_i.is_valid and all(s > 0 for s in cal_i.gyro_scale)
    assert all(math.isclose(g, e, rel_tol=1e-12) for g, e in zip(cal_i.gyro_scale, eg, strict=True))
    assert all(
        math.isclose(a, e, rel_tol=1e-12) for a, e in zip(cal_i.accel_scale, ea, strict=True)
    )
    lim = calib_mod.build_feature_calibration_report(
        gyro_pitch_pm=(32767, -32768), gyro_yaw_pm=(-32768, 32767), gyro_roll_pm=(32767, -32768),
        gyro_speed_pm=(32767, 32767), accel_x_pm=(32767, -32768), accel_y_pm=(32767, -32768),
        accel_z_pm=(32767, -32768), total_size=size, sign_bt_crc=bt_crc,
    )
    cal_l = calib_mod.parse_feature_calibration(lim, verify_bt_crc=bt_crc)
    egl, eal = _oracle_linux_calib(lim)
    assert cal_l.is_valid and cal_l.speed_2x == 65534
    assert math.isclose(cal_l.gyro_scale[0], egl[0], rel_tol=1e-12)
    assert math.isclose(cal_l.accel_scale[0], eal[0], rel_tol=1e-12)
    smp = calib_mod.calibrate_input_state(
        rep_mod.InputState(gyro=(32767, -32768, 0), accel=(32767, -32768, 0)), cal_l
    )
    assert smp.calibrated and all(math.isfinite(v) for v in (*smp.gyro_dps, *smp.accel_g))
@pytest.mark.unit
def test_r2_led_brightness_high_restore_without_player_leds_usb_and_bt() -> None:
    """[P1-5] explicit_led_brightness=True restores HIGH without player_leds across USB/BT31/32."""
    assert rep_mod.build_usb_output_report(rep_mod.OutputCommand())[1:48] == bytes(47)
    bt0 = rep_mod.build_bt_output_report(rep_mod.OutputCommand(), seq=3)
    assert bt0[3:50] == bytes(47) and _oracle_verify_bt(0xA2, bt0)
    low_cmd = rep_mod.OutputCommand(led_brightness=LedBrightness.LOW)
    hi_cmd = rep_mod.OutputCommand(
        led_brightness=LedBrightness.HIGH, explicit_led_brightness=True, player_leds=None
    )
    for cmd, exp in ((low_cmd, 0x02), (hi_cmd, 0x00)):
        usb = rep_mod.build_usb_output_report(cmd)
        assert len(usb) == 48 and (usb[2] & 0x10) == 0 and (usb[39] & 0x01) == 1 and usb[43] == exp
        bt31 = rep_mod.build_bt_output_report(cmd, seq=5, report_id=0x31)
        assert len(bt31) == 78 and _oracle_verify_bt(0xA2, bt31)
        assert (bt31[4] & 0x10) == 0 and (bt31[41] & 0x01) == 1 and bt31[45] == exp
        bt32 = rep_mod.build_bt_output_report(cmd, seq=6, report_id=0x32, include_state=True)
        assert len(bt32) == 142 and _oracle_verify_bt(0xA2, bt32) and bt32[2:4] == b"\x90\x3f"
        assert (bt32[5] & 0x10) == 0 and (bt32[42] & 0x01) == 1 and bt32[46] == exp
    for bad in (1, 0, "true", None):
        with pytest.raises(TypeError, match="explicit_led_brightness"):
            rep_mod.OutputCommand(explicit_led_brightness=cast(Any, bad))
@allow_mock("WAIVER-048")
@pytest.mark.unit
@pytest.mark.parametrize("allow_unofficial", [True, False])
def test_r2_trigger_firewall_toctou_race_and_non_bypassable_snapshot(
    allow_unofficial: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[P1-6] Deterministic tamper hook + concurrent toggle race produce 0 firewall leaks."""
    orig_val, det_ba = trig_mod.validate_trigger_opcode, bytearray([0x05] + [0] * 10)
    def _tamper(opcode: int, *, allow_unofficial: bool = True) -> None:
        orig_val(opcode, allow_unofficial=allow_unofficial)
        det_ba[0] = 0xFC
        det_ba.extend(b"\xfe\xfd")
    monkeypatch.setattr(trig_mod, "validate_trigger_opcode", _tamper)
    snap = trig_mod.validate_raw_trigger_block(det_ba, allow_unofficial=allow_unofficial)
    assert type(snap) is bytes and len(snap) == 11 and snap[0] == 0x05 and len(det_ba) == 13
    monkeypatch.setattr(trig_mod, "validate_trigger_opcode", orig_val)
    race_ba, stop = bytearray([0x05] + [0] * 10), threading.Event()
    bad_ops = (0xFC, 0xFD, 0xFE, 0x01)
    @allow_mock("WAIVER-047")
    def _mutator() -> None:
        idx = 0
        while not stop.is_set():
            race_ba[0] = 0x05 if (idx & 1) == 0 else bad_ops[(idx >> 1) & 3]
            idx += 1
            if (idx & 15) in (0, 1):
                time.sleep(0.0005)
    t = threading.Thread(target=_mutator)
    t.start()
    acc, rej, deadline = 0, 0, time.monotonic() + 3.0
    try:
        while (acc < 50 or rej < 50) and time.monotonic() < deadline:
            try:
                out = trig_mod.validate_raw_trigger_block(
                    race_ba, allow_unofficial=allow_unofficial
                )
            except trig_mod.UnsafeTriggerOpcodeError:
                rej += 1
                continue
            assert len(out) == 11 and out[0] == 0x05 and out[0] not in _BAD_TRIG
            acc += 1
    finally:
        stop.set()
        t.join(2.0)
    assert acc > 0 and rej > 0
class _LyingBytes(bytes):
    def __len__(self) -> int:
        return 64
    def __getitem__(self, item: Any) -> Any:
        return 0x01 if item == 0 else 0x31
class _EvilBA(bytearray):
    def __bytes__(self) -> bytes:
        return _make_usb_in(128, profile=3, stops=0x33)
    def __len__(self) -> int:
        return 999
@pytest.mark.unit
def test_r2_edge_bt_crc_corruption_and_lying_bytes_subclass_fail_safe() -> None:
    """[P1-7 + FIX-08] Edge telemetry stays honest & fail-safe on arbitrary/corrupt/lying raw."""
    b2_mask = edge_mod.EDGE_BUTTONS2_FN_L | edge_mod.EDGE_BUTTONS2_PADDLE_RIGHT
    st = rep_mod.InputState(buttons_2=b2_mask)
    for subtype in (0x00, 0x01):
        valid = _make_bt_in(128, subtype=subtype, seq=2, profile=2, stops=0x31)
        ok = edge_mod.decode_edge_telemetry(st, pid=DUALSENSE_EDGE_PID, raw_report=valid)
        assert ok.is_edge and ok.fn_left and ok.paddle_right and ok.active_profile_slot is None
        assert ok.left_trigger_stop == "unsupported" and ok.right_trigger_stop == "unsupported"
        for pos in (0, 1, 10, 56, 57, 77):
            bad = bytearray(valid)
            bad[pos] ^= 0x01
            dec = edge_mod.decode_edge_telemetry(st, pid=DUALSENSE_EDGE_PID, raw_report=bad)
            assert dec.is_edge and dec.fn_left and dec.active_profile_slot is None
            assert dec.left_trigger_stop == "unsupported"
            assert dec.right_trigger_stop == "unsupported"
    for liar in (_LyingBytes(b"\x99" * 8), _EvilBA(b"\x99" * 8)):
        dec_l = edge_mod.decode_edge_telemetry(st, pid=DUALSENSE_EDGE_PID, raw_report=liar)
        assert dec_l.active_profile_slot is None and dec_l.left_trigger_stop == "unsupported"
        if isinstance(liar, bytearray):
            liar.append(1)
@pytest.mark.unit
def test_r2_crc32_bytearray_subclass_spoof_and_released_memoryview_matrix() -> None:
    """[P2-1] EvilByteArray __bytes__/__len__ spoofing defeated; released memoryview rejected."""
    body = bytes([0x31, 0x10]) + bytes(range(1, 73))
    evil = _EvilBA(body + bytes(4))
    signed, exp = crc_mod.write_bt_crc32_into(evil, seed=0xEADA2D49), _oracle_sign_bt(0xA2, body)
    assert type(signed) is bytes and signed == exp
    evil.append(0x55)
    assert crc_mod.compute_bt_crc32(_EvilBA(body), 0xEADA2D49) == _oracle_crc32(b"\xA2" + body)
    assert crc_mod.append_bt_crc32(_EvilBA(body), 0xEADA2D49) == exp
    assert crc_mod.verify_bt_crc32(_EvilBA(exp), 0xEADA2D49) is True
    assert rep_mod.parse_usb_input_report(_EvilBA(_make_usb_in(77))).lx == 77
    bt_st = rep_mod.parse_bt_input_report(_EvilBA(_make_bt_in(88, seq=4)), verify_crc=True)
    assert isinstance(bt_st, rep_mod.InputState) and bt_st.lx == 88
    c05 = calib_mod.parse_feature_calibration(_EvilBA(_make_bt_calib_05()), verify_bt_crc=True)
    assert c05.is_valid
    rel = memoryview(bytearray(80))
    rel.release()
    for cfn in (crc_mod.compute_bt_crc32, crc_mod.append_bt_crc32, crc_mod.verify_bt_crc32):
        with pytest.raises(ValueError):
            cfn(rel, 0xEADA2D49)
    parsers: tuple[Callable[[memoryview], object], ...] = (
        rep_mod.parse_usb_input_report, rep_mod.parse_bt_compat_input_report,
        rep_mod.parse_bt_input_report, rep_mod.parse_feature_firmware_info,
        rep_mod.parse_feature_pairing_info, calib_mod.parse_feature_calibration,
        trig_mod.validate_raw_trigger_block,
    )
    for pfn in parsers:
        with pytest.raises(ValueError):
            pfn(rel)
    d_r = edge_mod.decode_edge_telemetry(
        rep_mod.InputState(), pid=DUALSENSE_EDGE_PID, raw_report=rel
    )
    assert d_r.active_profile_slot is None and d_r.left_trigger_stop == "unsupported"
@allow_mock("WAIVER-048")
@pytest.mark.unit
def test_r2_mock_and_transport_contract_parity_type_bounds_and_wire_invariants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """[P2-2] Strict types, buttons_0 mask, calibration memoryview validation, eager mode check."""
    mock = MockDualSenseTransport(wire_mode="usb")
    cols = ("lx", "ly", "rx", "ry", "l2", "r2", "buttons_0", "buttons_1", "dpad", "battery_percent")
    for name in cols:
        for bad in (float("nan"), float("inf"), -float("inf"), 1.5, True, False, "7"):
            with pytest.raises(TypeError):
                mock.set_simulated_input(**{name: cast(Any, bad)})
    assert (
        mock.set_simulated_input(buttons_0=0xFF).buttons_0 == 0xF0
        and mock.set_simulated_input(buttons_0=0x0F).buttons_0 == 0x00
        and mock.set_simulated_input(buttons_0=0x5A).buttons_0 == 0x50
    )
    for bad_lim in (1.5, True, False, 0, -1, "5", float("nan")):
        with pytest.raises(ValueError, match="history_limit"):
            MockDualSenseTransport(history_limit=cast(Any, bad_lim))
    mv_rel = memoryview(bytearray(41))
    mv_rel.release()
    for bad_mv in (
        memoryview(bytearray(42)).cast("H"), memoryview(bytearray(42)).cast("B", shape=(2, 21)),
        memoryview(bytearray(84))[::2], mv_rel,
    ):
        with pytest.raises(ValueError):
            mock.set_raw_imu_calibration(bad_mv)
        with pytest.raises(ValueError):
            MockDualSenseTransport(raw_imu_calibration=bad_mv)
    cal_ba = bytearray(_make_bt_calib_05())
    mock.set_raw_imu_calibration(cal_ba)
    cal_ba.append(0x00)
    monkeypatch.setattr(
        "dualsense_bridge.transport.enumerate_dualsense_hid_devices",
        lambda: (_ for _ in ()).throw(AssertionError("enum_called")),
    )
    with pytest.raises(ValueError, match="wire_mode"):
        open_transport(prefer_mock=False, mock_wire_mode="mock")
    with pytest.raises(ValueError, match="connection_mode"):
        Win32HidTransport(DeviceInfo("mock://x", SONY_VID, DUALSENSE_PID, "Mock", "mock"))
@pytest.mark.unit
def test_r2_zero_byte_read_no_drain_spin_and_high_64bit_handle_roundtrip() -> None:
    """[P2-3] Zero-byte ReadFile avoids drain spin; high 64-bit handles roundtrip untruncated."""
    tx, k32 = _open_usb()
    k32.read_queue.extend((b"", 0) for _ in range(10))
    b0 = k32.read_calls
    assert tx.read_latest_input(timeout_ms=4, max_drain=64) is None and k32.read_calls - b0 == 1
    k32.read_queue.clear()
    k32.read_queue.extend([(_make_usb_in(11), 0), (b"", 0), (_make_usb_in(22), 0)])
    b1 = k32.read_calls
    st1 = tx.read_latest_input(timeout_ms=4, max_drain=64)
    st2 = tx.read_input(timeout_ms=4)
    assert st1 and st1.lx == 11 and k32.read_calls - b1 == 3 and st2 and st2.lx == 22
    tx.close()
    h_di, h_ef = 0x00007FFFDEAD0001, 0xFFFF0000BEEF0001
    h_of, h_re, h_we = 0x00007FFFDEAD0002, 0xFFFF0000BEEF0002, 0xFFFF0000BEEF0003
    assert _Overlapped(hEvent=h_re).hEvent == h_re
    libs64, hid_seen, k32_64, di_seen = _make_libs(
        paths=[r"\\?\hid#vid_054c&pid_0ce6#hi64"],
        handle_seq=[h_ef, h_of, h_re, h_we], dev_info_h=h_di,
    )
    found = _enumerate_dualsense_with_libs(libs64)
    assert len(found) == 1 and all(h == h_di for h in di_seen) and h_ef in hid_seen
    tx64 = Win32HidTransport(found[0], libs=libs64)
    tx64.open()
    assert tx64._session is not None
    assert (tx64._session.handle, tx64._session.read_event, tx64._session.write_event) == (
        h_of,
        h_re,
        h_we,
    )
    k32_64.read_queue.append((_make_usb_in(99), 0))
    st64 = tx64.read_input(timeout_ms=4)
    assert st64 is not None and st64.lx == 99
    tx64.send_output(rep_mod.OutputCommand(motor_left=40))
    tx64.close()
    assert set(k32_64.closed_handles) == {h_ef, h_of, h_re, h_we}
    assert all(h > 0xFFFFFFFF for h in k32_64.seen_handles) and not k32_64.open_handles
@allow_mock("WAIVER-047")
def _run_bt_storm(tx_b: Win32HidTransport, k32_b: _FakeK32, cmd: rep_mod.OutputCommand) -> None:
    stop, errs = threading.Event(), list[BaseException]()
    def _loop(fn: Callable[[], object]) -> None:
        while not stop.is_set():
            try:
                fn()
            except OSError:
                return
            except BaseException as exc:
                errs.append(exc)
                return
    ops: tuple[Callable[[], object], ...] = (
        lambda: tx_b.read_input(timeout_ms=1), lambda: tx_b.send_output(cmd),
        lambda: tx_b.send_bt_haptics(bytes(64)),
        lambda: tx_b._get_feature_report_overlapped(0x05, 41),
    )
    threads = [threading.Thread(target=_loop, args=(op,)) for op in ops]
    for t in threads:
        t.start()
    time.sleep(0.015)
    k32_b.write_err = 1167
    time.sleep(0.025)
    stop.set()
    for t in threads:
        t.join(2.0)
    assert not errs and all(not t.is_alive() for t in threads)
@pytest.mark.unit
def test_r2_small_caps_framing_and_concurrent_read_write_haptics_disconnect_storm() -> None:
    """[FIX-01] Oversized fail-fast + short-report WriteFile completions + 4-thread BT storm."""
    # USB 64B caps with 48B report: short-report 48/64 passes, 47/64 & 65/64 fail!
    tx_u, k32_u = _open_usb(64, 64)
    k32_u.read_queue.append((_make_usb_in(180), 0))
    st_u = tx_u.read_input(timeout_ms=4)
    assert st_u is not None and st_u.lx == 180
    u_trig = trig_mod.TriggerEffect(mode="weapon", position=2, end_position=5, strength=6)
    k32_u.write_reported_len = 48  # Real hidusb.sys returns 48 for 64B-padded 0x02
    tx_u.send_output(rep_mod.OutputCommand(right_trigger=u_trig))
    assert len(k32_u.written[-1]) == 64
    _assert_wire_frame_safe(k32_u.written[-1], is_bt=False)
    for bad_usb_n in (47, 65):
        k32_u.write_reported_len = bad_usb_n
        with pytest.raises(OSError, match="WriteFile failed"):
            tx_u.send_output(rep_mod.OutputCommand(right_trigger=u_trig))
    k32_u.write_reported_len = None
    tx_u.close()

    # BT caps out_l=48 (< 78B 0x31) fails fast BEFORE WriteFile!
    libs_48, _, k32_48, _ = _make_libs(in_l=10, out_l=48, feat_l=16)
    tx_48 = Win32HidTransport(_bt_dev(), libs=libs_48)
    with pytest.raises(OSError, match="OutputReportByteLength"):
        tx_48.open()
    assert k32_48.write_calls == 0 and not tx_48.is_connected and not k32_48.open_handles

    # BT caps out_l=78 allows 78B 0x31 but fails fast on 142B 0x32 prime/haptics BEFORE WriteFile
    libs_78, _, k32_78, _ = _make_libs(in_l=78, out_l=78, feat_l=64)
    tx_78 = Win32HidTransport(_bt_dev(), libs=libs_78)
    tx_78.open()
    writes_after_open = k32_78.write_calls
    with pytest.raises(OSError, match="OutputReportByteLength"):
        tx_78.prime_bt_audio()
    with pytest.raises(OSError, match="OutputReportByteLength"):
        tx_78.send_bt_haptics(bytes(64))
    assert k32_78.write_calls == writes_after_open
    tx_78.close()

    # Valid BT caps out_l=547: short-report 78/547 & 142/547 succeed, 77/141/548 fail!
    libs_b, _, k32_b, _ = _make_libs(in_l=10, out_l=547, feat_l=16)
    k32_b.write_reported_len = 78  # Real hidbth.sys completion for 78B 0x31 LIGHT_OUT
    tx_b = Win32HidTransport(_bt_dev(), libs=libs_b)
    tx_b.open()
    assert tx_b.raw_imu_calibration is not None and len(tx_b.raw_imu_calibration) == 41
    assert tx_b._bt_seq == 1
    k32_b.read_queue.extend((_make_bt_in(120 + (i % 50), seq=i & 0xF), 0) for i in range(40))
    k32_b.write_reported_len = 142  # Real hidbth.sys completion for 142B 0x32 prime
    prime_raw = tx_b.prime_bt_audio()
    assert len(prime_raw) == 142 and (prime_raw[1] >> 4) == 1 and tx_b._bt_seq == 2
    for bad_hap_n in (141, 548):
        k32_b.write_reported_len = bad_hap_n
        with pytest.raises(OSError, match="WriteFile failed"):
            tx_b.send_bt_haptics(bytes(64))
    k32_b.write_reported_len = 77
    with pytest.raises(OSError, match="WriteFile failed"):
        tx_b.send_output(rep_mod.OutputCommand())
    k32_b.write_reported_len = None
    t_cmd = rep_mod.OutputCommand(
        left_trigger=trig_mod.TriggerEffect(mode="feedback", position=2, strength=5)
    )
    _run_bt_storm(tx_b, k32_b, t_cmd)
    assert not k32_b.handle_closed_during_io and not tx_b.is_connected and not k32_b.open_handles
    k32_b.write_err = 0
    tx_b.open()
    assert tx_b.is_connected and tx_b._bt_seq == 1
    out2, hap2 = tx_b.send_output(t_cmd), tx_b.send_bt_haptics(bytes(64))
    assert len(out2) == 78 and (out2[1] >> 4) == 1 and len(hap2) == 142 and hap2[10] == 0
    for wire in k32_b.written:
        _assert_wire_frame_safe(wire, is_bt=True)
    tx_b.close()
    assert not k32_b.open_handles and not k32_b.double_closes


@pytest.mark.unit
def test_wave1_overlapped_get_last_error_ki_and_reap_quarantine_pin() -> None:
    """[FIX-02] BaseException in get_last_error() reaps IRP; nested KI in reap pins buffers."""
    libs, _, k32, _ = _make_libs(in_l=64, out_l=48, feat_l=64)
    raise_on_gle = False

    def _gle() -> int:
        if raise_on_gle:
            raise KeyboardInterrupt("gle_ki")
        return k32.last_error

    libs_ki = _Win32HidLibs(libs.setupapi, libs.hid, k32, _gle)
    tx = Win32HidTransport(_usb_dev(), libs=libs_ki)
    tx.open()

    # 1. BaseException during get_last_error() after pending ReadFile STILL cancels & reaps IRP!
    k32.read_queue.append((_make_usb_in(55), 997))
    k32.cancel_calls.clear()
    k32.get_ol_waits.clear()
    raise_on_gle = True
    with pytest.raises(KeyboardInterrupt, match="gle_ki"):
        tx.read_input(timeout_ms=5)
    raise_on_gle = False
    assert not k32.pending_irp_active
    assert k32.cancel_calls and k32.cancel_calls[-1][1] is True
    assert k32.get_ol_waits and k32.get_ol_waits[-1] is True

    # 2. Nested BaseException during blocking reap quarantines (ol, buf) AND (handle, read_event)
    assert tx._session is not None
    orig_h, orig_r, orig_w = tx._session.handle, tx._session.read_event, tx._session.write_event
    pins_before = len(_ORPHANED_IRP_PINS)
    k32.read_queue.append((_make_usb_in(77), 997))
    k32.on_wait = lambda _e, _t: (_ for _ in ()).throw(KeyboardInterrupt("outer_wait"))
    k32.on_get_ol = lambda _h, _o, _np, _w: (_ for _ in ()).throw(KeyboardInterrupt("nested_reap"))
    try:
        with pytest.raises(KeyboardInterrupt, match="nested_reap"):
            tx.read_input(timeout_ms=5)
        assert len(_ORPHANED_IRP_PINS) == pins_before + 1
        pinned_ol, pinned_buf = _ORPHANED_IRP_PINS[-1]
        assert isinstance(pinned_ol, _Overlapped) and pinned_buf is not None
        # B1 / V2: session retired & detached, (handle, read_event) quarantined, write_event closed
        assert not tx.is_connected and tx._session is None and tx.raw_imu_calibration is None
        assert orig_h in k32.open_handles and orig_r in k32.open_handles
        assert orig_w in k32.closed_handles and orig_w not in k32.open_handles
        # Subsequent read_input MUST NOT reuse quarantined read_event
        resets_before = k32.reset_calls
        assert tx.read_input(timeout_ms=5) is None
        assert k32.reset_calls == resets_before
    finally:
        # Clean up test pin so test isolation holds
        del _ORPHANED_IRP_PINS[pins_before:]
        k32.on_wait = None
        k32.on_get_ol = None
        tx.close()
    assert k32.open_handles == {orig_h, orig_r}
    assert orig_h not in k32.closed_handles and orig_r not in k32.closed_handles
    assert not k32.double_closes and not tx._retiring_sessions


def _make_signal_wait(
    entered: threading.Event, release: threading.Event, result: int = 258
) -> Callable[[int, int], int]:
    def _wait(_ev: int, _tmo: int) -> int:
        entered.set()
        release.wait(1.0)
        return result

    return _wait


def _make_signal_cancel(release: threading.Event) -> Callable[[int, Any], bool]:
    def _cancel(_h: int, ol_p: Any) -> bool:
        if ol_p is None:
            release.set()
        return True

    return _cancel


@pytest.mark.unit
def test_v1_close_during_open_aborts_immediately_without_zombie_ioctls_usb_and_bt() -> None:
    """[V1 | R2-V1 2A + B2] close() during open() aborts immediately; zero 0x20/0x05 zombies."""
    # 1. USB open(): close() during Feature 0x09 aborts without issuing 0x20 or 0x05!
    libs_u, _, k32_u, _ = _make_libs(in_l=64, out_l=48, feat_l=64)
    k32_u.ioctl_pending = True
    tx_u = Win32HidTransport(_usb_dev(), libs=libs_u)
    in_09, cancel_seen = threading.Event(), threading.Event()
    k32_u.on_wait = _make_signal_wait(in_09, cancel_seen)
    k32_u.on_cancel = _make_signal_cancel(cancel_seen)
    errs_u: list[BaseException] = []
    t_open_u = threading.Thread(target=lambda: _capture_exc(tx_u.open, errs_u))
    t_open_u.start()
    assert in_09.wait(1.0)
    tx_u.close()
    t_open_u.join(2.0)
    assert not t_open_u.is_alive() and len(errs_u) == 1 and isinstance(errs_u[0], OSError)
    assert k32_u.ioctl_rids == [0x09]
    assert not tx_u.is_connected and not k32_u.open_handles and not k32_u.double_closes
    assert not k32_u.cancel_on_closed and not k32_u.handle_closed_during_io

    # 2. BT open(): close() during Feature 0x05 aborts without LIGHT_OUT, 0x09, or 0x20!
    libs_b, _, k32_b, _ = _make_libs(in_l=78, out_l=547, feat_l=64)
    k32_b.ioctl_pending = True
    tx_b = Win32HidTransport(_bt_dev(), libs=libs_b)
    in_bt05, cancel_bt = threading.Event(), threading.Event()
    k32_b.on_wait = _make_signal_wait(in_bt05, cancel_bt)
    k32_b.on_cancel = _make_signal_cancel(cancel_bt)
    errs_b: list[BaseException] = []
    t_open_b = threading.Thread(target=lambda: _capture_exc(tx_b.open, errs_b))
    t_open_b.start()
    assert in_bt05.wait(1.0)
    tx_b.close()
    t_open_b.join(2.0)
    assert not t_open_b.is_alive() and len(errs_b) == 1 and isinstance(errs_b[0], OSError)
    assert k32_b.ioctl_rids == [0x05] and k32_b.write_calls == 0
    assert not tx_b.is_connected and not k32_b.open_handles and not k32_b.double_closes
    assert not k32_b.cancel_on_closed

    # 3. BT open(): close() during LIGHT_OUT WriteFile aborts before 0x09 / 0x20!
    libs_l, _, k32_l, _ = _make_libs(in_l=78, out_l=547, feat_l=64)
    k32_l.write_pending = True
    tx_l = Win32HidTransport(_bt_dev(), libs=libs_l)
    in_lo, cancel_lo = threading.Event(), threading.Event()
    k32_l.on_wait = _make_signal_wait(in_lo, cancel_lo)
    k32_l.on_cancel = _make_signal_cancel(cancel_lo)
    errs_l: list[BaseException] = []
    t_open_l = threading.Thread(target=lambda: _capture_exc(tx_l.open, errs_l))
    t_open_l.start()
    assert in_lo.wait(1.0)
    tx_l.close()
    t_open_l.join(2.0)
    assert not t_open_l.is_alive() and len(errs_l) == 1 and isinstance(errs_l[0], OSError)
    assert k32_l.ioctl_rids == [0x05] and k32_l.write_calls == 1
    assert not tx_l.is_connected and not k32_l.open_handles and not k32_l.double_closes


@pytest.mark.unit
def test_v1_cancel_io_ex_never_races_close_handle_during_open_unwind_or_drain(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """[V1 | R2-V1 Probe 2B] active_cancels gates CloseHandle; zero CancelIoEx on closed handle."""
    # 1. Hold close()'s CancelIoEx past _wait_session_cancels while open() unwinds!
    libs, _, k32, _ = _make_libs(in_l=64, out_l=48, feat_l=64)
    k32.ioctl_pending = True
    tx = Win32HidTransport(_usb_dev(), libs=libs)
    in_09 = threading.Event()
    in_close_cancel = threading.Event()
    release_close_cancel = threading.Event()
    open_unwound = threading.Event()

    def _on_wait(_ev: int, _tmo: int) -> int:
        in_09.set()
        in_close_cancel.wait(1.0)
        return 258

    def _on_cancel(h: int, ol_p: Any) -> bool:
        if ol_p is None and not in_close_cancel.is_set():
            in_close_cancel.set()
            # Stay inside CancelIoEx even AFTER open() finishes unwinding (> 50ms wait)!
            open_unwound.wait(1.0)
            release_close_cancel.wait(1.0)
            assert h in k32.open_handles, "handle MUST stay open while CancelIoEx is active!"
        return True

    k32.on_wait = _on_wait
    k32.on_cancel = _on_cancel
    errs: list[BaseException] = []

    def _run_open() -> None:
        _capture_exc(tx.open, errs)
        open_unwound.set()

    t_open = threading.Thread(target=_run_open)
    t_close = threading.Thread(target=tx.close)
    t_open.start()
    assert in_09.wait(1.0)
    t_close.start()
    assert open_unwound.wait(1.5)
    # Device handle stays open while CancelIoEx is still executing; events already closed!
    assert len(k32.open_handles) == 1
    release_close_cancel.set()
    t_open.join(2.0)
    t_close.join(2.0)
    assert not t_open.is_alive() and not t_close.is_alive()
    assert len(errs) == 1 and isinstance(errs[0], OSError)
    assert not k32.cancel_on_closed and not k32.handle_closed_during_io
    assert not k32.open_handles and not k32.double_closes and not tx._retiring_sessions

    # 2. Drain timeout with active_cancels > 0 skips CloseHandle(handle) and logs cancel drain error
    tx2, k32_2 = _open_usb()
    tx2._close_drain_timeout_s = 0.04
    assert tx2._session is not None
    sess2 = tx2._session
    sess2.active_cancels = 1
    with caplog.at_level("ERROR"):
        tx2.close()
    assert "cancel drain timed out" in caplog.text
    assert sess2.handle in k32_2.open_handles
    assert sess2.read_event in k32_2.closed_handles and sess2.write_event in k32_2.closed_handles
    assert not k32_2.cancel_on_closed
    sess2.active_cancels = 0
    tx2.close()
    assert not k32_2.open_handles and not k32_2.double_closes and not tx2._retiring_sessions


@pytest.mark.unit
def test_v2_timeout_single_ki_retries_reap_cleanly_and_write_open_orphan_quarantine() -> None:
    """[V2 | R2-V2 1B + B1] Single KI on timeout retries reap; write/open orphan quarantines."""
    # 1. Single KI during CancelIoEx on WAIT_TIMEOUT retries CancelIoEx + GetOverlappedResult(True)!
    tx, k32 = _open_usb()
    pins_before = len(_ORPHANED_IRP_PINS)
    k32.read_queue.append((_make_usb_in(42), 997))
    k32.wait_result = 258
    cancel_attempts = 0

    def _ki_first_cancel(_h: int, _ol: Any) -> bool:
        nonlocal cancel_attempts
        cancel_attempts += 1
        if cancel_attempts == 1:
            raise KeyboardInterrupt("timeout_cancel_ki_once")
        return True

    k32.on_cancel = _ki_first_cancel
    k32.get_ol_waits.clear()
    with pytest.raises(KeyboardInterrupt, match="timeout_cancel_ki_once"):
        tx.read_input(timeout_ms=5)
    k32.on_cancel = None
    assert cancel_attempts == 2
    assert k32.get_ol_waits and k32.get_ol_waits[-1] is True
    assert not k32.pending_irp_active
    assert len(_ORPHANED_IRP_PINS) == pins_before
    assert tx.is_connected  # Clean reap did NOT quarantine or break the session!
    tx.close()
    assert not k32.open_handles

    # 2. Nested KI during send_output reap quarantines (handle, write_event) and closes read_event!
    tx_w, k32_w = _open_usb()
    assert tx_w._session is not None
    wh, wr, ww = tx_w._session.handle, tx_w._session.read_event, tx_w._session.write_event
    pins_w = len(_ORPHANED_IRP_PINS)
    k32_w.write_pending = True
    k32_w.on_wait = lambda _e, _t: (_ for _ in ()).throw(KeyboardInterrupt("w_outer"))
    k32_w.on_get_ol = lambda _h, _o, _np, _w: (_ for _ in ()).throw(KeyboardInterrupt("w_nested"))
    try:
        with pytest.raises(KeyboardInterrupt, match="w_nested"):
            tx_w.send_output(rep_mod.OutputCommand(motor_left=30))
        assert len(_ORPHANED_IRP_PINS) == pins_w + 1
        assert not tx_w.is_connected and tx_w._session is None
        assert wh in k32_w.open_handles and ww in k32_w.open_handles
        assert wr in k32_w.closed_handles and wr not in k32_w.open_handles
        resets_w = k32_w.reset_calls
        with pytest.raises(OSError, match="not open"):
            tx_w.send_output(rep_mod.OutputCommand(motor_left=10))
        assert k32_w.reset_calls == resets_w
    finally:
        del _ORPHANED_IRP_PINS[pins_w:]
        k32_w.on_wait = None
        k32_w.on_get_ol = None
        tx_w.close()
    assert k32_w.open_handles == {wh, ww} and not k32_w.double_closes

    # 3. Nested KI during open() Feature 0x09 reap quarantines (handle, write_event)
    libs_o, _, k32_o, _ = _make_libs(in_l=64, out_l=48, feat_l=64)
    k32_o.ioctl_pending = True
    k32_o.on_wait = lambda _e, _t: (_ for _ in ()).throw(KeyboardInterrupt("o_outer"))
    k32_o.on_get_ol = lambda _h, _o, _np, _w: (_ for _ in ()).throw(KeyboardInterrupt("o_nested"))
    tx_o = Win32HidTransport(_usb_dev(), libs=libs_o)
    pins_o = len(_ORPHANED_IRP_PINS)
    try:
        with pytest.raises(KeyboardInterrupt, match="o_nested"):
            tx_o.open()
        assert len(_ORPHANED_IRP_PINS) == pins_o + 1
        assert not tx_o.is_connected and tx_o._session is None and tx_o._opening_session is None
        # read_event closed; (handle, write_event) quarantined and remain open!
        assert len(k32_o.closed_handles) == 1 and len(k32_o.open_handles) == 2
    finally:
        del _ORPHANED_IRP_PINS[pins_o:]
        k32_o.on_wait = None
        k32_o.on_get_ol = None
        tx_o.close()
    assert len(k32_o.open_handles) == 2 and not k32_o.double_closes and not tx_o._retiring_sessions


@pytest.mark.unit
def test_v3_drain_base_exception_detaches_session_and_calibration_and_reaps_on_io_exit() -> None:
    """[V3 | B4] KI during close() drain detaches _session/_raw_imu_calibration; IO exit reaps."""
    tx, k32 = _open_usb()
    assert tx._session is not None and tx.raw_imu_calibration is not None
    orig_h, orig_r, orig_w = tx._session.handle, tx._session.read_event, tx._session.write_event
    in_read, release_read = threading.Event(), threading.Event()
    k32.on_wait = _make_signal_wait(in_read, release_read)
    t_read = threading.Thread(target=lambda: tx.read_input(timeout_ms=50))
    t_read.start()
    assert in_read.wait(1.0)
    cancel_count = 0

    def _ki_during_drain(_h: int, _ol: Any) -> bool:
        nonlocal cancel_count
        cancel_count += 1
        if cancel_count == 2:
            raise KeyboardInterrupt("drain_ki")
        return True

    k32.on_cancel = _ki_during_drain
    with pytest.raises(KeyboardInterrupt, match="drain_ki"):
        tx.close()
    # Immediately detached even though drain was interrupted by KeyboardInterrupt!
    assert tx._session is None and tx.raw_imu_calibration is None and not tx.is_connected
    k32.on_cancel = None
    release_read.set()
    t_read.join(2.0)
    assert not t_read.is_alive()
    assert set(k32.closed_handles) == {orig_h, orig_r, orig_w}
    assert not k32.open_handles and not k32.double_closes and not tx._retiring_sessions
    assert tx._session is None and tx.raw_imu_calibration is None


@pytest.mark.unit
def test_v4_zero_pii_error_sanitizer_and_device_info_control_char_hardening() -> None:
    """[V4 | R2-V4 4 + B3] Zero-PII case-insensitive/underscore/path/UNC/NT & control chars."""
    dev = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#aabbccddeeff",
        vid=SONY_VID,
        pid=DUALSENSE_PID,
        product_name="DualSense",
        connection_mode="bluetooth",
        serial="AABBCCDDEEFF",
        mac_address="11:22:33:44:55:66",
    )
    probes: tuple[tuple[OSError, DeviceInfo | None, tuple[str, ...]], ...] = (
        (
            OSError("BT device dev_aabbccddeeff_c00000000 failed"),
            dev,
            ("aabbccddeeff", "AABBCCDDEEFF"),
        ),
        (
            OSError("Open failed for serial A1B2C3D4"),
            DeviceInfo("mock://x", SONY_VID, DUALSENSE_PID, "DS5", "usb", serial="a1b2c3d4"),
            ("A1B2C3D4", "a1b2c3d4"),
        ),
        (OSError("link_aa:bb:cc:dd:ee:ff_err"), None, ("aa:bb:cc:dd:ee:ff",)),
        (
            OSError(r"BT radio failed on BTHENUM\Dev_A1B2C3D4E5F6\7&1234"),
            None,
            ("BTHENUM", "A1B2C3D4E5F6"),
        ),
        (
            OSError(r"USB\VID_054C&PID_0CE6\SONY99887766 failed"),
            None,
            ("SONY99887766", r"USB\VID"),
        ),
        (
            OSError(r"BTHLE\Dev_001122334455\8&99 and BTH#MS_BTHBRB#ffeeddccbbaa"),
            None,
            ("BTHLE", "001122334455", "ffeeddccbbaa"),
        ),
        (
            OSError(r"Cannot load C:\Users\Alice\Downloads\hid.dll"),
            None,
            (r"C:\Users", "Alice", "hid.dll"),
        ),
        (
            OSError(r"Cannot open \\fileserver\share\Alice\hid.dll"),
            None,
            ("fileserver", "Alice"),
        ),
        (
            OSError(r"NT open failed on \??\HID#VID_054C&PID_0CE6#1234"),
            None,
            (r"\??\HID", "VID_054C"),
        ),
    )
    for exc, info, forbidden in probes:
        scrubbed = _sanitize_transport_error(exc, info)
        for leak in forbidden:
            assert leak not in scrubbed, f"Leaked {leak!r} in {scrubbed!r}"

    # Whitespace-only serial must NOT corrupt spaces in error messages or return "<redacted>"
    ws_dev = DeviceInfo(
        path="   ",
        vid=SONY_VID,
        pid=DUALSENSE_PID,
        product_name="DS5",
        connection_mode="usb",
        serial="   ",
    )
    assert _redact_serial("   ") == "" and _redact_serial("\t\n") == ""
    assert _redact_path("   ") == ""
    assert _sanitize_transport_error(OSError("error   code 5"), ws_dev) == "OSError: error   code 5"

    # DeviceInfo.to_public_dict() and __repr__() strip ANSI/control chars on public fields + mock
    dirty = DeviceInfo(
        path="mock://evil\x1b[31m\n ",
        vid=SONY_VID,
        pid=DUALSENSE_PID,
        product_name=" DS5\x1b[31m\nINJ\r ",
        connection_mode="mock",
        serial="   ",
        mac_address="AA:BB:CC:DD:EE:FF",
        firmware_version=" 0x0102\x07 ",
        update_version="\x1b[0m0004 ",
        hardware_info=" 0x0405\x00",
        build_date=" Jan\x1b]0;pwn\x07 2026 ",
    )
    pub = dirty.to_public_dict()
    rep = repr(dirty)
    assert pub["path"] == "mock://evil"
    assert pub["product_name"] == "DS5INJ"
    assert pub["serial"] == ""
    assert pub["mac_address"] == "AA:BB:CC:**:**:FF"
    assert pub["firmware_version"] == "0x0102"
    assert pub["update_version"] == "0004"
    assert pub["hardware_info"] == "0x0405"
    assert pub["build_date"] == "Jan 2026"
    for bad_seq in ("\x1b", "\x07", "\x00", "\n", "\r", "pwn"):
        assert bad_seq not in str(pub)
        assert bad_seq not in rep


@pytest.mark.unit
def test_v5_hung_retired_writer_does_not_block_reopen_or_corrupt_new_session_seq() -> None:
    """[V5] Per-session write_lock: hung retired writer cannot block open() or corrupt new seq."""
    libs, _, k32, _ = _make_libs(in_l=78, out_l=547, feat_l=64)
    tx = Win32HidTransport(_bt_dev(), libs=libs)
    tx._close_drain_timeout_s = 0.04
    tx.open()
    assert tx._session is not None and tx._bt_seq == 1
    s1 = tx._session
    s1_h, s1_r, s1_w = s1.handle, s1.read_event, s1.write_event

    in_s1_write, release_s1_write = threading.Event(), threading.Event()
    k32.write_pending = True

    def _hang_s1_only(ev: int, _tmo: int) -> int:
        if ev == s1_w:
            in_s1_write.set()
            release_s1_write.wait(2.0)
            return 0  # Simulate late completion right after unblock!
        return 0

    k32.on_wait = _hang_s1_only
    w1_errs: list[BaseException] = []
    t_w1 = threading.Thread(
        target=lambda: _capture_exc(lambda: tx.send_output(rep_mod.OutputCommand()), w1_errs)
    )
    t_w1.start()
    assert in_s1_write.wait(1.0)

    # First close times out draining s1 (closes s1.read_event, leaves s1.handle & s1.write_event)
    tx.close()
    assert s1_r in k32.closed_handles and s1_h in k32.open_handles and s1_w in k32.open_handles

    # Reopen MUST succeed immediately without blocking on s1.write_lock or another full drain!
    k32.write_pending = False
    t0 = time.monotonic()
    tx.open()
    elapsed = time.monotonic() - t0
    assert elapsed < 0.3 and tx.is_connected and tx._session is not None and tx._session is not s1
    assert tx._bt_seq == 1
    # Writes on new session s2 succeed immediately while s1 writer is STILL hung!
    out2 = tx.send_output(rep_mod.OutputCommand(motor_left=25))
    assert (out2[1] >> 4) == 1 and tx._bt_seq == 2

    # Release hung retired s1 writer -> late completion MUST NOT corrupt s2._bt_seq and reaps s1!
    release_s1_write.set()
    t_w1.join(2.0)
    assert not t_w1.is_alive()
    assert tx._bt_seq == 2 and tx.is_connected
    assert s1_h in k32.closed_handles and s1_w in k32.closed_handles
    tx.close()
    assert not k32.open_handles and not k32.double_closes and not tx._retiring_sessions
