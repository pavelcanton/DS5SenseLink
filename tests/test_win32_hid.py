# ruff: noqa: N802
"""Unit tests for overlapped Win32HidTransport (USB, BT 0x05 IOCTL, 547B pad, race safety)."""

from __future__ import annotations

import ctypes
import threading
import time
from ctypes import wintypes
from typing import Any

import pytest

from dualsense_bridge.protocol.constants import (
    BT_CRC_SEED_INPUT,
    BT_CRC_SEED_OUTPUT,
    DUALSENSE_PID,
    LIGHTBAR_SETUP_LIGHT_OUT,
    SONY_VID,
    USB_INPUT_REPORT_SIZE,
    ValidFlag2,
)
from dualsense_bridge.protocol.crc32 import append_bt_crc32, verify_bt_crc32
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport import open_transport
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.win32_hid import (
    _ERROR_IO_PENDING,
    _HIDP_STATUS_SUCCESS,
    _IOCTL_HID_GET_FEATURE,
    _WAIT_OBJECT_0,
    _WAIT_TIMEOUT,
    Win32HidTransport,
    _HidpCaps,
    _Win32HidLibs,
)


class _FakeHidDll:
    def __init__(self, *, in_len: int, out_len: int, feature_len: int = 64) -> None:
        self.in_len = in_len
        self.out_len = out_len
        self.feature_len = feature_len
        self.sync_get_feature_calls = 0
        self.freed_preparsed = 0

    def HidD_GetPreparsedData(self, _handle: int, ptr_out: Any) -> bool:
        ctypes.cast(ptr_out, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x1234
        return True

    def HidP_GetCaps(self, _preparsed: Any, caps_ptr: Any) -> int:
        caps = ctypes.cast(caps_ptr, ctypes.POINTER(_HidpCaps)).contents
        caps.UsagePage = 0x01
        caps.Usage = 0x05
        caps.InputReportByteLength = self.in_len
        caps.OutputReportByteLength = self.out_len
        caps.FeatureReportByteLength = self.feature_len
        return _HIDP_STATUS_SUCCESS

    def HidD_FreePreparsedData(self, _preparsed: Any) -> bool:
        self.freed_preparsed += 1
        return True

    def HidD_GetFeature(self, _handle: int, _buf_ptr: Any, _length: int) -> bool:
        # Must NOT be called on overlapped handles!
        self.sync_get_feature_calls += 1
        return False


class _FakeKernel32:
    def __init__(self, *, min_feature_len: int = 64) -> None:
        self.min_feature_len = min_feature_len
        self.next_handle = 100
        self.closed_handles: list[int] = []
        self.open_handles: set[int] = set()
        self.written_buffers: list[bytes] = []
        self.read_queue: list[tuple[bytes, int]] = []
        self.feature_ioctls: list[tuple[int, int, int, bool]] = []
        self.last_error = 0
        self.wait_result = _WAIT_OBJECT_0
        self.cancel_calls = 0
        self.pending_read_payload: bytes | None = None
        self.pending_write_size: int | None = None
        self.pending_ioctl_size: int | None = None
        self.write_error: int | None = None
        self.write_pending_once = False
        self.ioctl_pending_once = False
        self.ioctl_error: int | None = None
        self.fail_event_call: int | None = None
        self.event_calls = 0
        self.open_flags: list[int] = []
        self.block_wait_event: threading.Event | None = None
        self.wait_entered_event: threading.Event | None = None
        self.handle_closed_during_io = False

    def CreateFileW(
        self,
        _path: str,
        _access: int,
        _share: int,
        _sec: object,
        _disp: int,
        flags: int,
        _tmpl: object,
    ) -> int:
        self.open_flags.append(flags)
        self.next_handle += 1
        self.open_handles.add(self.next_handle)
        return self.next_handle

    def CreateEventW(self, _sec: object, _manual: bool, _init: bool, _name: object) -> int:
        self.event_calls += 1
        if self.fail_event_call is not None and self.event_calls == self.fail_event_call:
            self.last_error = 8  # ERROR_NOT_ENOUGH_MEMORY
            return 0
        self.next_handle += 1
        self.open_handles.add(self.next_handle)
        return self.next_handle

    def ResetEvent(self, _event: int) -> bool:
        return True

    def CloseHandle(self, handle: int) -> bool:
        h = int(handle)
        self.closed_handles.append(h)
        self.open_handles.discard(h)
        return True

    def DeviceIoControl(
        self,
        handle: int,
        ioctl_code: int,
        _in_buf: Any,
        _in_size: int,
        out_buf: Any,
        out_size: int,
        bytes_ret: Any,
        ol_ptr: Any,
    ) -> bool:
        raw = ctypes.string_at(ctypes.addressof(out_buf._obj), out_size)
        self.feature_ioctls.append((int(ioctl_code), raw[0], int(out_size), ol_ptr is not None))
        if int(handle) not in self.open_handles or ol_ptr is None:
            self.last_error = 87
            return False
        if int(ioctl_code) != _IOCTL_HID_GET_FEATURE or out_size < self.min_feature_len:
            self.last_error = 1784  # ERROR_INVALID_USER_BUFFER
            return False
        if self.ioctl_error is not None:
            self.last_error = self.ioctl_error
            return False
        if self.ioctl_pending_once:
            self.ioctl_pending_once = False
            self.pending_ioctl_size = out_size
            self.last_error = _ERROR_IO_PENDING
            return False
        ctypes.cast(bytes_ret, ctypes.POINTER(wintypes.DWORD)).contents.value = out_size
        self.last_error = 0
        return True

    def ReadFile(
        self,
        handle: int,
        buf_ptr: Any,
        size: int,
        read_out: Any,
        _ol_ptr: Any,
    ) -> bool:
        if int(handle) not in self.open_handles:
            self.handle_closed_during_io = True
            self.last_error = 6
            return False
        if not self.read_queue:
            self.last_error = _ERROR_IO_PENDING
            self.pending_read_payload = None
            return False
        payload, err = self.read_queue.pop(0)
        if err == _ERROR_IO_PENDING:
            self.last_error = _ERROR_IO_PENDING
            self.pending_read_payload = payload
            self._pending_target = (buf_ptr, size)
            return False
        if err != 0:
            self.last_error = err
            return False
        n = min(len(payload), size)
        ctypes.memmove(ctypes.addressof(buf_ptr._obj), payload, n)
        ctypes.cast(read_out, ctypes.POINTER(wintypes.DWORD)).contents.value = n
        self.last_error = 0
        return True

    def WaitForSingleObject(self, event: int, _timeout_ms: int) -> int:
        if int(event) not in self.open_handles:
            self.handle_closed_during_io = True
        if self.wait_entered_event is not None:
            self.wait_entered_event.set()
        if self.block_wait_event is not None:
            self.block_wait_event.wait(timeout=1.0)
        return self.wait_result

    def GetOverlappedResult(
        self, handle: int, _ol_ptr: Any, transferred_out: Any, _wait: bool
    ) -> bool:
        if int(handle) not in self.open_handles:
            self.handle_closed_during_io = True
            self.last_error = 6
            return False
        if self.pending_ioctl_size is not None:
            ctypes.cast(transferred_out, ctypes.POINTER(wintypes.DWORD)).contents.value = (
                self.pending_ioctl_size
            )
            self.pending_ioctl_size = None
            self.last_error = 0
            return True
        if self.pending_write_size is not None:
            ctypes.cast(transferred_out, ctypes.POINTER(wintypes.DWORD)).contents.value = (
                self.pending_write_size
            )
            self.pending_write_size = None
            self.last_error = 0
            return True
        if self.pending_read_payload is None:
            ctypes.cast(transferred_out, ctypes.POINTER(wintypes.DWORD)).contents.value = 0
            self.last_error = 995  # ERROR_OPERATION_ABORTED
            return False
        buf_ptr, size = self._pending_target
        n = min(len(self.pending_read_payload), size)
        ctypes.memmove(ctypes.addressof(buf_ptr._obj), self.pending_read_payload, n)
        ctypes.cast(transferred_out, ctypes.POINTER(wintypes.DWORD)).contents.value = n
        self.pending_read_payload = None
        return True

    def CancelIoEx(self, _handle: int, _ol_ptr: Any) -> bool:
        self.cancel_calls += 1
        if self.block_wait_event is not None:
            self.block_wait_event.set()
        return True

    def WriteFile(
        self,
        handle: int,
        buf: ctypes.Array[ctypes.c_char],
        size: int,
        written_out: Any,
        _ol_ptr: Any,
    ) -> bool:
        if int(handle) not in self.open_handles:
            self.handle_closed_during_io = True
            self.last_error = 6
            return False
        if self.write_error is not None:
            self.last_error = self.write_error
            return False
        self.written_buffers.append(buf.raw[:size])
        if self.write_pending_once:
            self.write_pending_once = False
            self.pending_write_size = size
            self.last_error = _ERROR_IO_PENDING
            return False
        ctypes.cast(written_out, ctypes.POINTER(wintypes.DWORD)).contents.value = size
        self.last_error = 0
        return True


def _make_libs(
    in_len: int, out_len: int, *, feature_len: int = 64
) -> tuple[_Win32HidLibs, _FakeHidDll, _FakeKernel32]:
    hid = _FakeHidDll(in_len=in_len, out_len=out_len, feature_len=feature_len)
    k32 = _FakeKernel32(min_feature_len=feature_len)
    libs = _Win32HidLibs(
        setupapi=None, hid=hid, kernel32=k32, get_last_error=lambda: k32.last_error
    )
    return libs, hid, k32


@pytest.mark.unit
class TestWin32HidTransportOverlapped:
    def test_usb_overlapped_read_timeout_cancel_and_unplug(self) -> None:
        libs, hid, k32 = _make_libs(in_len=64, out_len=48)
        dev = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DualSense", "usb")
        tx = Win32HidTransport(dev, libs=libs)
        tx.open()
        assert tx.is_connected is True
        assert hid.freed_preparsed == 1
        assert k32.open_flags == [0x40000000]  # FILE_FLAG_OVERLAPPED

        # 1. Immediate USB input report
        usb_in = bytearray(USB_INPUT_REPORT_SIZE)
        usb_in[0] = 0x01
        usb_in[1] = 200
        usb_in[6] = 250
        k32.read_queue.append((bytes(usb_in), 0))
        st = tx.read_input(timeout_ms=10)
        assert st is not None and st.lx == 200 and st.r2 == 250

        # 2. Overlapped ERROR_IO_PENDING completing via WaitForSingleObject
        usb_in[1] = 77
        k32.wait_result = _WAIT_OBJECT_0
        k32.read_queue.append((bytes(usb_in), _ERROR_IO_PENDING))
        st2 = tx.read_input(timeout_ms=10)
        assert st2 is not None and st2.lx == 77

        # 3. Timeout must invoke CancelIoEx before returning None
        k32.wait_result = _WAIT_TIMEOUT
        assert tx.read_input(timeout_ms=4) is None
        assert k32.cancel_calls == 1

        # 4. Output write succeeds both immediately and via ERROR_IO_PENDING (48B)
        k32.wait_result = _WAIT_OBJECT_0
        k32.write_pending_once = True
        wire = tx.send_output(
            OutputCommand(
                right_trigger=TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
            )
        )
        assert len(wire) == 48 and len(k32.written_buffers[-1]) == 48

        # 5. Sudden USB unplug (ERROR_DEVICE_NOT_CONNECTED = 1167) auto-closes cleanly
        k32.read_queue.append((b"", 1167))
        assert tx.read_input(timeout_ms=4) is None
        assert tx.is_connected is False
        assert len(k32.closed_handles) == 3  # device + read_event + write_event

    def test_bluetooth_feature_0x05_overlapped_ioctl_547b_padding_and_0x01_compat(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        libs, hid, k32 = _make_libs(in_len=78, out_len=547, feature_len=64)
        k32.ioctl_pending_once = True
        dev = DeviceInfo(
            r"\\?\hid#{00001124-0000-1000-8000-00805f9b34fb}_vid&0002054c",
            SONY_VID,
            DUALSENSE_PID,
            "DualSense BT",
            "bluetooth",
        )
        tx = Win32HidTransport(dev, libs=libs)
        tx.open()
        assert tx.output_report_length == 547
        assert tx.feature_report_length == 64
        # Must use overlapped DeviceIoControl(IOCTL_HID_GET_FEATURE) with >=64B, NEVER sync HidD!
        assert hid.sync_get_feature_calls == 0
        assert k32.feature_ioctls == [(_IOCTL_HID_GET_FEATURE, 0x05, 64, True)]

        # Init sent one-shot LIGHT_OUT reset padded to 547B
        assert len(k32.written_buffers) == 1
        init_buf = k32.written_buffers[0]
        assert len(init_buf) == 547
        assert init_buf[0] == 0x31
        assert verify_bt_crc32(init_buf[:78], seed=BT_CRC_SEED_OUTPUT) is True
        assert (init_buf[41] & ValidFlag2.LIGHTBAR_SETUP_CONTROL) != 0
        assert init_buf[44] == LIGHTBAR_SETUP_LIGHT_OUT

        # Normal BT send_output returns 78B wire report while padding WriteFile to 547B
        raw78 = tx.send_output(OutputCommand(lightbar_rgb=(10, 20, 30)))
        assert len(raw78) == 78
        assert len(k32.written_buffers[-1]) == 547
        assert verify_bt_crc32(raw78, seed=BT_CRC_SEED_OUTPUT) is True

        # BT 0x01 compatibility report preamble decoded cleanly without crashing
        compat = bytes([0x01, 55, 66, 128, 128, 0x08, 0x00, 0x00, 99, 111]) + bytes(68)
        k32.read_queue.append((compat, 0))
        st_compat = tx.read_input()
        assert st_compat is not None and st_compat.lx == 55 and st_compat.r2 == 111

        # BT 0x31 valid CRC gameplay report decoded cleanly
        gp = bytearray(74)
        gp[0] = 0x31
        gp[1] = 0x11
        gp[2] = 199
        k32.read_queue.append((append_bt_crc32(gp, seed=BT_CRC_SEED_INPUT), 0))
        st_bt = tx.read_input()
        assert st_bt is not None and st_bt.lx == 199

        # BT 0x31 corrupted CRC safely returns None instead of crashing poll loop
        bad = bytearray(append_bt_crc32(gp, seed=BT_CRC_SEED_INPUT))
        bad[10] ^= 0xFF
        k32.read_queue.append((bytes(bad), 0))
        assert tx.read_input() is None

        # Failed Feature 0x05 IOCTL logs warning instead of silently hiding error
        k32.ioctl_error = 31
        with caplog.at_level("WARNING"):
            tx.open()  # Also verifies re-opening closes prior 3 handles without leaking!
        assert any("Feature 0x05" in rec.message for rec in caplog.records)
        assert len(k32.open_handles) == 3

        # Disconnect during WriteFile closes handle and raises OSError
        k32.write_error = 1167
        with pytest.raises(OSError, match="1167"):
            tx.send_output(OutputCommand())
        assert tx.is_connected is False
        assert len(k32.open_handles) == 0

    def test_open_event_failure_leaks_zero_handles_and_concurrent_read_close_is_safe(self) -> None:
        # 1. CreateEventW failure must clean up device handle + first event handle
        libs_fail, _, k32_fail = _make_libs(in_len=64, out_len=48)
        k32_fail.fail_event_call = 2
        dev = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5", "usb")
        tx_fail = Win32HidTransport(dev, libs=libs_fail)
        with pytest.raises(OSError, match="overlapped event"):
            tx_fail.open()
        assert tx_fail.is_connected is False
        assert len(k32_fail.open_handles) == 0
        assert len(k32_fail.closed_handles) == 2

        # 2. Concurrent read_input() blocked in WaitForSingleObject + close() from another thread
        libs_race, _, k32_race = _make_libs(in_len=64, out_len=48)
        k32_race.wait_entered_event = threading.Event()
        k32_race.block_wait_event = threading.Event()
        tx_race = Win32HidTransport(dev, libs=libs_race)
        tx_race.open()
        errors: list[BaseException] = []

        def _reader() -> None:
            try:
                assert tx_race.read_input(timeout_ms=500) is None
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        t = threading.Thread(target=_reader)
        t.start()
        assert k32_race.wait_entered_event.wait(timeout=1.0)
        time.sleep(0.01)
        tx_race.close()
        t.join(timeout=2.0)

        assert not t.is_alive()
        assert not errors
        assert k32_race.handle_closed_during_io is False
        assert k32_race.cancel_calls >= 1
        assert len(k32_race.open_handles) == 0

    def test_open_transport_physical_branch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        dev = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5", "usb")
        libs, _, k32 = _make_libs(in_len=64, out_len=48)
        monkeypatch.setattr(
            "dualsense_bridge.transport.enumerate_dualsense_hid_devices", lambda: [dev]
        )
        monkeypatch.setattr(
            "dualsense_bridge.transport.win32_hid._load_win32_hid_libs", lambda: libs
        )
        tx = open_transport(prefer_mock=False)
        try:
            assert isinstance(tx, Win32HidTransport)
            assert tx.is_connected is True
        finally:
            tx.close()
        assert len(k32.open_handles) == 0
