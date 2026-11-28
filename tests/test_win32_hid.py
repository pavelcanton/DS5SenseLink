# ruff: noqa: N802
"""Unit tests for overlapped Win32HidTransport (USB, BT 0x05 IOCTL, 547B pad, race safety)."""

from __future__ import annotations

import ctypes
import sys
import threading
import time
from ctypes import wintypes
from typing import Any

import pytest

from dualsense_bridge.protocol.constants import (
    AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
    BT_CRC_SEED_INPUT,
    BT_CRC_SEED_OUTPUT,
    DUALSENSE_EDGE_PID,
    DUALSENSE_PID,
    LIGHTBAR_SETUP_LIGHT_OUT,
    SONY_VID,
    USB_INPUT_REPORT_SIZE,
    ValidFlag0,
    ValidFlag2,
)
from dualsense_bridge.protocol.crc32 import append_bt_crc32, verify_bt_crc32
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport import (
    MockDualSenseTransport,
    enumerate_dualsense_hid_devices,
    open_transport,
)
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.win32_hid import (
    _ERROR_IO_PENDING,
    _HIDP_STATUS_SUCCESS,
    _INVALID_HANDLE_VALUE,
    _IOCTL_HID_GET_FEATURE,
    _WAIT_OBJECT_0,
    _WAIT_TIMEOUT,
    Win32HidTransport,
    _build_device_info,
    _extract_interface_path,
    _HiddAttributes,
    _HidpCaps,
    _load_win32_hid_libs,
    _Overlapped,
    _query_hid_device_info,
    _read_hid_caps,
    _SpDeviceInterfaceData,
    _Win32HidLibs,
    infer_connection_mode,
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
        assert k32.feature_ioctls == [
            (_IOCTL_HID_GET_FEATURE, 0x05, 64, True),
            (_IOCTL_HID_GET_FEATURE, 0x09, 64, True),
            (_IOCTL_HID_GET_FEATURE, 0x20, 64, True),
        ]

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


class _FakeSetupApi:
    """Deterministic SetupAPI double for device interface enumeration torture tests."""

    def __init__(
        self,
        paths: list[str | None],
        *,
        dev_info_handle: int = 0x5555,
        fail_second_detail_indices: set[int] | None = None,
    ) -> None:
        self.paths = paths
        self.dev_info_handle = dev_info_handle
        self.fail_second_detail_indices = fail_second_detail_indices or set()
        self.destroyed_handles: list[int] = []
        self._last_index = -1

    def SetupDiGetClassDevsW(self, _guid: Any, _enum: Any, _hwnd: Any, _flags: int) -> int:
        return self.dev_info_handle

    def SetupDiEnumDeviceInterfaces(
        self, _dev_info: int, _dev_data: Any, _guid: Any, index: int, iface_ptr: Any
    ) -> bool:
        if index >= len(self.paths):
            return False
        self._last_index = index
        iface = ctypes.cast(iface_ptr, ctypes.POINTER(_SpDeviceInterfaceData)).contents
        iface.Flags = index
        return True

    def SetupDiGetDeviceInterfaceDetailW(
        self,
        _dev_info: int,
        iface_ptr: Any,
        detail_buf: Any,
        detail_size: int,
        needed_ptr: Any,
        _dev_data: Any,
    ) -> bool:
        idx = int(ctypes.cast(iface_ptr, ctypes.POINTER(_SpDeviceInterfaceData)).contents.Flags)
        path = self.paths[idx]
        cb_detail = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
        if path is None:
            if needed_ptr is not None:
                ctypes.cast(needed_ptr, ctypes.POINTER(wintypes.DWORD)).contents.value = cb_detail
            return False
        encoded = (path + "\x00").encode("utf-16-le")
        total = 4 + len(encoded)
        if detail_buf is None:
            if needed_ptr is not None:
                ctypes.cast(needed_ptr, ctypes.POINTER(wintypes.DWORD)).contents.value = total
            return False
        if idx in self.fail_second_detail_indices or detail_size < total:
            return False
        ctypes.memmove(ctypes.addressof(detail_buf) + 4, encoded, len(encoded))
        return True

    def SetupDiDestroyDeviceInfoList(self, dev_info: int) -> bool:
        self.destroyed_handles.append(int(dev_info))
        return True


class _EnumFakeHid(_FakeHidDll):
    """Fake HID DLL supporting per-handle attributes, caps, product & serial strings."""

    def __init__(self, devices_by_path: dict[str, dict[str, Any]]) -> None:
        super().__init__(in_len=64, out_len=48, feature_len=64)
        self.devices_by_path = devices_by_path
        self.handle_to_path: dict[int, str] = {}
        self._last_meta: dict[str, Any] = {}

    def HidD_GetHidGuid(self, guid_ptr: Any) -> None:
        del guid_ptr

    def _meta(self, handle: int) -> dict[str, Any]:
        return self.devices_by_path.get(self.handle_to_path.get(int(handle), ""), {})

    def HidD_GetAttributes(self, handle: int, attrs_ptr: Any) -> bool:
        meta = self._meta(handle)
        if not meta.get("attrs_ok", True):
            return False
        attrs = ctypes.cast(attrs_ptr, ctypes.POINTER(_HiddAttributes)).contents
        attrs.VendorID = int(meta.get("vid", SONY_VID))
        attrs.ProductID = int(meta.get("pid", DUALSENSE_PID))
        return True

    def HidD_GetPreparsedData(self, handle: int, ptr_out: Any) -> bool:
        meta = self._meta(handle)
        if not meta.get("preparsed_ok", True):
            return False
        val = int(meta.get("preparsed_val", 0x1234))
        ctypes.cast(ptr_out, ctypes.POINTER(ctypes.c_void_p)).contents.value = val
        return True

    def HidP_GetCaps(self, _preparsed: Any, caps_ptr: Any) -> int:
        # Use last opened handle's metadata if available
        meta = self._last_meta if hasattr(self, "_last_meta") else {}
        if not meta.get("caps_ok", True):
            return 0xC0110001
        caps = ctypes.cast(caps_ptr, ctypes.POINTER(_HidpCaps)).contents
        caps.UsagePage = int(meta.get("usage_page", 0x01))
        caps.Usage = int(meta.get("usage", 0x05))
        caps.InputReportByteLength = int(meta.get("in_len", self.in_len))
        caps.OutputReportByteLength = int(meta.get("out_len", self.out_len))
        caps.FeatureReportByteLength = int(meta.get("feature_len", self.feature_len))
        return _HIDP_STATUS_SUCCESS

    def HidD_GetProductString(self, handle: int, buf: Any, buf_bytes: int) -> bool:
        meta = self._meta(handle)
        prod = meta.get("product")
        if prod is None:
            return False
        encoded = (str(prod) + "\x00").encode("utf-16-le")[:buf_bytes]
        ctypes.memmove(ctypes.addressof(buf), encoded, len(encoded))
        return True

    def HidD_GetSerialNumberString(self, handle: int, buf: Any, buf_bytes: int) -> bool:
        meta = self._meta(handle)
        ser = meta.get("serial")
        if ser is None:
            return False
        encoded = (str(ser) + "\x00").encode("utf-16-le")[:buf_bytes]
        ctypes.memmove(ctypes.addressof(buf), encoded, len(encoded))
        return True


class _EnumFakeKernel32(_FakeKernel32):
    """Fake Kernel32 tracking path-to-handle bindings for SetupAPI enumeration tests."""

    def __init__(self, hid: _EnumFakeHid, fail_paths: set[str] | None = None) -> None:
        super().__init__()
        self.hid = hid
        self.fail_paths = fail_paths or set()

    def CreateFileW(
        self,
        path: str,
        access: int,
        share: int,
        sec: object,
        disp: int,
        flags: int,
        tmpl: object,
    ) -> int:
        if path in self.fail_paths:
            self.last_error = 5
            return int(_INVALID_HANDLE_VALUE or -1)
        h = super().CreateFileW(path, access, share, sec, disp, flags, tmpl)
        self.hid.handle_to_path[h] = path
        self.hid._last_meta = self.hid.devices_by_path.get(path, {})
        return h


@pytest.mark.unit
class TestTransportTortureSuite:
    """Exhaustive error-branch, enumeration, BT haptics, mock, and race torture tests."""

    def test_device_info_is_edge_and_infer_connection_mode(self) -> None:
        std = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5", "usb")
        edge = DeviceInfo(
            r"\\?\hid#{00001124-0000-1000-8000-00805F9B34FB}",
            SONY_VID,
            DUALSENSE_EDGE_PID,
            "Edge",
            "bluetooth",
            serial="ABC123",
        )
        assert std.is_edge is False and std.serial == ""
        assert edge.is_edge is True and edge.serial == "ABC123"
        assert infer_connection_mode(r"\\?\hid#vid_054c&pid_0ce6#7&123") == "usb"
        assert infer_connection_mode(r"\\?\HID#{00001124-0000-1000-8000-00805F9B34FB}_VID") == (
            "bluetooth"
        )
        assert infer_connection_mode(r"\\?\BTHENUM#dev_054c") == "bluetooth"
        assert infer_connection_mode(r"\\?\hid#bthledevice") == "bluetooth"

    def test_load_win32_hid_libs_binds_real_dll_prototypes(self) -> None:
        if sys.platform != "win32":
            pytest.skip("Windows DLL binding check only applies on win32")
        libs = _load_win32_hid_libs()
        assert libs.setupapi is not None and libs.hid is not None and libs.kernel32 is not None
        assert callable(libs.get_last_error)

    def test_hid_caps_and_enumeration_error_branches(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. _read_hid_caps failure paths: GetPreparsedData False, NULL ptr, GetCaps failure
        path_fail_prep = r"\\?\hid#fail_prep"
        path_null_prep = r"\\?\hid#null_prep"
        path_fail_caps = r"\\?\hid#fail_caps"
        path_wrong_usage = r"\\?\hid#wrong_usage"
        path_non_sony = r"\\?\hid#non_sony"
        path_bad_attrs = r"\\?\hid#bad_attrs"
        path_create_fail = r"\\?\hid#create_fail"
        path_usb_ok = r"\\?\hid#vid_054c&pid_0ce6#usb_ok"
        path_bt_edge = r"\\?\hid#bthenum_vid_054c&pid_0df2"

        meta: dict[str, dict[str, Any]] = {
            path_fail_prep: {"preparsed_ok": False, "product": "   ", "serial": None},
            path_null_prep: {"preparsed_ok": True, "preparsed_val": 0},
            path_fail_caps: {"caps_ok": False},
            path_wrong_usage: {"usage_page": 0x0C, "usage": 0x01},
            path_non_sony: {"vid": 0x045E, "pid": 0x02FF},
            path_bad_attrs: {"attrs_ok": False},
            path_usb_ok: {
                "vid": SONY_VID,
                "pid": DUALSENSE_PID,
                "product": "Wireless Controller",
                "serial": "SER-USB-01",
            },
            path_bt_edge: {
                "vid": SONY_VID,
                "pid": DUALSENSE_EDGE_PID,
                "product": None,
                "serial": "SER-EDGE-99",
            },
        }
        hid = _EnumFakeHid(meta)
        k32 = _EnumFakeKernel32(hid, fail_paths={path_create_fail})

        # Direct _read_hid_caps checks
        h1 = k32.CreateFileW(path_fail_prep, 0, 0, None, 3, 0, None)
        assert _read_hid_caps(h1, hid) is None  # type: ignore[arg-type]
        assert hid.freed_preparsed == 0

        h2 = k32.CreateFileW(path_null_prep, 0, 0, None, 3, 0, None)
        assert _read_hid_caps(h2, hid) is None  # type: ignore[arg-type]
        assert hid.freed_preparsed == 0

        h3 = k32.CreateFileW(path_fail_caps, 0, 0, None, 3, 0, None)
        assert _read_hid_caps(h3, hid) is None  # type: ignore[arg-type]
        assert hid.freed_preparsed == 1  # MUST free preparsed data even on GetCaps failure!

        # Direct _build_device_info fallback name when product is whitespace-only
        attrs_std = _HiddAttributes(Size=ctypes.sizeof(_HiddAttributes), VendorID=SONY_VID,
                                    ProductID=DUALSENSE_PID)
        info_fallback = _build_device_info(path_fail_prep, h1, attrs_std, hid)  # type: ignore[arg-type]
        assert info_fallback.product_name == "DualSense Wireless Controller"
        assert info_fallback.serial == ""

        # Direct _query_hid_device_info failure paths
        assert _query_hid_device_info(path_create_fail, hid, k32) is None  # type: ignore[arg-type]
        assert _query_hid_device_info(path_bad_attrs, hid, k32) is None  # type: ignore[arg-type]
        assert _query_hid_device_info(path_non_sony, hid, k32) is None  # type: ignore[arg-type]
        assert _query_hid_device_info(path_wrong_usage, hid, k32) is None  # type: ignore[arg-type]

        # Full enumerate_dualsense_hid_devices across mixed interfaces + detail failure
        setupapi = _FakeSetupApi(
            [None, path_create_fail, path_non_sony, path_wrong_usage, path_usb_ok, path_bt_edge],
            fail_second_detail_indices={1},
        )
        libs = _Win32HidLibs(
            setupapi=setupapi, hid=hid, kernel32=k32, get_last_error=lambda: k32.last_error
        )
        monkeypatch.setattr(
            "dualsense_bridge.transport.win32_hid._load_win32_hid_libs", lambda: libs
        )
        found = enumerate_dualsense_hid_devices()
        assert len(found) == 2
        assert found[0].path == path_usb_ok and found[0].connection_mode == "usb"
        assert found[0].product_name == "Wireless Controller" and found[0].serial == "SER-USB-01"
        assert found[1].path == path_bt_edge and found[1].connection_mode == "bluetooth"
        assert found[1].is_edge is True
        assert found[1].product_name == "DualSense Edge Wireless Controller"
        assert setupapi.destroyed_handles == [0x5555]

        # SetupDiGetClassDevsW returning INVALID_HANDLE_VALUE returns [] without destroy
        setupapi_bad = _FakeSetupApi([], dev_info_handle=int(_INVALID_HANDLE_VALUE or -1))
        libs_bad = _Win32HidLibs(
            setupapi=setupapi_bad, hid=hid, kernel32=k32, get_last_error=lambda: 0
        )
        monkeypatch.setattr(
            "dualsense_bridge.transport.win32_hid._load_win32_hid_libs", lambda: libs_bad
        )
        assert enumerate_dualsense_hid_devices() == []
        assert setupapi_bad.destroyed_handles == []

        # _extract_interface_path second-call failure returns None
        iface = _SpDeviceInterfaceData(cbSize=ctypes.sizeof(_SpDeviceInterfaceData), Flags=1)
        cb_detail = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
        assert _extract_interface_path(setupapi, 0x5555, iface, cb_detail) is None  # type: ignore[arg-type]

        # Non-win32 platform returns []
        monkeypatch.setattr(sys, "platform", "linux")
        assert enumerate_dualsense_hid_devices() == []

    def test_win32_transport_open_close_error_and_feature_edge_cases(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5", "usb")
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5 BT", "bluetooth"
        )

        # 1. Non-win32 without injected libs raises RuntimeError
        tx_linux = Win32HidTransport(dev_usb)
        monkeypatch.setattr(sys, "platform", "linux")
        with pytest.raises(RuntimeError, match="only supported on Windows"):
            tx_linux.open()
        monkeypatch.undo()
        assert tx_linux.device_info == dev_usb

        # 2. CreateFileW returning INVALID_HANDLE_VALUE raises OSError
        libs, _, k32 = _make_libs(in_len=64, out_len=48)
        monkeypatch.setattr(k32, "CreateFileW", lambda *_a: int(_INVALID_HANDLE_VALUE or -1))
        k32.last_error = 5
        tx_bad_open = Win32HidTransport(dev_usb, libs=libs)
        with pytest.raises(OSError, match="Win32 error 5"):
            tx_bad_open.open()

        # 3. First CreateEventW failing MUST preserve its error code & avoid allocating 2nd event
        libs_e1, _, k32_e1 = _make_libs(in_len=64, out_len=48)
        k32_e1.fail_event_call = 1
        orig_create_event = k32_e1.CreateEventW

        def _create_event_resets_err(*args: Any) -> int:
            res = orig_create_event(*args)
            if res:
                k32_e1.last_error = 0
            return res

        monkeypatch.setattr(k32_e1, "CreateEventW", _create_event_resets_err)
        tx_e1 = Win32HidTransport(dev_usb, libs=libs_e1)
        with pytest.raises(OSError, match="Win32 error 8"):
            tx_e1.open()
        assert len(k32_e1.open_handles) == 0
        assert k32_e1.event_calls == 1

        # 4. Unexpected exception during _query_report_lengths cleans up all 3 handles
        libs_boom, hid_boom, k32_boom = _make_libs(in_len=64, out_len=48)

        def _boom_preparsed(*_a: Any) -> bool:
            raise RuntimeError("boom")

        monkeypatch.setattr(hid_boom, "HidD_GetPreparsedData", _boom_preparsed)
        tx_boom = Win32HidTransport(dev_usb, libs=libs_boom)
        with pytest.raises(RuntimeError, match="boom"):
            tx_boom.open()
        assert tx_boom.is_connected is False
        assert len(k32_boom.open_handles) == 0

        # 5. _query_report_lengths on closed transport, caps=None, & zero caps keeps defaults
        libs_zero, hid_zero, k32_zero = _make_libs(in_len=0, out_len=0, feature_len=0)
        tx_zero = Win32HidTransport(dev_usb, libs=libs_zero)
        tx_zero._query_report_lengths()  # closed -> no-op
        tx_zero.open()
        assert tx_zero.output_report_length == 48
        assert tx_zero.feature_report_length == 64
        monkeypatch.setattr(hid_zero, "HidD_GetPreparsedData", lambda *_a: False)
        tx_zero._query_report_lengths()  # caps is None -> leaves defaults untouched
        # Double close is idempotent
        tx_zero.close()
        closed_snapshot = list(k32_zero.closed_handles)
        tx_zero.close()
        assert k32_zero.closed_handles == closed_snapshot

        # 6. _get_bt_feature_overlapped when closed MUST return (ok=False, err=6, feat_len=0)
        tx_bt_closed = Win32HidTransport(dev_bt, libs=libs_zero)
        ok, err, feat_len = tx_bt_closed._get_bt_feature_overlapped(0x05, 41)
        assert (ok, err, feat_len) == (False, 6, 0)

        # 7. BT Feature 0x05 sync success, timeout, and LIGHT_OUT OSError recovery
        libs_bt, _, k32_bt = _make_libs(in_len=78, out_len=547, feature_len=64)
        k32_bt.write_error = 5  # Transient non-disconnect error during LIGHT_OUT
        tx_bt = Win32HidTransport(dev_bt, libs=libs_bt)
        with caplog.at_level("DEBUG"):
            tx_bt.open()
        assert tx_bt.is_connected is True
        assert any("LIGHT_OUT" in r.message for r in caplog.records)
        tx_bt.close()

        # Feature 0x05 pending timeout cancels IOCTL and logs warning
        libs_to, _, k32_to = _make_libs(in_len=78, out_len=547, feature_len=64)
        k32_to.ioctl_pending_once = True
        k32_to.wait_result = _WAIT_TIMEOUT
        tx_to = Win32HidTransport(dev_bt, libs=libs_to)
        caplog.clear()
        with caplog.at_level("WARNING"):
            tx_to.open()
        assert k32_to.cancel_calls >= 1
        assert any("Win32 error 258" in r.message for r in caplog.records)
        tx_to.close()

    def test_win32_read_write_bt_haptics_and_complete_overlapped_errors(self) -> None:
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5", "usb")
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5 BT", "bluetooth"
        )

        # USB transport error branches
        libs_u, _, k32_u = _make_libs(in_len=64, out_len=48)
        tx_u = Win32HidTransport(dev_usb, libs=libs_u)
        assert tx_u.read_input() is None
        with pytest.raises(OSError, match="HID device is not open"):
            tx_u.send_output(OutputCommand())
        with pytest.raises(OSError, match="HID device is not open"):
            tx_u._write_raw_locked(bytes(48))
        with pytest.raises(RuntimeError, match="only valid on a Bluetooth"):
            tx_u.prime_bt_audio()
        with pytest.raises(RuntimeError, match="only valid on a Bluetooth"):
            tx_u.send_bt_haptics(bytes(64))
        with pytest.raises(RuntimeError, match="not open"):
            tx_u._complete_overlapped(0, None, _Overlapped(), 0, 10)

        tx_u.open()
        # Empty read, short USB read, wrong USB report ID, non-disconnect ReadFile error
        for bad_payload, err_code in (
            (b"", 0),
            (bytes([0x01] * 20), 0),
            (bytes([0x02] * 64), 0),
            (b"", 5),
        ):
            k32_u.read_queue.append((bad_payload, err_code))
            assert tx_u.read_input() is None
            assert tx_u.is_connected is True

        # WAIT_FAILED (0xFFFFFFFF) in _complete_overlapped
        k32_u.read_queue.append((bytes([0x01] * 64), _ERROR_IO_PENDING))
        k32_u.wait_result = 0xFFFFFFFF
        k32_u.last_error = 87
        assert tx_u.read_input() is None
        assert tx_u.is_connected is True

        # WriteFile pending + timeout -> raises OSError(258), stays connected
        k32_u.wait_result = _WAIT_TIMEOUT
        k32_u.write_pending_once = True
        with pytest.raises(OSError, match="258"):
            tx_u.send_output(OutputCommand())
        assert tx_u.is_connected is True

        # WriteFile ERROR_GEN_FAILURE (31) -> disconnects & raises OSError
        k32_u.write_error = 31
        with pytest.raises(OSError, match="31"):
            tx_u.send_output(OutputCommand())
        assert tx_u.is_connected is False

        # BT transport: prime_bt_audio, send_bt_haptics, BT decode branches
        libs_b, _, k32_b = _make_libs(in_len=78, out_len=547, feature_len=64)
        tx_b = Win32HidTransport(dev_bt, libs=libs_b)
        with pytest.raises(OSError, match="HID device is not open"):
            tx_b.prime_bt_audio()
        with pytest.raises(OSError, match="HID device is not open"):
            tx_b.send_bt_haptics(bytes(64))

        tx_b.open()
        # Regression: writers MUST fast-fail BEFORE acquiring _write_lock when _closing is True
        with tx_b._write_lock:
            tx_b._closing = True
            try:
                with pytest.raises(OSError, match="HID device is not open"):
                    tx_b.send_output(OutputCommand())
                with pytest.raises(OSError, match="HID device is not open"):
                    tx_b.prime_bt_audio()
                with pytest.raises(OSError, match="HID device is not open"):
                    tx_b.send_bt_haptics(bytes(64))
            finally:
                tx_b._closing = False
        # Mic packet subtype 0x02, short 0x01 (9B), unknown report ID 0x99 -> all return None
        mic = bytearray(74)
        mic[0] = 0x31
        mic[1] = 0x12
        for raw_in in (
            append_bt_crc32(mic, seed=BT_CRC_SEED_INPUT),
            bytes([0x01] * 9),
            bytes([0x99] * 78),
        ):
            k32_b.read_queue.append((raw_in, 0))
            assert tx_b.read_input() is None

        # prime_bt_audio emits 142B 0x32 padded to 547B with speaker muted + seq=1
        primed = tx_b.prime_bt_audio()
        assert len(primed) == 142 and primed[0] == 0x32 and primed[1] == 0x10
        assert len(k32_b.written_buffers[-1]) == 547
        assert verify_bt_crc32(primed, seed=BT_CRC_SEED_OUTPUT) is True
        # Sized TLV 0x90 0x3F starts at byte 2, common payload starts at byte 4
        assert primed[2:4] == bytes([0x90, 0x3F])
        assert (primed[4] & ValidFlag0.AUDIO_CONTROL) != 0
        assert primed[11] == AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS

        # Wrong-length BT haptics payload rejected with ValueError
        with pytest.raises(ValueError, match="64 bytes"):
            tx_b.send_bt_haptics(bytes(63))

        # 20 consecutive BT haptics frames verify seq nibble wrap and audio_sync counter
        for i in range(20):
            hap = tx_b.send_bt_haptics(bytes([i & 0x7F] * 64))
            assert len(hap) == 142 and hap[0] == 0x32
            assert hap[1] == (((2 + i) & 0x0F) << 4)
            assert hap[2:4] == bytes([0x91, 0x07]) and hap[10] == (i & 0xFF)
            assert hap[11:13] == bytes([0x92, 0x40])
            assert len(k32_b.written_buffers[-1]) == 547
            assert verify_bt_crc32(hap, seed=BT_CRC_SEED_OUTPUT) is True

        # Disconnect error during send_bt_haptics auto-closes transport
        k32_b.write_error = 1167
        with pytest.raises(OSError, match="1167"):
            tx_b.send_bt_haptics(bytes(64))
        assert tx_b.is_connected is False

    def test_win32_concurrent_close_and_late_read_cancel_races(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5 BT", "bluetooth"
        )

        # Race 1: Concurrent close() from two threads must NEVER call CancelIoEx on closed handle
        libs1, _, k32_1 = _make_libs(in_len=78, out_len=547, feature_len=64)
        entered_cancel = threading.Event()
        release_cancel = threading.Event()
        cancel_on_closed = False
        orig_cancel = k32_1.CancelIoEx

        def _checked_cancel(handle: int, ol_ptr: Any) -> bool:
            nonlocal cancel_on_closed
            if int(handle) not in k32_1.open_handles:
                cancel_on_closed = True
            entered_cancel.set()
            release_cancel.wait(timeout=0.2)
            return orig_cancel(handle, ol_ptr)

        monkeypatch.setattr(k32_1, "CancelIoEx", _checked_cancel)
        tx1 = Win32HidTransport(dev_bt, libs=libs1)
        tx1.open()
        t_a = threading.Thread(target=tx1.close)
        t_b = threading.Thread(target=tx1.close)
        t_a.start()
        assert entered_cancel.wait(timeout=1.0)
        t_b.start()
        time.sleep(0.02)
        release_cancel.set()
        t_a.join(timeout=2.0)
        t_b.join(timeout=2.0)
        assert not t_a.is_alive() and not t_b.is_alive()
        assert cancel_on_closed is False
        assert len(k32_1.open_handles) == 0

        # Race 2: Reader enters ReadFile AFTER initial CancelIoEx in close()
        # close() MUST re-issue CancelIoEx while waiting instead of timing out & closing handle!
        libs2, _, k32_2 = _make_libs(in_len=78, out_len=547, feature_len=64)
        first_cancel_done = threading.Event()
        read_blocked = threading.Event()
        wait_unblock = threading.Event()
        cancel_count = 0

        def _late_cancel(handle: int, ol_ptr: Any) -> bool:
            nonlocal cancel_count
            cancel_count += 1
            if cancel_count == 1:
                first_cancel_done.set()
            else:
                wait_unblock.set()
            return True

        def _late_wait(event: int, _timeout_ms: int) -> int:
            if int(event) not in k32_2.open_handles:
                k32_2.handle_closed_during_io = True
            read_blocked.set()
            wait_unblock.wait(timeout=2.0)
            return _WAIT_OBJECT_0

        monkeypatch.setattr(k32_2, "CancelIoEx", _late_cancel)
        monkeypatch.setattr(k32_2, "WaitForSingleObject", _late_wait)
        tx2 = Win32HidTransport(dev_bt, libs=libs2)
        tx2.open()

        orig_read_once = tx2._read_raw_once

        def _delayed_read_once(h: int, k: Any, ev: int, tmo: int) -> tuple[bytes | None, bool]:
            first_cancel_done.wait(timeout=1.0)
            return orig_read_once(h, k, ev, tmo)

        monkeypatch.setattr(tx2, "_read_raw_once", _delayed_read_once)
        t_r = threading.Thread(target=lambda: tx2.read_input(timeout_ms=500))
        t_r.start()
        time.sleep(0.01)
        t0 = time.monotonic()
        tx2.close()
        elapsed = time.monotonic() - t0
        t_r.join(timeout=2.0)
        assert not t_r.is_alive()
        assert cancel_count >= 2
        assert elapsed < 0.5  # Cancelled promptly, did NOT wait out the 1.0s deadline
        assert k32_2.handle_closed_during_io is False
        assert len(k32_2.open_handles) == 0

    def test_win32_multithreaded_stress_hammer(self) -> None:
        libs, _, _k32 = _make_libs(in_len=78, out_len=547, feature_len=64)
        k32_lock = threading.Lock()
        # Make fake kernel32 thread-safe under multi-threaded hammer
        gp = bytearray(74)
        gp[0] = 0x31
        gp[1] = 0x11
        gp[2] = 150
        valid_bt_in = append_bt_crc32(gp, seed=BT_CRC_SEED_INPUT)

        class _ThreadSafeKernel32(_FakeKernel32):
            def CreateFileW(self, *args: Any) -> int:
                with k32_lock:
                    return super().CreateFileW(*args)

            def CreateEventW(self, *args: Any) -> int:
                with k32_lock:
                    return super().CreateEventW(*args)

            def CloseHandle(self, handle: int) -> bool:
                with k32_lock:
                    return super().CloseHandle(handle)

            def ReadFile(
                self, handle: int, buf_ptr: Any, size: int, read_out: Any, ol: Any
            ) -> bool:
                with k32_lock:
                    if int(handle) not in self.open_handles:
                        self.handle_closed_during_io = True
                        self.last_error = 6
                        return False
                    n = min(len(valid_bt_in), size)
                    ctypes.memmove(ctypes.addressof(buf_ptr._obj), valid_bt_in, n)
                    ctypes.cast(read_out, ctypes.POINTER(wintypes.DWORD)).contents.value = n
                    return True

            def WriteFile(self, handle: int, buf: Any, size: int, written: Any, ol: Any) -> bool:
                with k32_lock:
                    if int(handle) not in self.open_handles:
                        self.handle_closed_during_io = True
                        self.last_error = 6
                        return False
                    ctypes.cast(written, ctypes.POINTER(wintypes.DWORD)).contents.value = size
                    return True

            def DeviceIoControl(self, *args: Any) -> bool:
                with k32_lock:
                    return super().DeviceIoControl(*args)

            def CancelIoEx(self, handle: int, _ol: Any) -> bool:
                with k32_lock:
                    if int(handle) not in self.open_handles:
                        self.handle_closed_during_io = True
                    return True

        ts_k32 = _ThreadSafeKernel32(min_feature_len=64)
        ts_libs = _Win32HidLibs(
            setupapi=None, hid=libs.hid, kernel32=ts_k32, get_last_error=lambda: ts_k32.last_error
        )
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5 BT", "bluetooth"
        )
        tx = Win32HidTransport(dev_bt, libs=ts_libs)
        tx.open()

        stop = threading.Event()
        unexpected: list[BaseException] = []
        counts = {"r": 0, "w": 0, "h": 0}

        def _reader() -> None:
            while not stop.is_set():
                try:
                    if tx.read_input(timeout_ms=2) is not None:
                        counts["r"] += 1
                    time.sleep(0.001)
                except BaseException as exc:
                    unexpected.append(exc)

        def _writer() -> None:
            cmd = OutputCommand(lightbar_rgb=(10, 20, 30))
            while not stop.is_set():
                try:
                    tx.send_output(cmd)
                    counts["w"] += 1
                except (RuntimeError, OSError):
                    time.sleep(0.001)
                except BaseException as exc:
                    unexpected.append(exc)
                time.sleep(0.001)

        def _haptics() -> None:
            frame = bytes(64)
            while not stop.is_set():
                try:
                    tx.send_bt_haptics(frame)
                    counts["h"] += 1
                except (RuntimeError, OSError):
                    time.sleep(0.001)
                except BaseException as exc:
                    unexpected.append(exc)
                time.sleep(0.001)

        def _closer() -> None:
            try:
                for _ in range(8):
                    time.sleep(0.01)
                    tx.close()
                    tx.open()
                tx.close()
            except BaseException as exc:
                unexpected.append(exc)
            finally:
                stop.set()

        closer_t = threading.Thread(target=_closer)
        workers = [
            threading.Thread(target=_reader),
            threading.Thread(target=_writer),
            threading.Thread(target=_haptics),
        ]
        for t in (*workers, closer_t):
            t.start()
        try:
            closer_t.join(timeout=5.0)
            assert not closer_t.is_alive()
        finally:
            stop.set()
            for t in workers:
                t.join(timeout=3.0)
        for t in workers:
            assert not t.is_alive()

        assert unexpected == []
        assert counts["r"] > 0 and counts["w"] > 0 and counts["h"] > 0
        assert ts_k32.handle_closed_during_io is False
        assert len(ts_k32.open_handles) == 0

    def test_mock_transport_full_api_open_transport_and_concurrency(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # open_transport fallback to mock when prefer_mock=True or 0 physical devices
        monkeypatch.setattr(
            "dualsense_bridge.transport.enumerate_dualsense_hid_devices", lambda: []
        )
        tx_auto = open_transport(prefer_mock=False, mock_wire_mode="bluetooth")
        assert isinstance(tx_auto, MockDualSenseTransport)
        assert tx_auto.is_connected is True and tx_auto.wire_mode == "bluetooth"
        tx_auto.close()

        tx_pref = open_transport(prefer_mock=True, mock_wire_mode="usb")
        assert isinstance(tx_pref, MockDualSenseTransport) and tx_pref.wire_mode == "usb"
        tx_pref.close()

        # Closed state errors
        mock = MockDualSenseTransport(wire_mode="usb", history_limit=4)
        assert mock.is_connected is False
        assert mock.read_input() is None
        with pytest.raises(RuntimeError, match="closed"):
            mock.send_output(OutputCommand())
        with pytest.raises(RuntimeError, match="closed"):
            mock.prime_bt_audio()
        with pytest.raises(RuntimeError, match="closed"):
            mock.send_bt_haptics(bytes(64))

        # Open, wire-mode switching, input clamping, seq wrap, history limit
        mock.open()
        st = mock.set_simulated_input(
            lx=-10, ly=300, rx=128, ry=0, l2=260, r2=-5,
            buttons_0=0xFF, buttons_1=0x03, dpad=9, gyro=(10, -20, 30), battery_percent=150,
        )
        assert st.lx == 0 and st.ly == 255 and st.l2 == 255 and st.r2 == 0
        assert st.gyro == (10, -20, 30) and st.battery_percent == 100
        # Partial update without battery_percent preserves existing battery_percent
        st_partial = mock.set_simulated_input(lx=64)
        assert st_partial.lx == 64 and st_partial.battery_percent == 100
        polled = None
        for _ in range(260):
            polled = mock.read_input()
            assert polled is not None
        assert polled is not None and polled.seq == 4  # 260 & 0xFF == 4

        # USB reports & history_limit=4 cap
        for _ in range(6):
            raw_usb = mock.send_output(OutputCommand(lightbar_rgb=(1, 2, 3)))
            assert len(raw_usb) == 48
        assert len(mock.sent_reports) == 4

        # Switch to Bluetooth -> prime_bt_audio + 260 haptics frames + send_output wrap
        info_bt = mock.set_wire_mode("bluetooth")
        assert info_bt.path == "mock://dualsense/bluetooth" and mock.wire_mode == "bluetooth"
        st_bt = mock.read_input()
        assert st_bt is not None and st_bt.battery_status == "discharging" and not st_bt.usb_data
        assert mock.bt_primed is False and mock.bt_haptics_count == 0
        raw_prime = mock.prime_bt_audio()
        assert len(raw_prime) == 142 and mock.bt_primed is True
        assert verify_bt_crc32(raw_prime, seed=BT_CRC_SEED_OUTPUT) is True

        with pytest.raises(ValueError, match="64 bytes"):
            mock.send_bt_haptics(bytes(10))
        assert mock.bt_haptics_count == 0

        for idx in range(260):
            raw_hap = mock.send_bt_haptics(bytes([idx & 0x7F] * 64))
            assert len(raw_hap) == 142 and raw_hap[10] == (idx & 0xFF)
            assert verify_bt_crc32(raw_hap, seed=BT_CRC_SEED_OUTPUT) is True
        assert mock.bt_haptics_count == 260

        for _ in range(20):
            raw_bt = mock.send_output(OutputCommand())
            assert len(raw_bt) == 78 and verify_bt_crc32(raw_bt, seed=BT_CRC_SEED_OUTPUT) is True

        # Switch back to USB and hammer concurrently across threads
        mock.set_wire_mode("usb")
        errors: list[BaseException] = []
        stop = threading.Event()

        def _t_read() -> None:
            while not stop.is_set():
                try:
                    mock.read_input()
                    mock.set_simulated_input(lx=64, battery_percent=50)
                except BaseException as exc:
                    errors.append(exc)

        def _t_write() -> None:
            while not stop.is_set():
                try:
                    mock.send_output(OutputCommand(motor_left=10))
                    mock.send_bt_haptics(bytes(64))
                    _ = mock.sent_reports
                except RuntimeError:
                    pass
                except BaseException as exc:
                    errors.append(exc)

        def _t_toggle() -> None:
            for i in range(10):
                mock.set_wire_mode("bluetooth" if i % 2 else "usb")
                mock.close()
                mock.open()
            stop.set()

        workers = [
            threading.Thread(target=_t_read),
            threading.Thread(target=_t_write),
            threading.Thread(target=_t_toggle),
        ]
        for w in workers:
            w.start()
        for w in workers:
            w.join(timeout=3.0)
            assert not w.is_alive()
        assert errors == []
        mock.close()

    def test_win32_hid_hardening_restype_null_handle_bounded_wstring_and_drain_timeout(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        # 1. HidD_GetHidGuid.restype explicitly set to None on Windows
        if sys.platform == "win32":
            real_libs = _load_win32_hid_libs()
            assert real_libs.hid.HidD_GetHidGuid.restype is None

        # 2. CreateFileW returning 0 (NULL) is rejected in both open() and _query_hid_device_info()
        dev = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5", "usb")
        libs_null, hid_null, k32_null = _make_libs(in_len=64, out_len=48)
        monkeypatch.setattr(k32_null, "CreateFileW", lambda *_a: 0)
        k32_null.last_error = 6
        assert _query_hid_device_info(dev.path, hid_null, k32_null) is None  # type: ignore[arg-type]
        tx_null = Win32HidTransport(dev, libs=libs_null)
        with pytest.raises(OSError, match="Win32 error 6"):
            tx_null.open()

        # 3. _extract_interface_path bounds wstring_at even without NUL terminator
        class _NoNulSetupApi:
            def SetupDiGetDeviceInterfaceDetailW(
                self,
                _dev_info: int,
                _iface: Any,
                detail_buf: Any,
                detail_size: int,
                needed_ptr: Any,
                _dev_data: Any,
            ) -> bool:
                raw_utf16 = r"\\?\hid#no_nul".encode("utf-16-le")
                total = 4 + len(raw_utf16)
                if detail_buf is None:
                    ctypes.cast(needed_ptr, ctypes.POINTER(wintypes.DWORD)).contents.value = total
                    return False
                assert detail_size == total
                ctypes.memmove(ctypes.addressof(detail_buf) + 4, raw_utf16, len(raw_utf16))
                return True

        iface = _SpDeviceInterfaceData(cbSize=ctypes.sizeof(_SpDeviceInterfaceData))
        cb_detail = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
        extracted = _extract_interface_path(
            _NoNulSetupApi(), 0x5555, iface, cb_detail  # type: ignore[arg-type]
        )
        assert extracted == r"\\?\hid#no_nul"

        # 4. close() drain timeout skips CloseHandle on active device & read_event (prevents UAF)
        libs_hung, _, k32_hung = _make_libs(in_len=64, out_len=48)
        k32_hung.wait_entered_event = threading.Event()
        release_hung = threading.Event()

        def _hung_wait(event: int, _timeout_ms: int) -> int:
            del event
            assert k32_hung.wait_entered_event is not None
            k32_hung.wait_entered_event.set()
            release_hung.wait(timeout=2.0)
            return _WAIT_TIMEOUT

        monkeypatch.setattr(k32_hung, "WaitForSingleObject", _hung_wait)
        monkeypatch.setattr(k32_hung, "CancelIoEx", lambda *_a: True)
        tx_hung = Win32HidTransport(dev, libs=libs_hung)
        tx_hung._close_drain_timeout_s = 0.04
        tx_hung.open()
        orig_handle = tx_hung._handle
        orig_read_evt = tx_hung._read_event
        orig_write_evt = tx_hung._write_event
        assert orig_handle and orig_read_evt and orig_write_evt

        reader = threading.Thread(target=tx_hung.read_input, kwargs={"timeout_ms": 500})
        reader.start()
        assert k32_hung.wait_entered_event.wait(timeout=1.0)
        with caplog.at_level("ERROR"):
            tx_hung.close()
        release_hung.set()
        reader.join(timeout=2.0)

        assert "skipping CloseHandle" in caplog.text
        assert orig_write_evt in k32_hung.closed_handles
        assert orig_handle not in k32_hung.closed_handles
        assert orig_read_evt not in k32_hung.closed_handles

    def test_fail_closed_caps_usb_sort_bt_infer_disconnect_codes_and_open_fallback(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        # 1. Tightened infer_connection_mode: random 'bth' stays 'usb', >=78B -> 'bluetooth'
        assert infer_connection_mode(r"\\?\hid#vid_054c&pid_0ce6#7&12bth34") == "usb"
        assert infer_connection_mode(r"\\?\hid#vid_054c&pid_0ce6#7&123", input_report_len=78) == (
            "bluetooth"
        )
        assert infer_connection_mode(r"\\?\hid#bth_dev_054c") == "bluetooth"

        # 2. Fail-closed HidP_GetCaps + USB-before-BT sorting even when SetupAPI yields BT first
        p_fail_prep = r"\\?\hid#vid_054c&pid_0ce6#fail_prep"
        p_fail_caps = r"\\?\hid#vid_054c&pid_0ce6#fail_caps"
        p_bt = r"\\?\hid#bthenum_vid_054c&pid_0ce6#aaa"
        p_usb = r"\\?\hid#vid_054c&pid_0ce6#zzz"
        meta: dict[str, dict[str, Any]] = {
            p_fail_prep: {"preparsed_ok": False},
            p_fail_caps: {"caps_ok": False},
            p_bt: {"in_len": 78, "product": "DualSense BT"},
            p_usb: {"in_len": 64, "product": "DualSense USB"},
        }
        hid = _EnumFakeHid(meta)
        k32 = _EnumFakeKernel32(hid)
        assert _query_hid_device_info(p_fail_prep, hid, k32) is None  # type: ignore[arg-type]
        assert _query_hid_device_info(p_fail_caps, hid, k32) is None  # type: ignore[arg-type]

        setupapi = _FakeSetupApi([p_fail_prep, p_fail_caps, p_bt, p_usb])
        libs = _Win32HidLibs(
            setupapi=setupapi, hid=hid, kernel32=k32, get_last_error=lambda: k32.last_error
        )
        monkeypatch.setattr(
            "dualsense_bridge.transport.win32_hid._load_win32_hid_libs", lambda: libs
        )
        found = enumerate_dualsense_hid_devices()
        assert [d.path for d in found] == [p_usb, p_bt]
        assert [d.connection_mode for d in found] == ["usb", "bluetooth"]

        # 3. Disconnect errors 55 (DEV_NOT_EXIST) and 433 (NO_SUCH_DEVICE) auto-close transport
        for err_code in (55, 433):
            libs_d, _, k32_d = _make_libs(in_len=64, out_len=48)
            tx_d = Win32HidTransport(found[0], libs=libs_d)
            tx_d.open()
            k32_d.read_queue.append((b"", err_code))
            assert tx_d.read_input(timeout_ms=2) is None
            assert tx_d.is_connected is False

        # 4. open_transport tries all candidates catching OSError (Steam/HidHide hint), then mock
        dev1 = DeviceInfo(r"\\?\hid#busy_dev", SONY_VID, DUALSENSE_PID, "DS5 Busy", "usb")
        dev2 = DeviceInfo(r"\\?\hid#good_dev", SONY_VID, DUALSENSE_PID, "DS5 Good", "usb")
        libs_ok, _, k32_ok = _make_libs(in_len=64, out_len=48)
        orig_create = k32_ok.CreateFileW

        def _fail_busy(path: str, *args: Any) -> int:
            if path == dev1.path:
                k32_ok.last_error = 5
                return int(_INVALID_HANDLE_VALUE or -1)
            return orig_create(path, *args)

        monkeypatch.setattr(k32_ok, "CreateFileW", _fail_busy)
        monkeypatch.setattr(
            "dualsense_bridge.transport.enumerate_dualsense_hid_devices", lambda: [dev1, dev2]
        )
        monkeypatch.setattr(
            "dualsense_bridge.transport.win32_hid._load_win32_hid_libs", lambda: libs_ok
        )
        with caplog.at_level("WARNING"):
            tx = open_transport(prefer_mock=False)
        try:
            assert isinstance(tx, Win32HidTransport) and tx.device_info.path == dev2.path
            assert "Steam Input" in caplog.text and "HidHide" in caplog.text
        finally:
            tx.close()

        monkeypatch.setattr(
            "dualsense_bridge.transport.enumerate_dualsense_hid_devices", lambda: [dev1]
        )
        tx_fb = open_transport(prefer_mock=False)
        assert isinstance(tx_fb, MockDualSenseTransport)
        tx_fb.close()

    def test_num_input_buffers_read_latest_input_and_feature_0x09_0x20_metadata(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import struct

        from dualsense_bridge.protocol.constants import BT_CRC_SEED_FEATURE_GET

        # 1. HidD_SetNumInputBuffers(2) + read_latest_input drains FIFO & skips BT mic packets
        libs_b, hid_b, k32_b = _make_libs(in_len=78, out_len=547, feature_len=64)
        buf_calls: list[int] = []

        def _set_bufs(_h: int, n: int) -> bool:
            buf_calls.append(int(n))
            return True

        hid_b.HidD_SetNumInputBuffers = _set_bufs  # type: ignore[attr-defined]

        # Build valid CRC-signed BT Feature 0x09 (20B) & 0x20 (64B) responses
        f09 = bytearray(16)
        f09[0] = 0x09
        f09[1:7] = bytes([0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45])
        f09_signed = append_bt_crc32(f09, seed=BT_CRC_SEED_FEATURE_GET)

        f20 = bytearray(60)
        f20[0] = 0x20
        f20[1:12] = b"Mar 01 2026"
        struct.pack_into("<HHII", f20, 20, 3, 1, 0x00000604, 0x00010203)
        struct.pack_into("<H", f20, 44, 0x0520)
        f20_signed = append_bt_crc32(f20, seed=BT_CRC_SEED_FEATURE_GET)

        orig_ioctl = k32_b.DeviceIoControl

        def _meta_ioctl(
            handle: int,
            code: int,
            in_b: Any,
            in_s: int,
            out_b: Any,
            out_s: int,
            ret_p: Any,
            ol: Any,
        ) -> bool:
            ok = orig_ioctl(handle, code, in_b, in_s, out_b, out_s, ret_p, ol)
            if ok:
                rid = ctypes.string_at(ctypes.addressof(out_b._obj), 1)[0]
                if rid == 0x09:
                    ctypes.memmove(ctypes.addressof(out_b._obj), f09_signed, len(f09_signed))
                    ctypes.cast(ret_p, ctypes.POINTER(wintypes.DWORD)).contents.value = len(
                        f09_signed
                    )
                elif rid == 0x20:
                    ctypes.memmove(ctypes.addressof(out_b._obj), f20_signed, len(f20_signed))
                    ctypes.cast(ret_p, ctypes.POINTER(wintypes.DWORD)).contents.value = len(
                        f20_signed
                    )
            return ok

        monkeypatch.setattr(k32_b, "DeviceIoControl", _meta_ioctl)
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5 BT", "bluetooth"
        )
        tx_bt = Win32HidTransport(dev_bt, libs=libs_b)
        tx_bt.open()
        assert buf_calls == [2]
        assert tx_bt.device_info.mac_address == "45:67:89:AB:CD:EF"
        assert tx_bt.device_info.firmware_version == "0x00010203"
        assert tx_bt.device_info.update_version == "0x0520"
        assert tx_bt.device_info.hardware_info == "0x00000604"
        assert tx_bt.device_info.build_date == "Mar 01 2026"

        # Queue 2 gameplay frames separated by a BT mic packet + timeout -> returns newest (lx=222)
        def _bt_gp(lx: int, sub: int = 0x00) -> bytes:
            raw = bytearray(74)
            raw[0] = 0x31
            raw[1] = sub
            raw[2] = lx
            return append_bt_crc32(raw, seed=BT_CRC_SEED_INPUT)

        mic = bytearray(74)
        mic[0] = 0x31
        mic[1] = 0x12
        k32_b.wait_result = _WAIT_TIMEOUT
        k32_b.read_queue.extend(
            [
                (_bt_gp(111, 0x00), 0),
                (append_bt_crc32(mic, seed=BT_CRC_SEED_INPUT), 0),
                (_bt_gp(222, 0x10), 0),
            ]
        )
        newest = tx_bt.read_latest_input(timeout_ms=4, max_drain=16)
        assert newest is not None and newest.lx == 222
        assert tx_bt.read_latest_input(timeout_ms=1, max_drain=1) is None

        # HidD_SetNumInputBuffers returning False or raising OSError is non-fatal
        hid_b.HidD_SetNumInputBuffers = lambda _h, _n: False  # type: ignore[attr-defined]
        tx_bt._set_num_input_buffers(2)
        hid_b.HidD_SetNumInputBuffers = lambda _h, _n: (_ for _ in ()).throw(OSError("unsupported"))  # type: ignore[attr-defined]
        tx_bt._set_num_input_buffers(2)
        tx_bt.close()

        # MockDualSenseTransport.read_latest_input delegates to read_input
        mock = MockDualSenseTransport()
        mock.open()
        st_m = mock.read_latest_input(timeout_ms=4, max_drain=32)
        assert st_m is not None and st_m.seq == 1
        mock.close()
