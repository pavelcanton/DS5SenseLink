# ruff: noqa: N802
"""Red-team Win32 HID ABI, overlapped I/O state-machine, and MockTransport torture suite.

All ctypes struct sizes/offsets, IOCTL control codes, Win32 error constants, and IEEE 802.3 CRC-32
checks are derived independently from Microsoft Windows SDK headers (guiddef.h, setupapi.h,
hidsdi.h, hidpi.h, minwinbase.h, winioctl.h) and Sony DualSense wire specs.
"""

from __future__ import annotations

import ctypes
import struct
import sys
import threading
import time
from collections.abc import Callable
from ctypes import wintypes
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.protocol.constants import ValidFlag0, ValidFlag1
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport import (
    BtHapticsTransport,
    MockDualSenseTransport,
    enumerate_dualsense_hid_devices,
    open_transport,
)
from dualsense_bridge.transport._win32_api import (
    _LOAD_LIBRARY_SEARCH_SYSTEM32,
    _bind_hid,
    _bind_kernel32,
    _bind_setupapi,
    _execute_overlapped_io,
    _get_cached_win32_hid_libs,
    _Guid,
    _HiddAttributes,
    _HidpCaps,
    _Overlapped,
    _SpDeviceInterfaceData,
    _Win32HidLibs,
)
from dualsense_bridge.transport._win32_enum import (
    _build_device_info,
    _extract_interface_path,
    _query_hid_device_info,
    _read_hid_caps,
)
from dualsense_bridge.transport._win32_session import _IOCTL_HID_GET_FEATURE
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.win32_hid import (
    Win32HidTransport,
    infer_connection_mode,
)

# =============================================================================
# INDEPENDENT WINDOWS SDK & SONY WIRE ORACLES
# =============================================================================

_WIN32_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_WIN32_FILE_FLAG_OVERLAPPED = 0x40000000
_WIN32_ERROR_INVALID_HANDLE = 6
_WIN32_ERROR_ACCESS_DENIED = 5
_WIN32_ERROR_NOT_ENOUGH_MEMORY = 8
_WIN32_ERROR_GEN_FAILURE = 31
_WIN32_ERROR_DEV_NOT_EXIST = 55
_WIN32_ERROR_NO_SUCH_DEVICE = 433
_WIN32_ERROR_OPERATION_ABORTED = 995
_WIN32_ERROR_IO_INCOMPLETE = 996
_WIN32_ERROR_IO_PENDING = 997
_WIN32_ERROR_DEVICE_NOT_CONNECTED = 1167
_WIN32_ERROR_NOT_FOUND = 1168
_WIN32_WAIT_OBJECT_0 = 0x00000000
_WIN32_WAIT_ABANDONED = 0x00000080
_WIN32_WAIT_TIMEOUT = 0x00000102
_WIN32_WAIT_FAILED = 0xFFFFFFFF
_WIN32_HIDP_STATUS_SUCCESS = 0x00110000

_SONY_VID = 0x054C
_DS5_PID = 0x0CE6
_DS5_EDGE_PID = 0x0DF2


def _oracle_ctl_code(device_type: int, function: int, method: int, access: int) -> int:
    """Independent Windows SDK winioctl.h CTL_CODE macro."""
    return (device_type << 16) | (access << 14) | (function << 2) | method


def _oracle_crc32(data: bytes | bytearray) -> int:
    """Pure Python IEEE 802.3 CRC-32 (reflected polynomial 0xEDB88320)."""
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc >> 1) ^ 0xEDB88320) if (crc & 1) else (crc >> 1)
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _oracle_sign_bt(hidp_header: int, body: bytes | bytearray) -> bytes:
    crc = _oracle_crc32(bytes([hidp_header]) + bytes(body))
    return bytes(body) + struct.pack("<I", crc)


def _oracle_verify_bt(hidp_header: int, full_report: bytes) -> bool:
    if len(full_report) < 5:
        return False
    expected = _oracle_crc32(bytes([hidp_header]) + full_report[:-4])
    actual: int = struct.unpack_from("<I", full_report, len(full_report) - 4)[0]
    return expected == actual


def _make_usb_input_frame(lx: int, *, r2: int = 0, seq: int = 0) -> bytes:
    buf = bytearray(64)
    buf[0] = 0x01
    buf[1] = lx & 0xFF
    buf[6] = r2 & 0xFF
    buf[7] = seq & 0xFF
    return bytes(buf)


def _make_bt_gameplay_frame(lx: int, *, seq: int = 0, subtype: int = 0x01) -> bytes:
    body = bytearray(74)
    body[0] = 0x31
    body[1] = ((seq & 0x0F) << 4) | (subtype & 0x0F)
    body[2] = lx & 0xFF
    body[8] = seq & 0xFF
    return _oracle_sign_bt(0xA1, body)


def _make_bt_mic_frame(seq: int = 1) -> bytes:
    body = bytearray(74)
    body[0] = 0x31
    body[1] = ((seq & 0x0F) << 4) | 0x02
    body[2] = (seq >> 4) & 0xFF
    return _oracle_sign_bt(0xA1, body)


# =============================================================================
# STRICT STATEFUL WIN32 DOUBLES (ENFORCING REAL KERNEL OVERLAPPED CONTRACTS)
# =============================================================================


class _StrictHidDll:
    """Fake hid.dll tracking preparsed-data lifecycle, caps, buffers, and sync feature misuse."""

    def __init__(
        self,
        *,
        in_len: int,
        out_len: int,
        feature_len: int = 64,
        usage_page: int = 0x01,
        usage: int = 0x05,
    ) -> None:
        self.in_len = in_len
        self.out_len = out_len
        self.feature_len = feature_len
        self.usage_page = usage_page
        self.usage = usage
        self.sync_get_feature_calls = 0
        self.freed_preparsed = 0
        self.num_input_buffer_calls: list[tuple[int, int]] = []
        self.set_num_buffers_result: bool | Exception = True

    def HidD_GetPreparsedData(self, _handle: int, ptr_out: Any) -> bool:
        ctypes.cast(ptr_out, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0xCAFE
        return True

    def HidP_GetCaps(self, _preparsed: Any, caps_ptr: Any) -> int:
        caps = ctypes.cast(caps_ptr, ctypes.POINTER(_HidpCaps)).contents
        caps.UsagePage = self.usage_page
        caps.Usage = self.usage
        caps.InputReportByteLength = self.in_len
        caps.OutputReportByteLength = self.out_len
        caps.FeatureReportByteLength = self.feature_len
        return _WIN32_HIDP_STATUS_SUCCESS

    def HidD_FreePreparsedData(self, _preparsed: Any) -> bool:
        self.freed_preparsed += 1
        return True

    def HidD_GetFeature(self, _handle: int, _buf_ptr: Any, _length: int) -> bool:
        self.sync_get_feature_calls += 1
        return False

    def HidD_SetNumInputBuffers(self, handle: int, num_buffers: int) -> bool:
        self.num_input_buffer_calls.append((int(handle), int(num_buffers)))
        if isinstance(self.set_num_buffers_result, Exception):
            raise self.set_num_buffers_result
        return self.set_num_buffers_result


class _StrictKernel32:
    """Fake kernel32.dll enforcing Win32 overlapped I/O, handle validity, and IRP tracking."""

    def __init__(self, *, min_feature_len: int = 41) -> None:
        self.min_feature_len = min_feature_len
        self.next_handle = 100
        self.open_handles: set[int] = set()
        self.closed_handles: list[int] = []
        self.open_flags: list[int] = []
        self.event_create_args: list[tuple[bool, bool]] = []
        self.written_buffers: list[bytes] = []
        self.read_queue: list[tuple[bytes, int]] = []
        self.read_timeouts: list[int] = []
        self.feature_ioctls: list[tuple[int, int, int, bool]] = []
        self.feature_responses: dict[int, bytes] = {}
        self.last_error = 0
        self.wait_result = _WIN32_WAIT_OBJECT_0
        self.wait_fail_error = 87
        self.cancel_calls: list[tuple[int, bool]] = []
        self.get_overlapped_waits: list[bool] = []
        self.pending_irp_active = False
        self.pending_read_payload: bytes | None = None
        self._pending_target: tuple[Any, int] = (None, 0)
        self.pending_read_complete_err = 0
        self.pending_ioctl_complete_err = 0
        self.pending_write_size: int | None = None
        self.pending_ioctl_size: int | None = None
        self.write_error: int | None = None
        self.partial_write_len: int | None = None
        self.write_pending_once = False
        self.ioctl_pending_once = False
        self.ioctl_error: int | None = None
        self.reset_event_error: int | None = None
        self.cancel_loses_race = False
        self.cancel_error = _WIN32_ERROR_NOT_FOUND
        self.incomplete_once = False
        self.fail_event_call: int | None = None
        self.event_calls = 0
        self.read_file_calls = 0
        self.write_file_calls = 0
        self.ioctl_calls = 0
        self.block_wait_event: threading.Event | None = None
        self.wait_entered_event: threading.Event | None = None
        self.handle_closed_during_io = False
        self._sync_lock = threading.Lock()
        self._sync_transferred: dict[int, int] = {}
        self.sync_incomplete_once = False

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

    def CreateEventW(
        self, _sec: object, manual_reset: bool, initial_state: bool, _name: object
    ) -> int:
        self.event_calls += 1
        self.event_create_args.append((bool(manual_reset), bool(initial_state)))
        if self.fail_event_call is not None and self.event_calls == self.fail_event_call:
            self.last_error = _WIN32_ERROR_NOT_ENOUGH_MEMORY
            return 0
        self.next_handle += 1
        self.open_handles.add(self.next_handle)
        return self.next_handle

    def ResetEvent(self, event: int) -> bool:
        if self.reset_event_error is not None:
            self.last_error = self.reset_event_error
            return False
        if int(event) not in self.open_handles:
            self.handle_closed_during_io = True
            self.last_error = _WIN32_ERROR_INVALID_HANDLE
            return False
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
        assert bytes_ret is None, "MSDN R2-05: lpBytesReturned must be NULL for overlapped IOCTL"
        self.ioctl_calls += 1
        report_id = ctypes.string_at(ctypes.addressof(out_buf._obj), 1)[0]
        self.feature_ioctls.append((int(ioctl_code), report_id, int(out_size), ol_ptr is not None))
        if int(handle) not in self.open_handles or ol_ptr is None:
            self.last_error = 87
            return False
        if int(ioctl_code) != _IOCTL_HID_GET_FEATURE or out_size < self.min_feature_len:
            self.last_error = 1784
            return False
        if self.ioctl_error is not None:
            self.last_error = self.ioctl_error
            return False
        resp = self.feature_responses.get(report_id)
        if resp is not None:
            n = min(len(resp), out_size)
            ctypes.memmove(ctypes.addressof(out_buf._obj), resp, n)
            ret_len = n
        else:
            ret_len = out_size
        if self.ioctl_pending_once:
            self.ioctl_pending_once = False
            self.pending_ioctl_size = ret_len
            self.pending_irp_active = True
            self.last_error = _WIN32_ERROR_IO_PENDING
            return False
        with self._sync_lock:
            self._sync_transferred[int(ctypes.addressof(ol_ptr._obj))] = ret_len
        self.last_error = 0
        return True

    def ReadFile(
        self,
        handle: int,
        buf_ptr: Any,
        size: int,
        read_out: Any,
        ol_ptr: Any,
    ) -> bool:
        assert read_out is None, "MSDN R2-05: lpNumberOfBytesRead must be NULL for overlapped read"
        assert ol_ptr is not None
        self.read_file_calls += 1
        if int(handle) not in self.open_handles:
            self.handle_closed_during_io = True
            self.last_error = _WIN32_ERROR_INVALID_HANDLE
            return False
        if not self.read_queue:
            self.last_error = _WIN32_ERROR_IO_PENDING
            self.pending_read_payload = None
            self.pending_irp_active = True
            return False
        payload, err = self.read_queue.pop(0)
        if err == _WIN32_ERROR_IO_PENDING:
            self.last_error = _WIN32_ERROR_IO_PENDING
            self.pending_read_payload = payload
            self._pending_target = (buf_ptr, size)
            self.pending_irp_active = True
            return False
        if err != 0:
            self.last_error = err
            return False
        n = min(len(payload), size)
        ctypes.memmove(ctypes.addressof(buf_ptr._obj), payload, n)
        with self._sync_lock:
            self._sync_transferred[int(ctypes.addressof(ol_ptr._obj))] = n
        self.last_error = 0
        return True

    def WaitForSingleObject(self, event: int, timeout_ms: int) -> int:
        self.read_timeouts.append(int(timeout_ms))
        if int(event) not in self.open_handles:
            self.handle_closed_during_io = True
        if self.wait_entered_event is not None:
            self.wait_entered_event.set()
        if self.block_wait_event is not None:
            self.block_wait_event.wait(timeout=1.0)
        if self.wait_result == _WIN32_WAIT_FAILED:
            self.last_error = self.wait_fail_error
        return self.wait_result

    def GetOverlappedResult(
        self, handle: int, ol_ptr: Any, transferred_out: Any, wait: bool
    ) -> bool:
        self.get_overlapped_waits.append(bool(wait))
        if int(handle) not in self.open_handles:
            self.handle_closed_during_io = True
            self.last_error = _WIN32_ERROR_INVALID_HANDLE
            return False
        ol_key = int(ctypes.addressof(ol_ptr._obj)) if ol_ptr is not None else 0
        with self._sync_lock:
            sync_n = self._sync_transferred.pop(ol_key, None)
        if sync_n is not None:
            if not wait and self.sync_incomplete_once:
                self.sync_incomplete_once = False
                self.pending_irp_active = True
                self.pending_write_size = sync_n
                self.last_error = _WIN32_ERROR_IO_INCOMPLETE
                return False
            ctypes.cast(transferred_out, ctypes.POINTER(wintypes.DWORD)).contents.value = sync_n
            self.last_error = 0
            return True
        if not wait and self.incomplete_once:
            self.incomplete_once = False
            self.last_error = _WIN32_ERROR_IO_INCOMPLETE
            return False
        self.pending_irp_active = False
        if self.pending_ioctl_complete_err != 0:
            err = self.pending_ioctl_complete_err
            self.pending_ioctl_complete_err = 0
            self.pending_ioctl_size = None
            ctypes.cast(transferred_out, ctypes.POINTER(wintypes.DWORD)).contents.value = 0
            self.last_error = err
            return False
        if self.pending_ioctl_size is not None:
            ctypes.cast(transferred_out, ctypes.POINTER(wintypes.DWORD)).contents.value = (
                self.pending_ioctl_size
            )
            self.pending_ioctl_size = None
            self.last_error = 0
            return True
        if self.pending_write_size is not None:
            if self.write_error is not None:
                self.pending_write_size = None
                ctypes.cast(transferred_out, ctypes.POINTER(wintypes.DWORD)).contents.value = 0
                self.last_error = self.write_error
                return False
            ctypes.cast(transferred_out, ctypes.POINTER(wintypes.DWORD)).contents.value = (
                self.pending_write_size
            )
            self.pending_write_size = None
            self.last_error = 0
            return True
        if self.pending_read_complete_err != 0:
            err = self.pending_read_complete_err
            self.pending_read_complete_err = 0
            self.pending_read_payload = None
            ctypes.cast(transferred_out, ctypes.POINTER(wintypes.DWORD)).contents.value = 0
            self.last_error = err
            return False
        if self.pending_read_payload is None:
            ctypes.cast(transferred_out, ctypes.POINTER(wintypes.DWORD)).contents.value = 0
            self.last_error = _WIN32_ERROR_OPERATION_ABORTED
            return False
        buf_ptr, size = self._pending_target
        n = min(len(self.pending_read_payload), size)
        ctypes.memmove(ctypes.addressof(buf_ptr._obj), self.pending_read_payload, n)
        ctypes.cast(transferred_out, ctypes.POINTER(wintypes.DWORD)).contents.value = n
        self.pending_read_payload = None
        self.last_error = 0
        return True

    def CancelIoEx(self, handle: int, ol_ptr: Any) -> bool:
        self.cancel_calls.append((int(handle), ol_ptr is not None))
        if int(handle) not in self.open_handles:
            self.handle_closed_during_io = True
            self.last_error = _WIN32_ERROR_INVALID_HANDLE
            return False
        if self.block_wait_event is not None:
            self.block_wait_event.set()
        if self.cancel_loses_race:
            self.last_error = self.cancel_error
            return False
        self.pending_ioctl_size = None
        if self.write_error is None:
            self.pending_write_size = None
        self.pending_read_payload = None
        return True

    def WriteFile(
        self,
        handle: int,
        buf: ctypes.Array[ctypes.c_char],
        size: int,
        written_out: Any,
        ol_ptr: Any,
    ) -> bool:
        assert written_out is None, "MSDN R2-05: lpNumberOfBytesWritten must be NULL for overlapped"
        assert ol_ptr is not None
        self.write_file_calls += 1
        if int(handle) not in self.open_handles:
            self.handle_closed_during_io = True
            self.last_error = _WIN32_ERROR_INVALID_HANDLE
            return False
        if self.write_error is not None and not self.write_pending_once:
            self.last_error = self.write_error
            return False
        self.written_buffers.append(buf.raw[:size])
        reported_size = size if self.partial_write_len is None else self.partial_write_len
        if self.write_pending_once:
            self.write_pending_once = False
            self.pending_write_size = reported_size
            self.pending_irp_active = True
            self.last_error = _WIN32_ERROR_IO_PENDING
            return False
        with self._sync_lock:
            self._sync_transferred[int(ctypes.addressof(ol_ptr._obj))] = reported_size
        self.last_error = 0
        return True


def _make_libs(
    in_len: int, out_len: int, *, feature_len: int = 64
) -> tuple[_Win32HidLibs, _StrictHidDll, _StrictKernel32]:
    hid = _StrictHidDll(in_len=in_len, out_len=out_len, feature_len=feature_len)
    k32 = _StrictKernel32(min_feature_len=feature_len)
    libs = _Win32HidLibs(
        setupapi=None, hid=hid, kernel32=k32, get_last_error=lambda: k32.last_error
    )
    return libs, hid, k32


class _StrictSetupApi:
    """SetupAPI double verifying exact 64-bit cbSize=8 SP_DEVICE_INTERFACE_DETAIL_DATA_W ABI."""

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
        self.observed_cb_details: list[int] = []
        self.observed_iface_cb_sizes: list[int] = []

    def SetupDiGetClassDevsW(self, _guid: Any, _enum: Any, _hwnd: Any, _flags: int) -> int:
        return self.dev_info_handle

    def SetupDiEnumDeviceInterfaces(
        self, _dev_info: int, _dev_data: Any, _guid: Any, index: int, iface_ptr: Any
    ) -> bool:
        iface = ctypes.cast(iface_ptr, ctypes.POINTER(_SpDeviceInterfaceData)).contents
        self.observed_iface_cb_sizes.append(int(iface.cbSize))
        if index >= len(self.paths):
            return False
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
        expected_cb_detail = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
        if path is None:
            if needed_ptr is not None:
                ctypes.cast(needed_ptr, ctypes.POINTER(wintypes.DWORD)).contents.value = (
                    expected_cb_detail
                )
            return False
        encoded = (path + "\x00").encode("utf-16-le")
        total = 4 + len(encoded)
        if detail_buf is None:
            if needed_ptr is not None:
                ctypes.cast(needed_ptr, ctypes.POINTER(wintypes.DWORD)).contents.value = total
            return False
        cb_written = struct.unpack_from("<I", ctypes.string_at(ctypes.addressof(detail_buf), 4))[0]
        self.observed_cb_details.append(cb_written)
        if cb_written != expected_cb_detail:
            return False
        if idx in self.fail_second_detail_indices or detail_size < total:
            return False
        ctypes.memmove(ctypes.addressof(detail_buf) + 4, encoded, len(encoded))
        return True

    def SetupDiDestroyDeviceInfoList(self, dev_info: int) -> bool:
        self.destroyed_handles.append(int(dev_info))
        return True


class _EnumHidDll(_StrictHidDll):
    def __init__(self, devices_by_path: dict[str, dict[str, Any]]) -> None:
        super().__init__(in_len=64, out_len=48, feature_len=64)
        self.devices_by_path = devices_by_path
        self.handle_to_path: dict[int, str] = {}
        self._last_meta: dict[str, Any] = {}

    def HidD_GetHidGuid(self, _guid_ptr: Any) -> None:
        pass

    def _meta(self, handle: int) -> dict[str, Any]:
        return self.devices_by_path.get(self.handle_to_path.get(int(handle), ""), {})

    def HidD_GetAttributes(self, handle: int, attrs_ptr: Any) -> bool:
        meta = self._meta(handle)
        if not meta.get("attrs_ok", True):
            return False
        attrs = ctypes.cast(attrs_ptr, ctypes.POINTER(_HiddAttributes)).contents
        attrs.VendorID = int(meta.get("vid", _SONY_VID))
        attrs.ProductID = int(meta.get("pid", _DS5_PID))
        return True

    def HidD_GetPreparsedData(self, handle: int, ptr_out: Any) -> bool:
        meta = self._meta(handle)
        if not meta.get("preparsed_ok", True):
            return False
        ctypes.cast(ptr_out, ctypes.POINTER(ctypes.c_void_p)).contents.value = int(
            meta.get("preparsed_val", 0x1234)
        )
        return True

    def HidP_GetCaps(self, _preparsed: Any, caps_ptr: Any) -> int:
        meta = self._last_meta
        if not meta.get("caps_ok", True):
            return 0xC0110001
        caps = ctypes.cast(caps_ptr, ctypes.POINTER(_HidpCaps)).contents
        caps.UsagePage = int(meta.get("usage_page", 0x01))
        caps.Usage = int(meta.get("usage", 0x05))
        caps.InputReportByteLength = int(meta.get("in_len", self.in_len))
        caps.OutputReportByteLength = int(meta.get("out_len", self.out_len))
        caps.FeatureReportByteLength = int(meta.get("feature_len", self.feature_len))
        return _WIN32_HIDP_STATUS_SUCCESS

    def HidD_GetProductString(self, handle: int, buf: Any, buf_bytes: int) -> bool:
        prod = self._meta(handle).get("product")
        if prod is None:
            return False
        encoded = (str(prod) + "\x00").encode("utf-16-le")[:buf_bytes]
        ctypes.memmove(ctypes.addressof(buf), encoded, len(encoded))
        return True

    def HidD_GetSerialNumberString(self, handle: int, buf: Any, buf_bytes: int) -> bool:
        ser = self._meta(handle).get("serial")
        if ser is None:
            return False
        encoded = (str(ser) + "\x00").encode("utf-16-le")[:buf_bytes]
        ctypes.memmove(ctypes.addressof(buf), encoded, len(encoded))
        return True


class _EnumKernel32(_StrictKernel32):
    def __init__(self, hid: _EnumHidDll, fail_paths: set[str] | None = None) -> None:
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
            self.last_error = _WIN32_ERROR_ACCESS_DENIED
            return int(_WIN32_INVALID_HANDLE_VALUE or -1)
        h = super().CreateFileW(path, access, share, sec, disp, flags, tmpl)
        self.hid.handle_to_path[h] = path
        self.hid._last_meta = self.hid.devices_by_path.get(path, {})
        return h


# =============================================================================
# 1. INDEPENDENT 64-BIT WINDOWS ABI / CTYPES LAYOUT VERIFICATION
# =============================================================================


@pytest.mark.unit
class TestWin32CtypesAbiLayout:
    def test_ctypes_struct_sizes_and_field_offsets_match_windows_sdk_x64(self) -> None:
        is_64 = ctypes.sizeof(ctypes.c_void_p) == 8

        # GUID (guiddef.h): 16 bytes
        assert ctypes.sizeof(_Guid) == 16
        assert _Guid.Data1.offset == 0 and _Guid.Data1.size == 4
        assert _Guid.Data2.offset == 4 and _Guid.Data2.size == 2
        assert _Guid.Data3.offset == 6 and _Guid.Data3.size == 2
        assert _Guid.Data4.offset == 8 and _Guid.Data4.size == 8

        # HIDD_ATTRIBUTES (hidsdi.h): 12 bytes (ULONG + 3*USHORT + 2B align pad)
        assert ctypes.sizeof(_HiddAttributes) == 12
        assert _HiddAttributes.Size.offset == 0 and _HiddAttributes.Size.size == 4
        assert _HiddAttributes.VendorID.offset == 4 and _HiddAttributes.VendorID.size == 2
        assert _HiddAttributes.ProductID.offset == 6 and _HiddAttributes.ProductID.size == 2
        assert _HiddAttributes.VersionNumber.offset == 8 and _HiddAttributes.VersionNumber.size == 2

        # HIDP_CAPS (hidpi.h): 64 bytes (32 USHORTs)
        assert ctypes.sizeof(_HidpCaps) == 64
        assert _HidpCaps.Usage.offset == 0
        assert _HidpCaps.UsagePage.offset == 2
        assert _HidpCaps.InputReportByteLength.offset == 4
        assert _HidpCaps.OutputReportByteLength.offset == 6
        assert _HidpCaps.FeatureReportByteLength.offset == 8
        assert _HidpCaps.Reserved.offset == 10 and _HidpCaps.Reserved.size == 34
        assert _HidpCaps.NumberLinkCollectionNodes.offset == 44
        assert _HidpCaps.NumberFeatureDataIndices.offset == 62

        # SP_DEVICE_INTERFACE_DATA (setupapi.h): 32 bytes on x64 (pshpack8), 28 on x86
        assert ctypes.sizeof(_SpDeviceInterfaceData) == (32 if is_64 else 28)
        assert _SpDeviceInterfaceData.cbSize.offset == 0
        assert _SpDeviceInterfaceData.InterfaceClassGuid.offset == 4
        assert _SpDeviceInterfaceData.Flags.offset == 20
        assert _SpDeviceInterfaceData.Reserved.offset == 24
        assert _SpDeviceInterfaceData.Reserved.size == (8 if is_64 else 4)

        # OVERLAPPED (minwinbase.h): 32 bytes on x64, 20 on x86
        assert ctypes.sizeof(_Overlapped) == (32 if is_64 else 20)
        if is_64:
            assert _Overlapped.Internal.offset == 0 and _Overlapped.Internal.size == 8
            assert _Overlapped.InternalHigh.offset == 8 and _Overlapped.InternalHigh.size == 8
            assert _Overlapped.Offset.offset == 16 and _Overlapped.Offset.size == 4
            assert _Overlapped.OffsetHigh.offset == 20 and _Overlapped.OffsetHigh.size == 4
            assert _Overlapped.hEvent.offset == 24 and _Overlapped.hEvent.size == 8

        # IOCTL_HID_GET_FEATURE = CTL_CODE(FILE_DEVICE_KEYBOARD=0x0B, 100, METHOD_OUT_DIRECT=2, 0)
        assert _oracle_ctl_code(0x0B, 100, 2, 0) == _IOCTL_HID_GET_FEATURE
        assert _IOCTL_HID_GET_FEATURE == 0x000B0192

    def test_sp_device_interface_detail_data_w_cbsize_8_on_64bit_and_dll_bindings(self) -> None:
        if sys.platform == "win32":
            libs = _get_cached_win32_hid_libs()
            assert libs.hid.HidD_GetHidGuid.restype is None
            assert libs.kernel32.CreateFileW.restype == ctypes.c_void_p
            assert libs.kernel32.DeviceIoControl.restype == wintypes.BOOL
            assert libs.hid.HidD_SetNumInputBuffers.restype == wintypes.BOOLEAN
            assert callable(libs.get_last_error)

        expected_cb = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
        if ctypes.sizeof(ctypes.c_void_p) == 8:
            assert expected_cb == 8

        setupapi = _StrictSetupApi([r"\\?\hid#vid_054c&pid_0ce6#abi_test"])
        iface = _SpDeviceInterfaceData(cbSize=ctypes.sizeof(_SpDeviceInterfaceData), Flags=0)
        path = _extract_interface_path(
            setupapi, 0x5555, iface, expected_cb  # type: ignore[arg-type]
        )
        assert path == r"\\?\hid#vid_054c&pid_0ce6#abi_test"
        assert setupapi.observed_cb_details == [expected_cb]

        # Bounded wstring_at without NUL terminator + max_chars <= 0 guard
        class _EdgeSetupApi:
            def __init__(self, payload: bytes, force_needed: int | None = None) -> None:
                self.payload = payload
                self.force_needed = force_needed

            def SetupDiGetDeviceInterfaceDetailW(
                self,
                _dev_info: int,
                _iface: Any,
                detail_buf: Any,
                detail_size: int,
                needed_ptr: Any,
                _dev_data: Any,
            ) -> bool:
                total = (
                    self.force_needed
                    if self.force_needed is not None
                    else 4 + len(self.payload)
                )
                if detail_buf is None:
                    ctypes.cast(needed_ptr, ctypes.POINTER(wintypes.DWORD)).contents.value = total
                    return False
                assert detail_size == total
                if self.payload:
                    ctypes.memmove(
                        ctypes.addressof(detail_buf) + 4, self.payload, len(self.payload)
                    )
                return True

        no_nul = _EdgeSetupApi(r"\\?\hid#bounded".encode("utf-16-le"))
        assert (
            _extract_interface_path(no_nul, 0x5555, iface, expected_cb)  # type: ignore[arg-type]
            == r"\\?\hid#bounded"
        )
        tiny_edge = _EdgeSetupApi(b"", force_needed=5)
        assert _extract_interface_path(tiny_edge, 0x5555, iface, 4) is None  # type: ignore[arg-type]


# =============================================================================
# 2. OVERLAPPED I/O STATE MACHINE, 50-PACKET DRAIN & CONCURRENT CLOSE TORTURE
# =============================================================================


@pytest.mark.unit
class TestWin32OverlappedStateMachine:
    def test_pending_timeout_cancelioex_and_getoverlappedresult_sequence(self) -> None:
        libs, hid, k32 = _make_libs(in_len=64, out_len=48)
        dev = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")
        tx = Win32HidTransport(dev, libs=libs)
        tx.open()

        assert k32.open_flags == [_WIN32_FILE_FLAG_OVERLAPPED]
        assert k32.event_create_args == [(True, False), (True, False)]  # manual-reset, non-signaled
        assert hid.freed_preparsed == 1
        assert tx._session is not None
        assert hid.num_input_buffer_calls == [(tx._session.handle, 2)]

        # 1. ERROR_IO_PENDING -> WAIT_OBJECT_0 -> GetOverlappedResult(bWait=False)
        k32.wait_result = _WIN32_WAIT_OBJECT_0
        k32.read_queue.append((_make_usb_input_frame(123, r2=240, seq=9), _WIN32_ERROR_IO_PENDING))
        st = tx.read_input(timeout_ms=12)
        assert st is not None and st.lx == 123 and st.r2 == 240 and st.seq == 9
        assert k32.get_overlapped_waits[-1] is False
        assert k32.pending_irp_active is False

        # 2. ERROR_IO_PENDING -> WAIT_TIMEOUT -> CancelIoEx(handle, &ol) + GetOverlappedResult(True)
        k32.wait_result = _WIN32_WAIT_TIMEOUT
        assert tx.read_input(timeout_ms=5) is None
        assert len(k32.cancel_calls) == 1
        assert k32.cancel_calls[0][1] is True  # Passed specific OVERLAPPED pointer
        assert k32.get_overlapped_waits[-1] is True  # Blocking reap before freeing buffer!
        assert k32.pending_irp_active is False

        # 3. WriteFile ERROR_IO_PENDING -> WAIT_OBJECT_0 succeeds; WAIT_TIMEOUT raises OSError(258)
        k32.wait_result = _WIN32_WAIT_OBJECT_0
        k32.write_pending_once = True
        wire = tx.send_output(
            OutputCommand(
                right_trigger=TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
            )
        )
        assert len(wire) == 48 and len(k32.written_buffers[-1]) == 48

        k32.wait_result = _WIN32_WAIT_TIMEOUT
        k32.write_pending_once = True
        with pytest.raises(OSError, match="258"):
            tx.send_output(OutputCommand())
        assert tx.is_connected is True
        assert k32.pending_irp_active is False
        tx.close()

    def test_wait_failed_cancels_and_reaps_pending_irp_before_freeing_buffer(self) -> None:
        """Win32 overlapped safety contract: NEVER free OVERLAPPED/buf with an active kernel IRP.

        If ReadFile returned ERROR_IO_PENDING and WaitForSingleObject returns WAIT_FAILED
        (0xFFFFFFFF), the caller MUST issue CancelIoEx(handle, &ol) and
        GetOverlappedResult(handle, &ol, &transferred, TRUE) before returning and freeing
        the ctypes buffer/OVERLAPPED structure, preventing kernel-to-userspace UAF.
        """
        libs, _, k32 = _make_libs(in_len=64, out_len=48)
        dev = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")
        tx = Win32HidTransport(dev, libs=libs)
        tx.open()

        k32.read_queue.append((_make_usb_input_frame(99), _WIN32_ERROR_IO_PENDING))
        k32.wait_result = _WIN32_WAIT_FAILED
        k32.wait_fail_error = 87
        assert tx.read_input(timeout_ms=10) is None
        assert tx.is_connected is True
        # Strict kernel safety invariant: pending IRP MUST be cancelled and reaped!
        assert len(k32.cancel_calls) >= 1, (
            "Bug in win32_hid.py:_complete_overlapped (WAIT_FAILED branch): "
            "returned without CancelIoEx while kernel IRP still references freed buf/OVERLAPPED!"
        )
        assert k32.pending_irp_active is False
        tx.close()

    def test_set_num_input_buffers_2_and_read_latest_input_drains_50_stale_packets(self) -> None:
        libs, hid, k32 = _make_libs(in_len=78, out_len=547, feature_len=64)
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )
        tx = Win32HidTransport(dev_bt, libs=libs)
        tx.open()

        # HidD_SetNumInputBuffers(2) enforced at open()
        assert tx._session is not None
        assert hid.num_input_buffer_calls == [(tx._session.handle, 2)]

        # Queue 50 stale gameplay packets (seq 1..50, lx 1..50), interleaved with BT mic frames,
        # followed by 1 freshest gameplay packet (seq 51, lx 251).
        for i in range(1, 51):
            k32.read_queue.append((_make_bt_gameplay_frame(i, seq=i, subtype=0x00), 0))
            if i % 10 == 0:
                k32.read_queue.append((_make_bt_mic_frame(seq=i), 0))
        k32.read_queue.append((_make_bt_gameplay_frame(251, seq=51, subtype=0x01), 0))
        # Trailing BT mic packet must NOT overwrite freshest gameplay state!
        k32.read_queue.append((_make_bt_mic_frame(seq=99), 0))
        k32.wait_result = _WIN32_WAIT_TIMEOUT

        freshest = tx.read_latest_input(timeout_ms=4, max_drain=64)
        assert freshest is not None
        assert freshest.lx == 251
        assert freshest.seq == 51
        assert k32.read_queue == []  # Entire 50+ packet backlog drained!
        # The terminating drain probe MUST be non-blocking (timeout=0)
        assert k32.read_timeouts[-1] == 0

        # Empty queue returns None; max_drain=1 reads only first; max_drain=4 caps drain loop
        assert tx.read_latest_input(timeout_ms=2, max_drain=64) is None
        k32.read_queue.append((_make_bt_gameplay_frame(11, seq=1), 0))
        k32.read_queue.append((_make_bt_gameplay_frame(22, seq=2), 0))
        first_only = tx.read_latest_input(timeout_ms=2, max_drain=1)
        assert first_only is not None and first_only.lx == 11
        assert len(k32.read_queue) == 1
        k32.read_queue.clear()
        for seq_i in range(1, 7):
            k32.read_queue.append((_make_bt_gameplay_frame(seq_i * 10, seq=seq_i), 0))
        capped = tx.read_latest_input(timeout_ms=2, max_drain=4)
        assert capped is not None and capped.lx == 40
        assert len(k32.read_queue) == 2

        # HidD_SetNumInputBuffers returning False, raising OSError/ArgumentError, or absent is safe
        assert tx._session is not None
        hid.set_num_buffers_result = False
        tx._set_num_input_buffers(tx._session, 2)
        hid.set_num_buffers_result = OSError("unsupported")
        tx._set_num_input_buffers(tx._session, 2)
        hid.set_num_buffers_result = ctypes.ArgumentError("bad arg")
        tx._set_num_input_buffers(tx._session, 2)
        orig_hid = tx._session.hid
        tx._session.hid = object()  # Missing HidD_SetNumInputBuffers attribute
        tx._set_num_input_buffers(tx._session, 2)
        tx._session.hid = orig_hid
        tx.close()

    def test_concurrent_close_during_blocked_write_drain_no_uaf_or_deadlock(self) -> None:
        libs, _, k32 = _make_libs(in_len=64, out_len=48)
        dev = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")
        tx = Win32HidTransport(dev, libs=libs)
        tx.open()

        k32.write_pending_once = True
        k32.write_error = _WIN32_ERROR_OPERATION_ABORTED  # Completed as aborted after CancelIoEx
        k32.wait_entered_event = threading.Event()
        k32.block_wait_event = threading.Event()

        write_exc: list[BaseException] = []

        def _blocked_writer() -> None:
            try:
                tx.send_output(OutputCommand(motor_left=200))
            except BaseException as exc:
                write_exc.append(exc)

        w_thread = threading.Thread(target=_blocked_writer)
        w_thread.start()
        assert k32.wait_entered_event.wait(timeout=1.0)

        t0 = time.monotonic()
        tx.close()
        elapsed = time.monotonic() - t0
        w_thread.join(timeout=2.0)

        assert not w_thread.is_alive()
        assert elapsed < 0.5  # Unblocked via CancelIoEx, no deadlock!
        assert len(write_exc) == 1 and isinstance(write_exc[0], OSError)
        assert k32.handle_closed_during_io is False  # Zero UAF on device or write_event!
        assert len(k32.cancel_calls) >= 1
        assert len(k32.open_handles) == 0
        assert tx.is_connected is False

    @allow_mock("WAIVER-121", "WAIVER-122")
    def test_concurrent_close_races_drain_timeout_and_multithreaded_hammer(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )

        # 1. Two concurrent close() threads never CancelIoEx a closed handle
        libs1, _, k32_1 = _make_libs(in_len=78, out_len=547, feature_len=64)
        entered_cancel = threading.Event()
        release_cancel = threading.Event()
        orig_cancel = k32_1.CancelIoEx

        def _slow_cancel(handle: int, ol_ptr: Any) -> bool:
            entered_cancel.set()
            release_cancel.wait(timeout=0.3)
            return orig_cancel(handle, ol_ptr)

        monkeypatch.setattr(k32_1, "CancelIoEx", _slow_cancel)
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
        assert k32_1.handle_closed_during_io is False
        assert len(k32_1.open_handles) == 0

        # 2. Reader enters ReadFile AFTER initial CancelIoEx -> close() re-cancels promptly
        libs2, _, k32_2 = _make_libs(in_len=78, out_len=547, feature_len=64)
        first_cancel_done = threading.Event()
        wait_unblock = threading.Event()
        cancel_n = 0

        def _recancel(handle: int, ol_ptr: Any) -> bool:
            nonlocal cancel_n
            del handle, ol_ptr
            cancel_n += 1
            if cancel_n == 1:
                first_cancel_done.set()
            else:
                wait_unblock.set()
            return True

        def _blocking_wait(event: int, _timeout_ms: int) -> int:
            if int(event) not in k32_2.open_handles:
                k32_2.handle_closed_during_io = True
            wait_unblock.wait(timeout=2.0)
            return _WIN32_WAIT_OBJECT_0

        monkeypatch.setattr(k32_2, "CancelIoEx", _recancel)
        monkeypatch.setattr(k32_2, "WaitForSingleObject", _blocking_wait)
        tx2 = Win32HidTransport(dev_bt, libs=libs2)
        tx2.open()
        orig_read_once = tx2._read_raw_once

        def _delayed_read(sess: Any, tmo: int) -> tuple[bytes | None, bool]:
            first_cancel_done.wait(timeout=1.0)
            return orig_read_once(sess, tmo)

        monkeypatch.setattr(tx2, "_read_raw_once", _delayed_read)
        t_r = threading.Thread(target=lambda: tx2.read_input(timeout_ms=500))
        t_r.start()
        time.sleep(0.01)
        tx2.close()
        t_r.join(timeout=2.0)
        assert not t_r.is_alive() and cancel_n >= 2
        assert k32_2.handle_closed_during_io is False
        assert len(k32_2.open_handles) == 0

        # 3. Drain timeout skips CloseHandle on active device & read_event (prevents UAF)
        libs3, _, k32_3 = _make_libs(in_len=78, out_len=547, feature_len=64)
        k32_3.wait_entered_event = threading.Event()
        release_hung = threading.Event()

        def _hung_wait(_ev: int, _tmo: int) -> int:
            assert k32_3.wait_entered_event is not None
            k32_3.wait_entered_event.set()
            release_hung.wait(timeout=2.0)
            return _WIN32_WAIT_TIMEOUT

        monkeypatch.setattr(k32_3, "WaitForSingleObject", _hung_wait)
        monkeypatch.setattr(k32_3, "CancelIoEx", lambda *_a: True)
        tx3 = Win32HidTransport(dev_bt, libs=libs3)
        tx3._close_drain_timeout_s = 0.04
        tx3.open()
        assert tx3._session is not None
        orig_h, orig_r, orig_w = (
            tx3._session.handle,
            tx3._session.read_event,
            tx3._session.write_event,
        )
        assert orig_h and orig_r and orig_w
        reader_t = threading.Thread(target=tx3.read_input, kwargs={"timeout_ms": 500})
        reader_t.start()
        assert k32_3.wait_entered_event.wait(timeout=1.0)
        with caplog.at_level("ERROR"):
            tx3.close()
        assert "skipping CloseHandle" in caplog.text
        assert orig_w in k32_3.closed_handles
        assert orig_h not in k32_3.closed_handles and orig_r not in k32_3.closed_handles
        release_hung.set()
        reader_t.join(timeout=2.0)
        # FIX-03: once the hung reader exits, deferred reap closes all remaining handles cleanly!
        assert len(k32_3.open_handles) == 0
        assert set(k32_3.closed_handles) == {orig_h, orig_r, orig_w}

        # 4. Multi-threaded stress hammer (reader + writer + haptics + closer/reopener)
        libs_h, _, _ = _make_libs(in_len=78, out_len=547, feature_len=64)
        k_lock = threading.Lock()
        valid_bt_pkt = _make_bt_gameplay_frame(150, seq=1)

        class _LockedK32(_StrictKernel32):
            def CreateFileW(self, *args: Any) -> int:
                with k_lock:
                    return super().CreateFileW(*args)

            def CreateEventW(self, *args: Any) -> int:
                with k_lock:
                    return super().CreateEventW(*args)

            def CloseHandle(self, handle: int) -> bool:
                with k_lock:
                    return super().CloseHandle(handle)

            def DeviceIoControl(self, *args: Any) -> bool:
                with k_lock:
                    return super().DeviceIoControl(*args)

            def ReadFile(
                self, handle: int, buf_ptr: Any, size: int, read_out: Any, ol_ptr: Any
            ) -> bool:
                assert read_out is None and ol_ptr is not None
                with k_lock:
                    if int(handle) not in self.open_handles:
                        self.handle_closed_during_io = True
                        self.last_error = _WIN32_ERROR_INVALID_HANDLE
                        return False
                    n = min(len(valid_bt_pkt), size)
                    ctypes.memmove(ctypes.addressof(buf_ptr._obj), valid_bt_pkt, n)
                    with self._sync_lock:
                        self._sync_transferred[int(ctypes.addressof(ol_ptr._obj))] = n
                    return True

            def WriteFile(
                self, handle: int, _buf: Any, size: int, written: Any, ol_ptr: Any
            ) -> bool:
                assert written is None and ol_ptr is not None
                with k_lock:
                    if int(handle) not in self.open_handles:
                        self.handle_closed_during_io = True
                        self.last_error = _WIN32_ERROR_INVALID_HANDLE
                        return False
                    with self._sync_lock:
                        self._sync_transferred[int(ctypes.addressof(ol_ptr._obj))] = size
                    return True

            def GetOverlappedResult(
                self, handle: int, ol_ptr: Any, transferred_out: Any, wait: bool
            ) -> bool:
                with k_lock:
                    return super().GetOverlappedResult(handle, ol_ptr, transferred_out, wait)

            def CancelIoEx(self, handle: int, _ol: Any) -> bool:
                with k_lock:
                    if int(handle) not in self.open_handles:
                        self.handle_closed_during_io = True
                    return True

        ts_k32 = _LockedK32(min_feature_len=64)
        ts_libs = _Win32HidLibs(
            setupapi=None, hid=libs_h.hid, kernel32=ts_k32, get_last_error=lambda: ts_k32.last_error
        )
        tx_h = Win32HidTransport(dev_bt, libs=ts_libs)
        tx_h.open()
        stop = threading.Event()
        errors: list[BaseException] = []
        counts = {"r": 0, "w": 0, "h": 0}

        @allow_mock("WAIVER-121")
        def _r() -> None:
            while not stop.is_set():
                try:
                    if tx_h.read_input(timeout_ms=2) is not None:
                        counts["r"] += 1
                    time.sleep(0.001)
                except BaseException as exc:
                    errors.append(exc)

        @allow_mock("WAIVER-121")
        def _w() -> None:
            cmd = OutputCommand(lightbar_rgb=(1, 2, 3))
            while not stop.is_set():
                try:
                    tx_h.send_output(cmd)
                    counts["w"] += 1
                except OSError:
                    pass
                except BaseException as exc:
                    errors.append(exc)
                time.sleep(0.001)

        @allow_mock("WAIVER-121")
        def _hap() -> None:
            frame = bytes(64)
            while not stop.is_set():
                try:
                    tx_h.send_bt_haptics(frame)
                    counts["h"] += 1
                except OSError:
                    pass
                except BaseException as exc:
                    errors.append(exc)
                time.sleep(0.001)

        @allow_mock("WAIVER-121")
        def _toggle() -> None:
            try:
                for _ in range(6):
                    time.sleep(0.01)
                    tx_h.close()
                    tx_h.open()
                tx_h.close()
            except BaseException as exc:
                errors.append(exc)
            finally:
                stop.set()

        threads = [
            threading.Thread(target=_r),
            threading.Thread(target=_w),
            threading.Thread(target=_hap),
            threading.Thread(target=_toggle),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=4.0)
            assert not t.is_alive()
        assert errors == []
        assert counts["r"] > 0 and counts["w"] > 0 and counts["h"] > 0
        assert ts_k32.handle_closed_during_io is False
        assert len(ts_k32.open_handles) == 0


# =============================================================================
# 3. FAIL-CLOSED HidP_GetCaps, BT 0x05 IOCTL, METADATA & DISCONNECT ERRORS
# =============================================================================


@pytest.mark.unit
class TestWin32CapsBtFeatureAndDisconnects:
    @pytest.mark.parametrize(
        ("usage_page", "usage", "should_accept"),
        [
            (0x01, 0x05, True),  # Generic Desktop / Gamepad -> ONLY accepted collection
            (0x01, 0x04, False),  # Generic Desktop / Joystick -> rejected
            (0x01, 0x02, False),  # Generic Desktop / Mouse -> rejected
            (0x0C, 0x05, False),  # Consumer page even with usage=0x05 -> rejected
            (0xFF00, 0x05, False),  # Vendor-defined page -> rejected
            (0x00, 0x00, False),  # Zeroed caps -> rejected
        ],
    )
    def test_fail_closed_hidp_getcaps_usage_filtering(
        self, usage_page: int, usage: int, should_accept: bool
    ) -> None:
        path = rf"\\?\hid#vid_054c&pid_0ce6#up_{usage_page:04x}_u_{usage:02x}"
        hid = _EnumHidDll({path: {"usage_page": usage_page, "usage": usage, "in_len": 64}})
        k32 = _EnumKernel32(hid)
        info = _query_hid_device_info(path, hid, k32)  # type: ignore[arg-type]
        assert (info is not None) is should_accept
        assert hid.freed_preparsed == 1
        assert len(k32.open_handles) == 0

    @allow_mock("WAIVER-122")
    def test_enumeration_fail_closed_sorting_and_error_branches(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        p_fail_prep = r"\\?\hid#fail_prep"
        p_null_prep = r"\\?\hid#null_prep"
        p_fail_caps = r"\\?\hid#fail_caps"
        p_non_sony = r"\\?\hid#non_sony"
        p_bad_attrs = r"\\?\hid#bad_attrs"
        p_create_fail = r"\\?\hid#create_fail"
        p_bt_edge = r"\\?\hid#bthenum_vid_054c&pid_0df2#aaa"
        p_usb_std = r"\\?\hid#vid_054c&pid_0ce6#zzz"

        meta: dict[str, dict[str, Any]] = {
            p_fail_prep: {"preparsed_ok": False, "product": "   ", "serial": None},
            p_null_prep: {"preparsed_ok": True, "preparsed_val": 0},
            p_fail_caps: {"caps_ok": False},
            p_non_sony: {"vid": 0x045E, "pid": 0x02FF},
            p_bad_attrs: {"attrs_ok": False},
            p_bt_edge: {"vid": _SONY_VID, "pid": _DS5_EDGE_PID, "in_len": 78, "product": None},
            p_usb_std: {
                "vid": _SONY_VID,
                "pid": _DS5_PID,
                "in_len": 64,
                "product": "Wireless Controller",
                "serial": "SER-001",
            },
        }
        hid = _EnumHidDll(meta)
        k32 = _EnumKernel32(hid, fail_paths={p_create_fail})

        # Direct _read_hid_caps leak check on GetPreparsedData False, NULL ptr, and GetCaps failure
        h1 = k32.CreateFileW(p_fail_prep, 0, 0, None, 3, 0, None)
        assert _read_hid_caps(h1, hid) is None  # type: ignore[arg-type]
        assert hid.freed_preparsed == 0
        h2 = k32.CreateFileW(p_null_prep, 0, 0, None, 3, 0, None)
        assert _read_hid_caps(h2, hid) is None  # type: ignore[arg-type]
        assert hid.freed_preparsed == 0
        h3 = k32.CreateFileW(p_fail_caps, 0, 0, None, 3, 0, None)
        assert _read_hid_caps(h3, hid) is None  # type: ignore[arg-type]
        assert hid.freed_preparsed == 1  # MUST still free preparsed data!

        # Whitespace product string falls back to default name
        attrs = _HiddAttributes(Size=12, VendorID=_SONY_VID, ProductID=_DS5_PID)
        fallback_info = _build_device_info(p_fail_prep, h1, attrs, hid)  # type: ignore[arg-type]
        assert fallback_info.product_name == "DualSense Wireless Controller"
        assert fallback_info.serial == ""

        # Direct _query_hid_device_info failures (incl. NULL handle)
        assert _query_hid_device_info(p_create_fail, hid, k32) is None  # type: ignore[arg-type]
        assert _query_hid_device_info(p_bad_attrs, hid, k32) is None  # type: ignore[arg-type]
        assert _query_hid_device_info(p_non_sony, hid, k32) is None  # type: ignore[arg-type]
        assert _query_hid_device_info(p_fail_prep, hid, k32) is None  # type: ignore[arg-type]
        assert _query_hid_device_info(p_fail_caps, hid, k32) is None  # type: ignore[arg-type]

        # Enumeration sorts USB before BT even when SetupAPI yields BT first
        setupapi = _StrictSetupApi(
            [None, p_create_fail, p_non_sony, p_fail_caps, p_bt_edge, p_usb_std],
            fail_second_detail_indices={1},
        )
        libs = _Win32HidLibs(
            setupapi=setupapi, hid=hid, kernel32=k32, get_last_error=lambda: k32.last_error
        )
        monkeypatch.setattr(
            "dualsense_bridge.transport.win32_hid._get_cached_win32_hid_libs", lambda: libs
        )
        found = enumerate_dualsense_hid_devices()
        assert [d.path for d in found] == [p_usb_std, p_bt_edge]
        assert found[0].connection_mode == "usb" and found[0].is_edge is False
        assert found[0].product_name == "Wireless Controller" and found[0].serial == "SER-001"
        assert found[1].connection_mode == "bluetooth" and found[1].is_edge is True
        assert found[1].product_name == "DualSense Edge Wireless Controller"
        assert setupapi.destroyed_handles == [0x5555]
        expected_iface_size = 32 if ctypes.sizeof(ctypes.c_void_p) == 8 else 28
        assert all(sz == expected_iface_size for sz in setupapi.observed_iface_cb_sizes)

        # SetupDiGetClassDevsW INVALID_HANDLE_VALUE returns [] without destroy
        bad_setup = _StrictSetupApi([], dev_info_handle=int(_WIN32_INVALID_HANDLE_VALUE or -1))
        monkeypatch.setattr(
            "dualsense_bridge.transport.win32_hid._get_cached_win32_hid_libs",
            lambda: _Win32HidLibs(bad_setup, hid, k32, lambda: 0),
        )
        assert enumerate_dualsense_hid_devices() == []
        assert bad_setup.destroyed_handles == []

        # infer_connection_mode markers & report-length rule
        assert infer_connection_mode(r"\\?\hid#vid_054c&pid_0ce6#7&12bth34") == "usb"
        assert (
            infer_connection_mode(r"\\?\hid#vid_054c&pid_0ce6", input_report_len=78) == "bluetooth"
        )
        assert (
            infer_connection_mode(r"\\?\hid#{00001124-0000-1000-8000-00805F9B34FB}") == "bluetooth"
        )
        assert infer_connection_mode(r"\\?\hid#bth_dev") == "bluetooth"
        assert infer_connection_mode(r"\\?\hid#bthledevice") == "bluetooth"

        # Non-win32 platform guard
        monkeypatch.setattr(sys, "platform", "linux")
        assert enumerate_dualsense_hid_devices() == []

    @pytest.mark.parametrize("feature_len", [41, 64, 78])
    def test_bt_feature_0x05_overlapped_ioctl_uses_exact_feature_report_byte_length(
        self, feature_len: int
    ) -> None:
        libs, hid, k32 = _make_libs(in_len=78, out_len=547, feature_len=feature_len)
        k32.ioctl_pending_once = True

        # Provide valid CRC-32 signed BT Feature 0x09 (20B) & 0x20 (64B) responses
        f09 = bytearray(16)
        f09[0] = 0x09
        f09[1:7] = bytes([0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
        k32.feature_responses[0x09] = _oracle_sign_bt(0xA3, f09)

        f20 = bytearray(60)
        f20[0] = 0x20
        f20[1:12] = b"Mar 01 2026"
        struct.pack_into("<HHII", f20, 20, 3, 1, 0x00000604, 0x00010203)
        struct.pack_into("<H", f20, 44, 0x0520)
        k32.feature_responses[0x20] = _oracle_sign_bt(0xA3, f20)

        dev_bt = DeviceInfo(
            r"\\?\hid#{00001124-0000-1000-8000-00805f9b34fb}_vid&0002054c",
            _SONY_VID,
            _DS5_PID,
            "DS5 BT",
            "bluetooth",
        )
        tx = Win32HidTransport(dev_bt, libs=libs)
        tx.open()
        try:
            assert tx.feature_report_length == feature_len
            assert tx.output_report_length == 547
            # NEVER calls synchronous HidD_GetFeature on overlapped handle!
            assert hid.sync_get_feature_calls == 0
            # First IOCTL is Feature 0x05 with EXACT Caps.FeatureReportByteLength & overlapped=True
            assert k32.feature_ioctls[0] == (0x000B0192, 0x05, feature_len, True)
            # One-shot LIGHT_OUT init output padded to 547B with valid independent CRC-32
            assert len(k32.written_buffers) == 1
            init_buf = k32.written_buffers[0]
            assert len(init_buf) == 547 and init_buf[0] == 0x31
            assert _oracle_verify_bt(0xA2, init_buf[:78]) is True
            assert (init_buf[41] & 0x02) != 0 and init_buf[44] == 0x02
            # Metadata enriched from Feature 0x09 & 0x20
            assert tx.device_info.mac_address == "11:22:33:44:55:66"
            assert tx.device_info.firmware_version == "0x00010203"
            assert tx.device_info.update_version == "0x0520"
            assert tx.device_info.hardware_info == "0x00000604"
            assert tx.device_info.build_date == "Mar 01 2026"
        finally:
            tx.close()

    @allow_mock("WAIVER-122")
    def test_bt_metadata_crc_rejection_usb_metadata_and_open_error_cleanup(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )

        # 1. BT Feature 0x09 CRC over full 64B buffer accepted; bad CRC & wrong-ID/zero-MAC skipped
        libs_bt, _, k32_bt = _make_libs(in_len=78, out_len=547, feature_len=64)
        f09_64 = bytearray(60)
        f09_64[0] = 0x09
        f09_64[1:7] = bytes([0x00] * 6)  # Zero MAC -> skipped cleanly
        k32_bt.feature_responses[0x09] = _oracle_sign_bt(0xA3, f09_64)
        bad_f20 = bytearray(64)
        bad_f20[0] = 0x20  # Invalid BT CRC -> rejected by _get_feature_report_overlapped
        k32_bt.feature_responses[0x20] = bytes(bad_f20)
        tx_bt = Win32HidTransport(dev_bt, libs=libs_bt)
        tx_bt.open()
        assert tx_bt.device_info.mac_address == ""
        assert tx_bt.device_info.firmware_version == ""

        # Wrong report ID inside valid CRC triggers ValueError skip paths in _collect_open_metadata
        wrong_09 = bytearray(16)
        wrong_09[0] = 0x77
        k32_bt.feature_responses[0x09] = _oracle_sign_bt(0xA3, wrong_09)
        wrong_20 = bytearray(60)
        wrong_20[0] = 0x77
        k32_bt.feature_responses[0x20] = _oracle_sign_bt(0xA3, wrong_20)
        tx_bt.open()
        assert tx_bt.device_info.mac_address == "" and tx_bt.device_info.firmware_version == ""
        tx_bt.close()

        # 2. USB metadata with all-zero firmware fields skips update; non-win32 raises RuntimeError
        libs_u, hid_u, k32_u = _make_libs(in_len=64, out_len=48, feature_len=64)
        zero_f20 = bytearray(64)
        zero_f20[0] = 0x20
        k32_u.feature_responses[0x20] = bytes(zero_f20)
        k32_u.feature_responses[0x09] = bytes([0x09] * 5)  # Short -> len < 20 -> returns None
        tx_u = Win32HidTransport(dev_usb, libs=libs_u)
        tx_u.open()
        assert tx_u.device_info.firmware_version == ""
        tx_u.close()

        tx_linux = Win32HidTransport(dev_usb)
        monkeypatch.setattr(sys, "platform", "linux")
        with pytest.raises(RuntimeError, match="only supported on Windows"):
            tx_linux.open()
        monkeypatch.undo()

        # 3. CreateFileW NULL/INVALID_HANDLE_VALUE and CreateEventW 1st/2nd failure cleanup
        for bad_h in (0, int(_WIN32_INVALID_HANDLE_VALUE or -1)):
            libs_f, _, k32_f = _make_libs(in_len=64, out_len=48)
            monkeypatch.setattr(k32_f, "CreateFileW", lambda *_a, _bh=bad_h: _bh)
            k32_f.last_error = 5
            with pytest.raises(OSError, match="Win32 error 5"):
                Win32HidTransport(dev_usb, libs=libs_f).open()

        for fail_idx, expected_closed in ((1, 1), (2, 2)):
            libs_e, _, k32_e = _make_libs(in_len=64, out_len=48)
            k32_e.fail_event_call = fail_idx
            with pytest.raises(OSError, match="Win32 error 8"):
                Win32HidTransport(dev_usb, libs=libs_e).open()
            assert len(k32_e.open_handles) == 0
            assert len(k32_e.closed_handles) == expected_closed

        # 4. Unexpected exception during open() cleans up all 3 handles
        monkeypatch.setattr(
            hid_u, "HidD_GetPreparsedData", lambda *_a: (_ for _ in ()).throw(RuntimeError("boom"))
        )
        with pytest.raises(RuntimeError, match="boom"):
            tx_u.open()
        assert len(k32_u.open_handles) == 0

        # 5. Zero caps keep defaults, caps=None keeps defaults
        libs_z, hid_z, _ = _make_libs(in_len=0, out_len=0, feature_len=0)
        tx_z = Win32HidTransport(dev_usb, libs=libs_z)
        assert tx_z._get_feature_raw_overlapped(0x05, 41) == (None, 6, 0)
        tx_z.open()
        assert tx_z.output_report_length == 48 and tx_z.feature_report_length == 64
        monkeypatch.setattr(hid_z, "HidD_GetPreparsedData", lambda *_a: False)
        assert tx_z._session is not None
        assert tx_z._query_report_lengths(tx_z._session, is_bt=False) == (64, 48, 64)
        tx_z.close()
        tx_z.close()  # Idempotent double-close

        # 6. BT Feature 0x05 failure logs warning; LIGHT_OUT write failure logs debug and stays open
        libs_w, _, k32_w = _make_libs(in_len=78, out_len=547, feature_len=64)
        k32_w.ioctl_error = _WIN32_ERROR_GEN_FAILURE
        k32_w.write_error = _WIN32_ERROR_ACCESS_DENIED
        tx_w = Win32HidTransport(dev_bt, libs=libs_w)
        with caplog.at_level("DEBUG"):
            tx_w.open()
        assert tx_w.is_connected is True
        assert any("Feature 0x05" in r.message for r in caplog.records)
        assert any("LIGHT_OUT" in r.message for r in caplog.records)
        tx_w.close()

    @pytest.mark.parametrize(
        "disconnect_code",
        [
            _WIN32_ERROR_INVALID_HANDLE,  # 6
            _WIN32_ERROR_GEN_FAILURE,  # 31
            _WIN32_ERROR_DEV_NOT_EXIST,  # 55
            _WIN32_ERROR_NO_SUCH_DEVICE,  # 433
            _WIN32_ERROR_DEVICE_NOT_CONNECTED,  # 1167
        ],
    )
    def test_all_five_disconnect_errors_auto_close_on_read_and_write(
        self, disconnect_code: int
    ) -> None:
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )

        # 1. Immediate ReadFile disconnect error
        libs_r, _, k32_r = _make_libs(in_len=64, out_len=48)
        tx_r = Win32HidTransport(dev_usb, libs=libs_r)
        tx_r.open()
        k32_r.read_queue.append((b"", disconnect_code))
        assert tx_r.read_input(timeout_ms=4) is None
        assert tx_r.is_connected is False
        assert len(k32_r.open_handles) == 0

        # 2. Async pending ReadFile completing with disconnect error
        libs_p, _, k32_p = _make_libs(in_len=64, out_len=48)
        tx_p = Win32HidTransport(dev_usb, libs=libs_p)
        tx_p.open()
        k32_p.read_queue.append((_make_usb_input_frame(1), _WIN32_ERROR_IO_PENDING))
        k32_p.wait_result = _WIN32_WAIT_OBJECT_0
        k32_p.pending_read_complete_err = disconnect_code
        assert tx_p.read_input(timeout_ms=4) is None
        assert tx_p.is_connected is False
        assert len(k32_p.open_handles) == 0

        # 3. WriteFile disconnect error (send_output & send_bt_haptics)
        libs_w, _, k32_w = _make_libs(in_len=78, out_len=547, feature_len=64)
        tx_w = Win32HidTransport(dev_bt, libs=libs_w)
        tx_w.open()
        k32_w.write_error = disconnect_code
        with pytest.raises(OSError, match=str(disconnect_code)):
            tx_w.send_output(OutputCommand())
        assert tx_w.is_connected is False
        assert len(k32_w.open_handles) == 0

    def test_bt_haptics_compat_decode_and_closed_write_guards(self) -> None:
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )

        # USB closed/mode guards
        libs_u, _, k32_u = _make_libs(in_len=64, out_len=48)
        tx_u = Win32HidTransport(dev_usb, libs=libs_u)
        assert tx_u.read_input() is None
        with pytest.raises(OSError, match="not open"):
            tx_u.send_output(OutputCommand())
        with pytest.raises(RuntimeError, match="only valid on a Bluetooth"):
            tx_u.prime_bt_audio()
        with pytest.raises(RuntimeError, match="only valid on a Bluetooth"):
            tx_u.send_bt_haptics(bytes(64))
        with pytest.raises(RuntimeError, match="not open"):
            _execute_overlapped_io(
                handle=0,
                k32=None,
                event=0,
                timeout_ms=10,
                get_last_error=lambda: 0,
                pinned_buf=None,
                submit=lambda _ol: False,
            )

        tx_u.open()
        # Non-disconnect ReadFile error and malformed USB payloads keep connection alive
        for bad_raw, err_code in (
            (b"", 0),
            (bytes([0x01] * 20), 0),
            (bytes([0x02] * 64), 0),
            (b"", _WIN32_ERROR_ACCESS_DENIED),
        ):
            k32_u.read_queue.append((bad_raw, err_code))
            assert tx_u.read_input() is None
            assert tx_u.is_connected is True
        tx_u.close()

        # BT closed guards, prime_bt_audio, send_bt_haptics, compat 0x01, corrupted CRC
        libs_b, _, k32_b = _make_libs(in_len=78, out_len=547, feature_len=64)
        tx_b = Win32HidTransport(dev_bt, libs=libs_b)
        with pytest.raises(OSError, match="not open"):
            tx_b.prime_bt_audio()
        with pytest.raises(OSError, match="not open"):
            tx_b.send_bt_haptics(bytes(64))

        tx_b.open()
        # Fast-fail when session.closing is True without acquiring session.write_lock
        assert tx_b._session is not None
        with tx_b._session.write_lock:
            tx_b._session.closing = True
            try:
                with pytest.raises(OSError, match="not open"):
                    tx_b.send_output(OutputCommand())
                with pytest.raises(OSError, match="not open"):
                    tx_b.prime_bt_audio()
                with pytest.raises(OSError, match="not open"):
                    tx_b.send_bt_haptics(bytes(64))
            finally:
                tx_b._session.closing = False

        # BT 0x01 10B compat report decoded; bad CRC 0x31, mic 0x31, short 0x01, unknown ID -> None
        compat = bytes([0x01, 55, 66, 128, 128, 0x08, 0x00, 0x00, 99, 111]) + bytes(68)
        k32_b.read_queue.append((compat, 0))
        st_c = tx_b.read_input()
        assert st_c is not None and st_c.lx == 55 and st_c.r2 == 111

        corrupt_bt = bytearray(_make_bt_gameplay_frame(88, seq=2))
        corrupt_bt[10] ^= 0xFF
        for ignored in (
            bytes(corrupt_bt),
            _make_bt_mic_frame(1),
            bytes([0x01] * 9),
            bytes([0x99] * 78),
        ):
            k32_b.read_queue.append((ignored, 0))
            assert tx_b.read_input() is None

        # prime_bt_audio -> 142B 0x32 padded to 547B, seq=1, sized state 0x90 0x3F
        from dualsense_bridge.protocol.constants import AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS

        primed = tx_b.prime_bt_audio()
        assert len(primed) == 142 and primed[0] == 0x32 and primed[1] == 0x10
        assert len(k32_b.written_buffers[-1]) == 547
        assert _oracle_verify_bt(0xA2, primed) is True
        assert primed[2:4] == bytes([0x90, 0x3F])
        assert primed[11] == AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS

        # 20 consecutive BT haptics frames verify seq nibble wrap and pkt counter 0..19
        with pytest.raises(ValueError, match="64 bytes"):
            tx_b.send_bt_haptics(bytes(63))
        for i in range(20):
            hap = tx_b.send_bt_haptics(bytes([i & 0x7F] * 64))
            assert len(hap) == 142 and hap[0] == 0x32
            assert hap[1] == (((2 + i) & 0x0F) << 4)
            assert hap[10] == (i & 0xFF)
            assert len(k32_b.written_buffers[-1]) == 547
            assert _oracle_verify_bt(0xA2, hap) is True
        tx_b.close()


# =============================================================================
# 4. MOCK TRANSPORT FULL CONTRACT, WIRE FIDELITY & open_transport FALLBACK
# =============================================================================


@pytest.mark.unit
class TestMockTransportContract:
    @allow_mock("WAIVER-122")
    def test_open_transport_physical_fallback_and_warning_hint(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        dev_busy = DeviceInfo(r"\\?\hid#busy", _SONY_VID, _DS5_PID, "DS5 Busy", "usb")
        dev_good = DeviceInfo(r"\\?\hid#good", _SONY_VID, _DS5_PID, "DS5 Good", "usb")
        libs, _, k32 = _make_libs(in_len=64, out_len=48)
        orig_create = k32.CreateFileW

        def _fail_first(path: str, *args: Any) -> int:
            if path == dev_busy.path:
                k32.last_error = _WIN32_ERROR_ACCESS_DENIED
                return int(_WIN32_INVALID_HANDLE_VALUE or -1)
            return orig_create(path, *args)

        monkeypatch.setattr(k32, "CreateFileW", _fail_first)
        monkeypatch.setattr(
            "dualsense_bridge.transport.enumerate_dualsense_hid_devices",
            lambda: [dev_busy, dev_good],
        )
        monkeypatch.setattr(
            "dualsense_bridge.transport.win32_hid._get_cached_win32_hid_libs", lambda: libs
        )
        with caplog.at_level("WARNING"):
            tx = open_transport(prefer_mock=False)
        try:
            assert isinstance(tx, Win32HidTransport)
            assert tx.device_info.path == dev_good.path and tx.is_connected is True
            assert "Steam Input" in caplog.text and "HidHide" in caplog.text
        finally:
            tx.close()
        assert len(k32.open_handles) == 0

        # All physical devices failing or 0 devices falls back to MockDualSenseTransport
        monkeypatch.setattr(
            "dualsense_bridge.transport.enumerate_dualsense_hid_devices", lambda: [dev_busy]
        )
        tx_fb = open_transport(prefer_mock=False, mock_wire_mode="bluetooth")
        assert isinstance(tx_fb, MockDualSenseTransport)
        assert tx_fb.is_connected is True and tx_fb.wire_mode == "bluetooth"
        tx_fb.close()

        tx_pref = open_transport(prefer_mock=True, mock_wire_mode="usb")
        assert isinstance(tx_pref, MockDualSenseTransport) and tx_pref.wire_mode == "usb"
        tx_pref.close()

    def test_mock_transport_usb_and_bt_wire_fidelity_lifecycle_and_concurrency(self) -> None:
        mock = MockDualSenseTransport(wire_mode="usb", history_limit=16)
        assert mock.device_info.vid == _SONY_VID and mock.device_info.pid == _DS5_PID
        assert mock.device_info.is_edge is False
        assert mock.is_connected is False
        assert mock.read_input() is None
        assert mock.read_latest_input() is None
        with pytest.raises(OSError, match="HID device is not open"):
            mock.send_output(OutputCommand())
        with pytest.raises(RuntimeError, match="only valid on a Bluetooth"):
            mock.prime_bt_audio()
        with pytest.raises(RuntimeError, match="only valid on a Bluetooth"):
            mock.send_bt_haptics(bytes(64))
        closed_bt = MockDualSenseTransport(wire_mode="bluetooth")
        with pytest.raises(OSError, match="HID device is not open"):
            closed_bt.send_output(OutputCommand())
        with pytest.raises(OSError, match="HID device is not open"):
            closed_bt.prime_bt_audio()
        with pytest.raises(OSError, match="HID device is not open"):
            closed_bt.send_bt_haptics(bytes(64))

        mock.open()
        assert mock.is_connected is True

        # Simulated input clamping & partial updates
        st = mock.set_simulated_input(
            lx=-5,
            ly=300,
            rx=128,
            ry=0,
            l2=260,
            r2=-1,
            buttons_0=0xF0,
            buttons_1=0x03,
            dpad=8,
            gyro=(10, -20, 30),
            battery_percent=150,
        )
        assert (st.lx, st.ly, st.l2, st.r2) == (0, 255, 255, 0)
        assert st.gyro == (10, -20, 30) and st.battery_percent == 100
        st2 = mock.set_simulated_input(lx=64)
        assert st2.lx == 64 and st2.battery_percent == 100

        # Input sequence wrap 0..255 (260 reads -> seq == 4)
        last_in = None
        for _ in range(260):
            last_in = mock.read_latest_input(timeout_ms=4, max_drain=32)
            assert last_in is not None
        assert last_in is not None and last_in.seq == 4

        # USB wire fidelity: exact 48B 0x02 report
        cmd = OutputCommand(
            motor_left=150,
            motor_right=75,
            lightbar_rgb=(10, 20, 30),
            right_trigger=TriggerEffect(mode="weapon", position=2, end_position=6, strength=7),
        )
        usb_raw = mock.send_output(cmd)
        assert len(usb_raw) == 48 and usb_raw[0] == 0x02
        assert usb_raw[3] == 75 and usb_raw[4] == 150
        assert usb_raw[45:48] == bytes([10, 20, 30])

        # Switch to Bluetooth wire mode -> 78B 0x31 with valid independent CRC-32 + seq wrap
        info_bt = mock.set_wire_mode("bluetooth")
        assert info_bt.path == "mock://dualsense/bluetooth" and mock.wire_mode == "bluetooth"
        st_bt = mock.read_input()
        assert st_bt is not None and st_bt.battery_status == "discharging" and not st_bt.usb_data
        assert mock.bt_primed is False and mock.bt_haptics_count == 0

        prime_raw = mock.prime_bt_audio()
        assert len(prime_raw) == 142 and prime_raw[0] == 0x32 and prime_raw[1] == 0x10
        assert mock.bt_primed is True
        assert _oracle_verify_bt(0xA2, prime_raw) is True

        with pytest.raises(ValueError, match="64 bytes"):
            mock.send_bt_haptics(bytes(10))
        assert mock.bt_haptics_count == 0

        for idx in range(260):
            hap = mock.send_bt_haptics(bytes([idx & 0x7F] * 64))
            assert len(hap) == 142 and hap[0] == 0x32
            assert hap[1] == (((2 + idx) & 0x0F) << 4)
            assert hap[10] == (idx & 0xFF)
            assert _oracle_verify_bt(0xA2, hap) is True
        assert mock.bt_haptics_count == 260

        for _ in range(18):
            bt_raw = mock.send_output(cmd)
            assert len(bt_raw) == 78 and bt_raw[0] == 0x31
            assert bt_raw[3:50] == usb_raw[1:48]
            assert _oracle_verify_bt(0xA2, bt_raw) is True

        # Multi-threaded safety
        errors: list[BaseException] = []
        stop = threading.Event()

        def _t_rw() -> None:
            while not stop.is_set():
                try:
                    mock.read_input()
                    mock.set_simulated_input(lx=64, battery_percent=50)
                    mock.send_output(OutputCommand(motor_left=10))
                    _ = mock.sent_reports
                except OSError:
                    pass
                except BaseException as exc:
                    errors.append(exc)

        def _t_toggle() -> None:
            for i in range(10):
                mock.set_wire_mode("bluetooth" if i % 2 else "usb")
                mock.close()
                mock.open()
            stop.set()

        w1, w2 = threading.Thread(target=_t_rw), threading.Thread(target=_t_toggle)
        w1.start()
        w2.start()
        w1.join(timeout=3.0)
        w2.join(timeout=3.0)
        assert not w1.is_alive() and not w2.is_alive() and errors == []
        mock.close()

    def test_sent_reports_sequence_monotonic_past_history_limit(self) -> None:
        """SentReportRecord.sequence MUST remain strictly monotonic after history ring wraps.

        With history_limit=4, sending 8 reports should retain sequences [4, 5, 6, 7] (strictly
        increasing), NOT stuck duplicate sequence numbers [4, 4, 4, 4] caused by using
        ``len(self._history)`` on a bounded deque.
        """
        mock = MockDualSenseTransport(wire_mode="usb", history_limit=4)
        mock.open()
        try:
            for i in range(8):
                mock.send_output(OutputCommand(motor_left=i))
            records = mock.sent_reports
            assert len(records) == 4
            seqs = [rec.sequence for rec in records]
            assert seqs == [4, 5, 6, 7], (
                f"Bug in transport/mock.py:180 — SentReportRecord.sequence stalled at {seqs} "
                "because sequence=len(self._history) freezes once deque(maxlen=4) fills!"
            )
        finally:
            mock.close()


# =============================================================================
# 5. HARDENED OVERLAPPED, LIFECYCLE, CONCURRENCY, ABI & MOCK PARITY TESTS
# =============================================================================


@pytest.mark.unit
class TestWin32HardenedOverlappedAndLifecycle:
    def test_at1_bt1_error_io_incomplete_cancels_and_reaps_pending_irp(self) -> None:
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")

        # (a) WAIT_OBJECT_0 + GetOverlappedResult(False)->False/996 cancels & reaps IRP
        libs, _, k32 = _make_libs(in_len=64, out_len=48)
        tx = Win32HidTransport(dev_usb, libs=libs)
        tx.open()
        k32.read_queue.append((_make_usb_input_frame(88, seq=3), _WIN32_ERROR_IO_PENDING))
        k32.wait_result = _WIN32_WAIT_OBJECT_0
        k32.incomplete_once = True
        assert tx.read_input(timeout_ms=10) is None
        assert tx.is_connected is True
        assert len(k32.cancel_calls) == 1 and k32.cancel_calls[0][1] is True
        assert k32.get_overlapped_waits[-2:] == [False, True]
        assert k32.pending_irp_active is False

        # (b) WAIT_OBJECT_0 + ERROR_IO_INCOMPLETE where IRP completes before cancel takes effect
        k32.read_queue.append((_make_usb_input_frame(199, seq=7), _WIN32_ERROR_IO_PENDING))
        k32.incomplete_once = True
        k32.cancel_loses_race = True
        st = tx.read_input(timeout_ms=10)
        assert st is not None and st.lx == 199 and st.seq == 7
        assert len(k32.cancel_calls) == 2
        assert k32.get_overlapped_waits[-2:] == [False, True]
        assert k32.pending_irp_active is False
        tx.close()

    @allow_mock("WAIVER-121")
    def test_at1_bt1_concurrent_readers_serialize_on_read_lock_no_event_aliasing(self) -> None:
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")
        hid = _StrictHidDll(in_len=64, out_len=48)
        ev_lock = threading.Lock()
        first_wait_entered = threading.Event()
        release_first_wait = threading.Event()

        class _EventTrackingK32(_StrictKernel32):
            def __init__(self) -> None:
                super().__init__(min_feature_len=64)
                self.active_by_event: dict[int, int] = {}
                self.max_concurrent_on_event = 0
                self.wait_count = 0

            def ResetEvent(self, event: int) -> bool:
                with ev_lock:
                    cur = self.active_by_event.get(int(event), 0) + 1
                    self.active_by_event[int(event)] = cur
                    self.max_concurrent_on_event = max(self.max_concurrent_on_event, cur)
                return super().ResetEvent(event)

            def WaitForSingleObject(self, event: int, timeout_ms: int) -> int:
                with ev_lock:
                    self.wait_count += 1
                    call_n = self.wait_count
                if call_n == 1:
                    first_wait_entered.set()
                    release_first_wait.wait(timeout=1.0)
                return super().WaitForSingleObject(event, timeout_ms)

            def GetOverlappedResult(
                self, handle: int, ol_ptr: Any, transferred_out: Any, wait: bool
            ) -> bool:
                ol = ctypes.cast(ol_ptr, ctypes.POINTER(_Overlapped)).contents
                evt = int(ol.hEvent or 0)
                try:
                    return super().GetOverlappedResult(handle, ol_ptr, transferred_out, wait)
                finally:
                    with ev_lock:
                        self.active_by_event[evt] = max(0, self.active_by_event.get(evt, 1) - 1)

        k32 = _EventTrackingK32()
        libs = _Win32HidLibs(
            setupapi=None, hid=hid, kernel32=k32, get_last_error=lambda: k32.last_error
        )
        tx = Win32HidTransport(dev_usb, libs=libs)
        tx.open()
        with ev_lock:
            k32.active_by_event.clear()
            k32.max_concurrent_on_event = 0
        k32.wait_result = _WIN32_WAIT_OBJECT_0
        k32.read_queue.append((_make_usb_input_frame(41, seq=1), _WIN32_ERROR_IO_PENDING))
        k32.read_queue.append((_make_usb_input_frame(82, seq=2), _WIN32_ERROR_IO_PENDING))

        results: list[int] = []
        errors: list[BaseException] = []

        def _reader(use_latest: bool) -> None:
            try:
                st = (
                    tx.read_latest_input(timeout_ms=20, max_drain=1)
                    if use_latest
                    else tx.read_input(20)
                )
                if st is not None:
                    results.append(st.lx)
            except BaseException as exc:
                errors.append(exc)

        t1 = threading.Thread(target=_reader, args=(False,))
        t2 = threading.Thread(target=_reader, args=(True,))
        t1.start()
        assert first_wait_entered.wait(timeout=1.0)
        t2.start()
        time.sleep(0.03)
        assert k32.max_concurrent_on_event == 1  # Thread 2 blocked on _read_lock, no aliasing!
        release_first_wait.set()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)
        assert not t1.is_alive() and not t2.is_alive()
        assert errors == []
        assert k32.max_concurrent_on_event == 1
        assert sorted(results) == [41, 82]
        tx.close()

        # 2. Reader queued on session.read_lock sees session closed after lock handoff
        libs_q, _, k32_q = _make_libs(in_len=64, out_len=48)
        k32_q.wait_entered_event = threading.Event()
        k32_q.block_wait_event = threading.Event()
        k32_q.wait_result = _WIN32_WAIT_TIMEOUT
        tx_q = Win32HidTransport(dev_usb, libs=libs_q)
        tx_q.open()
        q_results: list[Any] = []
        r_hold = threading.Thread(target=tx_q.read_input, kwargs={"timeout_ms": 500})
        r_wait = threading.Thread(
            target=lambda: q_results.append(tx_q.read_input(timeout_ms=500))
        )
        r_hold.start()
        assert k32_q.wait_entered_event.wait(timeout=1.0)
        r_wait.start()
        time.sleep(0.02)
        tx_q.close()
        r_hold.join(timeout=2.0)
        r_wait.join(timeout=2.0)
        assert not r_hold.is_alive() and not r_wait.is_alive()
        assert q_results == [None]
        assert k32_q.handle_closed_during_io is False
        assert len(k32_q.open_handles) == 0

    @allow_mock("WAIVER-122")
    def test_bt_open_reset_event_disconnect_concurrent_close_and_stale_close_during_s2_close(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")

        # 1. ResetEvent disconnect error (6) during BT open() Feature 0x05 -> raises OSError, 0 open
        libs_re, _, k32_re = _make_libs(in_len=78, out_len=547, feature_len=64)
        k32_re.reset_event_error = _WIN32_ERROR_INVALID_HANDLE
        tx_re = Win32HidTransport(dev_bt, libs=libs_re)
        with pytest.raises(OSError, match="ResetEvent"):
            tx_re.open()
        assert tx_re.is_connected is False
        assert k32_re.ioctl_calls == 0 and k32_re.write_file_calls == 0
        assert len(k32_re.open_handles) == 0

        # 2. Concurrent close() racing into BT open() during Feature 0x05 before LIGHT_OUT
        libs_cc, _, k32_cc = _make_libs(in_len=78, out_len=547, feature_len=64)
        tx_cc = Win32HidTransport(dev_bt, libs=libs_cc)
        orig_ioctl = k32_cc.DeviceIoControl
        orig_cancel = k32_cc.CancelIoEx
        cancel_seen = threading.Event()
        closer_thread: list[threading.Thread] = []

        def _cancel_hook(handle: int, ol_ptr: Any) -> bool:
            cancel_seen.set()
            return orig_cancel(handle, ol_ptr)

        def _ioctl_triggers_close(*args: Any) -> bool:
            if not closer_thread:
                t_close = threading.Thread(target=tx_cc.close)
                closer_thread.append(t_close)
                t_close.start()
                assert cancel_seen.wait(timeout=1.0)
            return orig_ioctl(*args)

        monkeypatch.setattr(k32_cc, "CancelIoEx", _cancel_hook)
        monkeypatch.setattr(k32_cc, "DeviceIoControl", _ioctl_triggers_close)
        with pytest.raises(OSError, match="disconnected during open"):
            tx_cc.open()
        assert k32_cc.write_file_calls == 0
        assert len(closer_thread) == 1
        closer_thread[0].join(timeout=2.0)
        assert not closer_thread[0].is_alive()
        assert tx_cc.is_connected is False
        assert len(k32_cc.open_handles) == 0

        # 3. Stale Session-1 _close_session(s1) while Session 2 is actively closing returns fast
        libs_sc, _, k32_sc = _make_libs(in_len=64, out_len=48)
        tx_sc = Win32HidTransport(dev_usb, libs=libs_sc)
        tx_sc.open()
        s1 = tx_sc._session
        assert s1 is not None
        tx_sc.close()
        tx_sc.open()

        in_s2_close = threading.Event()
        release_s2_close = threading.Event()
        orig_ch = k32_sc.CloseHandle

        def _slow_s2_close(handle: int) -> bool:
            if not in_s2_close.is_set():
                in_s2_close.set()
                release_s2_close.wait(timeout=2.0)
            return orig_ch(handle)

        monkeypatch.setattr(k32_sc, "CloseHandle", _slow_s2_close)
        t_s2_close = threading.Thread(target=tx_sc.close)
        t_s2_close.start()
        assert in_s2_close.wait(timeout=1.0)
        t0 = time.monotonic()
        tx_sc._close_session(s1)
        assert time.monotonic() - t0 < 0.05  # No-op without waiting on Session 2's close!
        release_s2_close.set()
        t_s2_close.join(timeout=2.0)
        assert not t_s2_close.is_alive()
        assert len(k32_sc.open_handles) == 0

    def test_at2_wait_timeout_irp_beats_cancel_succeeds_across_read_write_and_feature(
        self,
    ) -> None:
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )
        libs_bt, _, k32_bt = _make_libs(in_len=78, out_len=547, feature_len=64)
        tx_bt = Win32HidTransport(dev_bt, libs=libs_bt)
        tx_bt.open()
        assert tx_bt._bt_seq == 1

        k32_bt.wait_result = _WIN32_WAIT_TIMEOUT
        k32_bt.cancel_loses_race = True

        # 1. Read beats cancel on WAIT_TIMEOUT
        k32_bt.read_queue.append((_make_bt_gameplay_frame(201, seq=5), _WIN32_ERROR_IO_PENDING))
        st = tx_bt.read_input(timeout_ms=0)
        assert st is not None and st.lx == 201 and st.seq == 5
        assert k32_bt.get_overlapped_waits[-1] is True

        # 2. Write beats cancel on WAIT_TIMEOUT -> succeeds and commits _bt_seq
        k32_bt.write_pending_once = True
        wire = tx_bt.send_output(OutputCommand(motor_left=80))
        assert len(wire) == 78 and (wire[1] >> 4) == 1
        assert tx_bt._bt_seq == 2
        tx_bt.close()

        # 3. Feature IOCTL beats cancel on WAIT_TIMEOUT (USB)
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")
        libs_u, _, k32_u = _make_libs(in_len=64, out_len=48, feature_len=64)
        tx_u = Win32HidTransport(dev_usb, libs=libs_u)
        tx_u.open()
        f09 = bytearray(20)
        f09[0] = 0x09
        f09[1:7] = bytes([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        k32_u.feature_responses[0x09] = bytes(f09)
        k32_u.ioctl_pending_once = True
        k32_u.wait_result = _WIN32_WAIT_TIMEOUT
        k32_u.cancel_loses_race = True
        feat = tx_u._get_feature_report_overlapped(0x09, 20)
        assert feat == bytes(f09)
        assert k32_u.pending_irp_active is False
        tx_u.close()

    def test_at2_bt6_wait_timeout_disconnect_reap_wait_abandoned_and_timeout_clamp(self) -> None:
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")

        # (a) WAIT_TIMEOUT + disconnect (1167) on blocking reap auto-closes read & write
        libs_r, _, k32_r = _make_libs(in_len=64, out_len=48)
        tx_r = Win32HidTransport(dev_usb, libs=libs_r)
        tx_r.open()
        k32_r.read_queue.append((_make_usb_input_frame(10), _WIN32_ERROR_IO_PENDING))
        k32_r.wait_result = _WIN32_WAIT_TIMEOUT
        k32_r.pending_read_complete_err = _WIN32_ERROR_DEVICE_NOT_CONNECTED
        assert tx_r.read_input(timeout_ms=5) is None
        assert tx_r.is_connected is False
        assert len(k32_r.open_handles) == 0

        libs_w, _, k32_w = _make_libs(in_len=64, out_len=48)
        tx_w = Win32HidTransport(dev_usb, libs=libs_w)
        tx_w.open()
        k32_w.write_pending_once = True
        k32_w.wait_result = _WIN32_WAIT_TIMEOUT
        k32_w.write_error = _WIN32_ERROR_DEVICE_NOT_CONNECTED
        with pytest.raises(OSError, match="1167"):
            tx_w.send_output(OutputCommand())
        assert tx_w.is_connected is False
        assert len(k32_w.open_handles) == 0

        # (b) WAIT_ABANDONED (0x80) with stale last_error=997 cancels/reaps & reports 0x80, not 997
        libs_a, _, k32_a = _make_libs(in_len=64, out_len=48)
        tx_a = Win32HidTransport(dev_usb, libs=libs_a)
        tx_a.open()
        assert tx_a._session is not None
        k32_a.wait_result = _WIN32_WAIT_ABANDONED
        k32_a.last_error = _WIN32_ERROR_IO_PENDING
        k32_a.pending_irp_active = True

        def _submit_pending(_ol: Any) -> bool:
            k32_a.last_error = _WIN32_ERROR_IO_PENDING
            return False

        ok, n_tx, err, reset_f = _execute_overlapped_io(
            handle=tx_a._session.handle,
            k32=k32_a,
            event=tx_a._session.read_event,
            timeout_ms=10,
            get_last_error=lambda: k32_a.last_error,
            pinned_buf=None,
            submit=_submit_pending,
        )
        assert (ok, n_tx, err, reset_f) == (False, 0, _WIN32_WAIT_ABANDONED, False)
        assert k32_a.pending_irp_active is False
        assert len(k32_a.cancel_calls) == 1

        k32_a.write_pending_once = True
        with pytest.raises(OSError, match="128") as exc_info:
            tx_a.send_output(OutputCommand())
        assert "997" not in str(exc_info.value)
        assert tx_a.is_connected is True

        # (c) FIX-12: negative timeout_ms rejected with ValueError; INFINITE & overflow clamped
        k32_a.wait_result = _WIN32_WAIT_TIMEOUT
        k32_a.read_timeouts.clear()
        with pytest.raises(ValueError, match="timeout_ms"):
            tx_a.read_input(timeout_ms=-5)
        with pytest.raises(ValueError, match="timeout_ms"):
            tx_a.read_latest_input(timeout_ms=-1)
        assert tx_a.read_input(timeout_ms=0) is None
        assert tx_a.read_input(timeout_ms=0xFFFFFFFF) is None
        assert tx_a.read_input(timeout_ms=1 << 40) is None
        assert k32_a.read_timeouts == [0, 0xFFFFFFFE, 0xFFFFFFFE]
        tx_a.close()

    @pytest.mark.parametrize("async_pending", [False, True])
    def test_at3_feature_ioctl_zero_bytes_rejected_sync_and_async(
        self, async_pending: bool, caplog: pytest.LogCaptureFixture
    ) -> None:
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )
        libs_bt, _, k32_bt = _make_libs(in_len=78, out_len=547, feature_len=64)
        k32_bt.feature_responses[0x05] = b""
        k32_bt.ioctl_pending_once = async_pending
        tx_bt = Win32HidTransport(dev_bt, libs=libs_bt)
        with caplog.at_level("WARNING"):
            tx_bt.open()
        assert any("Feature 0x05" in r.message for r in caplog.records)
        k32_bt.ioctl_pending_once = async_pending
        assert tx_bt._get_feature_raw_overlapped(0x05, 41) == (None, 0, 64)
        tx_bt.close()

        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")
        libs_u, _, k32_u = _make_libs(in_len=64, out_len=48, feature_len=64)
        tx_u = Win32HidTransport(dev_usb, libs=libs_u)
        tx_u.open()
        k32_u.feature_responses[0x09] = b""
        k32_u.ioctl_pending_once = async_pending
        assert tx_u._get_feature_report_overlapped(0x09, 20) is None
        tx_u.close()

    @allow_mock("WAIVER-122")
    @pytest.mark.parametrize(
        "disconnect_code",
        [
            _WIN32_ERROR_INVALID_HANDLE,
            _WIN32_ERROR_GEN_FAILURE,
            _WIN32_ERROR_DEV_NOT_EXIST,
            _WIN32_ERROR_NO_SUCH_DEVICE,
            _WIN32_ERROR_DEVICE_NOT_CONNECTED,
        ],
    )
    def test_at4_bt4_bt_light_out_disconnect_raises_and_open_transport_falls_back(
        self, disconnect_code: int, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 USB", "usb")

        # Direct open() raises OSError with 0 open handles
        libs_bt, _, k32_bt = _make_libs(in_len=78, out_len=547, feature_len=64)
        k32_bt.write_error = disconnect_code
        tx_bt = Win32HidTransport(dev_bt, libs=libs_bt)
        with pytest.raises(OSError, match=str(disconnect_code)):
            tx_bt.open()
        assert tx_bt.is_connected is False
        assert len(k32_bt.open_handles) == 0

        # open_transport falls over from failing BT device to next physical USB device
        libs_pair, _, k32_pair = _make_libs(in_len=78, out_len=547, feature_len=64)
        k32_pair.write_error = disconnect_code
        orig_create = k32_pair.CreateFileW

        def _create_dispatch(path: str, *args: Any) -> int:
            k32_pair.write_error = disconnect_code if path == dev_bt.path else None
            return orig_create(path, *args)

        monkeypatch.setattr(k32_pair, "CreateFileW", _create_dispatch)
        monkeypatch.setattr(
            "dualsense_bridge.transport.enumerate_dualsense_hid_devices",
            lambda: [dev_bt, dev_usb],
        )
        monkeypatch.setattr(
            "dualsense_bridge.transport.win32_hid._get_cached_win32_hid_libs", lambda: libs_pair
        )
        tx_next = open_transport(prefer_mock=False)
        try:
            assert isinstance(tx_next, Win32HidTransport)
            assert tx_next.device_info.path == dev_usb.path and tx_next.is_connected is True
        finally:
            tx_next.close()
        assert len(k32_pair.open_handles) == 0

        # open_transport with only failing BT device falls back to connected Mock
        libs_only, _, k32_only = _make_libs(in_len=78, out_len=547, feature_len=64)
        k32_only.write_error = disconnect_code
        monkeypatch.setattr(
            "dualsense_bridge.transport.enumerate_dualsense_hid_devices", lambda: [dev_bt]
        )
        monkeypatch.setattr(
            "dualsense_bridge.transport.win32_hid._get_cached_win32_hid_libs", lambda: libs_only
        )
        tx_mock = open_transport(prefer_mock=False)
        assert isinstance(tx_mock, MockDualSenseTransport) and tx_mock.is_connected is True
        assert len(k32_only.open_handles) == 0
        tx_mock.close()

    @allow_mock("WAIVER-122")
    def test_bt4_bt7_enumeration_oserror_fallback_and_mid_open_close(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        def _raise_enum() -> list[DeviceInfo]:
            raise OSError("setupapi.dll load failed")

        monkeypatch.setattr(
            "dualsense_bridge.transport.enumerate_dualsense_hid_devices", _raise_enum
        )
        with caplog.at_level("WARNING"):
            tx = open_transport(prefer_mock=False, mock_wire_mode="bluetooth")
        try:
            assert isinstance(tx, MockDualSenseTransport)
            assert tx.is_connected is True and tx.wire_mode == "bluetooth"
            assert "Could not enumerate DualSense HID devices" in caplog.text
        finally:
            tx.close()

        # Concurrent close() during open() must cause open() to raise OSError
        # AND tx_u.is_connected MUST remain False throughout unpublished open()!
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")
        libs_u, _, k32_u = _make_libs(in_len=64, out_len=48)
        tx_u = Win32HidTransport(dev_usb, libs=libs_u)
        connected_during_open: list[bool] = []

        def _close_mid_open(*_args: Any, **_kwargs: Any) -> tuple[DeviceInfo, bytes | None]:
            connected_during_open.append(tx_u.is_connected)
            tx_u.close()
            return dev_usb, None

        monkeypatch.setattr(tx_u, "_collect_open_metadata", _close_mid_open)
        with pytest.raises(OSError, match="disconnected during open"):
            tx_u.open()
        assert connected_during_open == [False]
        assert tx_u.is_connected is False
        assert len(k32_u.open_handles) == 0

    @allow_mock("WAIVER-122")
    def test_at5_delayed_closehandle_blocks_concurrent_close_until_zero_handles(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")
        libs, _, k32 = _make_libs(in_len=64, out_len=48)
        tx = Win32HidTransport(dev_usb, libs=libs)
        tx.open()

        in_close = threading.Event()
        release_close = threading.Event()
        orig_close_handle = k32.CloseHandle
        close_calls = 0

        def _slow_close_handle(handle: int) -> bool:
            nonlocal close_calls
            close_calls += 1
            if close_calls == 1:
                in_close.set()
                release_close.wait(timeout=2.0)
            return orig_close_handle(handle)

        monkeypatch.setattr(k32, "CloseHandle", _slow_close_handle)
        second_returned = threading.Event()
        handles_when_second_returned: list[int] = []

        def _second_closer() -> None:
            tx.close()
            handles_when_second_returned.append(len(k32.open_handles))
            second_returned.set()

        t1 = threading.Thread(target=tx.close)
        t2 = threading.Thread(target=_second_closer)
        t1.start()
        assert in_close.wait(timeout=1.0)
        t2.start()
        assert second_returned.wait(timeout=0.05) is False  # Must NOT return while handles open!
        release_close.set()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)
        assert not t1.is_alive() and not t2.is_alive()
        assert handles_when_second_returned == [0]
        assert len(k32.open_handles) == 0

    @allow_mock("WAIVER-122")
    def test_at5_bt3_late_session1_disconnect_does_not_close_session2(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")

        # 1. Late reader disconnect from Session 1 must NOT close Session 2
        libs_r, _, k32_r = _make_libs(in_len=64, out_len=48)
        tx_r = Win32HidTransport(dev_usb, libs=libs_r)
        tx_r.open()
        s1_r = tx_r._session
        assert s1_r is not None
        r_at_close = threading.Event()
        r_release = threading.Event()
        orig_close_r = tx_r._close_session

        def _gated_close_r(target_session: Any = None) -> None:
            if target_session is s1_r:
                r_at_close.set()
                r_release.wait(timeout=2.0)
            orig_close_r(target_session)

        monkeypatch.setattr(tx_r, "_close_session", _gated_close_r)
        k32_r.read_queue.append((b"", _WIN32_ERROR_DEVICE_NOT_CONNECTED))
        t_read = threading.Thread(target=tx_r.read_input, kwargs={"timeout_ms": 5})
        t_read.start()
        assert r_at_close.wait(timeout=1.0)
        tx_r.close()
        tx_r.open()
        assert tx_r._session is not None
        s2_handles_r = {
            tx_r._session.handle,
            tx_r._session.read_event,
            tx_r._session.write_event,
        }
        r_release.set()
        t_read.join(timeout=2.0)
        assert not t_read.is_alive()
        assert tx_r.is_connected is True
        assert s2_handles_r.issubset(k32_r.open_handles)
        tx_r.close()
        assert len(k32_r.open_handles) == 0

        # 2. Late writer disconnect from Session 1 must NOT close Session 2
        libs_w, _, k32_w = _make_libs(in_len=64, out_len=48)
        tx_w = Win32HidTransport(dev_usb, libs=libs_w)
        tx_w.open()
        s1_w = tx_w._session
        assert s1_w is not None
        w_at_close = threading.Event()
        w_release = threading.Event()
        orig_close_w = tx_w._close_session

        def _gated_close_w(target_session: Any = None) -> None:
            if target_session is s1_w:
                w_at_close.set()
                w_release.wait(timeout=2.0)
            orig_close_w(target_session)

        monkeypatch.setattr(tx_w, "_close_session", _gated_close_w)
        k32_w.write_error = _WIN32_ERROR_DEVICE_NOT_CONNECTED
        write_err: list[BaseException] = []

        def _writer() -> None:
            try:
                tx_w.send_output(OutputCommand())
            except BaseException as exc:
                write_err.append(exc)

        t_write = threading.Thread(target=_writer)
        t_write.start()
        assert w_at_close.wait(timeout=1.0)
        k32_w.write_error = None
        tx_w.close()
        tx_w.open()
        assert tx_w._session is not None
        s2_handles_w = {
            tx_w._session.handle,
            tx_w._session.read_event,
            tx_w._session.write_event,
        }
        w_release.set()
        t_write.join(timeout=2.0)
        assert not t_write.is_alive()
        assert len(write_err) == 1 and isinstance(write_err[0], OSError)
        assert tx_w.is_connected is True
        assert s2_handles_w.issubset(k32_w.open_handles)
        tx_w.close()
        assert len(k32_w.open_handles) == 0

    @allow_mock("WAIVER-122")
    def test_at5_bt3_reopen_after_drain_timeout_closes_session2_cleanly(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")
        libs, _, k32 = _make_libs(in_len=64, out_len=48)
        k32.wait_entered_event = threading.Event()
        release_hung = threading.Event()

        def _hung_wait(_ev: int, _tmo: int) -> int:
            assert k32.wait_entered_event is not None
            k32.wait_entered_event.set()
            release_hung.wait(timeout=2.0)
            return _WIN32_WAIT_TIMEOUT

        monkeypatch.setattr(k32, "WaitForSingleObject", _hung_wait)
        monkeypatch.setattr(k32, "CancelIoEx", lambda *_a: True)

        tx = Win32HidTransport(dev_usb, libs=libs)
        tx._close_drain_timeout_s = 0.04
        tx.open()
        assert tx._session is not None
        h1, r1, w1 = tx._session.handle, tx._session.read_event, tx._session.write_event
        assert h1 and r1 and w1

        t_hung = threading.Thread(target=tx.read_input, kwargs={"timeout_ms": 500})
        t_hung.start()
        assert k32.wait_entered_event.wait(timeout=1.0)

        # Session 1 close hits drain timeout (skips closing h1, r1)
        tx.close()
        assert w1 in k32.closed_handles
        assert h1 not in k32.closed_handles and r1 not in k32.closed_handles

        # Session 2 open, read_input, and close while Session 1 reader is STILL hung!
        tx.open()
        assert tx._session is not None
        h2, r2, w2 = tx._session.handle, tx._session.read_event, tx._session.write_event
        assert h2 and r2 and w2 and h2 != h1

        k32.read_queue.append((_make_usb_input_frame(177, seq=7), 0))
        s2_result: list[Any] = []
        s2_reader = threading.Thread(
            target=lambda: s2_result.append(tx.read_input(timeout_ms=5))
        )
        s2_reader.start()
        s2_reader.join(timeout=0.2)
        assert not s2_reader.is_alive(), "Session 2 read_input deadlocked on Session 1 read_lock!"
        assert len(s2_result) == 1 and s2_result[0] is not None
        assert s2_result[0].lx == 177 and s2_result[0].seq == 7

        t0 = time.monotonic()
        tx.close()
        elapsed = time.monotonic() - t0
        assert elapsed < 0.1
        assert {h2, r2, w2}.issubset(set(k32.closed_handles))
        assert h1 not in k32.closed_handles and r1 not in k32.closed_handles

        release_hung.set()
        t_hung.join(timeout=2.0)
        assert not t_hung.is_alive()

    def test_at5_bt2_concurrent_open_no_handle_leak_and_bt_reopen_resets_counters(self) -> None:
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )
        hid = _StrictHidDll(in_len=78, out_len=547, feature_len=64)
        k_lock = threading.Lock()

        class _SlowLockedK32(_StrictKernel32):
            @allow_mock("WAIVER-121")
            def CreateFileW(self, *args: Any) -> int:
                time.sleep(0.02)
                with k_lock:
                    return super().CreateFileW(*args)

            def CreateEventW(self, *args: Any) -> int:
                with k_lock:
                    return super().CreateEventW(*args)

            def CloseHandle(self, handle: int) -> bool:
                with k_lock:
                    return super().CloseHandle(handle)

            def DeviceIoControl(self, *args: Any) -> bool:
                with k_lock:
                    return super().DeviceIoControl(*args)

            def WriteFile(self, *args: Any) -> bool:
                with k_lock:
                    return super().WriteFile(*args)

            def CancelIoEx(self, *args: Any) -> bool:
                with k_lock:
                    return super().CancelIoEx(*args)

        k32 = _SlowLockedK32(min_feature_len=64)
        libs = _Win32HidLibs(
            setupapi=None, hid=hid, kernel32=k32, get_last_error=lambda: k32.last_error
        )
        tx = Win32HidTransport(dev_bt, libs=libs)
        barrier = threading.Barrier(2)
        errors: list[BaseException] = []

        def _opener() -> None:
            try:
                barrier.wait(timeout=2.0)
                tx.open()
            except BaseException as exc:
                errors.append(exc)

        t1 = threading.Thread(target=_opener)
        t2 = threading.Thread(target=_opener)
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)
        assert not t1.is_alive() and not t2.is_alive()
        assert errors == []
        assert tx.is_connected is True
        assert len(k32.open_handles) == 3  # Zero leaked handles!

        # Advance BT counters, reopen, verify _bt_seq & _bt_audio_pkt reset and LIGHT_OUT seq==0
        tx.prime_bt_audio()
        for _ in range(3):
            tx.send_bt_haptics(bytes(64))
        assert tx._bt_seq == 5 and tx._bt_audio_pkt == 3
        k32.written_buffers.clear()
        tx.close()
        assert len(k32.open_handles) == 0

        tx.open()
        assert len(k32.written_buffers) == 1
        assert (k32.written_buffers[0][1] >> 4) == 0  # LIGHT_OUT seq nibble == 0
        assert tx._bt_seq == 1 and tx._bt_audio_pkt == 0
        out = tx.send_output(OutputCommand())
        assert (out[1] >> 4) == 1
        tx.close()
        assert len(k32.open_handles) == 0

    @allow_mock("WAIVER-122")
    def test_at5_keyboard_interrupt_during_open_releases_all_handles(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")

        # 1. KeyboardInterrupt on second CreateEventW
        libs1, _, k32_1 = _make_libs(in_len=64, out_len=48)
        orig_ce = k32_1.CreateEventW
        ce_calls = 0

        def _ki_event(*args: Any) -> int:
            nonlocal ce_calls
            ce_calls += 1
            if ce_calls == 2:
                raise KeyboardInterrupt("ctrl-c in CreateEventW")
            return orig_ce(*args)

        monkeypatch.setattr(k32_1, "CreateEventW", _ki_event)
        with pytest.raises(KeyboardInterrupt):
            Win32HidTransport(dev_usb, libs=libs1).open()
        assert len(k32_1.open_handles) == 0 and len(k32_1.closed_handles) == 2

        # 2. KeyboardInterrupt before session publish (in HidD_GetPreparsedData)
        libs2, hid2, k32_2 = _make_libs(in_len=64, out_len=48)
        monkeypatch.setattr(
            hid2,
            "HidD_GetPreparsedData",
            lambda *_a: (_ for _ in ()).throw(KeyboardInterrupt("ctrl-c in caps")),
        )
        with pytest.raises(KeyboardInterrupt):
            Win32HidTransport(dev_usb, libs=libs2).open()
        assert len(k32_2.open_handles) == 0 and len(k32_2.closed_handles) == 3

        # 3. KeyboardInterrupt during metadata collection (unpublished session cleanup)
        libs3, _, k32_3 = _make_libs(in_len=64, out_len=48)
        tx3 = Win32HidTransport(dev_usb, libs=libs3)
        monkeypatch.setattr(
            tx3,
            "_collect_open_metadata",
            lambda *_a, **_kw: (_ for _ in ()).throw(KeyboardInterrupt("ctrl-c in meta")),
        )
        with pytest.raises(KeyboardInterrupt):
            tx3.open()
        assert tx3.is_connected is False
        assert len(k32_3.open_handles) == 0 and len(k32_3.closed_handles) == 3

    @pytest.mark.parametrize(
        ("err_code", "expect_closed"),
        [
            (_WIN32_ERROR_INVALID_HANDLE, True),
            (_WIN32_ERROR_ACCESS_DENIED, False),
        ],
    )
    def test_at6_reset_event_failure_aborts_before_syscall_all_three_sites(
        self, err_code: int, expect_closed: bool
    ) -> None:
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")

        # 1. Read site
        libs_r, _, k32_r = _make_libs(in_len=64, out_len=48)
        tx_r = Win32HidTransport(dev_usb, libs=libs_r)
        tx_r.open()
        k32_r.reset_event_error = err_code
        before_r = k32_r.read_file_calls
        assert tx_r.read_input(timeout_ms=5) is None
        assert k32_r.read_file_calls == before_r
        assert tx_r.is_connected is (not expect_closed)
        if expect_closed:
            assert len(k32_r.open_handles) == 0
        else:
            tx_r.close()

        # 2. Write site
        libs_w, _, k32_w = _make_libs(in_len=64, out_len=48)
        tx_w = Win32HidTransport(dev_usb, libs=libs_w)
        tx_w.open()
        k32_w.reset_event_error = err_code
        before_w = k32_w.write_file_calls
        with pytest.raises(OSError, match=str(err_code)):
            tx_w.send_output(OutputCommand())
        assert k32_w.write_file_calls == before_w
        assert tx_w.is_connected is (not expect_closed)
        if expect_closed:
            assert len(k32_w.open_handles) == 0
        else:
            tx_w.close()

        # 3. Feature IOCTL site
        libs_f, _, k32_f = _make_libs(in_len=64, out_len=48, feature_len=64)
        tx_f = Win32HidTransport(dev_usb, libs=libs_f)
        tx_f.open()
        k32_f.reset_event_error = err_code
        before_f = k32_f.ioctl_calls
        assert tx_f._get_feature_raw_overlapped(0x05, 41) == (None, err_code, 64)
        assert k32_f.ioctl_calls == before_f
        assert tx_f.is_connected is (not expect_closed)
        if expect_closed:
            assert len(k32_f.open_handles) == 0
        else:
            tx_f.close()

    @pytest.mark.parametrize("async_pending", [False, True])
    def test_at7_bt5_partial_write_and_failed_bt_writes_preserve_counters(
        self, async_pending: bool
    ) -> None:
        # USB partial write raises OSError with exact n/expected without closing handle
        dev_usb = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5", "usb")
        libs_u, _, k32_u = _make_libs(in_len=64, out_len=48)
        tx_u = Win32HidTransport(dev_usb, libs=libs_u)
        tx_u.open()
        k32_u.partial_write_len = 12
        k32_u.write_pending_once = async_pending
        with pytest.raises(OSError, match="12/48"):
            tx_u.send_output(OutputCommand())
        assert tx_u.is_connected is True
        tx_u.close()

        # BT failed send_output, prime_bt_audio, send_bt_haptics preserve _bt_seq & _bt_audio_pkt
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )
        libs_b, _, k32_b = _make_libs(in_len=78, out_len=547, feature_len=64)
        tx_b = Win32HidTransport(dev_bt, libs=libs_b)
        tx_b.open()
        tx_b.prime_bt_audio()
        tx_b.send_bt_haptics(bytes(64))
        assert tx_b._bt_seq == 3 and tx_b._bt_audio_pkt == 1

        # Failure modes: WAIT_TIMEOUT (258), ACCESS_DENIED (5), partial write (10/547)
        for mode in ("timeout", "denied", "partial"):
            k32_b.write_error = None
            k32_b.partial_write_len = None
            k32_b.wait_result = _WIN32_WAIT_OBJECT_0
            if mode == "timeout":
                k32_b.wait_result = _WIN32_WAIT_TIMEOUT
                expected_re = "258"
            elif mode == "denied":
                k32_b.write_error = _WIN32_ERROR_ACCESS_DENIED
                expected_re = "5"
            else:
                k32_b.partial_write_len = 10
                expected_re = r"10/(78|142)\.\.547"

            bt_calls: tuple[Callable[[], bytes], ...] = (
                lambda: tx_b.send_output(OutputCommand()),
                tx_b.prime_bt_audio,
                lambda: tx_b.send_bt_haptics(bytes(64)),
            )
            for call in bt_calls:
                k32_b.write_pending_once = True if mode == "timeout" else async_pending
                with pytest.raises(OSError, match=expected_re):
                    call()
                assert tx_b._bt_seq == 3 and tx_b._bt_audio_pkt == 1
                assert tx_b.is_connected is True

        # Next succeeding write & haptics frame use preserved counters (seq=3, pkt=1)
        k32_b.write_error = None
        k32_b.partial_write_len = None
        k32_b.wait_result = _WIN32_WAIT_OBJECT_0
        hap = tx_b.send_bt_haptics(bytes(64))
        assert (hap[1] >> 4) == 3 and hap[10] == 1
        assert tx_b._bt_seq == 4 and tx_b._bt_audio_pkt == 2
        tx_b.close()

    @pytest.mark.parametrize(
        "disconnect_code",
        [
            _WIN32_ERROR_INVALID_HANDLE,
            _WIN32_ERROR_GEN_FAILURE,
            _WIN32_ERROR_DEV_NOT_EXIST,
            _WIN32_ERROR_NO_SUCH_DEVICE,
            _WIN32_ERROR_DEVICE_NOT_CONNECTED,
        ],
    )
    def test_bt5_all_five_disconnects_on_prime_haptics_and_read_latest_mid_drain(
        self, disconnect_code: int
    ) -> None:
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )

        # 1. prime_bt_audio disconnect auto-closes
        libs_p, _, k32_p = _make_libs(in_len=78, out_len=547, feature_len=64)
        tx_p = Win32HidTransport(dev_bt, libs=libs_p)
        tx_p.open()
        k32_p.write_error = disconnect_code
        with pytest.raises(OSError, match=str(disconnect_code)):
            tx_p.prime_bt_audio()
        assert tx_p.is_connected is False and len(k32_p.open_handles) == 0

        # 2. send_bt_haptics disconnect auto-closes
        libs_h, _, k32_h = _make_libs(in_len=78, out_len=547, feature_len=64)
        tx_h = Win32HidTransport(dev_bt, libs=libs_h)
        tx_h.open()
        k32_h.write_error = disconnect_code
        with pytest.raises(OSError, match=str(disconnect_code)):
            tx_h.send_bt_haptics(bytes(64))
        assert tx_h.is_connected is False and len(k32_h.open_handles) == 0

        # 3. read_latest_input mid-drain disconnect returns valid packet 1 AND auto-closes
        libs_d, _, k32_d = _make_libs(in_len=78, out_len=547, feature_len=64)
        tx_d = Win32HidTransport(dev_bt, libs=libs_d)
        tx_d.open()
        k32_d.read_queue.append((_make_bt_gameplay_frame(77, seq=4), 0))
        k32_d.read_queue.append((b"", disconnect_code))
        st = tx_d.read_latest_input(timeout_ms=4, max_drain=8)
        assert st is not None and st.lx == 77 and st.seq == 4
        assert tx_d.is_connected is False and len(k32_d.open_handles) == 0

    def test_bt6_read_latest_input_mic_first_and_max_drain_validation(self) -> None:
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )
        libs, _, k32 = _make_libs(in_len=78, out_len=547, feature_len=64)
        tx = Win32HidTransport(dev_bt, libs=libs)
        tx.open()
        k32.wait_result = _WIN32_WAIT_TIMEOUT

        # Starting on BT mic frame then gameplay frame still drains to gameplay frame
        k32.read_queue.append((_make_bt_mic_frame(1), 0))
        k32.read_queue.append((_make_bt_gameplay_frame(188, seq=9), 0))
        st = tx.read_latest_input(timeout_ms=4, max_drain=8)
        assert st is not None and st.lx == 188 and st.seq == 9

        # FIX-12: max_drain < 1 raises ValueError; max_drain=1 reads only initial packet
        for bad_drain in (0, -1, -5):
            with pytest.raises(ValueError, match="max_drain"):
                tx.read_latest_input(timeout_ms=4, max_drain=bad_drain)
        k32.read_queue.append((_make_bt_gameplay_frame(10, seq=1), 0))
        k32.read_queue.append((_make_bt_gameplay_frame(20, seq=2), 0))
        first = tx.read_latest_input(timeout_ms=4, max_drain=1)
        assert first is not None and first.lx == 10
        assert len(k32.read_queue) == 1
        tx.close()

    @allow_mock("WAIVER-123")
    def test_at7_full_22_symbol_win32_abi_and_cached_windll_singleton(self) -> None:
        if sys.platform != "win32":
            pytest.skip("Win32 DLL binding check only applies on win32")

        libs1 = _get_cached_win32_hid_libs()
        libs2 = _get_cached_win32_hid_libs()
        assert libs1 is libs2
        assert libs1.setupapi is libs2.setupapi
        assert libs1.hid is libs2.hid
        assert libs1.kernel32 is libs2.kernel32
        assert ctypes.sizeof(wintypes.BOOLEAN) == 1

        p_guid = ctypes.POINTER(_Guid)
        p_iface = ctypes.POINTER(_SpDeviceInterfaceData)
        p_dword = ctypes.POINTER(wintypes.DWORD)
        p_ol = ctypes.POINTER(_Overlapped)
        p_attrs = ctypes.POINTER(_HiddAttributes)
        p_caps = ctypes.POINTER(_HidpCaps)
        p_voidp = ctypes.POINTER(ctypes.c_void_p)

        vp = ctypes.c_void_p
        dw = wintypes.DWORD
        bo = wintypes.BOOL
        bn = wintypes.BOOLEAN
        ul = wintypes.ULONG
        expected_setupapi: dict[str, tuple[list[Any], Any]] = {
            "SetupDiGetClassDevsW": ([p_guid, wintypes.LPCWSTR, wintypes.HWND, dw], vp),
            "SetupDiEnumDeviceInterfaces": ([vp, vp, p_guid, dw, p_iface], bo),
            "SetupDiGetDeviceInterfaceDetailW": ([vp, p_iface, vp, dw, p_dword, vp], bo),
            "SetupDiDestroyDeviceInfoList": ([vp], bo),
        }
        expected_kernel32: dict[str, tuple[list[Any], Any]] = {
            "CreateFileW": ([wintypes.LPCWSTR, dw, dw, vp, dw, dw, vp], vp),
            "CloseHandle": ([vp], bo),
            "ReadFile": ([vp, vp, dw, p_dword, p_ol], bo),
            "WriteFile": ([vp, vp, dw, p_dword, p_ol], bo),
            "CreateEventW": ([vp, bo, bo, wintypes.LPCWSTR], vp),
            "ResetEvent": ([vp], bo),
            "WaitForSingleObject": ([vp, dw], dw),
            "GetOverlappedResult": ([vp, p_ol, p_dword, bo], bo),
            "CancelIoEx": ([vp, p_ol], bo),
            "DeviceIoControl": ([vp, dw, vp, dw, vp, dw, p_dword, p_ol], bo),
        }
        expected_hid: dict[str, tuple[list[Any], Any]] = {
            "HidD_GetHidGuid": ([p_guid], None),
            "HidD_GetAttributes": ([vp, p_attrs], bn),
            "HidD_GetProductString": ([vp, vp, ul], bn),
            "HidD_GetSerialNumberString": ([vp, vp, ul], bn),
            "HidD_SetNumInputBuffers": ([vp, ul], bn),
            "HidD_GetPreparsedData": ([vp, p_voidp], bn),
            "HidD_FreePreparsedData": ([vp], bn),
            "HidP_GetCaps": ([vp, p_caps], ctypes.c_long),
        }
        assert len(expected_setupapi) + len(expected_kernel32) + len(expected_hid) == 22

        for dll, spec in (
            (libs1.setupapi, expected_setupapi),
            (libs1.kernel32, expected_kernel32),
            (libs1.hid, expected_hid),
        ):
            for name, (exp_args, exp_res) in spec.items():
                fn = getattr(dll, name)
                assert list(fn.argtypes) == exp_args, f"{name} argtypes mismatch"
                assert fn.restype == exp_res, f"{name} restype mismatch"


@pytest.mark.unit
class TestMockTransportParityAndInvariants:
    def test_bt7_mock_parity_validation_session_resets_and_input_invariants(self) -> None:
        # 1. wire_mode & history_limit validation
        for bad_mode in ("mock", "invalid"):
            with pytest.raises(ValueError, match="wire_mode"):
                MockDualSenseTransport(wire_mode=bad_mode)  # type: ignore[arg-type]
        for bad_limit in (0, -5, False):
            with pytest.raises(ValueError, match="history_limit"):
                MockDualSenseTransport(history_limit=bad_limit)

        # 2. USB mode rejects prime_bt_audio / send_bt_haptics with RuntimeError (open & closed)
        mock = MockDualSenseTransport(wire_mode="usb")
        with pytest.raises(ValueError, match="wire_mode"):
            mock.set_wire_mode("mock")
        for is_open in (False, True):
            if is_open:
                mock.open()
            with pytest.raises(RuntimeError, match="only valid on a Bluetooth"):
                mock.prime_bt_audio()
            with pytest.raises(RuntimeError, match="only valid on a Bluetooth"):
                mock.send_bt_haptics(bytes(64))
            assert mock.sent_reports == ()

        # 3. Closed BT raises OSError("HID device is not open") matching Win32HidTransport
        mock.set_wire_mode("bluetooth")
        mock.close()
        with pytest.raises(OSError, match="HID device is not open"):
            mock.send_output(OutputCommand())
        with pytest.raises(OSError, match="HID device is not open"):
            mock.prime_bt_audio()
        with pytest.raises(OSError, match="HID device is not open"):
            mock.send_bt_haptics(bytes(64))

        # 4. Mode switch, close(), and open() reset bt_primed, _bt_seq (=1 in BT), & _bt_audio_pkt
        mock.open()
        mock.prime_bt_audio()
        mock.send_bt_haptics(bytes(64))
        assert mock.bt_primed is True
        mock.set_wire_mode("usb")
        assert mock.bt_primed is False
        mock.set_wire_mode("bluetooth")
        assert mock.bt_primed is False
        bt_out = mock.send_output(OutputCommand())
        assert (bt_out[1] >> 4) == 1  # Matches Win32HidTransport post-LIGHT_OUT seq=1

        mock.prime_bt_audio()
        mock.send_bt_haptics(bytes(64))
        mock.close()
        assert mock.bt_primed is False
        mock.open()
        assert mock.bt_primed is False
        hap = mock.send_bt_haptics(bytes(64))
        assert (hap[1] >> 4) == 1 and hap[10] == 0  # _bt_seq=1 & _bt_audio_pkt=0 on BT reopen

        # 5. set_simulated_input invariants: dpad 0..8, battery_raw sync, gyro clamp & validation
        st_lo = mock.set_simulated_input(dpad=-3, battery_percent=0, gyro=(-40000, 40000, 123))
        assert st_lo.dpad == 0
        assert st_lo.battery_percent == 0 and st_lo.battery_raw == 0
        assert st_lo.gyro == (-32768, 32767, 123)

        st_mid = mock.set_simulated_input(dpad=99, battery_percent=55)
        assert st_mid.dpad == 8
        assert st_mid.battery_percent == 55 and st_mid.battery_raw == 5

        st_hi = mock.set_simulated_input(battery_percent=150)
        assert st_hi.battery_percent == 100 and st_hi.battery_raw == 10

        bad_gyros: tuple[Any, ...] = (
            (1, 2),
            (1, 2, 3, 4),
            (True, 0, 0),
            (1.5, 0, 0),
            "123",
            b"123",
            42,
        )
        for bad_gyro in bad_gyros:
            with pytest.raises(ValueError, match="gyro"):
                mock.set_simulated_input(gyro=bad_gyro)
        mock.close()


@pytest.mark.unit
class TestWave1Win32AndMockHardening:
    @allow_mock("WAIVER-122")
    def test_fix04_dll_loading_uses_load_library_search_system32(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        recorded: list[tuple[str, bool, int]] = []

        class _StubFn:
            argtypes: list[Any] = []
            restype: Any = None

        class _StubWinDLL:
            def __init__(
                self, name: str, *, use_last_error: bool = False, winmode: int | None = None
            ) -> None:
                recorded.append((name, use_last_error, int(winmode or 0)))

            def __getattr__(self, _name: str) -> _StubFn:
                return _StubFn()

        monkeypatch.setattr(ctypes, "WinDLL", _StubWinDLL)
        _bind_setupapi()
        _bind_kernel32()
        _bind_hid()
        assert recorded == [
            ("setupapi", True, _LOAD_LIBRARY_SEARCH_SYSTEM32),
            ("kernel32", True, _LOAD_LIBRARY_SEARCH_SYSTEM32),
            ("hid", True, _LOAD_LIBRARY_SEARCH_SYSTEM32),
        ]
        assert _LOAD_LIBRARY_SEARCH_SYSTEM32 == 0x00000800

    @allow_mock("WAIVER-122")
    def test_fix05_atomic_open_publication_and_stale_metadata_reset_on_reopen(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6#aabbccddeeff",
            _SONY_VID,
            _DS5_PID,
            "DS5 BT",
            "bluetooth",
        )
        libs, _, k32 = _make_libs(in_len=78, out_len=547, feature_len=64)
        f09 = bytearray(16)
        f09[0] = 0x09
        f09[1:7] = bytes([0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
        k32.feature_responses[0x09] = _oracle_sign_bt(0xA3, f09)
        f20 = bytearray(60)
        f20[0] = 0x20
        f20[1:12] = b"Mar 01 2026"
        struct.pack_into("<HHII", f20, 20, 3, 1, 0x00000604, 0x00010203)
        struct.pack_into("<H", f20, 44, 0x0520)
        k32.feature_responses[0x20] = _oracle_sign_bt(0xA3, f20)

        tx = Win32HidTransport(dev_bt, libs=libs)
        seen_connected: list[bool] = []
        orig_ioctl = k32.DeviceIoControl
        orig_write = k32.WriteFile

        def _spy_ioctl(*args: Any) -> bool:
            seen_connected.append(tx.is_connected)
            return orig_ioctl(*args)

        def _spy_write(*args: Any) -> bool:
            seen_connected.append(tx.is_connected)
            return orig_write(*args)

        monkeypatch.setattr(k32, "DeviceIoControl", _spy_ioctl)
        monkeypatch.setattr(k32, "WriteFile", _spy_write)
        tx.open()
        # Session was NEVER exposed as connected while feature IOCTLs / LIGHT_OUT ran!
        assert seen_connected and all(flag is False for flag in seen_connected)
        assert tx.is_connected is True
        assert tx.device_info.mac_address == "11:22:33:44:55:66"
        assert tx.device_info.firmware_version == "0x00010203"

        # Re-open when Feature 0x09 & 0x20 fail -> MUST reset device_info to immutable baseline!
        k32.feature_responses.clear()
        k32.ioctl_error = _WIN32_ERROR_GEN_FAILURE
        seen_connected.clear()
        tx.open()
        assert seen_connected and all(flag is False for flag in seen_connected)
        assert tx.is_connected is True
        assert tx.device_info.mac_address == ""
        assert tx.device_info.firmware_version == ""
        assert tx.device_info.update_version == ""
        assert tx.device_info.build_date == ""
        assert tx.device_info == dev_bt
        tx.close()

    @allow_mock("WAIVER-122")
    def test_fix06_device_info_zero_pii_repr_public_dict_enum_and_open_transport_logs(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        raw_path = r"\\?\hid#{00001124-0000-1000-8000-00805f9b34fb}_vid&0002054c#aabbccddeeff"
        dev = DeviceInfo(
            path=raw_path,
            vid=_SONY_VID,
            pid=_DS5_EDGE_PID,
            product_name="DualSense Edge",
            connection_mode="bluetooth",
            serial="AA:BB:CC:DD:EE:FF",
            mac_address="11:22:33:44:55:66",
            firmware_version="0x00010203",
        )
        rep = repr(dev)
        pub = dev.to_public_dict()
        for leak in (raw_path, "aabbccddeeff", "AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66", "44:55"):
            assert leak not in rep
            assert leak not in str(pub)
        assert pub["path"] == "<redacted>"
        assert pub["serial"] == "<redacted>"
        assert pub["mac_address"] == "11:22:33:**:**:66"
        assert pub["is_edge"] is True

        # Synthetic mock:// path preserved; empty path/serial stay empty
        mock_dev = DeviceInfo(
            path="mock://dualsense/usb",
            vid=_SONY_VID,
            pid=_DS5_PID,
            product_name="Mock",
            connection_mode="mock",
            serial="",
            mac_address="",
        )
        assert mock_dev.to_public_dict()["path"] == "mock://dualsense/usb"
        assert mock_dev.to_public_dict()["serial"] == ""
        assert mock_dev.to_public_dict()["mac_address"] == ""
        assert "mock://dualsense/usb" in repr(mock_dev)

        # _build_device_info strips ANSI/control chars from product_name & serial
        attrs = _HiddAttributes(
            Size=ctypes.sizeof(_HiddAttributes), VendorID=_SONY_VID, ProductID=_DS5_PID
        )
        enum_hid = _EnumHidDll(
            {
                raw_path: {
                    "product": "\x1b[31mDualSense\x07\r\n Pro\x7f",
                    "serial": "\x01SN-1234\x1b[0m\x0a",
                }
            }
        )
        enum_hid.handle_to_path[42] = raw_path
        built = _build_device_info(raw_path, 42, attrs, enum_hid, input_report_len=78)  # type: ignore[arg-type]
        assert built.product_name == "DualSense Pro"
        assert built.serial == "SN-1234"

        # Pure control-char product string falls back to default name
        enum_hid.devices_by_path[raw_path]["product"] = "\x1b[2J\x07\x00"
        built_fb = _build_device_info(raw_path, 42, attrs, enum_hid, input_report_len=78)  # type: ignore[arg-type]
        assert built_fb.product_name == "DualSense Wireless Controller"

        # open_transport() scrubs raw HID/PnP/drive/UNC/NT paths, case-insensitive serial, MAC, ANSI
        noisy_dev = DeviceInfo(
            path=raw_path,
            vid=_SONY_VID,
            pid=_DS5_PID,
            product_name="\x1b[31mDualSense\x07",
            connection_mode="bluetooth",
            serial="SECRET-SER-999",
            mac_address="11:22:33:44:55:66",
        )

        class _LeakyOpenTransport:
            def __init__(self, _d: DeviceInfo) -> None:
                pass

            def open(self) -> None:
                raise OSError(
                    f"denied on {raw_path} BTHENUM\\Dev_A1B2C3D4E5F6\\7 "
                    r"C:\Users\Alice\hid.dll \\srv\share\a.dll \??\USB#1 "
                    "link_11:22:33:44:55:66_x secret-ser-999 \x1b[31m"
                )

        monkeypatch.setattr(
            "dualsense_bridge.transport.enumerate_dualsense_hid_devices", lambda: [noisy_dev]
        )
        monkeypatch.setattr("dualsense_bridge.transport.Win32HidTransport", _LeakyOpenTransport)
        with caplog.at_level("WARNING"):
            fb = open_transport(prefer_mock=False)
        fb.close()
        for leak in (
            raw_path,
            "11:22:33:44:55:66",
            "SECRET-SER-999",
            "secret-ser-999",
            "A1B2C3D4E5F6",
            r"C:\Users",
            "srv",
            r"\??\USB",
            "\x1b[31m",
            "\x07",
        ):
            assert leak not in caplog.text
        assert "DualSense" in caplog.text

    def test_fix10_prime_bt_audio_monotonic_seq_and_unlock_flags(self) -> None:
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )
        libs, _, _ = _make_libs(in_len=78, out_len=547, feature_len=64)
        tx = Win32HidTransport(dev_bt, libs=libs)
        tx.open()
        try:
            # send_output consumes seq=1 -> prime_bt_audio MUST advance monotonically to seq=2!
            out1 = tx.send_output(OutputCommand(lightbar_rgb=(1, 2, 3)))
            assert (out1[1] >> 4) == 1
            primed = tx.prime_bt_audio()
            assert len(primed) == 142 and primed[0] == 0x32
            assert (primed[1] >> 4) == 2
            assert _oracle_verify_bt(0xA2, primed) is True
            # Sized state TLV at [2:4] = 0x90 0x3F; common payload starts at offset 4:
            # common[0] = valid_flag0, common[1] = valid_flag1, common[36] = motor_power_reduction
            assert primed[2:4] == b"\x90\x3f"
            assert primed[4] & int(ValidFlag0.HEADPHONE_VOLUME)
            assert primed[4] & int(ValidFlag0.SPEAKER_VOLUME)
            assert primed[4] & int(ValidFlag0.AUDIO_CONTROL)
            assert primed[5] & int(ValidFlag1.HAPTIC_LPF)
            assert primed[5] & int(ValidFlag1.MOTOR_POWER_REDUCTION)
            assert primed[5] & int(ValidFlag1.AUDIO_CONTROL2)
            assert primed[4 + 36] == 0  # motor_power_reduction == 0 (full actuator power)
            hap = tx.send_bt_haptics(bytes(64))
            assert (hap[1] >> 4) == 3 and hap[10] == 0
        finally:
            tx.close()

        # Same monotonic seq + unlock flags + non-polluting haptics history on Mock transport
        mock = MockDualSenseTransport(wire_mode="bluetooth")
        mock.open()
        try:
            m_out1 = mock.send_output(OutputCommand(lightbar_rgb=(1, 2, 3)))
            assert (m_out1[1] >> 4) == 1
            m_prime = mock.prime_bt_audio()
            assert (m_prime[1] >> 4) == 2
            assert m_prime[5] & int(ValidFlag1.HAPTIC_LPF)
            assert m_prime[5] & int(ValidFlag1.MOTOR_POWER_REDUCTION)
            assert m_prime[4 + 36] == 0
            reports_before_hap = len(mock.sent_reports)
            m_hap = mock.send_bt_haptics(bytes(64))
            assert (m_hap[1] >> 4) == 3 and m_hap[10] == 0
            assert len(mock.sent_reports) == reports_before_hap
        finally:
            mock.close()

    @allow_mock("WAIVER-122")
    def test_fix11_fix12_read_latest_deadline_mock_unset_sentinel_and_protocol_parity(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. read_latest_input keeps spending remaining timeout_ms when packet #1 is BT mic
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", _SONY_VID, _DS5_PID, "DS5 BT", "bluetooth"
        )
        libs, _, k32 = _make_libs(in_len=78, out_len=547, feature_len=64)
        tx = Win32HidTransport(dev_bt, libs=libs)
        tx.open()
        try:
            k32.read_queue.append((_make_bt_mic_frame(1), 0))
            k32.read_queue.append((_make_bt_gameplay_frame(212, seq=7), _WIN32_ERROR_IO_PENDING))
            k32.wait_result = _WIN32_WAIT_OBJECT_0
            k32.read_timeouts.clear()
            orig_wait = k32.WaitForSingleObject

            def _wait_then_timeout(ev: int, tmo: int) -> int:
                res = orig_wait(ev, tmo)
                k32.wait_result = _WIN32_WAIT_TIMEOUT
                return res

            monkeypatch.setattr(k32, "WaitForSingleObject", _wait_then_timeout)
            st = tx.read_latest_input(timeout_ms=30, max_drain=8)
            assert st is not None and st.lx == 212 and st.seq == 7
            # Read #2 waited with positive remaining deadline (not 0), drain #3 used timeout=0!
            assert len(k32.read_timeouts) >= 2
            assert k32.read_timeouts[0] > 0 and k32.read_timeouts[-1] == 0

            # Also verify sync-TRUE -> ERROR_IO_INCOMPLETE fallback completes cleanly
            monkeypatch.setattr(k32, "WaitForSingleObject", orig_wait)
            k32.wait_result = _WIN32_WAIT_OBJECT_0
            k32.sync_incomplete_once = True
            tx.send_output(OutputCommand())
        finally:
            tx.close()

        # 2. MockDualSenseTransport(raw_imu_calibration=None) explicitly sets None (not default!)
        mock_default = MockDualSenseTransport()
        assert mock_default.raw_imu_calibration is not None
        mock_none = MockDualSenseTransport(raw_imu_calibration=None)
        assert mock_none.raw_imu_calibration is None
        with pytest.raises(ValueError, match="timeout_ms"):
            mock_none.read_input(timeout_ms=-1)
        with pytest.raises(ValueError, match="timeout_ms"):
            mock_none.read_latest_input(timeout_ms=-2)
        with pytest.raises(ValueError, match="max_drain"):
            mock_none.read_latest_input(timeout_ms=0, max_drain=0)
        with pytest.raises(ValueError, match="max_drain"):
            mock_none.read_latest_input(timeout_ms=0, max_drain=-3)

        # 3. Both Win32HidTransport and MockDualSenseTransport satisfy BtHapticsTransport Protocol
        bt_sinks: tuple[BtHapticsTransport, ...] = (tx, mock_none)
        assert len(bt_sinks) == 2
