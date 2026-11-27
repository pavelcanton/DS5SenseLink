"""Native Windows HID enumeration and overlapped USB/BT transport via Win32 ctypes."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import sys
import threading
import time
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any

from dualsense_bridge.protocol.constants import (
    AUDIO_CONTROL2_DEFAULT,
    AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
    BT_INPUT_REPORT_ID,
    BT_INPUT_REPORT_SIZE,
    BT_OUTPUT_REPORT_SIZES,
    DUALSENSE_EDGE_PID,
    SONY_VID,
    SUPPORTED_PIDS,
    USB_INPUT_REPORT_ID,
    USB_INPUT_REPORT_SIZE,
    USB_OUTPUT_REPORT_SIZE,
)
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_audio_sync,
    build_bt_output_report,
    build_usb_output_report,
    parse_bt_compat_input_report,
    parse_bt_input_report,
    parse_usb_input_report,
)
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo

_DIGCF_PRESENT = 0x00000002
_DIGCF_DEVICEINTERFACE = 0x00000010
_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_OPEN_EXISTING = 3
_FILE_FLAG_OVERLAPPED = 0x40000000
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_ERROR_IO_PENDING = 997
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 258
_DISCONNECT_ERRORS = frozenset({6, 31, 1167})  # INVALID_HANDLE, GEN_FAILURE, DEVICE_NOT_CONNECTED

_HID_USAGE_PAGE_GENERIC_DESKTOP = 0x01
_HID_USAGE_GAMEPAD = 0x05
_HIDP_STATUS_SUCCESS = 0x00110000
_WRITE_TIMEOUT_MS = 250
_FEATURE_TIMEOUT_MS = 250
_IOCTL_HID_GET_FEATURE = 0x000B0192

logger = logging.getLogger(__name__)


class _Guid(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _SpDeviceInterfaceData(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("InterfaceClassGuid", _Guid),
        ("Flags", wintypes.DWORD),
        ("Reserved", ctypes.c_size_t),
    ]


class _HiddAttributes(ctypes.Structure):
    _fields_ = [
        ("Size", wintypes.ULONG),
        ("VendorID", wintypes.USHORT),
        ("ProductID", wintypes.USHORT),
        ("VersionNumber", wintypes.USHORT),
    ]


class _HidpCaps(ctypes.Structure):
    _fields_ = [
        ("Usage", wintypes.USHORT),
        ("UsagePage", wintypes.USHORT),
        ("InputReportByteLength", wintypes.USHORT),
        ("OutputReportByteLength", wintypes.USHORT),
        ("FeatureReportByteLength", wintypes.USHORT),
        ("Reserved", wintypes.USHORT * 17),
        ("NumberLinkCollectionNodes", wintypes.USHORT),
        ("NumberInputButtonCaps", wintypes.USHORT),
        ("NumberInputValueCaps", wintypes.USHORT),
        ("NumberInputDataIndices", wintypes.USHORT),
        ("NumberOutputButtonCaps", wintypes.USHORT),
        ("NumberOutputValueCaps", wintypes.USHORT),
        ("NumberOutputDataIndices", wintypes.USHORT),
        ("NumberFeatureButtonCaps", wintypes.USHORT),
        ("NumberFeatureValueCaps", wintypes.USHORT),
        ("NumberFeatureDataIndices", wintypes.USHORT),
    ]


class _Overlapped(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", ctypes.c_void_p),
    ]


@dataclass(frozen=True, slots=True)
class _Win32HidLibs:
    """Bound Win32 DLL handles (injectable for deterministic tests)."""

    setupapi: Any
    hid: Any
    kernel32: Any
    get_last_error: Callable[[], int] = ctypes.get_last_error


def infer_connection_mode(device_path: str) -> ConnectionMode:
    """Infer whether a Windows HID device path is USB or Bluetooth."""
    lower = device_path.lower()
    if "00001124-0000-1000-8000-00805f9b34fb" in lower or "bthenum" in lower or "bth" in lower:
        return "bluetooth"
    return "usb"


def _bind_setupapi() -> ctypes.WinDLL:
    setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
    setupapi.SetupDiGetClassDevsW.argtypes = [
        ctypes.POINTER(_Guid),
        wintypes.LPCWSTR,
        wintypes.HWND,
        wintypes.DWORD,
    ]
    setupapi.SetupDiGetClassDevsW.restype = ctypes.c_void_p
    setupapi.SetupDiEnumDeviceInterfaces.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(_Guid),
        wintypes.DWORD,
        ctypes.POINTER(_SpDeviceInterfaceData),
    ]
    setupapi.SetupDiEnumDeviceInterfaces.restype = wintypes.BOOL
    setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_SpDeviceInterfaceData),
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wintypes.BOOL
    setupapi.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
    setupapi.SetupDiDestroyDeviceInfoList.restype = wintypes.BOOL
    return setupapi


def _bind_kernel32_overlapped(k32: ctypes.WinDLL) -> None:
    k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateEventW.restype = ctypes.c_void_p
    k32.ResetEvent.argtypes = [ctypes.c_void_p]
    k32.ResetEvent.restype = wintypes.BOOL
    k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.GetOverlappedResult.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_Overlapped),
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
    ]
    k32.GetOverlappedResult.restype = wintypes.BOOL
    k32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Overlapped)]
    k32.CancelIoEx.restype = wintypes.BOOL
    k32.DeviceIoControl.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(_Overlapped),
    ]
    k32.DeviceIoControl.restype = wintypes.BOOL


def _bind_kernel32() -> ctypes.WinDLL:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    k32.CreateFileW.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.ReadFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(_Overlapped),
    ]
    k32.ReadFile.restype = wintypes.BOOL
    k32.WriteFile.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(_Overlapped),
    ]
    k32.WriteFile.restype = wintypes.BOOL
    _bind_kernel32_overlapped(k32)
    return k32


def _bind_hid() -> ctypes.WinDLL:
    hid = ctypes.WinDLL("hid", use_last_error=True)
    hid.HidD_GetHidGuid.argtypes = [ctypes.POINTER(_Guid)]
    hid.HidD_GetHidGuid.restype = None
    hid.HidD_GetAttributes.argtypes = [ctypes.c_void_p, ctypes.POINTER(_HiddAttributes)]
    hid.HidD_GetAttributes.restype = wintypes.BOOLEAN
    hid.HidD_GetProductString.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG]
    hid.HidD_GetProductString.restype = wintypes.BOOLEAN
    hid.HidD_GetSerialNumberString.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG]
    hid.HidD_GetSerialNumberString.restype = wintypes.BOOLEAN
    hid.HidD_GetFeature.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG]
    hid.HidD_GetFeature.restype = wintypes.BOOLEAN
    hid.HidD_GetPreparsedData.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    hid.HidD_GetPreparsedData.restype = wintypes.BOOLEAN
    hid.HidD_FreePreparsedData.argtypes = [ctypes.c_void_p]
    hid.HidD_FreePreparsedData.restype = wintypes.BOOLEAN
    hid.HidP_GetCaps.argtypes = [ctypes.c_void_p, ctypes.POINTER(_HidpCaps)]
    hid.HidP_GetCaps.restype = ctypes.c_long
    return hid


def _load_win32_hid_libs() -> _Win32HidLibs:
    return _Win32HidLibs(setupapi=_bind_setupapi(), hid=_bind_hid(), kernel32=_bind_kernel32())


def _read_hid_caps(handle: int, hid: ctypes.WinDLL) -> _HidpCaps | None:
    preparsed = ctypes.c_void_p()
    if not hid.HidD_GetPreparsedData(handle, ctypes.byref(preparsed)) or not preparsed.value:
        return None
    try:
        caps = _HidpCaps()
        status = int(hid.HidP_GetCaps(preparsed, ctypes.byref(caps)))
        return caps if status == _HIDP_STATUS_SUCCESS else None
    finally:
        hid.HidD_FreePreparsedData(preparsed)


def _query_hid_device_info(
    path: str, hid: ctypes.WinDLL, kernel32: ctypes.WinDLL
) -> DeviceInfo | None:
    handle = kernel32.CreateFileW(
        path, 0, _FILE_SHARE_READ | _FILE_SHARE_WRITE, None, _OPEN_EXISTING, 0, None
    )
    if not handle or handle == _INVALID_HANDLE_VALUE:
        return None
    try:
        attrs = _HiddAttributes(Size=ctypes.sizeof(_HiddAttributes))
        if not hid.HidD_GetAttributes(handle, ctypes.byref(attrs)):
            return None
        if attrs.VendorID != SONY_VID or attrs.ProductID not in SUPPORTED_PIDS:
            return None
        caps = _read_hid_caps(int(handle), hid)
        if caps is not None and (
            caps.UsagePage != _HID_USAGE_PAGE_GENERIC_DESKTOP or caps.Usage != _HID_USAGE_GAMEPAD
        ):
            return None
        return _build_device_info(path, int(handle), attrs, hid)
    finally:
        kernel32.CloseHandle(handle)


def _build_device_info(
    path: str, handle: int, attrs: _HiddAttributes, hid: ctypes.WinDLL
) -> DeviceInfo:
    prod_buf = ctypes.create_unicode_buffer(128)
    serial_buf = ctypes.create_unicode_buffer(128)
    default_name = (
        "DualSense Edge Wireless Controller"
        if attrs.ProductID == DUALSENSE_EDGE_PID
        else "DualSense Wireless Controller"
    )
    name = (
        prod_buf.value.strip()
        if hid.HidD_GetProductString(handle, prod_buf, ctypes.sizeof(prod_buf))
        else default_name
    ) or default_name
    serial = (
        serial_buf.value.strip()
        if hid.HidD_GetSerialNumberString(handle, serial_buf, ctypes.sizeof(serial_buf))
        else ""
    )
    return DeviceInfo(
        path=path,
        vid=int(attrs.VendorID),
        pid=int(attrs.ProductID),
        product_name=name,
        connection_mode=infer_connection_mode(path),
        serial=serial,
    )


def enumerate_dualsense_hid_devices() -> list[DeviceInfo]:
    """Discover connected Sony DualSense / Edge gamepad HID collections via SetupAPI."""
    if sys.platform != "win32":
        return []
    libs = _load_win32_hid_libs()
    hid_guid = _Guid()
    libs.hid.HidD_GetHidGuid(ctypes.byref(hid_guid))

    dev_info = libs.setupapi.SetupDiGetClassDevsW(
        ctypes.byref(hid_guid), None, None, _DIGCF_PRESENT | _DIGCF_DEVICEINTERFACE
    )
    if not dev_info or dev_info == _INVALID_HANDLE_VALUE:
        return []

    found: list[DeviceInfo] = []
    cb_detail = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
    try:
        index = 0
        while True:
            iface = _SpDeviceInterfaceData(cbSize=ctypes.sizeof(_SpDeviceInterfaceData))
            if not libs.setupapi.SetupDiEnumDeviceInterfaces(
                dev_info, None, ctypes.byref(hid_guid), index, ctypes.byref(iface)
            ):
                break
            index += 1
            path = _extract_interface_path(libs.setupapi, dev_info, iface, cb_detail)
            if not path:
                continue
            info = _query_hid_device_info(path, libs.hid, libs.kernel32)
            if info is not None:
                found.append(info)
    finally:
        libs.setupapi.SetupDiDestroyDeviceInfoList(dev_info)
    return found


def _extract_interface_path(
    setupapi: ctypes.WinDLL, dev_info: int, iface: _SpDeviceInterfaceData, cb_detail: int
) -> str | None:
    needed = wintypes.DWORD(0)
    setupapi.SetupDiGetDeviceInterfaceDetailW(
        dev_info, ctypes.byref(iface), None, 0, ctypes.byref(needed), None
    )
    if needed.value <= cb_detail:
        return None
    detail_buf = ctypes.create_string_buffer(needed.value)
    ctypes.memmove(detail_buf, ctypes.byref(wintypes.DWORD(cb_detail)), 4)
    if not setupapi.SetupDiGetDeviceInterfaceDetailW(
        dev_info, ctypes.byref(iface), detail_buf, needed.value, None, None
    ):
        return None
    max_chars = (needed.value - 4) // 2
    if max_chars <= 0:
        return None
    raw_path = ctypes.wstring_at(ctypes.addressof(detail_buf) + 4, max_chars)
    return raw_path.split("\x00", 1)[0] or None


class Win32HidTransport:
    """Non-blocking overlapped Windows HID transport for USB (0x01/0x02) & BT (0x31) DualSense."""

    _close_drain_timeout_s: float = 1.0

    def __init__(self, device_info: DeviceInfo, *, libs: _Win32HidLibs | None = None) -> None:
        self._info = device_info
        self._injected_libs = libs
        self._handle: int | None = None
        self._read_event: int | None = None
        self._write_event: int | None = None
        self._state_lock = threading.Lock()
        self._io_cond = threading.Condition(self._state_lock)
        self._closing = False
        self._active_reads = 0
        self._write_lock = threading.Lock()
        self._bt_seq = 0
        self._bt_audio_pkt = 0
        self._input_report_length = (
            BT_INPUT_REPORT_SIZE
            if device_info.connection_mode == "bluetooth"
            else USB_INPUT_REPORT_SIZE
        )
        self._output_report_length = (
            BT_OUTPUT_REPORT_SIZES[0x39]
            if device_info.connection_mode == "bluetooth"
            else USB_OUTPUT_REPORT_SIZE
        )
        self._feature_report_length = 64
        self._hid: Any = None
        self._kernel32: Any = None
        self._get_last_error: Callable[[], int] = ctypes.get_last_error

    @property
    def device_info(self) -> DeviceInfo:
        return self._info

    @property
    def is_connected(self) -> bool:
        with self._state_lock:
            return self._handle is not None and not self._closing

    @property
    def output_report_length(self) -> int:
        return self._output_report_length

    @property
    def feature_report_length(self) -> int:
        return self._feature_report_length

    def open(self) -> None:
        if sys.platform != "win32" and self._injected_libs is None:
            raise RuntimeError("Win32HidTransport is only supported on Windows")
        self.close()
        libs = self._injected_libs or _load_win32_hid_libs()
        self._get_last_error = libs.get_last_error
        handle = libs.kernel32.CreateFileW(
            self._info.path,
            _GENERIC_READ | _GENERIC_WRITE,
            _FILE_SHARE_READ | _FILE_SHARE_WRITE,
            None,
            _OPEN_EXISTING,
            _FILE_FLAG_OVERLAPPED,
            None,
        )
        if not handle or handle == _INVALID_HANDLE_VALUE:
            err = self._get_last_error()
            raise OSError(f"Failed to open DualSense HID handle (Win32 error {err})")
        read_evt = int(libs.kernel32.CreateEventW(None, True, False, None) or 0) or None
        write_evt = (
            int(libs.kernel32.CreateEventW(None, True, False, None) or 0) or None
            if read_evt is not None
            else None
        )
        if read_evt is None or write_evt is None:
            err = self._get_last_error()
            for h in (read_evt, write_evt, int(handle)):
                if h is not None:
                    libs.kernel32.CloseHandle(h)
            raise OSError(f"Failed to create Win32 HID overlapped event (Win32 error {err})")
        with self._state_lock:
            self._handle = int(handle)
            self._hid = libs.hid
            self._kernel32 = libs.kernel32
            self._read_event = read_evt
            self._write_event = write_evt
            self._closing = False
        try:
            self._query_report_lengths()
            if self._info.connection_mode == "bluetooth":
                self._init_bluetooth_session()
        except Exception:
            self.close()
            raise

    def _query_report_lengths(self) -> None:
        with self._state_lock:
            handle, hid = self._handle, self._hid
        if handle is None or hid is None:
            return
        caps = _read_hid_caps(handle, hid)
        if caps is not None:
            if caps.InputReportByteLength > 0:
                self._input_report_length = int(caps.InputReportByteLength)
            if caps.OutputReportByteLength > 0:
                self._output_report_length = int(caps.OutputReportByteLength)
            if caps.FeatureReportByteLength > 0:
                self._feature_report_length = int(caps.FeatureReportByteLength)

    def _get_bt_feature_overlapped(self, report_id: int, min_len: int) -> tuple[bool, int, int]:
        with self._write_lock:
            with self._state_lock:
                handle, k32, write_evt = self._handle, self._kernel32, self._write_event
                closing = self._closing
            if closing or handle is None or k32 is None or write_evt is None:
                return False, 6, 0
            feat_len = max(min_len, self._feature_report_length)
            buf = (ctypes.c_ubyte * feat_len)()
            buf[0] = report_id
            returned = wintypes.DWORD(0)
            k32.ResetEvent(write_evt)
            ol = _Overlapped(hEvent=write_evt)
            ok = bool(
                k32.DeviceIoControl(
                    handle,
                    _IOCTL_HID_GET_FEATURE,
                    None,
                    0,
                    ctypes.byref(buf),
                    feat_len,
                    ctypes.byref(returned),
                    ctypes.byref(ol),
                )
            )
            err = 0
            if not ok:
                err = self._get_last_error()
                if err == _ERROR_IO_PENDING:
                    ok, _n, err = self._complete_overlapped(
                        handle, k32, ol, write_evt, _FEATURE_TIMEOUT_MS
                    )
            return ok, err, feat_len

    def _init_bluetooth_session(self) -> None:
        # Reading Feature Report 0x05 via overlapped IOCTL_HID_GET_FEATURE switches BT DualSense
        # into enhanced 0x31 report mode (buffer >= max(41, Caps.FeatureReportByteLength)).
        ok, err, feat_len = self._get_bt_feature_overlapped(0x05, 41)
        if not ok:
            logger.warning(
                "BT Feature 0x05 enhanced-mode request failed (Win32 error %d, buf_len=%d)",
                err,
                feat_len,
            )
        # Clear PS5 Bluetooth boot lightbar fade animation once (Linux hid-playstation.c)
        try:
            self.send_output(OutputCommand(lightbar_fade_out=True))
        except OSError as exc:
            logger.debug("BT LIGHT_OUT init output failed: %s", exc)

    def _drain_active_reads(self, k32: Any, handle: int | None) -> bool:
        deadline = time.monotonic() + self._close_drain_timeout_s
        while True:
            with self._io_cond:
                if self._active_reads <= 0:
                    return True
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._io_cond.wait(timeout=min(remaining, 0.02))
                still_reading = self._active_reads > 0
            if still_reading and k32 is not None and handle is not None:
                with contextlib.suppress(OSError):
                    k32.CancelIoEx(handle, None)

    def close(self) -> None:
        with self._state_lock:
            handle = self._handle
            k32 = self._kernel32
            if handle is None and self._read_event is None and self._write_event is None:
                return
            if self._closing:
                while self._closing:
                    self._io_cond.wait(timeout=0.05)
                return
            self._closing = True
        if k32 is not None and handle is not None:
            with contextlib.suppress(OSError):
                k32.CancelIoEx(handle, None)
        with self._write_lock:
            drained = self._drain_active_reads(k32, handle)
            with self._io_cond:
                if drained:
                    handles: tuple[int | None, ...] = (
                        self._handle,
                        self._read_event,
                        self._write_event,
                    )
                else:
                    handles = (self._write_event,)
                    logger.error(
                        "Win32HidTransport.close() drain timed out with %d active read(s); "
                        "skipping CloseHandle on active device/read handles to avoid UAF",
                        self._active_reads,
                    )
                self._handle = None
                self._read_event = None
                self._write_event = None
                self._closing = False
                self._io_cond.notify_all()
        if k32 is not None:
            for h in handles:
                if h is not None:
                    k32.CloseHandle(h)

    def _complete_overlapped(
        self, handle: int, k32: Any, ol: _Overlapped, event: int, timeout_ms: int
    ) -> tuple[bool, int, int]:
        if not handle or k32 is None:
            raise RuntimeError("Win32HidTransport handle is not open")
        transferred = wintypes.DWORD(0)
        wait_res = int(k32.WaitForSingleObject(event, max(0, timeout_ms)))
        if wait_res == _WAIT_OBJECT_0:
            ok = bool(
                k32.GetOverlappedResult(
                    handle, ctypes.byref(ol), ctypes.byref(transferred), False
                )
            )
            err = 0 if ok else self._get_last_error()
            return ok, int(transferred.value), err
        if wait_res == _WAIT_TIMEOUT:
            # Must cancel and wait for completion before freeing buffer/OVERLAPPED!
            k32.CancelIoEx(handle, ctypes.byref(ol))
            k32.GetOverlappedResult(handle, ctypes.byref(ol), ctypes.byref(transferred), True)
            return False, 0, _WAIT_TIMEOUT
        return False, 0, self._get_last_error()

    def _read_raw_once(
        self, handle: int, k32: Any, read_event: int, timeout_ms: int
    ) -> tuple[bytes | None, bool]:
        expected = (
            BT_INPUT_REPORT_SIZE
            if self._info.connection_mode == "bluetooth"
            else USB_INPUT_REPORT_SIZE
        )
        buf_size = max(expected, self._input_report_length)
        buf = (ctypes.c_ubyte * buf_size)()
        read_bytes = wintypes.DWORD(0)
        k32.ResetEvent(read_event)
        ol = _Overlapped(hEvent=read_event)
        ok = bool(
            k32.ReadFile(
                handle, ctypes.byref(buf), buf_size, ctypes.byref(read_bytes), ctypes.byref(ol)
            )
        )
        n_read = int(read_bytes.value)
        if not ok:
            err = self._get_last_error()
            if err == _ERROR_IO_PENDING:
                ok, n_read, err = self._complete_overlapped(
                    handle, k32, ol, read_event, timeout_ms
                )
            if not ok:
                return None, err in _DISCONNECT_ERRORS
        return bytes(buf[:n_read]), False

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        with self._state_lock:
            if (
                self._closing
                or self._handle is None
                or self._kernel32 is None
                or self._read_event is None
            ):
                return None
            handle, k32, read_event = self._handle, self._kernel32, self._read_event
            self._active_reads += 1
        try:
            raw_out, disconnected = self._read_raw_once(handle, k32, read_event, timeout_ms)
        finally:
            with self._io_cond:
                self._active_reads -= 1
                self._io_cond.notify_all()
        if disconnected:
            self.close()
            return None
        return self._decode_input(raw_out) if raw_out is not None else None

    def _decode_input(self, raw: bytes) -> InputState | None:
        if not raw:
            return None
        try:
            if self._info.connection_mode == "bluetooth":
                if raw[0] == USB_INPUT_REPORT_ID and len(raw) >= 10:
                    return parse_bt_compat_input_report(raw)
                if raw[0] == BT_INPUT_REPORT_ID and len(raw) >= BT_INPUT_REPORT_SIZE:
                    parsed = parse_bt_input_report(raw[:BT_INPUT_REPORT_SIZE], verify_crc=True)
                    return parsed if isinstance(parsed, InputState) else None
                return None
            if len(raw) >= USB_INPUT_REPORT_SIZE:
                return parse_usb_input_report(raw[:USB_INPUT_REPORT_SIZE])
        except ValueError as exc:
            logger.debug("Dropped malformed HID input report: %s", exc)
            return None
        return None

    def _ensure_open_for_write(self) -> None:
        if self._closing or self._handle is None:
            raise OSError("HID device is not open")

    def _write_raw_locked(self, raw: bytes) -> tuple[bool, int, int, int]:
        """Transmit raw HID report while holding self._write_lock (Windows padded WriteFile)."""
        with self._state_lock:
            handle, k32, write_evt = self._handle, self._kernel32, self._write_event
            closing = self._closing
        if closing or handle is None or k32 is None or write_evt is None:
            raise OSError("HID device is not open")
        # Windows HID WriteFile requires buffer length >= Caps.OutputReportByteLength
        # (e.g. 547 bytes on Windows BT HID even when sending 78B 0x31 or 142B 0x32).
        tx_bytes = raw.ljust(self._output_report_length, b"\x00")
        tx_buf = ctypes.create_string_buffer(tx_bytes, len(tx_bytes))
        written = wintypes.DWORD(0)
        k32.ResetEvent(write_evt)
        ol = _Overlapped(hEvent=write_evt)
        ok = bool(
            k32.WriteFile(handle, tx_buf, len(tx_bytes), ctypes.byref(written), ctypes.byref(ol))
        )
        n_written = int(written.value)
        err = 0
        if not ok:
            err = self._get_last_error()
            if err == _ERROR_IO_PENDING:
                ok, n_written, err = self._complete_overlapped(
                    handle, k32, ol, write_evt, _WRITE_TIMEOUT_MS
                )
        return ok, n_written, len(tx_bytes), err

    def _finish_write(self, ok: bool, n_written: int, expected_len: int, err: int) -> None:
        if not ok or n_written != expected_len:
            if err in _DISCONNECT_ERRORS:
                self.close()
            raise OSError(
                f"HID WriteFile failed (Win32 error {err}, wrote {n_written}/{expected_len})"
            )

    def send_output(self, command: OutputCommand) -> bytes:
        self._ensure_open_for_write()
        with self._write_lock:
            self._ensure_open_for_write()
            if self._info.connection_mode == "bluetooth":
                raw = build_bt_output_report(command, seq=self._bt_seq)
                self._bt_seq = (self._bt_seq + 1) & 0x0F
            else:
                raw = build_usb_output_report(command)
            ok, n_written, expected_len, err = self._write_raw_locked(raw)
        self._finish_write(ok, n_written, expected_len, err)
        return raw

    def prime_bt_audio(self) -> bytes:
        """Send mandatory 142B BT 0x32 init-prime report (seq=1, 0x90 0x3F + 47B state + CRC32)."""
        if self._info.connection_mode != "bluetooth":
            raise RuntimeError("prime_bt_audio is only valid on a Bluetooth DualSense connection")
        self._ensure_open_for_write()
        prime_cmd = OutputCommand(
            speaker_volume=0,
            headphone_volume=0x7F,
            audio_control=AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
            audio_control2=AUDIO_CONTROL2_DEFAULT,
            preserve_audio_haptics=True,
        )
        with self._write_lock:
            self._ensure_open_for_write()
            raw = build_bt_output_report(prime_cmd, seq=1, report_id=0x32, include_state=True)
            self._bt_seq = 2
            self._bt_audio_pkt = 0
            ok, n_written, expected_len, err = self._write_raw_locked(raw)
        self._finish_write(ok, n_written, expected_len, err)
        return raw

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        """Send 142B BT 0x32 haptics frame (0x91 0x07 sync + 0x92 0x40 64B 3kHz int8 + CRC32)."""
        if self._info.connection_mode != "bluetooth":
            raise RuntimeError("send_bt_haptics is only valid on a Bluetooth DualSense connection")
        self._ensure_open_for_write()
        with self._write_lock:
            self._ensure_open_for_write()
            sync = build_bt_audio_sync(self._bt_audio_pkt)
            raw = build_bt_output_report(
                OutputCommand(),
                seq=self._bt_seq,
                report_id=0x32,
                audio_sync=sync,
                haptics_tlv_64b=tlv_64b,
                include_state=False,
            )
            self._bt_seq = (self._bt_seq + 1) & 0x0F
            self._bt_audio_pkt = (self._bt_audio_pkt + 1) & 0xFF
            ok, n_written, expected_len, err = self._write_raw_locked(raw)
        self._finish_write(ok, n_written, expected_len, err)
        return raw
