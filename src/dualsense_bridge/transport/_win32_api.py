"""Low-level Win32 ctypes structures and DLL bindings for DualSense HID transport."""

from __future__ import annotations

import contextlib
import ctypes
import functools
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any

_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_OPEN_EXISTING = 3
_FILE_FLAG_OVERLAPPED = 0x40000000
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_ERROR_IO_INCOMPLETE = 996
_ERROR_IO_PENDING = 997
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 258
_WAIT_FAILED = 0xFFFFFFFF
_MAX_WAIT_TIMEOUT_MS = 0xFFFFFFFE
# INVALID_HANDLE(6), GEN_FAILURE(31), DEV_NOT_EXIST(55), NO_SUCH_DEVICE(433), NOT_CONNECTED(1167)
_DISCONNECT_ERRORS: frozenset[int] = frozenset({6, 31, 55, 433, 1167})
# Feature IOCTL hard device-removal errors (excludes 31/ERROR_GEN_FAILURE for unsupported reports)
_FEATURE_DISCONNECT_ERRORS: frozenset[int] = frozenset({6, 55, 433, 1167})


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
    hid.HidD_SetNumInputBuffers.argtypes = [ctypes.c_void_p, wintypes.ULONG]
    hid.HidD_SetNumInputBuffers.restype = wintypes.BOOLEAN
    hid.HidD_GetPreparsedData.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    hid.HidD_GetPreparsedData.restype = wintypes.BOOLEAN
    hid.HidD_FreePreparsedData.argtypes = [ctypes.c_void_p]
    hid.HidD_FreePreparsedData.restype = wintypes.BOOLEAN
    hid.HidP_GetCaps.argtypes = [ctypes.c_void_p, ctypes.POINTER(_HidpCaps)]
    hid.HidP_GetCaps.restype = ctypes.c_long
    return hid


@functools.lru_cache(maxsize=1)
def _get_cached_win32_hid_libs() -> _Win32HidLibs:
    """Return process-wide cached Win32 HID DLL handles to avoid LoadLibrary refcount leaks."""
    return _Win32HidLibs(setupapi=_bind_setupapi(), hid=_bind_hid(), kernel32=_bind_kernel32())


def _validate_timeout_ms(timeout_ms: int) -> int:
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int):
        raise TypeError(f"timeout_ms must be an int (not bool), got {type(timeout_ms).__name__}")
    if timeout_ms < 0:
        return 0
    if timeout_ms > _MAX_WAIT_TIMEOUT_MS:
        return _MAX_WAIT_TIMEOUT_MS
    return timeout_ms


def _validate_max_drain(max_drain: int) -> int:
    if isinstance(max_drain, bool) or not isinstance(max_drain, int):
        raise TypeError(f"max_drain must be an int (not bool), got {type(max_drain).__name__}")
    return max_drain


def _reap_overlapped_io(
    handle: int, k32: Any, ol: _Overlapped, transferred: wintypes.DWORD
) -> bool:
    with contextlib.suppress(OSError):
        k32.CancelIoEx(handle, ctypes.byref(ol))
    return bool(k32.GetOverlappedResult(handle, ctypes.byref(ol), ctypes.byref(transferred), True))


def _complete_overlapped_io(
    handle: int,
    k32: Any,
    ol: _Overlapped,
    event: int,
    timeout_ms: int,
    get_last_error: Callable[[], int],
) -> tuple[bool, int, int]:
    """Wait on an overlapped IRP, guaranteeing CancelIoEx+blocking reap on any BaseException."""
    if not handle or k32 is None:
        raise RuntimeError("Win32HidTransport handle is not open")
    clamped_ms = _validate_timeout_ms(timeout_ms)
    transferred = wintypes.DWORD(0)
    completed = False
    try:
        wait_res = int(k32.WaitForSingleObject(event, clamped_ms))
        if wait_res == _WAIT_OBJECT_0:
            ok = bool(
                k32.GetOverlappedResult(handle, ctypes.byref(ol), ctypes.byref(transferred), False)
            )
            err = 0 if ok else get_last_error()
            if ok or err != _ERROR_IO_INCOMPLETE:
                completed = True
                return ok, int(transferred.value), err
        elif wait_res == _WAIT_FAILED:
            err = get_last_error()
        else:
            err = wait_res
        reaped_ok = _reap_overlapped_io(handle, k32, ol, transferred)
        reaped_err = 0 if reaped_ok else get_last_error()
        completed = True
        if reaped_ok:
            return True, int(transferred.value), 0
        return False, 0, reaped_err if reaped_err in _DISCONNECT_ERRORS else err
    finally:
        if not completed:
            _reap_overlapped_io(handle, k32, ol, transferred)


def _create_hid_os_handles(
    path: str, libs: _Win32HidLibs, get_last_error: Callable[[], int]
) -> tuple[int, int, int]:
    """Open overlapped Win32 HID device handle plus manual-reset read/write events."""
    handle = libs.kernel32.CreateFileW(
        path,
        _GENERIC_READ | _GENERIC_WRITE,
        _FILE_SHARE_READ | _FILE_SHARE_WRITE,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_OVERLAPPED,
        None,
    )
    if not handle or handle == _INVALID_HANDLE_VALUE:
        err = get_last_error()
        raise OSError(f"Failed to open DualSense HID handle (Win32 error {err})")
    h_int = int(handle)
    read_evt: int | None = None
    write_evt: int | None = None
    try:
        read_evt = int(libs.kernel32.CreateEventW(None, True, False, None) or 0) or None
        if read_evt is not None:
            write_evt = int(libs.kernel32.CreateEventW(None, True, False, None) or 0) or None
        if read_evt is None or write_evt is None:
            err = get_last_error()
            raise OSError(f"Failed to create Win32 HID overlapped event (Win32 error {err})")
        return h_int, read_evt, write_evt
    except BaseException:
        for h in (read_evt, write_evt, h_int):
            if h is not None:
                with contextlib.suppress(OSError):
                    libs.kernel32.CloseHandle(h)
        raise


def _cancel_io_if_open(k32: Any, handle: int, closed_slots: set[str]) -> None:
    if k32 is not None and "handle" not in closed_slots:
        with contextlib.suppress(OSError):
            k32.CancelIoEx(handle, None)


def _close_handle_slots(
    k32: Any,
    closed_slots: set[str],
    handles: tuple[tuple[str, int], ...],
    log: Any,
) -> None:
    if k32 is None:
        return
    for slot, h in handles:
        if slot in closed_slots:
            continue
        try:
            k32.CloseHandle(h)
        except OSError as exc:
            log.debug("CloseHandle(%s=%d) failed: %s", slot, h, exc)
        closed_slots.add(slot)
