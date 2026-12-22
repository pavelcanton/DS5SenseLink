"""Low-level Win32 ctypes structures, hardened DLL bindings, and atomic overlapped I/O."""

from __future__ import annotations

import contextlib
import ctypes
import functools
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any

from dualsense_bridge.protocol._validation import require_int

_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800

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
# INVALID_HANDLE(6), NOT_READY(21), BAD_COMMAND(22), GEN_FAILURE(31),
# DEV_NOT_EXIST(55), NO_SUCH_DEVICE(433), IO_DEVICE(1117), NOT_CONNECTED(1167)
_DISCONNECT_ERRORS: frozenset[int] = frozenset({6, 21, 22, 31, 55, 433, 1117, 1167})
# Feature IOCTL hard device-removal errors (excludes 31/ERROR_GEN_FAILURE for unsupported reports)
_FEATURE_DISCONNECT_ERRORS: frozenset[int] = frozenset({6, 21, 22, 55, 433, 1117, 1167})
# Transient semaphore timeout (121 = ERROR_SEM_TIMEOUT): disconnect only after >= 5 consecutive hits
_TRANSIENT_TIMEOUT_ERROR = 121
_TRANSIENT_TIMEOUT_THRESHOLD = 5
_HIDP_FEATURE_REPORT = 2
_HIDP_STATUS_SUCCESS = 0x00110000
_MAX_HID_FEATURE_VALUE_CAPS = 1024
_HID_DEVICE_PREFIXES: tuple[str, ...] = ("\\\\?\\hid#", "\\\\.\\hid#")
_HID_FORBIDDEN_TAIL_CHARS: frozenset[str] = frozenset('\\/:*?"<>|')
_WIN_RESERVED_DOS_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

# Quarantine pin list for kernel-referenced (OVERLAPPED, buffer) pairs whose blocking
# GetOverlappedResult(..., True) reap was interrupted by a nested BaseException.
# Prevents Python GC from ever freeing memory still referenced by a live Windows IRP.
_ORPHANED_IRP_PINS: list[tuple[_Overlapped, Any]] = []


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


class _HidpValueCaps(ctypes.Structure):
    """Windows hidpi.h HIDP_VALUE_CAPS (72-byte ABI) for zero-transfer Feature Report checks."""

    _fields_ = [
        ("UsagePage", wintypes.USHORT),
        ("ReportID", ctypes.c_ubyte),
        ("IsAlias", wintypes.BOOLEAN),
        ("BitField", wintypes.USHORT),
        ("LinkCollection", wintypes.USHORT),
        ("LinkUsage", wintypes.USHORT),
        ("LinkUsagePage", wintypes.USHORT),
        ("IsRange", wintypes.BOOLEAN),
        ("IsStringRange", wintypes.BOOLEAN),
        ("IsDesignatorRange", wintypes.BOOLEAN),
        ("IsAbsolute", wintypes.BOOLEAN),
        ("HasNull", wintypes.BOOLEAN),
        ("Reserved", ctypes.c_ubyte),
        ("BitSize", wintypes.USHORT),
        ("ReportCount", wintypes.USHORT),
        ("Reserved2", wintypes.USHORT * 5),
        ("UnitsExp", wintypes.ULONG),
        ("Units", wintypes.ULONG),
        ("LogicalMin", wintypes.LONG),
        ("LogicalMax", wintypes.LONG),
        ("PhysicalMin", wintypes.LONG),
        ("PhysicalMax", wintypes.LONG),
        ("UsageMin", wintypes.USHORT),
        ("UsageMax", wintypes.USHORT),
        ("StringMin", wintypes.USHORT),
        ("StringMax", wintypes.USHORT),
        ("DesignatorMin", wintypes.USHORT),
        ("DesignatorMax", wintypes.USHORT),
        ("DataIndexMin", wintypes.USHORT),
        ("DataIndexMax", wintypes.USHORT),
    ]


class _Overlapped(ctypes.Structure):
    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", wintypes.DWORD),
        ("OffsetHigh", wintypes.DWORD),
        ("hEvent", ctypes.c_void_p),
    ]


def _no_win32_last_error() -> int:
    return 0


@dataclass(frozen=True, slots=True)
class _Win32HidLibs:
    """Bound Win32 DLL handles (injectable for deterministic tests)."""

    setupapi: Any
    hid: Any
    kernel32: Any
    get_last_error: Callable[[], int] = getattr(ctypes, "get_last_error", _no_win32_last_error)


def _bind_setupapi() -> ctypes.WinDLL:
    setupapi = ctypes.WinDLL(
        "setupapi", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32
    )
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
    k32 = ctypes.WinDLL(
        "kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32
    )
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
    hid = ctypes.WinDLL(
        "hid", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32
    )
    hid.HidD_GetHidGuid.argtypes = [ctypes.POINTER(_Guid)]
    hid.HidD_GetHidGuid.restype = None
    hid.HidD_GetAttributes.argtypes = [ctypes.c_void_p, ctypes.POINTER(_HiddAttributes)]
    hid.HidD_GetAttributes.restype = wintypes.BOOLEAN
    hid.HidD_GetProductString.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG]
    hid.HidD_GetProductString.restype = wintypes.BOOLEAN
    hid.HidD_GetSerialNumberString.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG]
    hid.HidD_GetSerialNumberString.restype = wintypes.BOOLEAN
    hid.HidD_SetNumInputBuffers.argtypes = [ctypes.c_void_p, wintypes.ULONG]
    hid.HidD_SetNumInputBuffers.restype = wintypes.BOOLEAN
    hid.HidD_GetPreparsedData.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    hid.HidD_GetPreparsedData.restype = wintypes.BOOLEAN
    hid.HidD_FreePreparsedData.argtypes = [ctypes.c_void_p]
    hid.HidD_FreePreparsedData.restype = wintypes.BOOLEAN
    hid.HidP_GetCaps.argtypes = [ctypes.c_void_p, ctypes.POINTER(_HidpCaps)]
    hid.HidP_GetCaps.restype = ctypes.c_long
    with contextlib.suppress(AttributeError):
        hid.HidP_GetValueCaps.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(_HidpValueCaps),
            ctypes.POINTER(wintypes.USHORT),
            ctypes.c_void_p,
        ]
        hid.HidP_GetValueCaps.restype = ctypes.c_long
    return hid


def supports_feature_report_id(handle: int, hid: Any, report_id: int) -> bool:
    """Zero-transfer HID descriptor check via HidP_GetValueCaps(HidP_Feature)."""
    get_pd = getattr(hid, "HidD_GetPreparsedData", None)
    free_pd = getattr(hid, "HidD_FreePreparsedData", None)
    get_caps = getattr(hid, "HidP_GetCaps", None)
    get_vc = getattr(hid, "HidP_GetValueCaps", None)
    if not (callable(get_pd) and callable(free_pd) and callable(get_caps) and callable(get_vc)):
        return False
    preparsed = ctypes.c_void_p()
    try:
        if not get_pd(handle, ctypes.byref(preparsed)) or not preparsed.value:
            return False
    except (OSError, ctypes.ArgumentError):
        return False
    try:
        caps = _HidpCaps()
        if int(get_caps(preparsed, ctypes.byref(caps))) != _HIDP_STATUS_SUCCESS:
            return False
        n_caps = int(caps.NumberFeatureValueCaps)
        if not (1 <= n_caps <= _MAX_HID_FEATURE_VALUE_CAPS):
            return False
        arr = (_HidpValueCaps * n_caps)()
        length = wintypes.USHORT(n_caps)
        if int(get_vc(_HIDP_FEATURE_REPORT, arr, ctypes.byref(length), preparsed)) != (
            _HIDP_STATUS_SUCCESS
        ):
            return False
        count = min(int(length.value), n_caps)
        return any(int(arr[i].ReportID) == report_id for i in range(count))
    except (OSError, ctypes.ArgumentError, ValueError):
        return False
    finally:
        with contextlib.suppress(OSError, ctypes.ArgumentError):
            free_pd(preparsed)


@functools.lru_cache(maxsize=1)
def _get_cached_win32_hid_libs() -> _Win32HidLibs:
    """Return process-wide cached Win32 HID DLL handles to avoid LoadLibrary refcount leaks."""
    return _Win32HidLibs(setupapi=_bind_setupapi(), hid=_bind_hid(), kernel32=_bind_kernel32())


def _validate_timeout_ms(timeout_ms: int) -> int:
    val = require_int("timeout_ms", timeout_ms)
    if val < 0:
        raise ValueError(f"timeout_ms must be >= 0, got {val}")
    if val > _MAX_WAIT_TIMEOUT_MS:
        return _MAX_WAIT_TIMEOUT_MS
    return val


def _validate_max_drain(max_drain: int) -> int:
    val = require_int("max_drain", max_drain)
    if val < 1:
        raise ValueError(f"max_drain must be >= 1, got {val}")
    return val


def _cancel_and_wait_overlapped(
    handle: int,
    k32: Any,
    ol: _Overlapped,
    transferred: wintypes.DWORD,
) -> bool:
    """Cancel an in-flight IRP and block until the kernel completes it."""
    with contextlib.suppress(OSError):
        k32.CancelIoEx(handle, ctypes.byref(ol))
    return bool(
        k32.GetOverlappedResult(handle, ctypes.byref(ol), ctypes.byref(transferred), True)
    )


def _reap_overlapped_io(
    handle: int,
    k32: Any,
    ol: _Overlapped,
    transferred: wintypes.DWORD,
    pinned_buf: Any = None,
    *,
    on_orphan: Callable[[], None] | None = None,
) -> bool:
    """Cancel and synchronously reap an in-flight IRP; quarantine buffers & handles on abort."""
    reaped = False
    try:
        ok = _cancel_and_wait_overlapped(handle, k32, ol, transferred)
        reaped = True
        return ok
    finally:
        if not reaped:
            _ORPHANED_IRP_PINS.append((ol, pinned_buf))
            if on_orphan is not None:
                on_orphan()


def _submit_overlapped_io(
    handle: int,
    k32: Any,
    ol_ref: Any,
    transferred: wintypes.DWORD,
    get_last_error: Callable[[], int],
    submit: Callable[[Any], Any],
) -> tuple[bool, int, int] | None:
    """Submit an overlapped call; return ``(ok, n_bytes, err)`` if settled or ``None`` if async."""
    if submit(ol_ref):
        if k32.GetOverlappedResult(handle, ol_ref, ctypes.byref(transferred), False):
            return True, int(transferred.value), 0
        err = int(get_last_error())
        if err != _ERROR_IO_INCOMPLETE:
            return False, 0, err
        return None
    err = int(get_last_error())
    if err != _ERROR_IO_PENDING:
        return False, 0, err
    return None


def _poll_wait_overlapped_io(
    handle: int,
    k32: Any,
    event: int,
    clamped_ms: int,
    ol_ref: Any,
    transferred: wintypes.DWORD,
    get_last_error: Callable[[], int],
) -> tuple[tuple[bool, int, int] | None, int]:
    """Wait on an overlapped event; return ``(result, wait_err)`` (None if reap needed)."""
    wait_res = int(k32.WaitForSingleObject(event, clamped_ms))
    if wait_res == _WAIT_OBJECT_0:
        res_ok = bool(k32.GetOverlappedResult(handle, ol_ref, ctypes.byref(transferred), False))
        err = 0 if res_ok else int(get_last_error())
        if res_ok or err != _ERROR_IO_INCOMPLETE:
            return (res_ok, int(transferred.value), err), 0
        return None, err
    if wait_res == _WAIT_FAILED:
        return None, int(get_last_error())
    return None, wait_res


def _prepare_overlapped(ol: _Overlapped | None, event: int) -> _Overlapped:
    if ol is None:
        return _Overlapped(hEvent=event)
    ol.Internal = ol.InternalHigh = ol.Offset = ol.OffsetHigh = 0
    ol.hEvent = event
    return ol


def _execute_overlapped_io(
    *,
    handle: int,
    k32: Any,
    event: int,
    timeout_ms: int,
    get_last_error: Callable[[], int],
    pinned_buf: Any,
    submit: Callable[[Any], Any],
    on_orphan: Callable[[], None] | None = None,
    ol: _Overlapped | None = None,
    transferred: wintypes.DWORD | None = None,
) -> tuple[bool, int, int, bool]:
    """Atomically submit, wait, and reap a Win32 overlapped I/O request."""
    if not handle or not event or k32 is None:
        raise RuntimeError("Win32HidTransport handle is not open")
    clamped_ms = _validate_timeout_ms(timeout_ms)
    if not k32.ResetEvent(event):
        return False, 0, int(get_last_error()), True
    ol = _prepare_overlapped(ol, event)
    if transferred is None:
        transferred = wintypes.DWORD(0)
    else:
        transferred.value = 0
    ol_ref, irp_pending = ctypes.byref(ol), True
    try:
        immediate = _submit_overlapped_io(handle, k32, ol_ref, transferred, get_last_error, submit)
        if immediate is not None:
            irp_pending = False
            return (*immediate, False)
        waited, wait_err = _poll_wait_overlapped_io(
            handle, k32, event, clamped_ms, ol_ref, transferred, get_last_error
        )
        if waited is not None:
            irp_pending = False
            return (*waited, False)
        reaped_ok = _cancel_and_wait_overlapped(handle, k32, ol, transferred)
        irp_pending = False
        reaped_err = 0 if reaped_ok else int(get_last_error())
        if reaped_ok:
            return True, int(transferred.value), 0, False
        if reaped_err in _DISCONNECT_ERRORS or reaped_err == _TRANSIENT_TIMEOUT_ERROR:
            return False, 0, reaped_err, False
        return False, 0, wait_err, False
    finally:
        if irp_pending:
            _reap_overlapped_io(handle, k32, ol, transferred, pinned_buf, on_orphan=on_orphan)


def _validate_hid_device_path(path: str) -> str:
    """Validate canonical Windows HID device interface path before CreateFileW."""
    if not isinstance(path, str) or not path or path != path.strip():
        raise ValueError("HID device path must be a non-empty canonical Windows HID path")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise ValueError("HID device path contains disallowed control characters")
    if not path.lower().startswith(_HID_DEVICE_PREFIXES):
        raise ValueError(
            "HID device path must use canonical \\\\?\\hid# or \\\\.\\hid# namespace"
        )
    tail = path[8:]
    if not tail or ".." in tail or any(ch in _HID_FORBIDDEN_TAIL_CHARS for ch in tail):
        raise ValueError("HID device path contains invalid path characters or traversal")
    if tail.split(".", 1)[0].upper() in _WIN_RESERVED_DOS_NAMES:
        raise ValueError("HID device path targets a reserved Windows device name")
    return path


def _create_hid_os_handles(
    path: str, libs: _Win32HidLibs, get_last_error: Callable[[], int]
) -> tuple[int, int, int]:
    """Open overlapped Win32 HID device handle plus manual-reset read/write events."""
    safe_path = _validate_hid_device_path(path)
    handle = libs.kernel32.CreateFileW(
        safe_path,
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
