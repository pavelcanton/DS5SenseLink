"""Read-only Windows system environment doctor for DualSense PC setup (Layer 2b).

STRICT SAFETY GUARANTEE:
- Strictly read-only inspection (registry, kernel TCP table, SetupAPI, winmm, BluetoothAPIs).
- NEVER opens TCP connections to RuDesktop (port 3240), stops/kills services, or modifies drivers.
"""

from __future__ import annotations

import contextlib
import ctypes
import datetime
import errno
import functools
import itertools
import logging
import math
import os
import pathlib
import re
import socket
import stat
import sys
import threading
from collections.abc import Callable, Sequence
from ctypes import wintypes
from typing import Any, Protocol

from dualsense_bridge.audio.playback import (
    AudioEndpointInfo,
    detect_loopback_capability,
    enumerate_winmm_audio_devices,
    get_windows_build_number,
)
from dualsense_bridge.audio.wasapi_com import enumerate_wasapi_render_endpoints
from dualsense_bridge.doctor._scrub import (
    _extract_service_executable as _extract_service_executable,
)
from dualsense_bridge.doctor._scrub import (
    _scrub_diag_value as _scrub_diag_value,
)
from dualsense_bridge.doctor._scrub import (
    _scrub_pii_text as _scrub_pii_text,
)
from dualsense_bridge.doctor._win32_net import (
    _AF_INET as _AF_INET,
)
from dualsense_bridge.doctor._win32_net import (
    _AF_INET6 as _AF_INET6,
)
from dualsense_bridge.doctor._win32_net import (
    _ERROR_INSUFFICIENT_BUFFER as _ERROR_INSUFFICIENT_BUFFER,
)
from dualsense_bridge.doctor._win32_net import (
    _NO_ERROR as _NO_ERROR,
)
from dualsense_bridge.doctor._win32_net import (
    _TCP_TABLE_OWNER_PID_LISTENER as _TCP_TABLE_OWNER_PID_LISTENER,
)
from dualsense_bridge.doctor._win32_net import (
    _MibTcp6RowOwnerPid as _MibTcp6RowOwnerPid,
)
from dualsense_bridge.doctor._win32_net import (
    _MibTcpRowOwnerPid as _MibTcpRowOwnerPid,
)
from dualsense_bridge.doctor._win32_net import (
    _query_windows_tcp_listener_ports as _query_windows_tcp_listener_ports,
)
from dualsense_bridge.doctor._win32_net import (
    _query_windows_udp_loopback_bound_ports as _query_windows_udp_loopback_bound_ports,
)
from dualsense_bridge.doctor._win32_net import (
    _try_query_windows_tcp_listener_ports as _try_query_windows_tcp_listener_ports,
)
from dualsense_bridge.doctor.conflicts import (
    BaseConflictProbe,
    run_conflict_checks,
)
from dualsense_bridge.doctor.conflicts import (
    ConflictProbe as ConflictProbe,
)
from dualsense_bridge.doctor.models import (
    DiagnosticItem as DiagnosticItem,
)
from dualsense_bridge.doctor.models import (
    DiagnosticLevel as DiagnosticLevel,
)
from dualsense_bridge.doctor.models import (
    DiagnosticReport as DiagnosticReport,
)
from dualsense_bridge.doctor.models import (
    ServiceRecord as ServiceRecord,
)
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.win32_hid import enumerate_dualsense_hid_devices

LATEST_USBIP_WIN2_VERSION: str = "0.9.8.1"
LATEST_USBIP_WIN2_DATE: str = "2026-09-27"
_LATEST_USBIP_DATE_OBJ = datetime.date(2026, 9, 27)
RUDESKTOP_DEFAULT_PORT: int = 3240
RECOMMENDED_USBIP_PORT: int = 3241
DSX_DEFAULT_UDP_PORT: int = 6969

_DRIVER_VER_RE = re.compile(
    r"(?m)^[ \t]*DriverVer\s*=\s*(\d{1,2}/\d{1,2}/\d{4})\s*,\s*([0-9.]+)",
    re.IGNORECASE,
)
_MAX_INF_BYTES = 256 * 1024
_MAX_INF_FILES = 64
_IO_REPARSE_TAG_NAME_SURROGATE = 0x20000000
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
_ORIG_WINDLL: Any = getattr(ctypes, "WinDLL", None)
_ORIG_PATH_READ_TEXT: Any = pathlib.Path.read_text
_ORIG_QUERY_TCP_PORTS: Any = _query_windows_tcp_listener_ports
_INVALID_HANDLE_VALUE: int | None = ctypes.c_void_p(-1).value

logger = logging.getLogger(__name__)


class SystemProbe(Protocol):
    """Injectable read-only OS probe interface for deterministic testing."""

    def get_os_build(self) -> int: ...
    def is_tcp_port_listening(self, port: int) -> bool: ...
    def is_udp_port_available(self, port: int) -> bool: ...
    def query_service(self, name: str) -> ServiceRecord: ...
    def has_active_bluetooth_radio(self) -> bool: ...
    def list_dualsense_hid(self) -> list[DeviceInfo]: ...
    def list_audio_endpoints(self) -> list[AudioEndpointInfo]: ...


class _BluetoothFindRadioParams(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_uint32)]


def _stat_is_reparse_or_symlink(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_tag = int(getattr(st, "st_reparse_tag", 0) or 0)
    if reparse_tag != 0:
        return (reparse_tag & _IO_REPARSE_TAG_NAME_SURROGATE) != 0
    file_attrs = int(getattr(st, "st_file_attributes", 0) or 0)
    return (file_attrs & _FILE_ATTRIBUTE_REPARSE_POINT) != 0


def _is_inf_symlink(inf_file: pathlib.Path) -> bool:
    try:
        if inf_file.is_symlink():
            return True
        isjunction = getattr(os.path, "isjunction", None)
        if callable(isjunction) and isjunction(inf_file):
            return True
        return _stat_is_reparse_or_symlink(os.lstat(inf_file))
    except OSError:
        return True


def _has_unsafe_win_colon_or_rel(raw: str, *, require_abs: bool = False) -> bool:
    if ":" in raw:
        ok = (len(raw) >= 3 and raw[0].isascii() and raw[0].isalpha()
              and raw[1] == ":" and raw[2] in ("\\", "/") and ":" not in raw[3:])
        if not ok:
            return True
    return require_abs and not pathlib.Path(raw).is_absolute()
def _has_unsafe_inf_ancestor(path: pathlib.Path) -> bool:
    raw = str(path)
    norm = raw.replace("\\", "/")
    if (not raw.strip() or norm.startswith(("//", "/??/"))
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw)
            or ".." in norm.split("/") or _has_unsafe_win_colon_or_rel(raw)):
        return True
    target = path if path.is_absolute() else pathlib.Path(os.path.abspath(path))
    if not (parts := target.parts):
        return True
    cursor = pathlib.Path(parts[0])
    for part in parts[1:]:
        cursor = cursor / part
        if _is_inf_symlink(cursor):
            return True
    return False


@functools.lru_cache(maxsize=1)
def _bind_inf_path_kernel32() -> Any:
    windll_cls: Any = getattr(ctypes, "WinDLL", None)
    if windll_cls is None:
        return None
    k32 = windll_cls("kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    k32.GetFinalPathNameByHandleW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    k32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    k32.GetLongPathNameW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, wintypes.DWORD]
    k32.GetLongPathNameW.restype = wintypes.DWORD
    return k32


def _win32_final_handle_matches(fd: int, inf_file: pathlib.Path) -> bool:
    if sys.platform != "win32":
        return True
    import msvcrt

    k32 = _bind_inf_path_kernel32()
    if k32 is None:
        return False
    handle = msvcrt.get_osfhandle(fd)
    size = 1024
    for _ in range(2):
        buf = ctypes.create_unicode_buffer(size)
        n = int(k32.GetFinalPathNameByHandleW(handle, buf, size, 0))
        if n == 0:
            return False
        if n < size:
            final_raw = buf.value[:n]
            break
        size = n + 1
    else:
        return False
    if final_raw.upper().startswith("\\\\?\\UNC\\"):
        return False
    final_norm = final_raw[4:] if final_raw.startswith("\\\\?\\") else final_raw
    expected_abs = os.path.abspath(str(inf_file))
    long_buf = ctypes.create_unicode_buffer(max(1024, len(expected_abs) + 256))
    n_long = int(k32.GetLongPathNameW(expected_abs, long_buf, len(long_buf)))
    expected_norm = long_buf.value[:n_long] if 0 < n_long < len(long_buf) else expected_abs
    return os.path.normcase(final_norm) == os.path.normcase(expected_norm)


def _open_and_read_verified_inf(inf_file: pathlib.Path) -> bytes | None:
    lstat_res = os.lstat(inf_file)
    if (
        _stat_is_reparse_or_symlink(lstat_res)
        or not stat.S_ISREG(lstat_res.st_mode)
        or lstat_res.st_size > _MAX_INF_BYTES
    ):
        return None
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(inf_file, flags)
    fh: Any = None
    try:
        fst = os.fstat(fd)
        same_dev = lstat_res.st_dev == 0 or fst.st_dev == 0 or fst.st_dev == lstat_res.st_dev
        same_ino = lstat_res.st_ino == 0 or fst.st_ino == 0 or fst.st_ino == lstat_res.st_ino
        if (
            not stat.S_ISREG(fst.st_mode)
            or fst.st_size > _MAX_INF_BYTES
            or not (same_dev and same_ino)
            or not _win32_final_handle_matches(fd, inf_file)
        ):
            os.close(fd)
            return None
        fh = os.fdopen(fd, "rb")
    except BaseException:
        if fh is None:
            with contextlib.suppress(OSError):
                os.close(fd)
        else:
            fh.close()
        raise
    with fh:
        raw: bytes = fh.read(_MAX_INF_BYTES + 1)
    return None if len(raw) > _MAX_INF_BYTES else raw


def _decode_inf_bytes(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="ignore")
    if b"\x00" in raw:
        return raw.decode("utf-16-le", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


def _read_inf_text(inf_file: pathlib.Path) -> str | None:
    if _has_unsafe_inf_ancestor(inf_file) or _is_inf_symlink(inf_file):
        return None
    try:
        if pathlib.Path.read_text is _ORIG_PATH_READ_TEXT:
            raw = _open_and_read_verified_inf(inf_file)
            return None if raw is None else _decode_inf_bytes(raw)
        lstat_res = os.lstat(inf_file)
        if not stat.S_ISREG(lstat_res.st_mode) or lstat_res.st_size > _MAX_INF_BYTES:
            return None
        text = inf_file.read_text(encoding="utf-8", errors="ignore")
        if "\x00" in text:
            try:
                text = inf_file.read_text(encoding="utf-16", errors="ignore")
            except UnicodeError:
                text = inf_file.read_text(encoding="utf-16-le", errors="ignore")
        return text
    except (OSError, UnicodeError) as exc:
        logger.debug(
            "Could not read INF %s: %s", _scrub_pii_text(str(inf_file)), _scrub_pii_text(str(exc))
        )
        return None


def _extract_inf_driver_ver(inf_file: pathlib.Path) -> tuple[str, str] | None:
    text = _read_inf_text(inf_file)
    if text is not None and (match := _DRIVER_VER_RE.search(text)):
        return match.group(1), match.group(2)
    return None


def _parse_driver_inf_version(image_path: str) -> tuple[str | None, str | None]:
    """Read DriverVer date & version from DriverStore .inf next to a .sys image path."""
    cleaned = _extract_service_executable(image_path)
    if (
        not cleaned
        or cleaned.replace("\\", "/").startswith(("//", "/??/"))
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned)
        or _has_unsafe_win_colon_or_rel(cleaned, require_abs=True)
    ):
        return None, None
    sys_path = pathlib.Path(cleaned)
    if sys_path.suffix.lower() != ".sys" or _has_unsafe_inf_ancestor(sys_path.parent):
        return None, None
    try:
        if not stat.S_ISDIR(os.lstat(sys_path.parent).st_mode):
            return None, None
        direct_inf = sys_path.with_suffix(".inf")
        if (direct_ver := _extract_inf_driver_ver(direct_inf)) is not None:
            return direct_ver
        direct_name = direct_inf.name.lower()
        inf_files = sorted(
            itertools.islice(sys_path.parent.glob("*.inf"), _MAX_INF_FILES),
            key=lambda p: p.name.lower(),
        )
    except OSError as exc:
        logger.debug(
            "Could not inspect driver dir %s: %s",
            _scrub_pii_text(str(sys_path.parent)), _scrub_pii_text(str(exc)),
        )
        return None, None
    for inf_file in inf_files:
        if inf_file.name.lower() == direct_name:
            continue
        if (ver := _extract_inf_driver_ver(inf_file)) is not None:
            return ver
    return None, None


def _configure_bluetooth_dlls(bth: Any, kernel32: Any) -> tuple[Any, Any]:
    bth.BluetoothFindFirstRadio.argtypes = [
        ctypes.POINTER(_BluetoothFindRadioParams),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    bth.BluetoothFindFirstRadio.restype = ctypes.c_void_p
    bth.BluetoothFindRadioClose.argtypes = [ctypes.c_void_p]
    bth.BluetoothFindRadioClose.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = wintypes.BOOL
    return bth, kernel32


@functools.lru_cache(maxsize=1)
def _get_cached_bluetooth_dlls() -> tuple[Any, Any]:
    bth = ctypes.WinDLL(
        "BluetoothAPIs", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32
    )
    kernel32 = ctypes.WinDLL(
        "kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32
    )
    return _configure_bluetooth_dlls(bth, kernel32)


def _load_bluetooth_dlls() -> tuple[Any, Any]:
    windll_cls: Any = getattr(ctypes, "WinDLL", None)
    if windll_cls is None:
        raise OSError("ctypes.WinDLL is unavailable on this platform")
    if windll_cls is _ORIG_WINDLL:
        return _get_cached_bluetooth_dlls()
    bth = windll_cls(
        "BluetoothAPIs", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32
    )
    kernel32 = windll_cls(
        "kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32
    )
    return _configure_bluetooth_dlls(bth, kernel32)


def _is_valid_win_handle(handle: Any) -> bool:
    if not handle:
        return False
    return int(handle) not in (-1, _INVALID_HANDLE_VALUE)


def _udp_fallback_bind_available(port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            sock.bind(("127.0.0.1", port))
    except OSError:
        return False
    if not getattr(socket, "has_ipv6", False):
        return True
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock6:
            if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                sock6.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            sock6.bind(("::1", port))
    except OSError as exc:
        unsupported = {errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL, errno.EPROTONOSUPPORT}
        return exc.errno in unsupported
    return True


class WindowsSystemProbe:
    """Real read-only Windows system probe (no elevation, no driver/service changes)."""

    def __init__(self) -> None:
        self._tls = threading.local()

    @property
    def _last_tcp_probe_failed(self) -> bool:
        return bool(getattr(self._tls, "last_tcp_probe_failed", False))

    @_last_tcp_probe_failed.setter
    def _last_tcp_probe_failed(self, value: bool) -> None:
        self._tls.last_tcp_probe_failed = bool(value)

    def get_os_build(self) -> int:
        return get_windows_build_number()

    def probe_tcp_port_listening(self, port: int) -> bool | None:
        """Passively check Windows TCP listener table via GetExtendedTcpTable (zero connect)."""
        self._last_tcp_probe_failed = False
        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not (1 <= port <= 65535)
            or sys.platform != "win32"
        ):
            return False
        any_failed = False
        use_try = _query_windows_tcp_listener_ports is _ORIG_QUERY_TCP_PORTS
        try:
            for family in (_AF_INET, _AF_INET6):
                ports = (
                    _try_query_windows_tcp_listener_ports(family)
                    if use_try
                    else _query_windows_tcp_listener_ports(family)
                )
                if ports is None:
                    any_failed = True
                elif port in ports:
                    return True
        except (OSError, AttributeError) as exc:
            self._last_tcp_probe_failed = True
            logger.debug("GetExtendedTcpTable lookup failed: %s", _scrub_pii_text(str(exc)))
            return None
        self._last_tcp_probe_failed = any_failed
        return None if any_failed else False

    def is_tcp_port_listening(self, port: int) -> bool:
        """Passively check Windows TCP listener table via GetExtendedTcpTable (zero connect)."""
        return bool(self.probe_tcp_port_listening(port))

    def is_udp_port_available(self, port: int) -> bool:
        """Passively check IPv4+IPv6 loopback UDP occupancy via GetExtendedUdpTable on Win32."""
        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not (1 <= port <= 65535)
            or port == RUDESKTOP_DEFAULT_PORT
        ):
            return False
        if sys.platform == "win32":
            try:
                bound_ports = _query_windows_udp_loopback_bound_ports()
            except (OSError, AttributeError) as exc:
                logger.debug("GetExtendedUdpTable lookup failed: %s", _scrub_pii_text(str(exc)))
                bound_ports = None
            if bound_ports is not None:
                return port not in bound_ports
        return _udp_fallback_bind_available(port)

    def query_service(self, name: str) -> ServiceRecord:
        if (
            sys.platform != "win32"
            or not name
            or name != name.strip()
            or any(tok in name for tok in ("\\", "/", "\x00", ".."))
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name)
        ):
            return ServiceRecord(name=name, installed=False)
        import winreg

        reg_path = rf"SYSTEM\CurrentControlSet\Services\{name}"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as key:
                display = _reg_str(key, "DisplayName")
                image = _reg_str(key, "ImagePath")
                start = _reg_int(key, "Start")
        except OSError:
            return ServiceRecord(name=name, installed=False)
        drv_date, drv_ver = _parse_driver_inf_version(image)
        return ServiceRecord(
            name=name, installed=True, display_name=display, image_path=image,
            start_type=start, driver_date=drv_date, driver_version=drv_ver,
        )

    def has_active_bluetooth_radio(self) -> bool:
        if sys.platform != "win32":
            return False
        find_handle: Any = None
        radio_handle = ctypes.c_void_p()
        bth: Any = None
        kernel32: Any = None
        try:
            bth, kernel32 = _load_bluetooth_dlls()
            params = _BluetoothFindRadioParams(ctypes.sizeof(_BluetoothFindRadioParams))
            find_handle = bth.BluetoothFindFirstRadio(
                ctypes.byref(params), ctypes.byref(radio_handle)
            )
            return _is_valid_win_handle(find_handle)
        except OSError as exc:
            logger.debug("Bluetooth radio probe failed: %s", _scrub_pii_text(str(exc)))
            return False
        finally:
            if bth is not None and _is_valid_win_handle(find_handle):
                with contextlib.suppress(OSError):
                    bth.BluetoothFindRadioClose(find_handle)
            if kernel32 is not None and _is_valid_win_handle(radio_handle.value):
                with contextlib.suppress(OSError):
                    kernel32.CloseHandle(radio_handle)

    def list_dualsense_hid(self) -> list[DeviceInfo]:
        return enumerate_dualsense_hid_devices()

    def list_audio_endpoints(self) -> list[AudioEndpointInfo]:
        """Prefer VID/PID-verified WASAPI render endpoints, falling back to winmm."""
        try:
            winmm_eps = enumerate_winmm_audio_devices()
        except OSError as exc:
            logger.debug("winmm audio enumeration failed: %s", _scrub_pii_text(str(exc)))
            winmm_eps = []
        try:
            wasapi_render = enumerate_wasapi_render_endpoints()
        except (OSError, RuntimeError) as exc:
            logger.debug(
                "WASAPI render enumeration failed; falling back to winmm: %s",
                _scrub_pii_text(str(exc)),
            )
            return winmm_eps
        if not wasapi_render:
            return winmm_eps
        winmm_exact, winmm_prefix = _index_winmm_output_channels(winmm_eps)
        endpoints: list[AudioEndpointInfo] = []
        for idx, ep in enumerate(wasapi_render):
            name = ep.friendly_name or "Unnamed WASAPI Endpoint"
            channels = _resolve_wasapi_channels(ep, name, winmm_exact, winmm_prefix)
            endpoints.append(
                AudioEndpointInfo(
                    device_id=idx, name=name, direction="output",
                    channels=channels, is_dualsense=ep.is_dualsense,
                )
            )
        endpoints.extend(ep for ep in winmm_eps if ep.direction == "input")
        return endpoints


def _index_winmm_output_channels(
    winmm_eps: list[AudioEndpointInfo],
) -> tuple[dict[str, int], dict[str, int]]:
    exact: dict[str, int] = {}
    prefix: dict[str, int] = {}
    for ep in winmm_eps:
        if ep.direction != "output":
            continue
        norm = ep.name.strip().lower()
        if not norm:
            continue
        exact[norm] = ep.channels
        prefix[norm[:31].strip()] = ep.channels
    return exact, prefix


def _resolve_wasapi_channels(
    ep: object, name: str, winmm_exact: dict[str, int], winmm_prefix: dict[str, int]
) -> int:
    ch_attr = getattr(ep, "channels", 0)
    if isinstance(ch_attr, int) and not isinstance(ch_attr, bool) and ch_attr > 0:
        return ch_attr
    norm = name.strip().lower()
    if norm in winmm_exact:
        return winmm_exact[norm]
    pref = norm[:31].strip()
    if pref in winmm_prefix:
        return winmm_prefix[pref]
    return 2


def _reg_str(key: object, value_name: str) -> str:
    import winreg

    try:
        val, _ = winreg.QueryValueEx(key, value_name)  # type: ignore[arg-type]
        return str(val)
    except OSError:
        return ""


def _reg_int(key: object, value_name: str) -> int | None:
    import winreg

    try:
        val, _ = winreg.QueryValueEx(key, value_name)  # type: ignore[arg-type]
        return int(val)
    except (OSError, ValueError, TypeError):
        return None


def _check_os_loopback(build: int) -> DiagnosticItem:
    cap = detect_loopback_capability(build)
    if cap.process_loopback_supported:
        return DiagnosticItem(
            code="OS_AUDIO_LOOPBACK", title="Попроцессный захват звука (WASAPI)", level="ok",
            summary=f"Сборка Windows {build} поддерживает попроцессный WASAPI loopback-захват.",
            details={"os_build": build, "mode": cap.mode},
        )
    if cap.mode == "unavailable":
        return DiagnosticItem(
            code="OS_AUDIO_LOOPBACK", title="WASAPI Audio Loopback (Unavailable)", level="warn",
            summary=cap.warning or "Захват WASAPI loopback недоступен на этой платформе.",
            recommendation=(
                "Запустите DS5SenseLink на Windows 11 (сборка 20348+) для попроцессного "
                "WASAPI loopback или на Windows 10 (19045) для системного loopback."
            ),
            details={"os_build": build, "mode": cap.mode},
        )
    return DiagnosticItem(
        code="OS_AUDIO_LOOPBACK", title="Системный захват звука (Win10 Fallback)", level="warn",
        summary=cap.warning or f"Сборка Windows {build} использует общий системный loopback.",
        recommendation=(
            "Аудио-хаптика работает через системный loopback на Win10 19045. "
            "Отключайте шумные фоновые программы во время игры или обновитесь до Windows 11 "
            "(20348+) для изоляции звука по процессу."
        ),
        details={"os_build": build, "mode": cap.mode},
    )


def _check_port_3240_and_rudesktop(probe: SystemProbe) -> tuple[DiagnosticItem, int]:
    port_3240_busy = probe.is_tcp_port_listening(RUDESKTOP_DEFAULT_PORT)
    tcp_probe_failed = bool(getattr(probe, "_last_tcp_probe_failed", False))
    usbipd_svc = probe.query_service("usbipd")
    safe_image = _extract_service_executable(usbipd_svc.image_path)
    is_rudesktop, rec = "rudesktop" in safe_image.lower(), RECOMMENDED_USBIP_PORT
    if port_3240_busy or is_rudesktop:
        owner = "RuDesktop usbipd.exe" if is_rudesktop else "existing TCP service"
        return DiagnosticItem(
            code="PORT_3240_CONFLICT", title="TCP-порт 3240 занят (изоляция USB/IP)", level="warn",
            summary=(
                f"TCP-порт 3240 занят службой {owner} ({safe_image or 'активный слушатель'}). "
                "Не останавливайте и не перезаписывайте эту службу."
            ),
            recommendation=(
                "Настраивайте будущий USB/IP-мост (OpenDS, DualSenseClient, HIDMaestro, "
                f"ZerkSense5) на порт {rec}+ вместо 3240."
            ),
            details={
                "port_3240_listening": port_3240_busy, "usbipd_installed": usbipd_svc.installed,
                "usbipd_image": safe_image, "recommended_port": rec,
            },
        ), rec
    if tcp_probe_failed:
        return DiagnosticItem(
            code="PORT_3240_CONFLICT", title="TCP-порт 3240 (не удалось проверить)", level="warn",
            summary="Не удалось пассивно прочитать таблицу TCP-слушателей; порт 3240 не проверен.",
            recommendation=f"Используйте для USB/IP-моста порт {rec}+ вместо 3240.",
            details={
                "port_3240_listening": None, "tcp_probe_failed": True, "recommended_port": rec,
            },
        ), rec
    return DiagnosticItem(
        code="PORT_3240_CONFLICT", title="Доступность TCP-порта 3240", level="ok",
        summary="TCP-порт 3240 свободен; для изоляции по-прежнему рекомендуется порт 3241.",
        details={"port_3240_listening": False, "recommended_port": rec},
    ), rec


def _parse_driver_date(driver_date: str | None) -> datetime.date | None:
    if not driver_date:
        return None
    try:
        return datetime.datetime.strptime(driver_date.strip(), "%m/%d/%Y").date()
    except ValueError:
        return None


def _is_driver_date_outdated(driver_date: str | None) -> bool:
    parsed = _parse_driver_date(driver_date)
    return parsed is not None and parsed < _LATEST_USBIP_DATE_OBJ


def _usbip_driver_status(
    driver_date: str | None,
) -> tuple[DiagnosticLevel, str, str | None]:
    if _parse_driver_date(driver_date) is None:
        return (
            "info",
            "Дату драйвера не удалось проверить по INF.",
            f"Не трогайте текущий драйвер, пока его использует RuDesktop; сверьте версию "
            f"с usbip-win2 v{LATEST_USBIP_WIN2_VERSION} ({LATEST_USBIP_WIN2_DATE}).",
        )
    if _is_driver_date_outdated(driver_date):
        return (
            "warn",
            f"Старше актуальной версии v{LATEST_USBIP_WIN2_VERSION} ({LATEST_USBIP_WIN2_DATE}).",
            "Не трогайте драйвер, пока он нужен RuDesktop; создайте точку восстановления "
            f"перед обновлением до usbip-win2 v{LATEST_USBIP_WIN2_VERSION}.",
        )
    return ("ok", "Драйвер актуален.", None)


def _check_usbip_driver(probe: SystemProbe) -> DiagnosticItem:
    drv = probe.query_service("usbip2_ude")
    if not drv.installed:
        return DiagnosticItem(
            code="USBIP_WIN2_DRIVER", title="Виртуальный USB-драйвер usbip-win2", level="info",
            summary="Драйвер usbip2_ude не установлен (не требуется для USB-C и DS5Dongle).",
            recommendation=(
                f"Устанавливайте vadimgrn/usbip-win2 v{LATEST_USBIP_WIN2_VERSION} только если "
                "планируете программный BT-to-Virtual-USB мост."
            ),
            details={"installed": False},
        )
    safe_image = _extract_service_executable(drv.image_path)
    ver_label = f"{drv.driver_version or 'неизвестно'} ({drv.driver_date or 'дата неизвестна'})"
    level, status_note, recommendation = _usbip_driver_status(drv.driver_date)
    return DiagnosticItem(
        code="USBIP_WIN2_DRIVER", title="Версия драйвера usbip-win2", level=level,
        summary=f"Установлен драйвер usbip2_ude: {ver_label}. {status_note}",
        recommendation=recommendation,
        details={
            "installed": True, "driver_version": drv.driver_version,
            "driver_date": drv.driver_date, "image_path": safe_image,
        },
    )


def _check_optional_drivers(probe: SystemProbe) -> DiagnosticItem:
    vigem, hidhide = probe.query_service("ViGEmBus"), probe.query_service("HidHide")
    both = vigem.installed and hidhide.installed
    status_str = (
        f"ViGEmBus: {'установлен' if vigem.installed else 'не установлен'}, "
        f"HidHide: {'установлен' if hidhide.installed else 'не установлен'}."
    )
    return DiagnosticItem(
        code="VIRTUAL_GAMEPAD_DRIVERS",
        title="Опциональные виртуальные драйверы (ViGEmBus / HidHide)",
        level="ok" if both else "info",
        summary=status_str,
        recommendation=(
            None if both else (
                "Опционально: ставьте ViGEmBus v1.22.0 + HidHide v1.5.230.0 только для эмуляции "
                "X360 в старых играх без нативной поддержки DualSense."
            )
        ),
        details={"vigembus": vigem.installed, "hidhide": hidhide.installed},
    )


def _check_bluetooth(probe: SystemProbe) -> DiagnosticItem:
    if probe.has_active_bluetooth_radio():
        return DiagnosticItem(
            code="BLUETOOTH_RADIO", title="Bluetooth-адаптер", level="ok",
            summary="Обнаружен активный Bluetooth-радиомодуль.", details={"active_radio": True},
        )
    return DiagnosticItem(
        code="BLUETOOTH_RADIO", title="Bluetooth-адаптер", level="warn",
        summary=(
            "Активный Bluetooth-адаптер сейчас не обнаружен "
            "(адаптер отключён или отсутствуют активные устройства)."
        ),
        recommendation=(
            "Подключите DualSense по кабелю USB-C или используйте Bluetooth 5.0+ адаптер / "
            "DS5Dongle на базе Pico 2 W."
        ),
        details={"active_radio": False},
    )


def _device_diag_row(device: DeviceInfo) -> dict[str, object]:
    row: dict[str, object] = {
        "name": device.product_name, "mode": device.connection_mode, "pid": hex(device.pid),
    }
    mac, fw = getattr(device, "mac_address", ""), getattr(device, "firmware_version", "")
    if mac:
        row["mac_address"] = mac
    if fw:
        row["firmware_version"] = fw
    return row


def _is_hidhide_installed(probe: SystemProbe) -> bool:
    with contextlib.suppress(Exception):
        return bool(probe.query_service("HidHide").installed)
    return False
def _standby_dualsense_item(probe: SystemProbe, title: str, audio_out_count: int) -> DiagnosticItem:
    rec = "Подключите DualSense по USB-C (удерживайте PS 10 сек после Bluetooth)."
    details: dict[str, object] = {"hid_count": 0, "audio_outputs": audio_out_count}
    if _is_hidhide_installed(probe):
        rec = (f"{rec} Обнаружен фильтр HidHide (от DS4Windows/DSX): "
               "добавьте DS5SenseLink.exe в белый список HidHide Configuration Client.")
        details.update({"hidhide_installed": True, "hid_cloaking_suspected": True})
    return DiagnosticItem(
        code="DUALSENSE_HARDWARE", title=title, level="info",
        summary="Контроллер DualSense не найден. Мост находится в режиме ожидания (Standby).",
        recommendation=rec, details=details,
    )


def _check_dualsense_hardware(probe: SystemProbe) -> DiagnosticItem:
    title = "Контроллер DualSense и аудиоустройства"
    try:
        devices, audio_eps = probe.list_dualsense_hid(), probe.list_audio_endpoints()
    except (OSError, RuntimeError) as exc:
        err_msg = _scrub_pii_text(str(exc))
        return DiagnosticItem(
            code="DUALSENSE_HARDWARE", title=title, level="warn",
            summary=f"Сбой опроса устройств/аудио: {err_msg}",
            recommendation="Переподключите геймпад или перезапустите аудио; Демо работает.",
            details={"probe_error": err_msg},
        )
    ds_out = [ep for ep in audio_eps if ep.is_dualsense and ep.direction == "output"]
    ds_in = [ep for ep in audio_eps if ep.is_dualsense and ep.direction == "input"]
    audio_out_count = sum(1 for ep in audio_eps if ep.direction == "output")
    if not devices:
        return _standby_dualsense_item(probe, title, audio_out_count)
    if any(d.connection_mode == "usb" for d in devices) and not ds_out:
        return DiagnosticItem(
            code="DUALSENSE_HARDWARE",
            title="USB-аудио DualSense не найдено (возможен баг USB-after-BT)", level="warn",
            summary=f"Найдено USB HID DualSense: {len(devices)}, но нет 4-кан. аудиовыхода.",
            recommendation=(
                "Известный баг USB-after-BT: удерживайте кнопку PS 10 секунд до выключения, "
                "затем подключите USB-C и проверьте Параметры звука Windows."
            ),
            details={"hid_count": len(devices), "ds_audio_out": 0, "ds_audio_in": len(ds_in)},
        )
    return DiagnosticItem(
        code="DUALSENSE_HARDWARE", title=title, level="ok",
        summary=f"DualSense HID: {len(devices)}; аудиовыходов={len(ds_out)}, входов={len(ds_in)}.",
        details={
            "devices": [_device_diag_row(d) for d in devices],
            "ds_audio_out": [{"name": e.name, "channels": e.channels} for e in ds_out],
            "ds_audio_in": [{"name": e.name, "channels": e.channels} for e in ds_in],
        },
    )


def _safe_invalid_port_repr(udp_port: object) -> tuple[str, object]:
    if isinstance(udp_port, float):
        return str(udp_port), udp_port if math.isfinite(udp_port) else None
    if isinstance(udp_port, int) and not isinstance(udp_port, bool):
        if abs(udp_port) > 10**18:
            return "<overflow-int>", "<overflow-int>"
        return str(udp_port), udp_port
    label = str(udp_port)[:64]
    return label, udp_port if isinstance(udp_port, (bool, str)) or udp_port is None else label
def _check_dsx_udp_port(
    probe: SystemProbe, udp_port: int = DSX_DEFAULT_UDP_PORT, *, own_dsx_port: int | None = None
) -> DiagnosticItem:
    bad_port = (
        isinstance(udp_port, bool) or not isinstance(udp_port, int)
        or not (0 <= udp_port <= 65535) or udp_port == RUDESKTOP_DEFAULT_PORT
    )
    if bad_port:
        label, safe_val = _safe_invalid_port_repr(udp_port)
        return DiagnosticItem(
            code="DSX_UDP_PORT", title=f"Порт DSX UDP {label}", level="error",
            summary=f"Недопустимый или зарезервированный порт DSX UDP {label} (3240 — USB/IP).",
            recommendation=f"Укажите 0 (выкл) или порт 1..65535, кроме {RUDESKTOP_DEFAULT_PORT}.",
            details={"udp_port": safe_val, "available": False, "owned_by_self": False},
        )
    if udp_port == 0:
        return DiagnosticItem(
            code="DSX_UDP_PORT", title="Порт DSX UDP (отключён)", level="info",
            summary="Локальный DSX UDP-сервер отключён (--udp-port 0).",
            details={"udp_port": 0, "available": False, "owned_by_self": False},
        )
    valid_own = (own_dsx_port is not None and not isinstance(own_dsx_port, bool)
                 and isinstance(own_dsx_port, int))
    if valid_own and own_dsx_port == udp_port:
        return DiagnosticItem(
            code="DSX_UDP_PORT", title=f"Порт DSX UDP {udp_port}", level="ok",
            summary=f"Локальный UDP 127.0.0.1:{udp_port} активен и занят этим экземпляром Bridge.",
            details={"udp_port": udp_port, "available": False, "owned_by_self": True},
        )
    free = probe.is_udp_port_available(udp_port)
    lvl: DiagnosticLevel = "ok" if free else "warn"
    rec = None if free else "Закройте другой DSX-сервер или задайте --udp-port <порт>."
    return DiagnosticItem(
        code="DSX_UDP_PORT", title=f"Порт DSX UDP {udp_port}", level=lvl,
        summary=(
            f"Локальный UDP 127.0.0.1:{udp_port} свободен для модов DSX v2/v3.1+." if free
            else f"Локальный UDP-порт {udp_port} уже занят (возможно, запущен другой DSX-сервер)."
        ),
        recommendation=rec,
        details={"udp_port": udp_port, "available": free, "owned_by_self": False},
    )
_DEGRADED_CHECK_RECS: dict[str, str] = {
    "OS_AUDIO_LOOPBACK": "Повторите проверку или перезапустите службу Windows Audio (audiosrv).",
    "PORT_3240_CONFLICT": "Проверьте порт 3240 (RuDesktop) и используйте порт 3241 для USB/IP.",
    "USBIP_WIN2_DRIVER": "Откройте Диспетчер устройств Windows и проверьте статус usbip2_ude.",
    "VIRTUAL_GAMEPAD_DRIVERS": "Проверьте виртуальные драйверы геймпадов в Диспетчере устройств.",
    "BLUETOOTH_RADIO": "Откройте параметры Bluetooth Windows и проверьте, включён ли адаптер.",
    "DUALSENSE_HARDWARE": "Переподключите DualSense по USB-C и повторите проверку диагностики.",
    "DSX_UDP_PORT": "Проверьте, не занят ли локальный UDP-порт 6969 другой программой.",
}
def _run_check_safe(
    code: str, title: str, check_fn: Callable[[], DiagnosticItem]
) -> DiagnosticItem:
    try:
        return check_fn()
    except Exception as exc:
        err_msg = _scrub_pii_text(str(exc))
        rec = _DEGRADED_CHECK_RECS.get(
            code, "Повторите диагностику после перезапуска DS5SenseLink."
        )
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=f"Проверка диагностики завершилась с ошибкой: {err_msg}",
            recommendation=rec, details={"probe_error": err_msg},
        )
def _resolve_effective_dsx_port(dsx_udp_port: int | None, own_dsx_port: int | None) -> int:
    if dsx_udp_port is not None:
        return dsx_udp_port
    if (isinstance(own_dsx_port, int) and not isinstance(own_dsx_port, bool)
            and 1 <= own_dsx_port <= 65535 and own_dsx_port != RUDESKTOP_DEFAULT_PORT):
        return own_dsx_port
    return DSX_DEFAULT_UDP_PORT
def _probe_port_3240_safe(p: SystemProbe) -> tuple[DiagnosticItem, int]:
    try:
        return _check_port_3240_and_rudesktop(p)
    except Exception as exc:
        err_msg = _scrub_pii_text(str(exc))
        return DiagnosticItem(
            code="PORT_3240_CONFLICT", title="TCP-порт 3240 (не проверен)", level="warn",
            summary=f"Проверка диагностики завершилась с ошибкой: {err_msg}",
            recommendation=_DEGRADED_CHECK_RECS["PORT_3240_CONFLICT"],
            details={"probe_error": err_msg, "recommended_port": RECOMMENDED_USBIP_PORT},
        ), RECOMMENDED_USBIP_PORT
def run_diagnostics(
    probe: SystemProbe | None = None, *, dsx_udp_port: int | None = None,
    own_dsx_port: int | None = None, conflict_probe: BaseConflictProbe | None = None,
    catalog_games: Sequence[Any] | None = None, dongle_telemetry: Any | None = None,
    hid_open_blocked: bool = False,
) -> DiagnosticReport:
    """Run all non-destructive read-only environment checks and return a DiagnosticReport."""
    p = probe or WindowsSystemProbe()
    effective_dsx_port = _resolve_effective_dsx_port(dsx_udp_port, own_dsx_port)
    try:
        os_build = p.get_os_build()
    except Exception as exc:
        logger.debug("OS build probe failed: %s", _scrub_pii_text(str(exc)))
        os_build = 0
    port_item, rec_port = _probe_port_3240_safe(p)
    safe = _run_check_safe
    items: list[DiagnosticItem] = [
        safe("OS_AUDIO_LOOPBACK", "Захват звука WASAPI", lambda: _check_os_loopback(os_build)),
        port_item,
        safe("USBIP_WIN2_DRIVER", "Драйвер usbip-win2", lambda: _check_usbip_driver(p)),
        safe("VIRTUAL_GAMEPAD_DRIVERS", "Виртуальные драйверы", lambda: _check_optional_drivers(p)),
        safe("BLUETOOTH_RADIO", "Bluetooth-адаптер", lambda: _check_bluetooth(p)),
        safe("DUALSENSE_HARDWARE", "Оборудование DualSense", lambda: _check_dualsense_hardware(p)),
        safe("DSX_UDP_PORT", "Порт DSX UDP",
             lambda: _check_dsx_udp_port(p, effective_dsx_port, own_dsx_port=own_dsx_port)),
    ]
    if conflict_probe is not None or probe is None:
        items.extend(run_conflict_checks(
            conflict_probe, catalog_games=catalog_games, dongle_telemetry=dongle_telemetry,
            hid_open_blocked=hid_open_blocked,
        ))
    return DiagnosticReport(os_build=os_build, recommended_usbip_port=rec_port, items=tuple(items))
