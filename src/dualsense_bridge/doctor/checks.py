"""Read-only Windows system environment doctor for DualSense PC setup (Layer 2b).

STRICT SAFETY GUARANTEE:
- Strictly read-only inspection (registry, kernel TCP table, SetupAPI, winmm, BluetoothAPIs).
- NEVER opens TCP connections to RuDesktop (port 3240), stops/kills services, or modifies drivers.
"""

from __future__ import annotations

import contextlib
import ctypes
import datetime
import functools
import itertools
import logging
import os
import pathlib
import re
import socket
import sys
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, Protocol

if TYPE_CHECKING:
    from dualsense_bridge.doctor.conflicts import ConflictProbe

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
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.win32_hid import enumerate_dualsense_hid_devices

DiagnosticLevel = Literal["ok", "warn", "error", "info"]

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
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800
_ORIG_WINDLL: Any = getattr(ctypes, "WinDLL", None)
_ORIG_PATH_READ_TEXT: Any = pathlib.Path.read_text
_ORIG_QUERY_TCP_PORTS: Any = _query_windows_tcp_listener_ports
_INVALID_HANDLE_VALUE: int | None = ctypes.c_void_p(-1).value

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ServiceRecord:
    """Read-only Windows service registry snapshot."""

    name: str
    installed: bool
    display_name: str = ""
    image_path: str = ""
    start_type: int | None = None
    driver_date: str | None = None
    driver_version: str | None = None


@dataclass(frozen=True, slots=True)
class DiagnosticItem:
    """Single structured diagnostic finding."""

    code: str
    title: str
    level: DiagnosticLevel
    summary: str
    recommendation: str | None = None
    details: dict[str, object] | None = None


@dataclass(frozen=True, slots=True)
class DiagnosticReport:
    """Complete immutable environment diagnostic report."""

    os_build: int
    recommended_usbip_port: int
    items: tuple[DiagnosticItem, ...]

    @property
    def has_errors(self) -> bool:
        return any(item.level == "error" for item in self.items)

    @property
    def error_count(self) -> int:
        return sum(1 for item in self.items if item.level == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for item in self.items if item.level == "warn")

    def to_dict(self) -> dict[str, object]:
        return {
            "os_build": self.os_build, "recommended_usbip_port": self.recommended_usbip_port,
            "has_errors": self.has_errors, "error_count": self.error_count,
            "warning_count": self.warning_count,
            "items": [
                {
                    "code": i.code, "title": _scrub_pii_text(i.title), "level": i.level,
                    "summary": _scrub_pii_text(i.summary),
                    "recommendation": (
                        _scrub_pii_text(i.recommendation) if i.recommendation is not None else None
                    ),
                    "details": _scrub_diag_value(i.details) if i.details else {},
                }
                for i in self.items
            ],
        }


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


def _is_inf_symlink(inf_file: pathlib.Path) -> bool:
    if inf_file.is_symlink():
        return True
    isjunction = getattr(os.path, "isjunction", None)
    return bool(callable(isjunction) and isjunction(inf_file))


def _decode_inf_bytes(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="ignore")
    if b"\x00" in raw:
        return raw.decode("utf-16-le", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


def _read_inf_text(inf_file: pathlib.Path) -> str | None:
    if _is_inf_symlink(inf_file):
        return None
    try:
        if pathlib.Path.read_text is _ORIG_PATH_READ_TEXT:
            with inf_file.open("rb") as fh:
                raw = fh.read(_MAX_INF_BYTES + 1)
            return None if len(raw) > _MAX_INF_BYTES else _decode_inf_bytes(raw)
        if inf_file.stat().st_size > _MAX_INF_BYTES:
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


def _parse_driver_inf_version(image_path: str) -> tuple[str | None, str | None]:
    """Read DriverVer date & version from DriverStore .inf next to a .sys image path."""
    cleaned = _extract_service_executable(image_path)
    if (
        not cleaned or cleaned.replace("\\", "/").startswith(("//", "/??/"))
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned)
    ):
        return None, None
    sys_path = pathlib.Path(cleaned)
    if sys_path.suffix.lower() != ".sys":
        return None, None
    try:
        if not sys_path.parent.exists():
            return None, None
        preferred = f"{sys_path.stem.lower()}.inf"
        inf_files = sorted(
            itertools.islice(sys_path.parent.glob("*.inf"), _MAX_INF_FILES),
            key=lambda p: (0 if p.name.lower() == preferred else 1, p.name.lower()),
        )
    except OSError as exc:
        logger.debug(
            "Could not inspect driver dir %s: %s",
            _scrub_pii_text(str(sys_path.parent)), _scrub_pii_text(str(exc)),
        )
        return None, None
    for inf_file in inf_files:
        text = _read_inf_text(inf_file)
        if text is not None and (match := _DRIVER_VER_RE.search(text)):
            return match.group(1), match.group(2)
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


class WindowsSystemProbe:
    """Real read-only Windows system probe (no elevation, no driver/service changes)."""

    def __init__(self) -> None:
        self._last_tcp_probe_failed: bool = False

    def get_os_build(self) -> int:
        return get_windows_build_number()

    def is_tcp_port_listening(self, port: int) -> bool:
        """Passively check Windows TCP listener table via GetExtendedTcpTable (zero connect)."""
        self._last_tcp_probe_failed = False
        if isinstance(port, bool) or not (1 <= port <= 65535) or sys.platform != "win32":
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
            return False
        self._last_tcp_probe_failed = any_failed
        return False

    def is_udp_port_available(self, port: int) -> bool:
        """Passively check 127.0.0.1/0.0.0.0 UDP occupancy via GetExtendedUdpTable on Win32."""
        if isinstance(port, bool) or not (1 <= port <= 65535) or port == RUDESKTOP_DEFAULT_PORT:
            return False
        if sys.platform == "win32":
            try:
                bound_ports = _query_windows_udp_loopback_bound_ports()
            except OSError as exc:
                logger.debug("GetExtendedUdpTable lookup failed: %s", _scrub_pii_text(str(exc)))
                bound_ports = None
            if bound_ports is not None:
                return port not in bound_ports
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                sock.bind(("127.0.0.1", port))
                return True
        except OSError:
            return False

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
        winmm_out_ch = {
            ep.name.strip().lower(): ep.channels
            for ep in winmm_eps if ep.direction == "output" and ep.name.strip()
        }
        endpoints: list[AudioEndpointInfo] = []
        for idx, ep in enumerate(wasapi_render):
            name = ep.friendly_name or "Unnamed WASAPI Endpoint"
            ch_attr = getattr(ep, "channels", 0)
            channels = int(ch_attr) if isinstance(ch_attr, int) and ch_attr > 0 else 0
            if channels == 0:
                channels = winmm_out_ch.get(name[:31].strip().lower(), 4 if ep.is_dualsense else 2)
            endpoints.append(
                AudioEndpointInfo(
                    device_id=idx, name=name, direction="output",
                    channels=channels, is_dualsense=ep.is_dualsense,
                )
            )
        endpoints.extend(ep for ep in winmm_eps if ep.direction == "input")
        return endpoints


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
            code="OS_AUDIO_LOOPBACK", title="WASAPI Per-Process Loopback", level="ok",
            summary=f"Windows Build {build} supports per-process audio loopback capture.",
            details={"os_build": build, "mode": cap.mode},
        )
    if cap.mode == "unavailable":
        return DiagnosticItem(
            code="OS_AUDIO_LOOPBACK", title="WASAPI Audio Loopback (Unavailable)", level="warn",
            summary=cap.warning or "WASAPI loopback is unavailable on this platform.",
            recommendation=(
                "Run DualSense Bridge on Windows 11 (Build 20348+) for per-process WASAPI "
                "loopback, or Windows 10 (19045) for system-wide loopback fallback."
            ),
            details={"os_build": build, "mode": cap.mode},
        )
    return DiagnosticItem(
        code="OS_AUDIO_LOOPBACK", title="WASAPI Audio Loopback (Win10 Fallback)", level="warn",
        summary=cap.warning or f"Windows Build {build} requires system loopback fallback.",
        recommendation=(
            "Audio-to-Haptics works via system-wide loopback on Win10 19045. "
            "Mute noisy background apps during gaming, or use Windows 11 (20348+) "
            "for per-process isolation."
        ),
        details={"os_build": build, "mode": cap.mode},
    )


def _check_port_3240_and_rudesktop(probe: SystemProbe) -> tuple[DiagnosticItem, int]:
    port_3240_busy = probe.is_tcp_port_listening(RUDESKTOP_DEFAULT_PORT)
    tcp_probe_failed = bool(getattr(probe, "_last_tcp_probe_failed", False))
    usbipd_svc = probe.query_service("usbipd")
    safe_image = _extract_service_executable(usbipd_svc.image_path)
    is_rudesktop = "rudesktop" in safe_image.lower()
    rec = RECOMMENDED_USBIP_PORT
    if port_3240_busy or is_rudesktop:
        owner = "RuDesktop usbipd.exe" if is_rudesktop else "existing TCP service"
        return (
            DiagnosticItem(
                code="PORT_3240_CONFLICT", title="TCP Port 3240 Occupied (USB/IP Isolation)",
                level="warn",
                summary=(
                    f"TCP port 3240 is occupied by {owner} ({safe_image or 'active listener'}). "
                    "Do NOT kill or overwrite this service."
                ),
                recommendation=(
                    "Configure any future USB/IP Virtual DualSense bridge (OpenDS, DualSenseClient,"
                    f" HIDMaestro, ZerkSense5) to port {rec}+ instead of 3240."
                ),
                details={
                    "port_3240_listening": port_3240_busy, "usbipd_installed": usbipd_svc.installed,
                    "usbipd_image": safe_image, "recommended_port": rec,
                },
            ),
            rec,
        )
    if tcp_probe_failed:
        return (
            DiagnosticItem(
                code="PORT_3240_CONFLICT", title="TCP Port 3240 Availability (Unverified)",
                level="warn",
                summary="Could not passively query TCP listener table; port 3240 is unverified.",
                recommendation=f"Keep any USB/IP bridge on port {rec}+ instead of 3240.",
                details={
                    "port_3240_listening": None, "tcp_probe_failed": True, "recommended_port": rec,
                },
            ),
            rec,
        )
    return (
        DiagnosticItem(
            code="PORT_3240_CONFLICT", title="TCP Port 3240 Availability", level="ok",
            summary="TCP port 3240 is free; port 3241 is still recommended for isolation.",
            details={"port_3240_listening": False, "recommended_port": rec},
        ),
        rec,
    )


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
            "Driver date could not be verified from INF.",
            f"Keep current driver untouched while RuDesktop relies on it; verify version "
            f"against upstream usbip-win2 v{LATEST_USBIP_WIN2_VERSION} ({LATEST_USBIP_WIN2_DATE}).",
        )
    if _is_driver_date_outdated(driver_date):
        return (
            "warn",
            f"Older than upstream v{LATEST_USBIP_WIN2_VERSION} ({LATEST_USBIP_WIN2_DATE}).",
            "Keep current driver untouched while RuDesktop relies on it; create a restore point "
            f"before upgrading to usbip-win2 v{LATEST_USBIP_WIN2_VERSION}.",
        )
    return ("ok", "Driver appears current.", None)


def _check_usbip_driver(probe: SystemProbe) -> DiagnosticItem:
    drv = probe.query_service("usbip2_ude")
    if not drv.installed:
        return DiagnosticItem(
            code="USBIP_WIN2_DRIVER", title="usbip-win2 Virtual USB Driver", level="info",
            summary="usbip2_ude driver is not installed (not required for wired USB or DS5Dongle).",
            recommendation=(
                f"Only install vadimgrn/usbip-win2 v{LATEST_USBIP_WIN2_VERSION} if you plan to run "
                "a software BT-to-Virtual-USB bridge."
            ),
            details={"installed": False},
        )
    safe_image = _extract_service_executable(drv.image_path)
    ver_label = f"{drv.driver_version or 'unknown'} ({drv.driver_date or 'unknown date'})"
    level, status_note, recommendation = _usbip_driver_status(drv.driver_date)
    return DiagnosticItem(
        code="USBIP_WIN2_DRIVER", title="usbip-win2 Driver Version", level=level,
        summary=f"Installed usbip2_ude driver: {ver_label}. {status_note}",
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
        f"ViGEmBus: {'installed' if vigem.installed else 'not installed'}, "
        f"HidHide: {'installed' if hidhide.installed else 'not installed'}."
    )
    return DiagnosticItem(
        code="VIRTUAL_GAMEPAD_DRIVERS",
        title="Optional Virtual Controller Drivers (ViGEmBus / HidHide)",
        level="ok" if both else "info",
        summary=status_str,
        recommendation=(
            None if both else (
                "Optional: install ViGEmBus v1.22.0 + HidHide v1.5.230.0 only if you need "
                "X360 emulation for older games without native DualSense support."
            )
        ),
        details={"vigembus": vigem.installed, "hidhide": hidhide.installed},
    )


def _check_bluetooth(probe: SystemProbe) -> DiagnosticItem:
    if probe.has_active_bluetooth_radio():
        return DiagnosticItem(
            code="BLUETOOTH_RADIO", title="Bluetooth Radio", level="ok",
            summary="Active Bluetooth radio detected.", details={"active_radio": True},
        )
    return DiagnosticItem(
        code="BLUETOOTH_RADIO", title="Bluetooth Radio", level="warn",
        summary=(
            "No active Bluetooth radio detected right now "
            "(only phantom/disconnected devices or no adapter)."
        ),
        recommendation=(
            "Use wired USB-C right now, or plug in a Bluetooth 5.0+ adapter / "
            "~$7 Pico 2 W DS5Dongle for driverless wireless USB DualSense."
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


def _check_dualsense_hardware(probe: SystemProbe) -> DiagnosticItem:
    title = "DualSense Controller & Audio Endpoints"
    try:
        devices, audio_eps = probe.list_dualsense_hid(), probe.list_audio_endpoints()
    except (OSError, RuntimeError) as exc:
        err_msg = _scrub_pii_text(str(exc))
        return DiagnosticItem(
            code="DUALSENSE_HARDWARE", title=title, level="warn",
            summary=f"Hardware/audio enumeration degraded: {err_msg}",
            recommendation="Reconnect controller or restart audio service; Mock Simulator works.",
            details={"probe_error": err_msg},
        )
    ds_out = [ep for ep in audio_eps if ep.is_dualsense and ep.direction == "output"]
    ds_in = [ep for ep in audio_eps if ep.is_dualsense and ep.direction == "input"]
    audio_out_count = sum(1 for ep in audio_eps if ep.direction == "output")
    if not devices:
        return DiagnosticItem(
            code="DUALSENSE_HARDWARE", title=title, level="info",
            summary="No DualSense detected. Workbench runs cleanly in Mock Simulator mode.",
            recommendation="Connect DualSense via USB-C (10s power-cycle if previously on BT).",
            details={"hid_count": 0, "audio_outputs": audio_out_count},
        )
    if any(d.connection_mode == "usb" for d in devices) and not ds_out:
        return DiagnosticItem(
            code="DUALSENSE_HARDWARE",
            title="DualSense USB Audio Missing (Possible USB-after-BT Bug)", level="warn",
            summary=f"Found {len(devices)} USB DualSense HID device(s), but NO 4-ch audio out.",
            recommendation=(
                "Known USB-after-BT firmware bug: hold PS button 10s to power off, "
                "then reconnect USB-C and check Sound settings."
            ),
            details={"hid_count": len(devices), "ds_audio_out": 0, "ds_audio_in": len(ds_in)},
        )
    return DiagnosticItem(
        code="DUALSENSE_HARDWARE", title=title, level="ok",
        summary=f"Found {len(devices)} DualSense HID; audio out={len(ds_out)}, in={len(ds_in)}.",
        details={
            "devices": [_device_diag_row(d) for d in devices],
            "ds_audio_out": [{"name": e.name, "channels": e.channels} for e in ds_out],
            "ds_audio_in": [{"name": e.name, "channels": e.channels} for e in ds_in],
        },
    )


def _check_dsx_udp_port(
    probe: SystemProbe, udp_port: int = DSX_DEFAULT_UDP_PORT, *, own_dsx_port: int | None = None
) -> DiagnosticItem:
    bad_port = (
        isinstance(udp_port, bool) or not isinstance(udp_port, int)
        or not (0 <= udp_port <= 65535) or udp_port == RUDESKTOP_DEFAULT_PORT
    )
    if bad_port:
        return DiagnosticItem(
            code="DSX_UDP_PORT", title=f"DSX Legacy UDP Port {udp_port}", level="error",
            summary=f"Invalid or reserved DSX UDP port {udp_port} (3240 is reserved for USB/IP).",
            recommendation=f"Use port 0 (disabled) or 1..65535 except {RUDESKTOP_DEFAULT_PORT}.",
            details={"udp_port": udp_port, "available": False, "owned_by_self": False},
        )
    if udp_port == 0:
        return DiagnosticItem(
            code="DSX_UDP_PORT", title="DSX Legacy UDP Port (Disabled)", level="info",
            summary="DSX Legacy UDP server is disabled (--udp-port 0).",
            details={"udp_port": 0, "available": False, "owned_by_self": False},
        )
    if own_dsx_port is not None and own_dsx_port == udp_port:
        return DiagnosticItem(
            code="DSX_UDP_PORT", title=f"DSX Legacy UDP Port {udp_port}", level="ok",
            summary=f"Local UDP 127.0.0.1:{udp_port} is active and owned by this Bridge instance.",
            details={"udp_port": udp_port, "available": False, "owned_by_self": True},
        )
    free = probe.is_udp_port_available(udp_port)
    lvl: DiagnosticLevel = "ok" if free else "warn"
    return DiagnosticItem(
        code="DSX_UDP_PORT", title=f"DSX Legacy UDP Port {udp_port}", level=lvl,
        summary=(
            f"Local UDP 127.0.0.1:{udp_port} is available for DSX v2/v3.1+ mods." if free
            else f"Local UDP port {udp_port} is already in use (another DSX server may be running)."
        ),
        recommendation=None if free else "Close conflicting DSX server or pass --udp-port <port>.",
        details={"udp_port": udp_port, "available": free, "owned_by_self": False},
    )


def _run_check_safe(
    code: str, title: str, check_fn: Callable[[], DiagnosticItem]
) -> DiagnosticItem:
    try:
        return check_fn()
    except Exception as exc:
        err_msg = _scrub_pii_text(str(exc))
        return DiagnosticItem(
            code=code, title=title, level="warn",
            summary=f"Diagnostic check degraded: {err_msg}", details={"probe_error": err_msg},
        )


def run_diagnostics(
    probe: SystemProbe | None = None,
    *,
    dsx_udp_port: int = DSX_DEFAULT_UDP_PORT,
    own_dsx_port: int | None = None,
    conflict_probe: ConflictProbe | None = None,
) -> DiagnosticReport:
    """Run all non-destructive read-only environment checks and return a DiagnosticReport."""
    p = probe or WindowsSystemProbe()
    try:
        os_build = p.get_os_build()
    except Exception as exc:
        logger.debug("OS build probe failed: %s", _scrub_pii_text(str(exc)))
        os_build = 0
    rec_port = RECOMMENDED_USBIP_PORT
    try:
        port_item, rec_port = _check_port_3240_and_rudesktop(p)
    except Exception as exc:
        err_msg = _scrub_pii_text(str(exc))
        port_item = DiagnosticItem(
            code="PORT_3240_CONFLICT", title="TCP Port 3240 (Unverified)", level="warn",
            summary=f"Diagnostic check degraded: {err_msg}",
            details={"probe_error": err_msg, "recommended_port": RECOMMENDED_USBIP_PORT},
        )
    safe = _run_check_safe
    items: list[DiagnosticItem] = [
        safe("OS_AUDIO_LOOPBACK", "WASAPI Loopback", lambda: _check_os_loopback(os_build)),
        port_item,
        safe("USBIP_WIN2_DRIVER", "usbip-win2", lambda: _check_usbip_driver(p)),
        safe("VIRTUAL_GAMEPAD_DRIVERS", "Virtual Drivers", lambda: _check_optional_drivers(p)),
        safe("BLUETOOTH_RADIO", "Bluetooth Radio", lambda: _check_bluetooth(p)),
        safe("DUALSENSE_HARDWARE", "DualSense HW", lambda: _check_dualsense_hardware(p)),
        safe(
            "DSX_UDP_PORT", "DSX UDP",
            lambda: _check_dsx_udp_port(p, dsx_udp_port, own_dsx_port=own_dsx_port),
        ),
    ]
    if conflict_probe is not None or probe is None:
        from dualsense_bridge.doctor.conflicts import run_conflict_checks

        items.extend(run_conflict_checks(conflict_probe))
    return DiagnosticReport(os_build=os_build, recommended_usbip_port=rec_port, items=tuple(items))
