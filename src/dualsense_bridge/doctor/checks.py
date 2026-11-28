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
import logging
import pathlib
import re
import socket
import sys
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Literal, Protocol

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
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.win32_hid import enumerate_dualsense_hid_devices

DiagnosticLevel = Literal["ok", "warn", "error", "info"]

LATEST_USBIP_WIN2_VERSION: str = "0.9.8.1"
LATEST_USBIP_WIN2_DATE: str = "2026-09-27"
_LATEST_USBIP_DATE_OBJ = datetime.date(2026, 9, 27)
RUDESKTOP_DEFAULT_PORT: int = 3240
RECOMMENDED_USBIP_PORT: int = 3241
DSX_DEFAULT_UDP_PORT: int = 6969

_DRIVER_VER_RE = re.compile(r"DriverVer\s*=\s*(\d{2}/\d{2}/\d{4})\s*,\s*([0-9.]+)", re.IGNORECASE)
_NO_ERROR = 0
_ERROR_INSUFFICIENT_BUFFER = 122
_AF_INET = 2
_AF_INET6 = 23
_TCP_TABLE_OWNER_PID_LISTENER = 3
_MAX_TCP_TABLE_BYTES = 64 * 1024 * 1024
_MAX_INF_BYTES = 256 * 1024
_ORIG_WINDLL: Any = getattr(ctypes, "WinDLL", None)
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
            "os_build": self.os_build,
            "recommended_usbip_port": self.recommended_usbip_port,
            "has_errors": self.has_errors,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "items": [
                {
                    "code": i.code,
                    "title": _scrub_pii_text(i.title),
                    "level": i.level,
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


class _MibTcpRowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class _MibTcp6RowOwnerPid(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwState", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


@functools.lru_cache(maxsize=1)
def _get_iphlpapi() -> Any:
    iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    iphlpapi.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.ULONG,
        ctypes.c_int,
        wintypes.ULONG,
    ]
    iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD
    return iphlpapi


def _query_windows_tcp_listener_ports(
    family: int, *, iphlpapi: Any | None = None
) -> set[int]:
    """Passively read local listening TCP ports from iphlpapi.dll!GetExtendedTcpTable."""
    if iphlpapi is None and sys.platform != "win32":
        return set()
    dll = iphlpapi if iphlpapi is not None else _get_iphlpapi()
    row_cls: type[ctypes.Structure] = (
        _MibTcp6RowOwnerPid if family == _AF_INET6 else _MibTcpRowOwnerPid
    )
    row_size = ctypes.sizeof(row_cls)
    size = wintypes.DWORD(0)
    ret = int(
        dll.GetExtendedTcpTable(
            None, ctypes.byref(size), False, family, _TCP_TABLE_OWNER_PID_LISTENER, 0
        )
    )
    if ret not in (_NO_ERROR, _ERROR_INSUFFICIENT_BUFFER) or not (
        4 <= size.value <= _MAX_TCP_TABLE_BYTES
    ):
        return set()
    buf = ctypes.create_string_buffer(size.value)
    for _ in range(3):
        ret = int(
            dll.GetExtendedTcpTable(
                buf, ctypes.byref(size), False, family, _TCP_TABLE_OWNER_PID_LISTENER, 0
            )
        )
        if ret == _NO_ERROR:
            break
        if ret == _ERROR_INSUFFICIENT_BUFFER and 4 <= size.value <= _MAX_TCP_TABLE_BYTES:
            buf = ctypes.create_string_buffer(size.value)
            continue
        return set()
    else:
        return set()
    num_entries = int(wintypes.DWORD.from_buffer(buf, 0).value)
    max_entries = max(0, (len(buf) - 4) // row_size)
    ports: set[int] = set()
    for idx in range(min(num_entries, max_entries)):
        off = 4 + idx * row_size
        if family == _AF_INET6:
            raw_port = int(_MibTcp6RowOwnerPid.from_buffer(buf, off).dwLocalPort) & 0xFFFF
        else:
            raw_port = int(_MibTcpRowOwnerPid.from_buffer(buf, off).dwLocalPort) & 0xFFFF
        ports.add(socket.ntohs(raw_port))
    return ports


def _read_inf_text(inf_file: pathlib.Path) -> str | None:
    try:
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
        logger.debug("Could not read driver INF %s: %s", inf_file, exc)
        return None


def _parse_driver_inf_version(image_path: str) -> tuple[str | None, str | None]:
    """Read DriverVer date & version from DriverStore .inf next to a .sys image path."""
    cleaned = _extract_service_executable(image_path)
    if not cleaned:
        return None, None
    sys_path = pathlib.Path(cleaned)
    if sys_path.suffix.lower() != ".sys":
        return None, None
    try:
        if not sys_path.parent.exists():
            return None, None
        preferred_name = f"{sys_path.stem.lower()}.inf"
        inf_files = sorted(
            sys_path.parent.glob("*.inf"),
            key=lambda p: (0 if p.name.lower() == preferred_name else 1, p.name.lower()),
        )
    except OSError as exc:
        logger.debug("Could not inspect driver directory %s: %s", sys_path.parent, exc)
        return None, None
    for inf_file in inf_files:
        text = _read_inf_text(inf_file)
        if text is None:
            continue
        match = _DRIVER_VER_RE.search(text)
        if match:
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
    bth = ctypes.WinDLL("BluetoothAPIs", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    return _configure_bluetooth_dlls(bth, kernel32)


def _load_bluetooth_dlls() -> tuple[Any, Any]:
    if getattr(ctypes, "WinDLL", None) is _ORIG_WINDLL and _ORIG_WINDLL is not None:
        return _get_cached_bluetooth_dlls()
    bth = ctypes.WinDLL("BluetoothAPIs", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    return _configure_bluetooth_dlls(bth, kernel32)


def _is_valid_win_handle(handle: Any) -> bool:
    if not handle:
        return False
    return int(handle) != _INVALID_HANDLE_VALUE


class WindowsSystemProbe:
    """Real read-only Windows system probe (no elevation, no driver/service changes)."""

    def get_os_build(self) -> int:
        return get_windows_build_number()

    def is_tcp_port_listening(self, port: int) -> bool:
        """Passively check Windows TCP listener table via GetExtendedTcpTable (zero connect)."""
        if sys.platform != "win32":
            return False
        try:
            for family in (_AF_INET, _AF_INET6):
                if port in _query_windows_tcp_listener_ports(family):
                    return True
        except OSError as exc:
            logger.debug("GetExtendedTcpTable lookup failed: %s", exc)
        return False

    def is_udp_port_available(self, port: int) -> bool:
        if isinstance(port, bool) or not (1 <= port <= 65535):
            return False
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    sock.bind(("", port))
                else:
                    sock.bind(("127.0.0.1", port))
                return True
        except OSError:
            return False

    def query_service(self, name: str) -> ServiceRecord:
        if sys.platform != "win32":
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
            name=name,
            installed=True,
            display_name=display,
            image_path=image,
            start_type=start,
            driver_date=drv_date,
            driver_version=drv_ver,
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
            logger.debug("Bluetooth radio probe failed: %s", exc)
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
            logger.debug("winmm audio enumeration failed: %s", exc)
            winmm_eps = []
        try:
            wasapi_render = enumerate_wasapi_render_endpoints()
        except (OSError, RuntimeError) as exc:
            logger.debug("WASAPI render enumeration failed; falling back to winmm: %s", exc)
            return winmm_eps
        if not wasapi_render:
            return winmm_eps
        winmm_out_ch = {
            ep.name.strip().lower(): ep.channels
            for ep in winmm_eps
            if ep.direction == "output" and ep.name.strip()
        }
        endpoints: list[AudioEndpointInfo] = []
        for idx, ep in enumerate(wasapi_render):
            name = ep.friendly_name or ep.endpoint_id
            ch_attr = getattr(ep, "channels", 0)
            channels = int(ch_attr) if isinstance(ch_attr, int) and ch_attr > 0 else 0
            if channels == 0:
                channels = winmm_out_ch.get(name[:31].strip().lower(), 4 if ep.is_dualsense else 2)
            endpoints.append(
                AudioEndpointInfo(
                    device_id=idx,
                    name=name,
                    direction="output",
                    channels=channels,
                    is_dualsense=ep.is_dualsense,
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
            code="OS_AUDIO_LOOPBACK",
            title="WASAPI Per-Process Loopback",
            level="ok",
            summary=f"Windows Build {build} supports per-process audio loopback capture.",
            details={"os_build": build, "mode": cap.mode},
        )
    return DiagnosticItem(
        code="OS_AUDIO_LOOPBACK",
        title="WASAPI Audio Loopback (Win10 Fallback)",
        level="warn",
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
    usbipd_svc = probe.query_service("usbipd")
    safe_image = _extract_service_executable(usbipd_svc.image_path)
    is_rudesktop = "rudesktop" in safe_image.lower()

    if port_3240_busy or is_rudesktop:
        owner = "RuDesktop usbipd.exe" if is_rudesktop else "existing TCP service"
        return (
            DiagnosticItem(
                code="PORT_3240_CONFLICT",
                title="TCP Port 3240 Occupied (USB/IP Isolation)",
                level="warn",
                summary=(
                    f"TCP port 3240 is occupied by {owner} "
                    f"({safe_image or 'active listener'}). "
                    "Do NOT kill or overwrite this service."
                ),
                recommendation=(
                    "Configure any future USB/IP Virtual DualSense bridge (OpenDS, "
                    "DualSenseClient, HIDMaestro, ZerkSense5) to port "
                    f"{RECOMMENDED_USBIP_PORT}+ instead of 3240."
                ),
                details={
                    "port_3240_listening": port_3240_busy,
                    "usbipd_installed": usbipd_svc.installed,
                    "usbipd_image": safe_image,
                    "recommended_port": RECOMMENDED_USBIP_PORT,
                },
            ),
            RECOMMENDED_USBIP_PORT,
        )
    return (
        DiagnosticItem(
            code="PORT_3240_CONFLICT",
            title="TCP Port 3240 Availability",
            level="ok",
            summary=(
                "TCP port 3240 is currently free; port 3241 is still recommended for isolation."
            ),
            details={"port_3240_listening": False, "recommended_port": RECOMMENDED_USBIP_PORT},
        ),
        RECOMMENDED_USBIP_PORT,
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
    parsed_date: datetime.date | None,
) -> tuple[DiagnosticLevel, str, str | None]:
    if parsed_date is None:
        return (
            "info",
            "Driver date could not be verified from INF.",
            f"Keep current driver untouched while RuDesktop relies on it; verify version "
            f"against upstream usbip-win2 v{LATEST_USBIP_WIN2_VERSION} ({LATEST_USBIP_WIN2_DATE}).",
        )
    if parsed_date < _LATEST_USBIP_DATE_OBJ:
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
            code="USBIP_WIN2_DRIVER",
            title="usbip-win2 Virtual USB Driver",
            level="info",
            summary="usbip2_ude driver is not installed (not required for wired USB or DS5Dongle).",
            recommendation=(
                f"Only install vadimgrn/usbip-win2 v{LATEST_USBIP_WIN2_VERSION} if you plan to run "
                "a software BT-to-Virtual-USB bridge."
            ),
            details={"installed": False},
        )
    safe_image = _extract_service_executable(drv.image_path)
    ver_label = f"{drv.driver_version or 'unknown'} ({drv.driver_date or 'unknown date'})"
    level, status_note, recommendation = _usbip_driver_status(_parse_driver_date(drv.driver_date))
    return DiagnosticItem(
        code="USBIP_WIN2_DRIVER",
        title="usbip-win2 Driver Version",
        level=level,
        summary=f"Installed usbip2_ude driver: {ver_label}. {status_note}",
        recommendation=recommendation,
        details={
            "installed": True,
            "driver_version": drv.driver_version,
            "driver_date": drv.driver_date,
            "image_path": safe_image,
        },
    )


def _check_optional_drivers(probe: SystemProbe) -> DiagnosticItem:
    vigem = probe.query_service("ViGEmBus")
    hidhide = probe.query_service("HidHide")
    status_str = (
        f"ViGEmBus: {'installed' if vigem.installed else 'not installed'}, "
        f"HidHide: {'installed' if hidhide.installed else 'not installed'}."
    )
    return DiagnosticItem(
        code="VIRTUAL_GAMEPAD_DRIVERS",
        title="Optional Virtual Controller Drivers (ViGEmBus / HidHide)",
        level="ok" if (vigem.installed and hidhide.installed) else "info",
        summary=status_str,
        recommendation=(
            "Optional: install ViGEmBus v1.22.0 + HidHide v1.5.230.0 only if you need "
            "X360 emulation for older games without native DualSense support."
            if not (vigem.installed and hidhide.installed)
            else None
        ),
        details={"vigembus": vigem.installed, "hidhide": hidhide.installed},
    )


def _check_bluetooth(probe: SystemProbe) -> DiagnosticItem:
    if probe.has_active_bluetooth_radio():
        return DiagnosticItem(
            code="BLUETOOTH_RADIO",
            title="Bluetooth Radio",
            level="ok",
            summary="Active Bluetooth radio detected.",
            details={"active_radio": True},
        )
    return DiagnosticItem(
        code="BLUETOOTH_RADIO",
        title="Bluetooth Radio",
        level="warn",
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
        "name": device.product_name,
        "mode": device.connection_mode,
        "pid": hex(device.pid),
    }
    mac = getattr(device, "mac_address", "")
    fw = getattr(device, "firmware_version", "")
    if mac:
        row["mac_address"] = mac
    if fw:
        row["firmware_version"] = fw
    return row


def _check_dualsense_hardware(probe: SystemProbe) -> DiagnosticItem:
    try:
        devices = probe.list_dualsense_hid()
        audio_eps = probe.list_audio_endpoints()
    except OSError as exc:
        err_msg = _scrub_pii_text(str(exc))
        return DiagnosticItem(
            code="DUALSENSE_HARDWARE",
            title="DualSense Controller & Audio Endpoints",
            level="warn",
            summary=f"Hardware/audio enumeration degraded: {err_msg}",
            recommendation="Reconnect controller or restart audio service; Mock Simulator works.",
            details={"probe_error": err_msg},
        )
    ds_out = [ep for ep in audio_eps if ep.is_dualsense and ep.direction == "output"]
    ds_in = [ep for ep in audio_eps if ep.is_dualsense and ep.direction == "input"]
    audio_out_count = sum(1 for ep in audio_eps if ep.direction == "output")
    if not devices:
        return DiagnosticItem(
            code="DUALSENSE_HARDWARE",
            title="DualSense Controller & Audio Endpoints",
            level="info",
            summary="No DualSense detected. Workbench runs cleanly in Mock Simulator mode.",
            recommendation="Connect DualSense via USB-C (10s power-cycle if previously on BT).",
            details={"hid_count": 0, "audio_outputs": audio_out_count},
        )
    if any(d.connection_mode == "usb" for d in devices) and not ds_out:
        return DiagnosticItem(
            code="DUALSENSE_HARDWARE",
            title="DualSense USB Audio Missing (Possible USB-after-BT Bug)",
            level="warn",
            summary=f"Found {len(devices)} USB DualSense HID device(s), but NO 4-ch audio out.",
            recommendation=(
                "Known USB-after-BT firmware bug: hold PS button 10s to power off, "
                "then reconnect USB-C and check Sound settings."
            ),
            details={"hid_count": len(devices), "ds_audio_out": 0, "ds_audio_in": len(ds_in)},
        )
    return DiagnosticItem(
        code="DUALSENSE_HARDWARE",
        title="DualSense Controller & Audio Endpoints",
        level="ok",
        summary=f"Found {len(devices)} DualSense HID; audio out={len(ds_out)}, in={len(ds_in)}.",
        details={
            "devices": [_device_diag_row(d) for d in devices],
            "ds_audio_out": [{"name": e.name, "channels": e.channels} for e in ds_out],
            "ds_audio_in": [{"name": e.name, "channels": e.channels} for e in ds_in],
        },
    )


def _check_dsx_udp_port(
    probe: SystemProbe,
    udp_port: int = DSX_DEFAULT_UDP_PORT,
    *,
    own_dsx_port: int | None = None,
) -> DiagnosticItem:
    if own_dsx_port is not None and own_dsx_port == udp_port:
        return DiagnosticItem(
            code="DSX_UDP_PORT",
            title=f"DSX Legacy UDP Port {udp_port}",
            level="ok",
            summary=(
                f"Local UDP 127.0.0.1:{udp_port} is active and owned by this Bridge instance."
            ),
            details={"udp_port": udp_port, "available": False, "owned_by_self": True},
        )
    free = probe.is_udp_port_available(udp_port)
    return DiagnosticItem(
        code="DSX_UDP_PORT",
        title=f"DSX Legacy UDP Port {udp_port}",
        level="ok" if free else "warn",
        summary=(
            f"Local UDP 127.0.0.1:{udp_port} is available for DSX v2/v3.1+ mods."
            if free
            else f"Local UDP port {udp_port} is already in use (another DSX server may be running)."
        ),
        recommendation=(
            None if free else "Close conflicting DSX server or pass --udp-port <alt_port>."
        ),
        details={"udp_port": udp_port, "available": free, "owned_by_self": False},
    )


def run_diagnostics(
    probe: SystemProbe | None = None,
    *,
    dsx_udp_port: int = DSX_DEFAULT_UDP_PORT,
    own_dsx_port: int | None = None,
) -> DiagnosticReport:
    """Run all non-destructive read-only environment checks and return a DiagnosticReport."""
    active_probe = probe or WindowsSystemProbe()
    os_build = active_probe.get_os_build()
    port_item, rec_port = _check_port_3240_and_rudesktop(active_probe)

    items = (
        _check_os_loopback(os_build),
        port_item,
        _check_usbip_driver(active_probe),
        _check_optional_drivers(active_probe),
        _check_bluetooth(active_probe),
        _check_dualsense_hardware(active_probe),
        _check_dsx_udp_port(active_probe, dsx_udp_port, own_dsx_port=own_dsx_port),
    )
    return DiagnosticReport(
        os_build=os_build,
        recommended_usbip_port=rec_port,
        items=items,
    )
