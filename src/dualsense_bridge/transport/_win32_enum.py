"""Native Windows SetupAPI & HID device enumeration helpers for DualSense controllers."""

from __future__ import annotations

import contextlib
import ctypes
import functools
import itertools
import logging
import sys
import threading
from collections.abc import Callable, Sequence
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Literal

from dualsense_bridge.protocol._validation import strip_control_chars
from dualsense_bridge.protocol.constants import (
    BT_INPUT_REPORT_SIZE,
    DUALSENSE_EDGE_PID,
    SONY_VID,
    SUPPORTED_PIDS,
)
from dualsense_bridge.protocol.crc32 import extract_bt_feature_report
from dualsense_bridge.protocol.reports import (
    parse_feature_firmware_info,
    parse_feature_pairing_info,
)
from dualsense_bridge.transport._win32_api import (
    _LOAD_LIBRARY_SEARCH_SYSTEM32,
    _get_cached_win32_hid_libs,
    _Guid,
    _HiddAttributes,
    _HidpCaps,
    _SpDeviceInterfaceData,
    _Win32HidLibs,
)
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo

_ZERO_MAC = "00:00:00:00:00:00"
logger = logging.getLogger(__name__)

_DIGCF_PRESENT = 0x00000002
_DIGCF_DEVICEINTERFACE = 0x00000010
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_OPEN_EXISTING = 3
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

_HID_USAGE_PAGE_GENERIC_DESKTOP = 0x01
_HID_USAGE_GAMEPAD = 0x05
_HIDP_STATUS_SUCCESS = 0x00110000

_BT_PATH_MARKERS: tuple[str, ...] = (
    "00001124-0000-1000-8000-00805f9b34fb",
    "bthenum",
    "#bth",
    "bthle",
)


def infer_connection_mode(device_path: str, *, input_report_len: int = 0) -> ConnectionMode:
    """Infer whether a Windows HID device path/caps represents USB or Bluetooth."""
    if input_report_len >= BT_INPUT_REPORT_SIZE:
        return "bluetooth"
    lower = device_path.lower()
    if any(marker in lower for marker in _BT_PATH_MARKERS):
        return "bluetooth"
    return "usb"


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


def _is_known_non_sony_hid_path(path: str) -> bool:
    """Fast-skip real non-Sony USB/BT HID paths without skipping synthetic test paths."""
    low = path.lower()
    return ("vid_" in low or "vid&" in low) and "054c" not in low


def _query_hid_device_info(
    path: str, hid: ctypes.WinDLL, kernel32: ctypes.WinDLL
) -> DeviceInfo | None:
    if _is_known_non_sony_hid_path(path):
        return None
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
        if (
            caps is None
            or caps.UsagePage != _HID_USAGE_PAGE_GENERIC_DESKTOP
            or caps.Usage != _HID_USAGE_GAMEPAD
        ):
            return None
        return _build_device_info(
            path, int(handle), attrs, hid, input_report_len=int(caps.InputReportByteLength)
        )
    finally:
        kernel32.CloseHandle(handle)


def _build_device_info(
    path: str,
    handle: int,
    attrs: _HiddAttributes,
    hid: ctypes.WinDLL,
    *,
    input_report_len: int = 0,
) -> DeviceInfo:
    prod_buf = ctypes.create_unicode_buffer(128)
    serial_buf = ctypes.create_unicode_buffer(128)
    default_name = (
        "DualSense Edge Wireless Controller"
        if attrs.ProductID == DUALSENSE_EDGE_PID
        else "DualSense Wireless Controller"
    )
    raw_name = (
        prod_buf.value
        if hid.HidD_GetProductString(handle, prod_buf, ctypes.sizeof(prod_buf))
        else ""
    )
    name = strip_control_chars(raw_name).strip() or default_name
    raw_serial = (
        serial_buf.value
        if hid.HidD_GetSerialNumberString(handle, serial_buf, ctypes.sizeof(serial_buf))
        else ""
    )
    serial = strip_control_chars(raw_serial).strip()
    return DeviceInfo(
        path=path,
        vid=int(attrs.VendorID),
        pid=int(attrs.ProductID),
        product_name=name,
        connection_mode=infer_connection_mode(path, input_report_len=input_report_len),
        serial=serial,
    )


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


def _enumerate_dualsense_with_libs(libs: _Win32HidLibs) -> list[DeviceInfo]:
    """Enumerate Sony DualSense / Edge gamepad collections using pre-bound Win32 DLLs."""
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
    found.sort(key=lambda d: (0 if d.connection_mode == "usb" else 1, d.path.lower()))
    return found


def _verify_feature_bytes(
    data: bytes | None, report_id: int, min_len: int, *, is_bt: bool
) -> bytes | None:
    """Validate minimum feature report length and BT trailing CRC-32 when applicable."""
    if data is None or len(data) < min_len:
        return None
    if not is_bt:
        return data
    verified = extract_bt_feature_report(data, min_len)
    if verified is None:
        logger.debug("BT Feature 0x%02X failed CRC-32 verification", report_id)
    return verified


def _decode_metadata_reports(
    raw_09: bytes | None, raw_20: bytes | None
) -> dict[str, str]:
    """Decode Feature 0x09 (MAC) and 0x20 (firmware/hardware) metadata field updates."""
    updates: dict[str, str] = {}
    if raw_09 is not None:
        try:
            pairing = parse_feature_pairing_info(raw_09)
            if pairing.mac_address != _ZERO_MAC:
                updates["mac_address"] = pairing.mac_address
        except ValueError as exc:
            logger.debug("Feature 0x09 parse skipped: %s", exc)
    if raw_20 is not None:
        try:
            fw = parse_feature_firmware_info(raw_20)
            if fw.firmware_version or fw.hardware_info or fw.build_date:
                updates["firmware_version"] = fw.firmware_version_hex
                updates["update_version"] = fw.update_version_str
                updates["hardware_info"] = fw.hardware_info_hex
                updates["build_date"] = fw.build_date
        except ValueError as exc:
            logger.debug("Feature 0x20 parse skipped: %s", exc)
    return updates


DongleConnectionKind = Literal["usb_or_dongle", "bluetooth", "pico_bootsel", "none"]
_PICO_VID_MARKER = "vid_2e8a"
_PICO_BOOTSEL_MARKERS: tuple[str, ...] = (
    "vid_2e8a&pid_0003", "vid_2e8a&pid_000f", "rp2350", "rpi-rp2",
)
_PICO_BOOTSEL_VOLUME_LABELS: frozenset[str] = frozenset({"RPI-RP2", "RP2350"})
_DRIVE_REMOVABLE = 2
_SEM_FAILCRITICALERRORS = 0x0001
_SEM_NOOPENFILEERRORBOX = 0x8000
_GUID_USB_DEVICE = _Guid(
    0xA5DCBF10, 0x6530, 0x11D2, (ctypes.c_ubyte * 8)(0x90, 0x1F, 0x00, 0xC0, 0x4F, 0xB9, 0x51, 0xED)
)
_GUID_HID_INTERFACE = _Guid(
    0x4D1E55B2, 0xF16F, 0x11CF, (ctypes.c_ubyte * 8)(0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30)
)
_GUID_AUDIO_RENDER = _Guid(
    0xE6327CAD, 0xDCEC, 0x4949, (ctypes.c_ubyte * 8)(0xAE, 0x8A, 0x99, 0x1E, 0x97, 0x6A, 0x79, 0xD2)
)
_CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE = 0
_CM_NOTIFY_ACTION_ARRIVAL = 0
_CM_NOTIFY_ACTION_REMOVAL = 1
_CM_TAG_HID, _CM_TAG_AUDIO = 1, 2
_CM_CB_PROTO: Any = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
    wintypes.DWORD,
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.DWORD,
    ctypes.c_void_p,
    wintypes.DWORD,
)


class _CmNotifyFilterUnion(ctypes.Union):
    _fields_ = [("ClassGuid", _Guid), ("InstanceId", wintypes.WCHAR * 200)]


class _CmNotifyFilter(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("Flags", wintypes.DWORD),
        ("FilterType", wintypes.DWORD),
        ("Reserved", wintypes.DWORD),
        ("u", _CmNotifyFilterUnion),
    ]


CM_NOTIFY_FILTER_BYTES: int = ctypes.sizeof(_CmNotifyFilter)


@dataclass(frozen=True, slots=True)
class DongleProbeStatus:
    """Zero-PII passive 3-state probe result for DualSense USB/BT & Pico 2 W (VID_2E8A)."""

    connection_kind: DongleConnectionKind
    dualsense_usb_count: int = 0
    dualsense_bt_count: int = 0
    pico_bootsel_detected: bool = False
    pico_usb_detected: bool = False

    def to_public_dict(self) -> dict[str, object]:
        return {
            "connection_kind": self.connection_kind,
            "dualsense_usb_count": self.dualsense_usb_count,
            "dualsense_bt_count": self.dualsense_bt_count,
            "pico_bootsel_detected": self.pico_bootsel_detected,
            "pico_usb_detected": self.pico_usb_detected,
        }


def _scan_usb_interface_markers() -> tuple[str, ...]:
    if sys.platform != "win32":
        return ()
    try:
        setupapi = _get_cached_win32_hid_libs().setupapi
        dev_info = setupapi.SetupDiGetClassDevsW(
            ctypes.byref(_GUID_USB_DEVICE), None, None, _DIGCF_PRESENT | _DIGCF_DEVICEINTERFACE
        )
        if not dev_info or dev_info == _INVALID_HANDLE_VALUE:
            return ()
        cb_detail = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
        markers: list[str] = []
        try:
            idx = 0
            while idx < 512:
                iface = _SpDeviceInterfaceData(cbSize=ctypes.sizeof(_SpDeviceInterfaceData))
                if not setupapi.SetupDiEnumDeviceInterfaces(
                    dev_info, None, ctypes.byref(_GUID_USB_DEVICE), idx, ctypes.byref(iface)
                ):
                    break
                idx += 1
                path = _extract_interface_path(setupapi, dev_info, iface, cb_detail)
                if path and (
                    _PICO_VID_MARKER in (low := path.lower())
                    or any(bm in low for bm in _PICO_BOOTSEL_MARKERS)
                ):
                    markers.append(low)
        finally:
            setupapi.SetupDiDestroyDeviceInfoList(dev_info)
        return tuple(markers)
    except OSError:
        return ()


@functools.lru_cache(maxsize=1)
def _bind_volume_kernel32() -> Any:
    windll_cls: Any = getattr(ctypes, "WinDLL", None)
    if windll_cls is None:
        raise OSError("ctypes.WinDLL unavailable")
    k32 = windll_cls("kernel32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    k32.GetLogicalDrives.argtypes = []
    k32.GetLogicalDrives.restype = wintypes.DWORD
    k32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    k32.GetDriveTypeW.restype = wintypes.UINT
    k32.GetVolumeInformationW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD,
    ]
    k32.GetVolumeInformationW.restype = wintypes.BOOL
    with contextlib.suppress(AttributeError):
        k32.SetThreadErrorMode.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        k32.SetThreadErrorMode.restype = wintypes.BOOL
    return k32


def _detect_pico_bootsel_volume(
    *, _kernel32: Any = None, _platform: str | None = None
) -> bool:
    """Passively detect a mounted RPI-RP2 / RP2350 BOOTSEL removable volume (Zero-PII bool)."""
    if (sys.platform if _platform is None else _platform) != "win32":
        return False
    try:
        k32 = _bind_volume_kernel32() if _kernel32 is None else _kernel32
    except OSError:
        return False
    prev_mode, mode_set = wintypes.DWORD(0), False
    set_err = getattr(k32, "SetThreadErrorMode", None)
    if callable(set_err):
        with contextlib.suppress(OSError, ctypes.ArgumentError, TypeError):
            mode_set = bool(
                set_err(_SEM_FAILCRITICALERRORS | _SEM_NOOPENFILEERRORBOX, ctypes.byref(prev_mode))
            )
    try:
        mask = int(k32.GetLogicalDrives() or 0)
        for idx in range(26):
            if not (mask & (1 << idx)):
                continue
            root = f"{chr(ord('A') + idx)}:\\"
            if int(k32.GetDriveTypeW(root) or 0) != _DRIVE_REMOVABLE:
                continue
            vol_buf = ctypes.create_unicode_buffer(64)
            if (
                k32.GetVolumeInformationW(root, vol_buf, 64, None, None, None, None, 0)
                and vol_buf.value.strip().upper() in _PICO_BOOTSEL_VOLUME_LABELS
            ):
                return True
        return False
    except (OSError, AttributeError, ctypes.ArgumentError, TypeError):
        return False
    finally:
        if mode_set and callable(set_err):
            with contextlib.suppress(OSError, ctypes.ArgumentError, TypeError):
                set_err(prev_mode.value, None)


def probe_ds5_dongle_status(
    *,
    hid_devices: Sequence[DeviceInfo] | None = None,
    usb_markers: Sequence[str] | None = None,
    bootsel_volume_detected: bool | None = None,
) -> DongleProbeStatus:
    """Passively classify DualSense USB/DS5Dongle, BT, or unflashed Pico BOOTSEL (Zero-PII)."""
    devices: Sequence[DeviceInfo]
    if hid_devices is not None:
        devices = hid_devices
    elif sys.platform == "win32":
        try:
            devices = _enumerate_dualsense_with_libs(_get_cached_win32_hid_libs())
        except OSError:
            devices = ()
    else:
        devices = ()
    usb_cnt = sum(1 for d in devices if d.connection_mode == "usb")
    bt_cnt = sum(1 for d in devices if d.connection_mode == "bluetooth")
    raw_markers = _scan_usb_interface_markers() if usb_markers is None else usb_markers
    low_markers = tuple(str(m).lower() for m in raw_markers if m)
    bootsel_vol = (
        _detect_pico_bootsel_volume()
        if bootsel_volume_detected is None
        else bool(bootsel_volume_detected)
    )
    pico_usb = any(_PICO_VID_MARKER in m for m in low_markers)
    pico_bootsel = bootsel_vol or any(
        any(bm in m for bm in _PICO_BOOTSEL_MARKERS) or (_PICO_VID_MARKER in m and "bootsel" in m)
        for m in low_markers
    )
    if usb_cnt > 0:
        kind: DongleConnectionKind = "usb_or_dongle"
    elif bt_cnt > 0:
        kind = "bluetooth"
    elif pico_bootsel:
        kind = "pico_bootsel"
    else:
        kind = "none"
    return DongleProbeStatus(
        connection_kind=kind,
        dualsense_usb_count=usb_cnt,
        dualsense_bt_count=bt_cnt,
        pico_bootsel_detected=pico_bootsel,
        pico_usb_detected=pico_usb,
    )


_CM_REGISTRY_LOCK = threading.Lock()
_CM_ACTIVE_TRAMPOLINES: dict[int, Any] = {}
_CM_TRAMPOLINE_SEQ = itertools.count(1)


@functools.lru_cache(maxsize=1)
def _bind_cfgmgr32() -> Any:
    windll_cls: Any = getattr(ctypes, "WinDLL", None)
    if windll_cls is None:
        raise OSError("ctypes.WinDLL unavailable")
    cfg = windll_cls("cfgmgr32", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    cfg.CM_Register_Notification.argtypes = [
        ctypes.POINTER(_CmNotifyFilter),
        ctypes.c_void_p,
        _CM_CB_PROTO,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    cfg.CM_Register_Notification.restype = wintypes.DWORD
    cfg.CM_Unregister_Notification.argtypes = [ctypes.c_void_p]
    cfg.CM_Unregister_Notification.restype = wintypes.DWORD
    return cfg


def _map_cm_event(tag: int, action: int) -> str | None:
    prefix = "hid" if tag == _CM_TAG_HID else ("audio_render" if tag == _CM_TAG_AUDIO else "")
    if not prefix:
        return None
    if action == _CM_NOTIFY_ACTION_ARRIVAL:
        return f"{prefix}_arrival"
    if action == _CM_NOTIFY_ACTION_REMOVAL:
        return f"{prefix}_removal"
    return None


class DeviceArrivalWatcher:
    """Zero-HWND Win11 cfgmgr32 HID + audio-render hot-plug notification watcher."""

    def __init__(
        self,
        *,
        _platform: str | None = None,
        _cfgmgr32_loader: Callable[[], Any] | None = None,
    ) -> None:
        self._platform = sys.platform if _platform is None else _platform
        self._cfg_loader = _cfgmgr32_loader or _bind_cfgmgr32
        self._lock = threading.Lock()
        self._handles: list[int] = []
        self._cfg: Any = None
        self._active_cfg: Any = None
        self._cb_ref: Any = None
        self._pinned_cbs: dict[int, Any] = {}
        self._pinned_tokens: dict[int, int] = {}
        self._active_gen = 0
        self._gen = 0
        self._on_event: Callable[[str], None] | None = None
        self._stopped = True
        self._callback_tids: set[int] = set()
        self._deferred_threads: set[threading.Thread] = set()

    def _claim_handles_locked(self, expected_gen: int | None = None) -> tuple[Any, list[int], int]:
        if not self._handles:
            return None, [], 0
        if expected_gen is not None and self._active_gen != expected_gen:
            return None, [], 0
        handles = list(self._handles)
        self._handles = []
        cfg = self._active_cfg if self._active_cfg is not None else self._cfg
        gen = self._active_gen
        self._active_gen = 0
        self._active_cfg = None
        return cfg, handles, gen

    def _unpin_gen(self, gen: int) -> None:
        if gen == 0:
            return
        with self._lock:
            popped = self._pinned_cbs.pop(gen, None)
            token = self._pinned_tokens.pop(gen, None)
            if popped is not None and self._cb_ref is popped:
                self._cb_ref = None
            if not self._handles and not self._pinned_cbs:
                self._cb_ref = None
                self._cfg = None
        if token is not None:
            with _CM_REGISTRY_LOCK:
                _CM_ACTIVE_TRAMPOLINES.pop(token, None)

    def _run_deferred_drain(self, expected_gen: int) -> None:
        me = threading.current_thread()
        try:
            self._drain_stale_handles(expected_gen=expected_gen)
        finally:
            with self._lock:
                self._deferred_threads.discard(me)

    def _schedule_deferred_drain(self, expected_gen: int) -> None:
        th = threading.Thread(
            target=self._run_deferred_drain,
            args=(expected_gen,),
            name="dualsense-cm-unreg",
            daemon=True,
        )
        try:
            with self._lock:
                th.start()
                self._deferred_threads.add(th)
        except RuntimeError as exc:
            logger.debug("DeviceArrivalWatcher deferred drain spawn failed: %s", exc)

    def _on_cm_notify(
        self, _h: int | None, ctx: int | None, action: int, _data: int | None, _sz: int
    ) -> int:
        tid = threading.get_ident()
        with self._lock:
            if self._stopped:
                return 0
            self._callback_tids.add(tid)
            cb = self._on_event
        try:
            kind = _map_cm_event(int(ctx or 0), int(action))
            if kind and cb is not None:
                cb(kind)
        except Exception:
            logger.debug("DeviceArrivalWatcher callback error", exc_info=True)
        finally:
            defer_gen = 0
            with self._lock:
                self._callback_tids.discard(tid)
                if self._stopped and self._handles and not self._callback_tids:
                    defer_gen = self._active_gen
            if defer_gen:
                try:
                    self._schedule_deferred_drain(defer_gen)
                except Exception:
                    logger.debug("DeviceArrivalWatcher deferred drain error", exc_info=True)
        return 0

    def _register_one(self, cfg: Any, guid: _Guid, tag: int, cb_ref: Any) -> int | None:
        flt = _CmNotifyFilter(
            cbSize=CM_NOTIFY_FILTER_BYTES,
            Flags=0,
            FilterType=_CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
            Reserved=0,
            u=_CmNotifyFilterUnion(ClassGuid=guid),
        )
        out = ctypes.c_void_p(0)
        rc = int(
            cfg.CM_Register_Notification(ctypes.pointer(flt), tag, cb_ref, ctypes.pointer(out))
        )
        return int(out.value) if rc == 0 and out.value else None

    def _drain_stale_handles(self, expected_gen: int | None = None) -> None:
        tid = threading.get_ident()
        with self._lock:
            if tid in self._callback_tids:
                return
            if self._stopped and self._handles:
                stale_cfg, stale_handles, stale_gen = self._claim_handles_locked(expected_gen)
            else:
                stale_cfg, stale_handles, stale_gen = None, [], 0
            deferred = (
                [t for t in self._deferred_threads if t is not threading.current_thread()]
                if expected_gen is None
                else []
            )
        unreg_ok = True
        if stale_handles:
            unreg_ok = (
                self._unregister_handles(stale_cfg, stale_handles)
                if stale_cfg is not None
                else False
            )
        if unreg_ok:
            self._unpin_gen(stale_gen)
        for th in deferred:
            th.join(timeout=2.0)

    def _abort_registration(self, cfg: Any, handles: list[int], gen: int) -> None:
        unreg_ok = self._unregister_handles(cfg, handles) if handles else True
        with self._lock:
            if self._gen == gen and not self._handles:
                self._stopped, self._on_event = True, None
        if unreg_ok:
            self._unpin_gen(gen)

    def _register_and_commit(
        self, cfg: Any, cb_ref: Any, token: int, on_event: Callable[[str], None]
    ) -> bool:
        handles: list[int] = []
        gen = 0
        try:
            with self._lock:
                if not self._stopped and self._handles:
                    self._on_event = on_event
                else:
                    self._gen += 1
                    gen = self._gen
                    self._cfg, self._cb_ref = cfg, cb_ref
                    self._pinned_cbs[gen], self._pinned_tokens[gen] = cb_ref, token
                    self._on_event, self._stopped = on_event, False
            if gen == 0:
                with _CM_REGISTRY_LOCK:
                    _CM_ACTIVE_TRAMPOLINES.pop(token, None)
                return True
            for guid, tag in ((_GUID_HID_INTERFACE, _CM_TAG_HID),
                              (_GUID_AUDIO_RENDER, _CM_TAG_AUDIO)):
                if (h := self._register_one(cfg, guid, tag, cb_ref)) is None:
                    self._abort_registration(cfg, handles, gen)
                    return False
                handles.append(h)
            with self._lock:
                abort = self._stopped or self._gen != gen or bool(self._handles)
                if not abort:
                    self._handles, self._active_gen, self._active_cfg = handles, gen, cfg
            if abort:
                self._abort_registration(cfg, handles, gen)
                return False
            return True
        except Exception as exc:
            logger.debug("DeviceArrivalWatcher unavailable: %s", exc)
            self._cleanup_failed_start(cfg, handles, gen, token)
            return False
        except BaseException:
            self._cleanup_failed_start(cfg, handles, gen, token)
            raise

    def _cleanup_failed_start(
        self, cfg: Any, handles: list[int], gen: int, token: int
    ) -> None:
        if gen > 0:
            self._abort_registration(cfg, handles, gen)
        else:
            with _CM_REGISTRY_LOCK:
                _CM_ACTIVE_TRAMPOLINES.pop(token, None)

    def start(self, on_event: Callable[[str], None]) -> bool:
        """Register HID + audio-render notifications; fail closed to False on errors/non-Windows."""
        if self._platform != "win32":
            return False
        tid = threading.get_ident()
        with self._lock:
            if tid in self._callback_tids:
                return False
            if not self._stopped and self._handles:
                self._on_event = on_event
                return True
        self._drain_stale_handles()
        try:
            cfg = self._cfg_loader()
        except Exception as exc:
            logger.debug("DeviceArrivalWatcher unavailable: %s", exc)
            return False
        cb_ref = _CM_CB_PROTO(self._on_cm_notify)
        token = next(_CM_TRAMPOLINE_SEQ)
        with _CM_REGISTRY_LOCK:
            _CM_ACTIVE_TRAMPOLINES[token] = cb_ref
        return self._register_and_commit(cfg, cb_ref, token, on_event)

    @staticmethod
    def _unregister_handles(cfg: Any, handles: list[int]) -> bool:
        all_ok = True
        for h in handles:
            try:
                rc = cfg.CM_Unregister_Notification(h)
                if rc is not None and int(rc) != 0:
                    all_ok = False
                    logger.warning(
                        "CM_Unregister_Notification(%s) returned CONFIGRET 0x%X; "
                        "quarantining callback trampoline",
                        h,
                        int(rc),
                    )
            except (OSError, ctypes.ArgumentError, TypeError, ValueError) as exc:
                all_ok = False
                logger.warning(
                    "CM_Unregister_Notification(%s) failed (%s); quarantining callback trampoline",
                    h,
                    exc,
                )
        return all_ok

    def stop(self) -> None:
        """Unregister notifications safely (never unregisters inside CM callback)."""
        tid = threading.get_ident()
        with self._lock:
            self._stopped = True
            self._on_event = None
            self._gen += 1
            if tid in self._callback_tids:
                return
            cfg, handles, gen = self._claim_handles_locked()
            deferred = [t for t in self._deferred_threads if t is not threading.current_thread()]
        unreg_ok = True
        if handles:
            unreg_ok = self._unregister_handles(cfg, handles) if cfg is not None else False
        if unreg_ok:
            self._unpin_gen(gen)
        for th in deferred:
            th.join(timeout=2.0)
