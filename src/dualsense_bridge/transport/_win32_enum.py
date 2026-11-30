"""Native Windows SetupAPI & HID device enumeration helpers for DualSense controllers."""

from __future__ import annotations

import ctypes
import logging
from ctypes import wintypes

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
