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
from dataclasses import dataclass, field, replace
from typing import Any

from dualsense_bridge.protocol.constants import (
    AUDIO_CONTROL2_DEFAULT,
    AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
    BT_CRC_SEED_FEATURE_GET,
    BT_INPUT_REPORT_ID,
    BT_INPUT_REPORT_SIZE,
    BT_OUTPUT_REPORT_SIZES,
    FEATURE_REPORT_CALIBRATION_ID,
    FEATURE_REPORT_CALIBRATION_SIZE,
    FEATURE_REPORT_FIRMWARE_ID,
    FEATURE_REPORT_FIRMWARE_SIZE,
    FEATURE_REPORT_PAIRING_ID,
    FEATURE_REPORT_PAIRING_SIZE,
    USB_INPUT_REPORT_ID,
    USB_INPUT_REPORT_SIZE,
    USB_OUTPUT_REPORT_SIZE,
)
from dualsense_bridge.protocol.crc32 import verify_bt_crc32
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_haptics_report,
    build_bt_output_report,
    build_usb_output_report,
    parse_bt_compat_input_report,
    parse_bt_input_report,
    parse_feature_firmware_info,
    parse_feature_pairing_info,
    parse_usb_input_report,
)
from dualsense_bridge.transport._win32_api import _get_cached_win32_hid_libs
from dualsense_bridge.transport._win32_api import _Guid as _Guid
from dualsense_bridge.transport._win32_api import _HiddAttributes as _HiddAttributes
from dualsense_bridge.transport._win32_api import _HidpCaps as _HidpCaps
from dualsense_bridge.transport._win32_api import _Overlapped as _Overlapped
from dualsense_bridge.transport._win32_api import _SpDeviceInterfaceData as _SpDeviceInterfaceData
from dualsense_bridge.transport._win32_api import _Win32HidLibs as _Win32HidLibs
from dualsense_bridge.transport._win32_enum import _BT_PATH_MARKERS as _BT_PATH_MARKERS
from dualsense_bridge.transport._win32_enum import (
    _DIGCF_DEVICEINTERFACE as _DIGCF_DEVICEINTERFACE,
)
from dualsense_bridge.transport._win32_enum import _DIGCF_PRESENT as _DIGCF_PRESENT
from dualsense_bridge.transport._win32_enum import (
    _FILE_SHARE_READ,
    _FILE_SHARE_WRITE,
    _INVALID_HANDLE_VALUE,
    _OPEN_EXISTING,
    _enumerate_dualsense_with_libs,
)
from dualsense_bridge.transport._win32_enum import _HID_USAGE_GAMEPAD as _HID_USAGE_GAMEPAD
from dualsense_bridge.transport._win32_enum import (
    _HID_USAGE_PAGE_GENERIC_DESKTOP as _HID_USAGE_PAGE_GENERIC_DESKTOP,
)
from dualsense_bridge.transport._win32_enum import _HIDP_STATUS_SUCCESS as _HIDP_STATUS_SUCCESS
from dualsense_bridge.transport._win32_enum import _build_device_info as _build_device_info
from dualsense_bridge.transport._win32_enum import (
    _extract_interface_path as _extract_interface_path,
)
from dualsense_bridge.transport._win32_enum import (
    _query_hid_device_info as _query_hid_device_info,
)
from dualsense_bridge.transport._win32_enum import _read_hid_caps as _read_hid_caps
from dualsense_bridge.transport._win32_enum import infer_connection_mode as infer_connection_mode
from dualsense_bridge.transport.base import DeviceInfo

_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_FILE_FLAG_OVERLAPPED = 0x40000000

_ERROR_IO_INCOMPLETE = 996
_ERROR_IO_PENDING = 997
_WAIT_OBJECT_0 = 0
_WAIT_ABANDONED = 0x80
_WAIT_TIMEOUT = 258
_WAIT_FAILED = 0xFFFFFFFF
_MAX_WAIT_TIMEOUT_MS = 0xFFFFFFFE
# INVALID_HANDLE(6), GEN_FAILURE(31), DEV_NOT_EXIST(55), NO_SUCH_DEVICE(433), NOT_CONNECTED(1167)
_DISCONNECT_ERRORS = frozenset({6, 31, 55, 433, 1167})

_WRITE_TIMEOUT_MS = 250
_FEATURE_TIMEOUT_MS = 250
_IOCTL_HID_GET_FEATURE = 0x000B0192
_HID_INPUT_RING_BUFFERS = 2
_ZERO_MAC = "00:00:00:00:00:00"

logger = logging.getLogger(__name__)


def _load_win32_hid_libs() -> _Win32HidLibs:
    return _get_cached_win32_hid_libs()


def _extract_bt_feature(data: bytes, min_len: int) -> bytes | None:
    if len(data) < min_len:
        return None
    if verify_bt_crc32(data[:min_len], seed=BT_CRC_SEED_FEATURE_GET):
        return data[:min_len]
    if len(data) > min_len and verify_bt_crc32(data, seed=BT_CRC_SEED_FEATURE_GET):
        return data
    return None


def enumerate_dualsense_hid_devices() -> list[DeviceInfo]:
    """Discover Sony DualSense / Edge gamepad HID collections (sorted USB before Bluetooth)."""
    if sys.platform != "win32":
        return []
    return _enumerate_dualsense_with_libs(_load_win32_hid_libs())


@dataclass(slots=True)
class _HidSession:
    """Per-open Win32 handle bundle isolating read serialization, drain, and disconnect closes."""

    handle: int
    read_event: int
    write_event: int
    hid: Any
    kernel32: Any
    read_lock: threading.Lock = field(default_factory=threading.Lock)
    active_reads: int = 0
    published: bool = False


class Win32HidTransport:
    """Non-blocking overlapped Windows HID transport for USB (0x01/0x02) & BT (0x31) DualSense."""

    _close_drain_timeout_s: float = 1.0

    def __init__(self, device_info: DeviceInfo, *, libs: _Win32HidLibs | None = None) -> None:
        self._info = device_info
        self._injected_libs = libs
        self._session: _HidSession | None = None
        self._handle: int | None = None
        self._read_event: int | None = None
        self._write_event: int | None = None
        self._open_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._io_cond = threading.Condition(self._state_lock)
        self._closing = False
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
        self._raw_imu_calibration: bytes | None = None
        self._get_last_error: Callable[[], int] = ctypes.get_last_error

    @property
    def device_info(self) -> DeviceInfo:
        with self._state_lock:
            return self._info

    @property
    def is_connected(self) -> bool:
        with self._state_lock:
            return self._session is not None and not self._closing

    @property
    def raw_imu_calibration(self) -> bytes | None:
        with self._state_lock:
            return self._raw_imu_calibration

    @property
    def output_report_length(self) -> int:
        with self._state_lock:
            return self._output_report_length

    @property
    def feature_report_length(self) -> int:
        with self._state_lock:
            return self._feature_report_length

    def _create_os_handles(self, libs: _Win32HidLibs) -> tuple[int, int, int]:
        handle = libs.kernel32.CreateFileW(
            self.device_info.path,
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
        h_int = int(handle)
        read_evt: int | None = None
        write_evt: int | None = None
        try:
            read_evt = int(libs.kernel32.CreateEventW(None, True, False, None) or 0) or None
            if read_evt is not None:
                write_evt = int(libs.kernel32.CreateEventW(None, True, False, None) or 0) or None
            if read_evt is None or write_evt is None:
                err = self._get_last_error()
                raise OSError(
                    f"Failed to create Win32 HID overlapped event (Win32 error {err})"
                )
            return h_int, read_evt, write_evt
        except BaseException:
            for h in (read_evt, write_evt, h_int):
                if h is not None:
                    libs.kernel32.CloseHandle(h)
            raise

    def _reset_default_report_lengths(self) -> None:
        with self._state_lock:
            is_bt = self._info.connection_mode == "bluetooth"
            self._input_report_length = BT_INPUT_REPORT_SIZE if is_bt else USB_INPUT_REPORT_SIZE
            self._output_report_length = (
                BT_OUTPUT_REPORT_SIZES[0x39] if is_bt else USB_OUTPUT_REPORT_SIZE
            )
            self._feature_report_length = 64

    def _publish_and_init_session(self, session: _HidSession) -> OSError | None:
        with self._write_lock:
            self._bt_seq = 0
            self._bt_audio_pkt = 0
            with self._state_lock:
                self._session = session
                self._handle = session.handle
                self._read_event = session.read_event
                self._write_event = session.write_event
                self._hid = session.hid
                self._kernel32 = session.kernel32
                self._raw_imu_calibration = None
                self._closing = False
                session.published = True
                is_bt = self._info.connection_mode == "bluetooth"
            if is_bt:
                return self._init_bluetooth_session_locked(session)
        return None

    def open(self) -> None:
        if sys.platform != "win32" and self._injected_libs is None:
            raise RuntimeError("Win32HidTransport is only supported on Windows")
        with self._open_lock:
            self._open_locked()

    def _open_locked(self) -> None:
        self.close()
        libs = self._injected_libs or _load_win32_hid_libs()
        self._get_last_error = libs.get_last_error
        h_int, read_evt, write_evt = self._create_os_handles(libs)
        session = _HidSession(
            handle=h_int,
            read_event=read_evt,
            write_event=write_evt,
            hid=libs.hid,
            kernel32=libs.kernel32,
        )
        try:
            self._reset_default_report_lengths()
            self._query_report_lengths(handle=h_int, hid=libs.hid)
            self._set_num_input_buffers(_HID_INPUT_RING_BUFFERS, handle=h_int, hid=libs.hid)
            bt_disconnect_err = self._publish_and_init_session(session)
            if bt_disconnect_err is not None:
                self._close_session(session)
                raise bt_disconnect_err
            self._query_device_metadata()
            with self._state_lock:
                still_active = self._session is session and not self._closing
            if not still_active:
                raise OSError("DualSense HID device disconnected during open")
        except BaseException:
            if session.published:
                self._close_session(session)
            else:
                for h in (read_evt, write_evt, h_int):
                    libs.kernel32.CloseHandle(h)
            raise

    def _query_report_lengths(self, *, handle: int | None = None, hid: Any = None) -> None:
        if handle is None or hid is None:
            with self._state_lock:
                handle, hid = self._handle, self._hid
        if handle is None or hid is None:
            return
        caps = _read_hid_caps(handle, hid)
        if caps is None:
            return
        with self._state_lock:
            if caps.InputReportByteLength > 0:
                self._input_report_length = int(caps.InputReportByteLength)
            if caps.OutputReportByteLength > 0:
                self._output_report_length = int(caps.OutputReportByteLength)
            if caps.FeatureReportByteLength > 0:
                self._feature_report_length = int(caps.FeatureReportByteLength)

    def _set_num_input_buffers(
        self, num_buffers: int, *, handle: int | None = None, hid: Any = None
    ) -> None:
        if handle is None or hid is None:
            with self._state_lock:
                handle, hid = self._handle, self._hid
        if handle is None or hid is None:
            return
        set_bufs = getattr(hid, "HidD_SetNumInputBuffers", None)
        if set_bufs is None:
            return
        try:
            if not set_bufs(handle, num_buffers):
                logger.debug("HidD_SetNumInputBuffers(%d) returned False", num_buffers)
        except (OSError, ctypes.ArgumentError) as exc:
            logger.debug("HidD_SetNumInputBuffers(%d) failed: %s", num_buffers, exc)

    def _get_feature_raw_overlapped_locked(
        self, report_id: int, min_len: int
    ) -> tuple[bytes | None, int, int, bool, _HidSession | None]:
        with self._state_lock:
            session = self._session
            closing = self._closing
            feat_len = max(min_len, self._feature_report_length)
        if closing or session is None:
            return None, 6, 0, False, None
        handle, k32, write_evt = session.handle, session.kernel32, session.write_event
        buf = (ctypes.c_ubyte * feat_len)()
        buf[0] = report_id
        returned = wintypes.DWORD(0)
        if not k32.ResetEvent(write_evt):
            err = self._get_last_error()
            return None, err, feat_len, err in _DISCONNECT_ERRORS, session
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
        n_ret = int(returned.value)
        err = 0
        if not ok:
            err = self._get_last_error()
            if err == _ERROR_IO_PENDING:
                ok, n_ret, err = self._complete_overlapped(
                    handle, k32, ol, write_evt, _FEATURE_TIMEOUT_MS
                )
        if not ok:
            return None, err, feat_len, False, session
        if n_ret <= 0:
            return None, 0, feat_len, False, session
        return bytes(buf[: min(n_ret, feat_len)]), 0, feat_len, False, session

    def _get_feature_raw_overlapped(
        self, report_id: int, min_len: int
    ) -> tuple[bytes | None, int, int]:
        with self._write_lock:
            data, err, feat_len, reset_disc, session = self._get_feature_raw_overlapped_locked(
                report_id, min_len
            )
        if reset_disc and session is not None:
            self._close_session(session)
        return data, err, feat_len

    def _get_bt_feature_overlapped(self, report_id: int, min_len: int) -> tuple[bool, int, int]:
        data, err, feat_len = self._get_feature_raw_overlapped(report_id, min_len)
        return data is not None, err, feat_len

    def _get_feature_report_overlapped(self, report_id: int, min_len: int) -> bytes | None:
        """Read an overlapped HID Feature Report, verifying BT trailing CRC-32 when applicable."""
        data, _err, _feat_len = self._get_feature_raw_overlapped(report_id, min_len)
        if data is None or len(data) < min_len:
            return None
        if self.device_info.connection_mode == "bluetooth":
            verified = _extract_bt_feature(data, min_len)
            if verified is None:
                logger.debug("BT Feature 0x%02X failed CRC-32 verification", report_id)
            return verified
        return data

    def _parse_metadata_updates(self) -> dict[str, str]:
        updates: dict[str, str] = {}
        raw_09 = self._get_feature_report_overlapped(
            FEATURE_REPORT_PAIRING_ID, FEATURE_REPORT_PAIRING_SIZE
        )
        if raw_09 is not None:
            try:
                pairing = parse_feature_pairing_info(raw_09)
                if pairing.mac_address != _ZERO_MAC:
                    updates["mac_address"] = pairing.mac_address
            except ValueError as exc:
                logger.debug("Feature 0x09 parse skipped: %s", exc)
        raw_20 = self._get_feature_report_overlapped(
            FEATURE_REPORT_FIRMWARE_ID, FEATURE_REPORT_FIRMWARE_SIZE
        )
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

    def _query_device_metadata(self) -> None:
        """Best-effort query of Feature 0x09 (MAC), 0x20 (firmware), and USB 0x05 (IMU calib)."""
        updates = self._parse_metadata_updates()
        with self._state_lock:
            if updates:
                self._info = replace(self._info, **updates)  # type: ignore[arg-type]
            session = self._session
            is_bt = self._info.connection_mode == "bluetooth"
        if is_bt or session is None:
            return
        raw_05 = self._get_feature_report_overlapped(
            FEATURE_REPORT_CALIBRATION_ID, FEATURE_REPORT_CALIBRATION_SIZE
        )
        if raw_05 is not None and raw_05[0] == FEATURE_REPORT_CALIBRATION_ID:
            with self._state_lock:
                if self._session is session and not self._closing:
                    self._raw_imu_calibration = raw_05[:FEATURE_REPORT_CALIBRATION_SIZE]

    def _init_bluetooth_session_locked(self, session: _HidSession) -> OSError | None:
        # Reading Feature Report 0x05 via overlapped IOCTL_HID_GET_FEATURE switches BT DualSense
        # into enhanced 0x31 report mode (buffer >= max(41, Caps.FeatureReportByteLength)).
        data, err, feat_len, reset_disc, _ = self._get_feature_raw_overlapped_locked(
            FEATURE_REPORT_CALIBRATION_ID, FEATURE_REPORT_CALIBRATION_SIZE
        )
        if reset_disc:
            return OSError(f"BT Feature 0x05 ResetEvent failed (Win32 error {err})")
        if data is None:
            logger.warning(
                "BT Feature 0x05 enhanced-mode request failed (Win32 error %d, buf_len=%d)",
                err,
                feat_len,
            )
        elif (
            data[0] == FEATURE_REPORT_CALIBRATION_ID
            and (calib := _extract_bt_feature(data, FEATURE_REPORT_CALIBRATION_SIZE)) is not None
        ):
            with self._state_lock:
                if self._session is session and not self._closing:
                    self._raw_imu_calibration = calib
        # Clear PS5 Bluetooth boot lightbar fade animation once (Linux hid-playstation.c)
        raw = build_bt_output_report(OutputCommand(lightbar_fade_out=True), seq=self._bt_seq)
        try:
            ok, n_written, expected_len, w_err = self._write_raw_locked(raw)
        except OSError as exc:
            logger.debug("BT LIGHT_OUT init output failed: %s", exc)
            return exc
        if ok and n_written == expected_len:
            self._bt_seq = (self._bt_seq + 1) & 0x0F
            return None
        write_exc = OSError(
            f"HID WriteFile failed (Win32 error {w_err}, wrote {n_written}/{expected_len})"
        )
        logger.debug("BT LIGHT_OUT init output failed: %s", write_exc)
        with self._state_lock:
            still_connected = self._session is session and not self._closing
        if w_err in _DISCONNECT_ERRORS or not still_connected:
            return write_exc
        return None

    def _drain_active_reads(self, session: _HidSession) -> bool:
        deadline = time.monotonic() + self._close_drain_timeout_s
        while True:
            with self._io_cond:
                if session.active_reads <= 0:
                    return True
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._io_cond.wait(timeout=min(remaining, 0.02))
                still_reading = session.active_reads > 0
            if still_reading and session.kernel32 is not None:
                with contextlib.suppress(OSError):
                    session.kernel32.CancelIoEx(session.handle, None)

    def _collect_close_handles(self, session: _HidSession) -> tuple[int | None, ...]:
        with self._write_lock:
            drained = self._drain_active_reads(session)
            with self._io_cond:
                if drained:
                    return (session.handle, session.read_event, session.write_event)
                logger.error(
                    "Win32HidTransport.close() drain timed out with %d active read(s); "
                    "skipping CloseHandle on active device/read handles to avoid UAF",
                    session.active_reads,
                )
                return (session.write_event,)

    @staticmethod
    def _close_handles(k32: Any, handles: tuple[int | None, ...]) -> None:
        for h in handles:
            if h is not None:
                k32.CloseHandle(h)

    def _close_session(self, target_session: _HidSession | None = None) -> None:
        with self._state_lock:
            if self._closing:
                if target_session is not None and self._session is not target_session:
                    return
                while self._closing:
                    self._io_cond.wait(timeout=0.05)
                return
            session = self._session
            if session is None or (target_session is not None and session is not target_session):
                return
            self._closing = True
        try:
            if session.kernel32 is not None:
                with contextlib.suppress(OSError):
                    session.kernel32.CancelIoEx(session.handle, None)
            handles = self._collect_close_handles(session)
            self._close_handles(session.kernel32, handles)
        finally:
            with self._io_cond:
                if self._session is session:
                    self._session = None
                    self._handle = None
                    self._read_event = None
                    self._write_event = None
                    self._raw_imu_calibration = None
                self._closing = False
                self._io_cond.notify_all()

    def close(self) -> None:
        self._close_session(None)

    def _complete_overlapped(
        self, handle: int, k32: Any, ol: _Overlapped, event: int, timeout_ms: int
    ) -> tuple[bool, int, int]:
        if not handle or k32 is None:
            raise RuntimeError("Win32HidTransport handle is not open")
        clamped_ms = min(max(0, int(timeout_ms)), _MAX_WAIT_TIMEOUT_MS)
        transferred = wintypes.DWORD(0)
        wait_res = int(k32.WaitForSingleObject(event, clamped_ms))
        if wait_res == _WAIT_OBJECT_0:
            ok = bool(
                k32.GetOverlappedResult(
                    handle, ctypes.byref(ol), ctypes.byref(transferred), False
                )
            )
            err = 0 if ok else self._get_last_error()
            if ok or err != _ERROR_IO_INCOMPLETE:
                return ok, int(transferred.value), err
        elif wait_res == _WAIT_TIMEOUT:
            err = _WAIT_TIMEOUT
        elif wait_res == _WAIT_FAILED:
            err = self._get_last_error()
        else:
            err = wait_res
        # Must cancel and wait for completion before freeing buffer/OVERLAPPED!
        k32.CancelIoEx(handle, ctypes.byref(ol))
        reaped_ok = bool(
            k32.GetOverlappedResult(handle, ctypes.byref(ol), ctypes.byref(transferred), True)
        )
        if reaped_ok:
            return True, int(transferred.value), 0
        reaped_err = self._get_last_error()
        if reaped_err in _DISCONNECT_ERRORS:
            return False, 0, reaped_err
        return False, 0, err

    def _read_raw_once(
        self, handle: int, k32: Any, read_event: int, timeout_ms: int
    ) -> tuple[bytes | None, bool]:
        with self._state_lock:
            in_len = self._input_report_length
            is_bt = self._info.connection_mode == "bluetooth"
        expected = BT_INPUT_REPORT_SIZE if is_bt else USB_INPUT_REPORT_SIZE
        buf_size = max(expected, in_len)
        buf = (ctypes.c_ubyte * buf_size)()
        read_bytes = wintypes.DWORD(0)
        if not k32.ResetEvent(read_event):
            err = self._get_last_error()
            return None, err in _DISCONNECT_ERRORS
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

    def _read_one_packet(self, timeout_ms: int) -> tuple[InputState | None, bool]:
        with self._state_lock:
            session = self._session
            if self._closing or session is None:
                return None, False
        with session.read_lock:
            with self._state_lock:
                if self._closing or self._session is not session:
                    return None, False
                session.active_reads += 1
            try:
                raw_out, disconnected = self._read_raw_once(
                    session.handle, session.kernel32, session.read_event, timeout_ms
                )
            finally:
                with self._io_cond:
                    session.active_reads -= 1
                    self._io_cond.notify_all()
        if disconnected:
            self._close_session(session)
            return None, False
        if raw_out is None:
            return None, False
        return self._decode_input(raw_out), True

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        state, _got_raw = self._read_one_packet(timeout_ms)
        return state

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        """Wait for input, then drain queued HID FIFO packets (timeout=0) returning newest state."""
        latest, got_raw = self._read_one_packet(timeout_ms)
        if not got_raw or max_drain <= 1:
            return latest
        for _ in range(max_drain - 1):
            nxt, got_raw = self._read_one_packet(0)
            if not got_raw:
                break
            if nxt is not None:
                latest = nxt
        return latest

    def _decode_input(self, raw: bytes) -> InputState | None:
        if not raw:
            return None
        try:
            if self.device_info.connection_mode == "bluetooth":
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

    def _ensure_open_for_write(self) -> _HidSession:
        with self._state_lock:
            if self._closing or self._session is None:
                raise OSError("HID device is not open")
            return self._session

    def _write_raw_locked(self, raw: bytes) -> tuple[bool, int, int, int]:
        """Transmit raw HID report while holding self._write_lock (Windows padded WriteFile)."""
        with self._state_lock:
            session = self._session
            closing = self._closing
            out_len = self._output_report_length
        if closing or session is None:
            raise OSError("HID device is not open")
        handle, k32, write_evt = session.handle, session.kernel32, session.write_event
        # Windows HID WriteFile requires buffer length >= Caps.OutputReportByteLength
        # (e.g. 547 bytes on Windows BT HID even when sending 78B 0x31 or 142B 0x32).
        tx_bytes = raw.ljust(out_len, b"\x00")
        tx_buf = ctypes.create_string_buffer(tx_bytes, len(tx_bytes))
        written = wintypes.DWORD(0)
        if not k32.ResetEvent(write_evt):
            err = self._get_last_error()
            return False, 0, len(tx_bytes), err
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

    def _finish_write(
        self,
        ok: bool,
        n_written: int,
        expected_len: int,
        err: int,
        *,
        session: _HidSession,
    ) -> None:
        if not ok or n_written != expected_len:
            if err in _DISCONNECT_ERRORS:
                self._close_session(session)
            raise OSError(
                f"HID WriteFile failed (Win32 error {err}, wrote {n_written}/{expected_len})"
            )

    def send_output(self, command: OutputCommand) -> bytes:
        self._ensure_open_for_write()
        with self._write_lock:
            session = self._ensure_open_for_write()
            is_bt = self.device_info.connection_mode == "bluetooth"
            if is_bt:
                raw = build_bt_output_report(command, seq=self._bt_seq)
            else:
                raw = build_usb_output_report(command)
            ok, n_written, expected_len, err = self._write_raw_locked(raw)
            if is_bt and ok and n_written == expected_len:
                self._bt_seq = (self._bt_seq + 1) & 0x0F
        self._finish_write(ok, n_written, expected_len, err, session=session)
        return raw

    def prime_bt_audio(self) -> bytes:
        """Send mandatory 142B BT 0x32 init-prime report (seq=1, 0x90 0x3F + 47B state + CRC32)."""
        if self.device_info.connection_mode != "bluetooth":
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
            session = self._ensure_open_for_write()
            raw = build_bt_output_report(prime_cmd, seq=1, report_id=0x32, include_state=True)
            ok, n_written, expected_len, err = self._write_raw_locked(raw)
            if ok and n_written == expected_len:
                self._bt_seq = 2
                self._bt_audio_pkt = 0
        self._finish_write(ok, n_written, expected_len, err, session=session)
        return raw

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        """Send 142B BT 0x32 haptics frame (0x91 0x07 sync + 0x92 0x40 64B 3kHz int8 + CRC32)."""
        if self.device_info.connection_mode != "bluetooth":
            raise RuntimeError("send_bt_haptics is only valid on a Bluetooth DualSense connection")
        self._ensure_open_for_write()
        with self._write_lock:
            session = self._ensure_open_for_write()
            raw = build_bt_haptics_report(self._bt_seq, self._bt_audio_pkt, tlv_64b)
            ok, n_written, expected_len, err = self._write_raw_locked(raw)
            if ok and n_written == expected_len:
                self._bt_seq = (self._bt_seq + 1) & 0x0F
                self._bt_audio_pkt = (self._bt_audio_pkt + 1) & 0xFF
        self._finish_write(ok, n_written, expected_len, err, session=session)
        return raw
