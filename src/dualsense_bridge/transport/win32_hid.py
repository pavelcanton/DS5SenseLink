"""Native Windows HID enumeration and overlapped USB/BT transport via Win32 ctypes."""

from __future__ import annotations

import contextlib
import ctypes
import logging
import math
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from dualsense_bridge.protocol.constants import (
    AUDIO_CONTROL2_DEFAULT,
    AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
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
from dualsense_bridge.protocol.crc32 import extract_bt_feature_report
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
from dualsense_bridge.transport._win32_api import (
    _DISCONNECT_ERRORS,
    _FEATURE_DISCONNECT_ERRORS,
    _create_hid_os_handles,
    _execute_overlapped_io,
    _get_cached_win32_hid_libs,
    _validate_max_drain,
    _validate_timeout_ms,
    _Win32HidLibs,
)
from dualsense_bridge.transport._win32_enum import (
    _enumerate_dualsense_with_libs,
    _read_hid_caps,
    infer_connection_mode,
)
from dualsense_bridge.transport.base import DeviceInfo

_WRITE_TIMEOUT_MS = 250
_FEATURE_TIMEOUT_MS = 250
_IOCTL_HID_GET_FEATURE = 0x000B0192
_HID_INPUT_RING_BUFFERS = 2
_ZERO_MAC = "00:00:00:00:00:00"
_ALL_HANDLE_SLOTS: tuple[str, str, str] = ("handle", "read_event", "write_event")

logger = logging.getLogger(__name__)


def _write_succeeded(ok: bool, n_written: int, min_len: int, max_len: int) -> bool:
    """Validate Windows HID WriteFile completion (accepts raw report len or full padded len)."""
    return ok and min_len <= n_written <= max_len


def _format_expected_write_len(min_len: int, max_len: int) -> str:
    return f"{min_len}" if min_len == max_len else f"{min_len}..{max_len}"


def enumerate_dualsense_hid_devices() -> list[DeviceInfo]:
    """Discover Sony DualSense / Edge gamepad HID collections (sorted USB before Bluetooth)."""
    if sys.platform != "win32":
        return []
    return _enumerate_dualsense_with_libs(_get_cached_win32_hid_libs())


@dataclass(slots=True)
class _HidSession:
    """Per-open Win32 handle bundle — single source of truth for handles, I/O counts & reaping."""

    handle: int
    read_event: int
    write_event: int
    hid: Any
    kernel32: Any
    get_last_error: Callable[[], int]
    read_lock: threading.Lock = field(default_factory=threading.Lock)
    active_reads: int = 0
    active_writes: int = 0
    published: bool = False
    retiring: bool = False
    closed_slots: set[str] = field(default_factory=set)

    def slot_handle(self, slot: str) -> int:
        if slot == "handle":
            return self.handle
        if slot == "read_event":
            return self.read_event
        if slot == "write_event":
            return self.write_event
        raise ValueError(f"Unknown handle slot: {slot!r}")


class Win32HidTransport:
    """Non-blocking overlapped Windows HID transport for USB (0x01/0x02) & BT (0x31) DualSense."""

    _close_drain_timeout_s: float = 1.0

    def __init__(self, device_info: DeviceInfo, *, libs: _Win32HidLibs | None = None) -> None:
        if device_info.connection_mode not in ("usb", "bluetooth"):
            raise ValueError(
                "Win32HidTransport requires connection_mode 'usb' or 'bluetooth', "
                f"got {device_info.connection_mode!r}"
            )
        self._base_info = device_info
        self._info = device_info
        self._injected_libs = libs
        self._session: _HidSession | None = None
        self._opening_session: _HidSession | None = None
        self._open_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._io_cond = threading.Condition(self._state_lock)
        self._closing = False
        self._write_lock = threading.Lock()
        self._bt_seq = 0
        self._bt_audio_pkt = 0
        self._input_report_length, self._output_report_length, self._feature_report_length = (
            self._default_report_lengths(device_info.connection_mode == "bluetooth")
        )
        self._raw_imu_calibration: bytes | None = None

    @staticmethod
    def _default_report_lengths(is_bt: bool) -> tuple[int, int, int]:
        return (
            BT_INPUT_REPORT_SIZE if is_bt else USB_INPUT_REPORT_SIZE,
            BT_OUTPUT_REPORT_SIZES[0x39] if is_bt else USB_OUTPUT_REPORT_SIZE,
            64,
        )

    @property
    def device_info(self) -> DeviceInfo:
        with self._state_lock:
            return self._info

    def _is_session_usable_locked(self, session: _HidSession | None) -> bool:
        return session is not None and not (
            self._closing or session.retiring or session.closed_slots
        )

    @property
    def is_connected(self) -> bool:
        with self._state_lock:
            return self._is_session_usable_locked(self._session)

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

    def _cancel_session_io(self, session: _HidSession) -> None:
        with self._state_lock:
            can_cancel = session.kernel32 is not None and "handle" not in session.closed_slots
        if can_cancel:
            with contextlib.suppress(OSError):
                session.kernel32.CancelIoEx(session.handle, None)

    def _close_session_slots(self, session: _HidSession, slots: tuple[str, ...]) -> None:
        """Atomically claim and close handle slots under _state_lock (KI- & race-safe)."""
        k32 = session.kernel32
        if k32 is None:
            return
        for slot in slots:
            with self._state_lock:
                if slot in session.closed_slots:
                    continue
                session.closed_slots.add(slot)
            h = session.slot_handle(slot)
            closed_or_os_err = False
            try:
                k32.CloseHandle(h)
                closed_or_os_err = True
            except OSError as exc:
                logger.debug("CloseHandle(%s=%d) failed: %s", slot, h, exc)
                closed_or_os_err = True
            finally:
                if not closed_or_os_err:
                    # Non-OSError BaseException (e.g. KeyboardInterrupt) before CloseHandle
                    # finished: unclaim slot so a follow-up close() can still reap it.
                    with self._state_lock:
                        session.closed_slots.discard(slot)

    def _finish_session_io(self, session: _HidSession, *, is_read: bool) -> None:
        """Decrement active read/write count and reap deferred handles if session is retired."""
        reap_remaining = False
        with self._io_cond:
            if is_read:
                session.active_reads -= 1
            else:
                session.active_writes -= 1
            if (
                session.retiring
                and session.active_reads == 0
                and session.active_writes == 0
                and not (self._closing and self._session is session)
                and len(session.closed_slots) < len(_ALL_HANDLE_SLOTS)
            ):
                reap_remaining = True
            self._io_cond.notify_all()
        if reap_remaining:
            self._close_session_slots(session, _ALL_HANDLE_SLOTS)

    def _query_report_lengths(
        self, session: _HidSession, *, is_bt: bool
    ) -> tuple[int, int, int]:
        in_len, out_len, feat_len = self._default_report_lengths(is_bt)
        caps = _read_hid_caps(session.handle, session.hid)
        if caps is not None:
            if caps.InputReportByteLength > 0:
                in_len = int(caps.InputReportByteLength)
            if caps.OutputReportByteLength > 0:
                out_len = int(caps.OutputReportByteLength)
            if caps.FeatureReportByteLength > 0:
                feat_len = int(caps.FeatureReportByteLength)
        return in_len, out_len, feat_len

    @staticmethod
    def _set_num_input_buffers(session: _HidSession, num_buffers: int) -> None:
        set_bufs = getattr(session.hid, "HidD_SetNumInputBuffers", None)
        if set_bufs is None:
            return
        try:
            if not set_bufs(session.handle, num_buffers):
                logger.debug("HidD_SetNumInputBuffers(%d) returned False", num_buffers)
        except (OSError, ctypes.ArgumentError) as exc:
            logger.debug("HidD_SetNumInputBuffers(%d) failed: %s", num_buffers, exc)

    def _get_feature_raw_on_session(
        self, session: _HidSession, report_id: int, feat_len: int
    ) -> tuple[bytes | None, int, int, bool]:
        """Execute overlapped IOCTL_HID_GET_FEATURE on a session (no state mutation)."""
        buf = (ctypes.c_ubyte * feat_len)()
        buf[0] = report_id
        ok, n_ret, err, reset_failed = _execute_overlapped_io(
            handle=session.handle,
            k32=session.kernel32,
            event=session.write_event,
            timeout_ms=_FEATURE_TIMEOUT_MS,
            get_last_error=session.get_last_error,
            pinned_buf=buf,
            submit=lambda ol_ref: session.kernel32.DeviceIoControl(
                session.handle,
                _IOCTL_HID_GET_FEATURE,
                None,
                0,
                ctypes.byref(buf),
                feat_len,
                None,
                ol_ref,
            ),
        )
        if not ok:
            hard_disc = (
                err in _DISCONNECT_ERRORS if reset_failed else err in _FEATURE_DISCONNECT_ERRORS
            )
            return None, err, feat_len, hard_disc
        if n_ret <= 0:
            return None, 0, feat_len, False
        return bytes(buf[: min(n_ret, feat_len)]), 0, feat_len, False

    def _get_feature_raw_overlapped(
        self, report_id: int, min_len: int
    ) -> tuple[bytes | None, int, int]:
        with self._write_lock:
            with self._state_lock:
                session = self._session
                usable = self._is_session_usable_locked(session)
                feat_len = max(min_len, self._feature_report_length)
                if not usable or session is None:
                    return None, 6, 0
                session.active_writes += 1
            try:
                data, err, actual_len, hard_disc = self._get_feature_raw_on_session(
                    session, report_id, feat_len
                )
            finally:
                self._finish_session_io(session, is_read=False)
        if hard_disc:
            self._close_session(session)
        return data, err, actual_len

    def _get_feature_report_overlapped(self, report_id: int, min_len: int) -> bytes | None:
        """Read an overlapped HID Feature Report, verifying BT trailing CRC-32 when applicable."""
        data, _err, _feat_len = self._get_feature_raw_overlapped(report_id, min_len)
        if data is None or len(data) < min_len:
            return None
        if self._base_info.connection_mode == "bluetooth":
            verified = extract_bt_feature_report(data, min_len)
            if verified is None:
                logger.debug("BT Feature 0x%02X failed CRC-32 verification", report_id)
            return verified
        return data

    def _get_open_feature_report(
        self,
        session: _HidSession,
        report_id: int,
        min_len: int,
        *,
        feat_cap: int,
        is_bt: bool,
    ) -> tuple[bytes | None, bool]:
        data, _err, _actual_len, hard_disc = self._get_feature_raw_on_session(
            session, report_id, max(min_len, feat_cap)
        )
        if hard_disc:
            return None, True
        if data is None or len(data) < min_len:
            return None, False
        if is_bt:
            verified = extract_bt_feature_report(data, min_len)
            if verified is None:
                logger.debug("BT Feature 0x%02X failed CRC-32 verification", report_id)
            return verified, False
        return data, False

    @staticmethod
    def _decode_metadata_reports(
        raw_09: bytes | None, raw_20: bytes | None
    ) -> dict[str, str]:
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

    def _parse_metadata_updates(self) -> dict[str, str]:
        raw_09 = self._get_feature_report_overlapped(
            FEATURE_REPORT_PAIRING_ID, FEATURE_REPORT_PAIRING_SIZE
        )
        raw_20 = self._get_feature_report_overlapped(
            FEATURE_REPORT_FIRMWARE_ID, FEATURE_REPORT_FIRMWARE_SIZE
        )
        return self._decode_metadata_reports(raw_09, raw_20)

    def _query_device_metadata(self) -> None:
        """Best-effort query of Feature 0x09 (MAC), 0x20 (firmware), and USB 0x05 (IMU calib)."""
        with self._state_lock:
            session = self._session
            usable = self._is_session_usable_locked(session)
            is_bt = self._base_info.connection_mode == "bluetooth"
        if not usable or session is None:
            return
        updates = self._parse_metadata_updates()
        with self._state_lock:
            still_active = self._session is session and self._is_session_usable_locked(session)
            if updates and still_active:
                self._info = replace(self._info, **updates)  # type: ignore[arg-type]
        if is_bt or not still_active:
            return
        raw_05 = self._get_feature_report_overlapped(
            FEATURE_REPORT_CALIBRATION_ID, FEATURE_REPORT_CALIBRATION_SIZE
        )
        if raw_05 is not None and raw_05[0] == FEATURE_REPORT_CALIBRATION_ID:
            with self._state_lock:
                if self._session is session and self._is_session_usable_locked(session):
                    self._raw_imu_calibration = raw_05[:FEATURE_REPORT_CALIBRATION_SIZE]

    def _init_bluetooth_session_on(
        self, session: _HidSession, *, out_len: int, feat_cap: int
    ) -> tuple[bytes | None, int]:
        """Run BT Feature 0x05 enhanced-mode switch + LIGHT_OUT on an unpublished session."""
        data, err, feat_len, hard_disc = self._get_feature_raw_on_session(
            session,
            FEATURE_REPORT_CALIBRATION_ID,
            max(FEATURE_REPORT_CALIBRATION_SIZE, feat_cap),
        )
        if hard_disc:
            raise OSError(f"BT Feature 0x05 ResetEvent/IOCTL failed (Win32 error {err})")
        bt_calib: bytes | None = None
        if data is None:
            logger.warning(
                "BT Feature 0x05 enhanced-mode request failed (Win32 error %d, buf_len=%d)",
                err,
                feat_len,
            )
        elif (
            data[0] == FEATURE_REPORT_CALIBRATION_ID
            and (calib := extract_bt_feature_report(data, FEATURE_REPORT_CALIBRATION_SIZE))
            is not None
        ):
            bt_calib = calib

        with self._state_lock:
            if session.retiring:
                raise OSError("DualSense HID device disconnected during open")

        # Clear PS5 Bluetooth boot lightbar fade animation once (Linux hid-playstation.c)
        raw = build_bt_output_report(OutputCommand(lightbar_fade_out=True), seq=0)
        try:
            ok, n_written, min_len, max_len, w_err = self._write_raw_on_session(
                session, raw, out_len
            )
        except OSError as exc:
            logger.debug("BT LIGHT_OUT init output failed: %s", exc)
            raise
        if _write_succeeded(ok, n_written, min_len, max_len):
            return bt_calib, 1
        expected_desc = _format_expected_write_len(min_len, max_len)
        write_exc = OSError(
            f"HID WriteFile failed (Win32 error {w_err}, wrote {n_written}/{expected_desc})"
        )
        logger.debug("BT LIGHT_OUT init output failed: %s", write_exc)
        with self._state_lock:
            cancelled = session.retiring
        if w_err in _DISCONNECT_ERRORS or cancelled:
            raise write_exc
        return bt_calib, 0

    def _collect_open_metadata(
        self, session: _HidSession, *, feat_cap: int, is_bt: bool
    ) -> tuple[DeviceInfo, bytes | None]:
        """Query 0x09/0x20 (and USB 0x05) on an unpublished session from immutable baseline."""
        raw_09, disc_09 = self._get_open_feature_report(
            session,
            FEATURE_REPORT_PAIRING_ID,
            FEATURE_REPORT_PAIRING_SIZE,
            feat_cap=feat_cap,
            is_bt=is_bt,
        )
        if disc_09:
            raise OSError("DualSense HID device disconnected during open")
        raw_20, disc_20 = self._get_open_feature_report(
            session,
            FEATURE_REPORT_FIRMWARE_ID,
            FEATURE_REPORT_FIRMWARE_SIZE,
            feat_cap=feat_cap,
            is_bt=is_bt,
        )
        if disc_20:
            raise OSError("DualSense HID device disconnected during open")
        updates = self._decode_metadata_reports(raw_09, raw_20)
        fresh_info = (
            replace(self._base_info, **updates)  # type: ignore[arg-type]
            if updates
            else self._base_info
        )
        if is_bt:
            return fresh_info, None
        raw_05, disc_05 = self._get_open_feature_report(
            session,
            FEATURE_REPORT_CALIBRATION_ID,
            FEATURE_REPORT_CALIBRATION_SIZE,
            feat_cap=feat_cap,
            is_bt=False,
        )
        if disc_05:
            raise OSError("DualSense HID device disconnected during open")
        usb_calib = (
            raw_05[:FEATURE_REPORT_CALIBRATION_SIZE]
            if raw_05 is not None and raw_05[0] == FEATURE_REPORT_CALIBRATION_ID
            else None
        )
        return fresh_info, usb_calib

    def open(self) -> None:
        if sys.platform != "win32" and self._injected_libs is None:
            raise RuntimeError("Win32HidTransport is only supported on Windows")
        with self._open_lock:
            self._open_locked()

    def _open_locked(self) -> None:
        self.close()
        libs = self._injected_libs or _get_cached_win32_hid_libs()
        h_int, read_evt, write_evt = _create_hid_os_handles(
            self._base_info.path, libs, libs.get_last_error
        )
        session = _HidSession(
            handle=h_int,
            read_event=read_evt,
            write_event=write_evt,
            hid=libs.hid,
            kernel32=libs.kernel32,
            get_last_error=libs.get_last_error,
        )
        with self._state_lock:
            self._opening_session = session
        try:
            is_bt = self._base_info.connection_mode == "bluetooth"
            in_len, out_len, feat_len = self._query_report_lengths(session, is_bt=is_bt)
            self._set_num_input_buffers(session, _HID_INPUT_RING_BUFFERS)
            bt_calib: bytes | None = None
            bt_seq = 0
            if is_bt:
                bt_calib, bt_seq = self._init_bluetooth_session_on(
                    session, out_len=out_len, feat_cap=feat_len
                )
            fresh_info, usb_calib = self._collect_open_metadata(
                session, feat_cap=feat_len, is_bt=is_bt
            )
            fresh_calib = bt_calib if is_bt else usb_calib
            with self._write_lock, self._state_lock:
                if session.retiring or self._opening_session is not session:
                    raise OSError("DualSense HID device disconnected during open")
                self._opening_session = None
                self._input_report_length = in_len
                self._output_report_length = out_len
                self._feature_report_length = feat_len
                self._info = fresh_info
                self._raw_imu_calibration = fresh_calib
                self._bt_seq = bt_seq
                self._bt_audio_pkt = 0
                self._closing = False
                session.published = True
                self._session = session
        except BaseException:
            with self._state_lock:
                if self._opening_session is session:
                    self._opening_session = None
                session.retiring = True
            if session.published:
                self._close_session(session)
            else:
                self._close_session_slots(session, ("read_event", "write_event", "handle"))
            raise

    def _drain_session_io(self, session: _HidSession) -> tuple[bool, bool]:
        """Wait up to _close_drain_timeout_s for all in-flight reads and writes to exit."""
        deadline = time.monotonic() + self._close_drain_timeout_s
        while True:
            with self._io_cond:
                reads_done = session.active_reads <= 0
                writes_done = session.active_writes <= 0
                if reads_done and writes_done:
                    return True, True
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return reads_done, writes_done
                self._io_cond.wait(timeout=min(remaining, 0.02))
                still_busy = session.active_reads > 0 or session.active_writes > 0
            if still_busy:
                self._cancel_session_io(session)

    def _collect_close_slots(self, session: _HidSession) -> tuple[str, ...]:
        reads_done, writes_done = self._drain_session_io(session)
        if reads_done and writes_done:
            return _ALL_HANDLE_SLOTS
        with self._io_cond:
            n_reads = session.active_reads
            n_writes = session.active_writes
        if not writes_done and not reads_done:
            logger.error(
                "Win32HidTransport.close() drain timed out with %d active read(s) and "
                "%d active write(s); skipping CloseHandle on active handles to avoid UAF",
                n_reads,
                n_writes,
            )
            return ()
        if not writes_done:
            logger.error(
                "Win32HidTransport.close() write drain timed out with %d active write(s); "
                "skipping CloseHandle on active device/write handles to avoid UAF",
                n_writes,
            )
            return ("read_event",)
        logger.error(
            "Win32HidTransport.close() drain timed out with %d active read(s); "
            "skipping CloseHandle on active device/read handles to avoid UAF",
            n_reads,
        )
        return ("write_event",)

    def _close_session(self, target_session: _HidSession | None = None) -> None:
        opening_to_cancel: _HidSession | None = None
        session: _HidSession | None = None
        with self._state_lock:
            if target_session is None and self._opening_session is not None:
                self._opening_session.retiring = True
                opening_to_cancel = self._opening_session
            observed = self._session
            while self._closing:
                if target_session is not None and self._session is not target_session:
                    break
                self._io_cond.wait(timeout=0.05)
                if self._session is not observed:
                    break
            else:
                candidate = self._session
                if candidate is not None and (
                    target_session is None or candidate is target_session
                ):
                    self._closing = True
                    candidate.retiring = True
                    session = candidate
        if opening_to_cancel is not None:
            self._cancel_session_io(opening_to_cancel)
        if session is None:
            return
        close_done = False
        try:
            self._cancel_session_io(session)
            slots = self._collect_close_slots(session)
            self._close_session_slots(session, slots)
            close_done = True
        finally:
            extra_reap = False
            with self._io_cond:
                if close_done and self._session is session:
                    self._session = None
                    self._raw_imu_calibration = None
                    if (
                        session.active_reads == 0
                        and session.active_writes == 0
                        and len(session.closed_slots) < len(_ALL_HANDLE_SLOTS)
                    ):
                        extra_reap = True
                self._closing = False
                self._io_cond.notify_all()
            if extra_reap:
                self._close_session_slots(session, _ALL_HANDLE_SLOTS)

    def close(self) -> None:
        self._close_session(None)

    def _read_raw_once(
        self, session: _HidSession, timeout_ms: int
    ) -> tuple[bytes | None, bool]:
        clamped_ms = _validate_timeout_ms(timeout_ms)
        with self._state_lock:
            in_len = self._input_report_length
        is_bt = self._base_info.connection_mode == "bluetooth"
        expected = BT_INPUT_REPORT_SIZE if is_bt else USB_INPUT_REPORT_SIZE
        buf_size = max(expected, in_len)
        buf = (ctypes.c_ubyte * buf_size)()
        ok, n_read, err, _reset_failed = _execute_overlapped_io(
            handle=session.handle,
            k32=session.kernel32,
            event=session.read_event,
            timeout_ms=clamped_ms,
            get_last_error=session.get_last_error,
            pinned_buf=buf,
            submit=lambda ol_ref: session.kernel32.ReadFile(
                session.handle, ctypes.byref(buf), buf_size, None, ol_ref
            ),
        )
        if not ok:
            return None, err in _DISCONNECT_ERRORS
        if n_read <= 0:
            return None, False
        return bytes(buf[: min(n_read, buf_size)]), False

    def _read_one_packet(self, timeout_ms: int) -> tuple[InputState | None, bool]:
        with self._state_lock:
            session = self._session
            if not self._is_session_usable_locked(session) or session is None:
                return None, False
        with session.read_lock:
            with self._state_lock:
                if self._session is not session or not self._is_session_usable_locked(session):
                    return None, False
                session.active_reads += 1
            try:
                raw_out, disconnected = self._read_raw_once(session, timeout_ms)
            finally:
                self._finish_session_io(session, is_read=True)
        if disconnected:
            self._close_session(session)
            return None, False
        if raw_out is None:
            return None, False
        return self._decode_input(raw_out), True

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        clamped_ms = _validate_timeout_ms(timeout_ms)
        state, _got_raw = self._read_one_packet(clamped_ms)
        return state

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        """Wait for gameplay input up to deadline, then drain queued FIFO packets non-blocking."""
        clamped_ms = _validate_timeout_ms(timeout_ms)
        drain_limit = _validate_max_drain(max_drain)
        deadline = time.monotonic() + (clamped_ms / 1000.0)
        latest: InputState | None = None
        reads = 0
        while reads < drain_limit:
            if latest is None:
                if reads == 0:
                    wait_ms = clamped_ms
                else:
                    remaining_ms = math.ceil((deadline - time.monotonic()) * 1000.0)
                    wait_ms = min(clamped_ms, max(0, remaining_ms))
            else:
                wait_ms = 0
            nxt, got_raw = self._read_one_packet(wait_ms)
            reads += 1
            if not got_raw:
                break
            if nxt is not None:
                latest = nxt
        return latest

    def _decode_input(self, raw: bytes) -> InputState | None:
        if not raw:
            return None
        try:
            if self._base_info.connection_mode == "bluetooth":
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

    def _begin_write_locked(self) -> tuple[_HidSession, int]:
        """Validate open session and increment active_writes under _state_lock."""
        with self._state_lock:
            session = self._session
            if not self._is_session_usable_locked(session) or session is None:
                raise OSError("HID device is not open")
            session.active_writes += 1
            return session, self._output_report_length

    def _write_raw_on_session(
        self, session: _HidSession, raw: bytes, out_len: int
    ) -> tuple[bool, int, int, int, int]:
        """Transmit raw HID report via overlapped WriteFile with fail-fast & short-report check."""
        min_len = len(raw)
        if out_len > 0 and min_len > out_len:
            raise OSError(
                f"HID output report length ({min_len}B) exceeds device "
                f"Caps.OutputReportByteLength ({out_len}B)"
            )
        # Windows HID WriteFile requires buffer length >= Caps.OutputReportByteLength
        # (e.g. 547 bytes on Windows BT HID even when sending 78B 0x31 or 142B 0x32).
        tx_bytes = raw.ljust(out_len, b"\x00") if out_len > min_len else raw
        max_len = len(tx_bytes)
        tx_buf = ctypes.create_string_buffer(tx_bytes, max_len)
        ok, n_written, err, _reset_failed = _execute_overlapped_io(
            handle=session.handle,
            k32=session.kernel32,
            event=session.write_event,
            timeout_ms=_WRITE_TIMEOUT_MS,
            get_last_error=session.get_last_error,
            pinned_buf=tx_buf,
            submit=lambda ol_ref: session.kernel32.WriteFile(
                session.handle, tx_buf, max_len, None, ol_ref
            ),
        )
        return ok, n_written, min_len, max_len, err

    def _finish_write(
        self,
        ok: bool,
        n_written: int,
        min_len: int,
        max_len: int,
        err: int,
        *,
        session: _HidSession,
    ) -> None:
        if not _write_succeeded(ok, n_written, min_len, max_len):
            if err in _DISCONNECT_ERRORS:
                self._close_session(session)
            expected_desc = _format_expected_write_len(min_len, max_len)
            raise OSError(
                f"HID WriteFile failed (Win32 error {err}, wrote {n_written}/{expected_desc})"
            )

    def send_output(self, command: OutputCommand) -> bytes:
        with self._state_lock:
            if not self._is_session_usable_locked(self._session):
                raise OSError("HID device is not open")
        with self._write_lock:
            session, out_len = self._begin_write_locked()
            try:
                is_bt = self._base_info.connection_mode == "bluetooth"
                if is_bt:
                    raw = build_bt_output_report(command, seq=self._bt_seq)
                else:
                    raw = build_usb_output_report(command)
                ok, n_written, min_len, max_len, err = self._write_raw_on_session(
                    session, raw, out_len
                )
                if is_bt and _write_succeeded(ok, n_written, min_len, max_len):
                    self._bt_seq = (self._bt_seq + 1) & 0x0F
            finally:
                self._finish_session_io(session, is_read=False)
        self._finish_write(ok, n_written, min_len, max_len, err, session=session)
        return raw

    def prime_bt_audio(self) -> bytes:
        """Send mandatory 142B BT 0x32 init-prime report with monotonic seq & unlock flags."""
        if self._base_info.connection_mode != "bluetooth":
            raise RuntimeError("prime_bt_audio is only valid on a Bluetooth DualSense connection")
        with self._state_lock:
            if not self._is_session_usable_locked(self._session):
                raise OSError("HID device is not open")
        prime_cmd = OutputCommand(
            speaker_volume=0,
            headphone_volume=0x7F,
            audio_control=AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
            audio_control2=AUDIO_CONTROL2_DEFAULT,
            motor_power_reduction=0,
            haptic_lpf=True,
        )
        with self._write_lock:
            session, out_len = self._begin_write_locked()
            try:
                raw = build_bt_output_report(
                    prime_cmd, seq=self._bt_seq, report_id=0x32, include_state=True
                )
                ok, n_written, min_len, max_len, err = self._write_raw_on_session(
                    session, raw, out_len
                )
                if _write_succeeded(ok, n_written, min_len, max_len):
                    self._bt_seq = (self._bt_seq + 1) & 0x0F
                    self._bt_audio_pkt = 0
            finally:
                self._finish_session_io(session, is_read=False)
        self._finish_write(ok, n_written, min_len, max_len, err, session=session)
        return raw

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        """Send 142B BT 0x32 haptics frame (0x91 0x07 sync + 0x92 0x40 64B 3kHz int8 + CRC32)."""
        if self._base_info.connection_mode != "bluetooth":
            raise RuntimeError("send_bt_haptics is only valid on a Bluetooth DualSense connection")
        with self._state_lock:
            if not self._is_session_usable_locked(self._session):
                raise OSError("HID device is not open")
        with self._write_lock:
            session, out_len = self._begin_write_locked()
            try:
                raw = build_bt_haptics_report(self._bt_seq, self._bt_audio_pkt, tlv_64b)
                ok, n_written, min_len, max_len, err = self._write_raw_on_session(
                    session, raw, out_len
                )
                if _write_succeeded(ok, n_written, min_len, max_len):
                    self._bt_seq = (self._bt_seq + 1) & 0x0F
                    self._bt_audio_pkt = (self._bt_audio_pkt + 1) & 0xFF
            finally:
                self._finish_session_io(session, is_read=False)
        self._finish_write(ok, n_written, min_len, max_len, err, session=session)
        return raw


__all__ = [
    "Win32HidTransport",
    "enumerate_dualsense_hid_devices",
    "infer_connection_mode",
]
