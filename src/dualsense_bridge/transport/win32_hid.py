"""Native Windows HID enumeration and overlapped USB/BT transport via Win32 ctypes."""

from __future__ import annotations

import ctypes
import logging
import math
import re
import struct
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

from dualsense_bridge.protocol import reports as _reports_mod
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
    parse_usb_input_report,
)
from dualsense_bridge.transport._win32_api import (
    _DISCONNECT_ERRORS,
    _create_hid_os_handles,
    _get_cached_win32_hid_libs,
    _validate_max_drain,
    _validate_timeout_ms,
    _Win32HidLibs,
    supports_feature_report_id,
)
from dualsense_bridge.transport._win32_enum import (
    _decode_metadata_reports,
    _enumerate_dualsense_with_libs,
    _read_hid_caps,
    _verify_feature_bytes,
    infer_connection_mode,
)
from dualsense_bridge.transport._win32_session import (
    _IOCTL_HID_GET_FEATURE,
    _cancel_session_io,
    _finish_session_io,
    _HandleSlot,
    _HidSession,
    _reap_retiring_sessions,
    _record_io_outcome,
    _retire_unpublished_session,
    _session_get_feature_raw,
    _session_read_raw,
    _session_write_raw,
)
from dualsense_bridge.transport.base import DeviceInfo

_HID_INPUT_RING_BUFFERS = 2
_DS5_DONGLE_CONFIG_ID = 0xF7
_DS5_DONGLE_VERSION_ID = 0xF8
_DS5_DONGLE_TELEMETRY_ID = 0xF9
_DS5_DONGLE_MIN_CONFIG_LEN = 31
_DS5_DONGLE_CONFIG_V5 = 5
_DS5_DONGLE_POLL_INTERVAL_S = 1.0
_DS5_DONGLE_WEAK_RSSI_DBM = -78
_DS5_DONGLE_MIN_FW = (0, 8, 0)
_SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class _FallbackDS5DongleSnapshot:
    detected: bool = False
    feature_0xf8_supported: bool = False
    firmware_version: str = ""
    config_version: int | None = None
    rssi_dbm: int | None = None
    lock_volume: int | None = None
    trigger_reduce: int | None = None
    mic_select: int | None = None
    speaker_select: int | None = None
    mic_active: bool = False
    speaker_active: bool = False
    warnings: tuple[str, ...] = ()

    def to_public_dict(self) -> dict[str, object]:
        return {
            "detected": self.detected,
            "feature_0xf8_supported": self.feature_0xf8_supported,
            "firmware_version": self.firmware_version,
            "config_version": self.config_version,
            "rssi_dbm": self.rssi_dbm,
            "lock_volume": self.lock_volume,
            "trigger_reduce": self.trigger_reduce,
            "mic_select": self.mic_select,
            "speaker_select": self.speaker_select,
            "mic_active": self.mic_active,
            "speaker_active": self.speaker_active,
            "warnings": list(self.warnings),
        }


def _make_dongle_snapshot(**kwargs: Any) -> Any:
    cls = getattr(_reports_mod, "DS5DongleSnapshot", _FallbackDS5DongleSnapshot)
    return cls(**kwargs)


def _parse_dongle_version_bytes(raw: bytes) -> str:
    fn = getattr(_reports_mod, "parse_ds5_dongle_version", None)
    if callable(fn):
        try:
            return str(fn(raw))
        except ValueError:
            return ""
    if len(raw) < 2 or raw[0] != _DS5_DONGLE_VERSION_ID:
        return ""
    body = raw[1:].split(b"\x00", 1)[0]
    cleaned = "".join(chr(b) for b in body if 0x20 <= b <= 0x7E).strip()
    return cleaned[:32]


def _parse_dongle_config_bytes(raw: bytes) -> dict[str, int | None]:
    fn = getattr(_reports_mod, "parse_ds5_dongle_config", None)
    if callable(fn):
        try:
            res: dict[str, int | None] = fn(raw)
            return res
        except ValueError:
            return {"config_version": None}
    if len(raw) < 2 or raw[0] != _DS5_DONGLE_CONFIG_ID:
        return {"config_version": None}
    body = raw[1:]
    cfg_ver = int(body[0])
    if cfg_ver != _DS5_DONGLE_CONFIG_V5 or len(body) < _DS5_DONGLE_MIN_CONFIG_LEN:
        return {
            "config_version": cfg_ver,
            "lock_volume": None,
            "trigger_reduce": None,
            "mic_select": None,
            "speaker_select": None,
        }
    return {
        "config_version": cfg_ver,
        "mic_select": int(body[15]),
        "speaker_select": int(body[16]),
        "trigger_reduce": int(body[18]),
        "lock_volume": int(body[19]),
    }


def _parse_dongle_telemetry_bytes(raw: bytes) -> tuple[int, bool, bool] | None:
    fn = getattr(_reports_mod, "parse_ds5_dongle_telemetry", None)
    if callable(fn):
        try:
            parsed: tuple[int, bool, bool] = fn(raw)
            return parsed
        except ValueError:
            return None
    if len(raw) < 2 or raw[0] != _DS5_DONGLE_TELEMETRY_ID:
        return None
    rssi = int(struct.unpack_from("<b", raw, 1)[0])
    flags = int(raw[2]) if len(raw) >= 3 else 0
    valid_flags = (flags & 0x80) != 0
    return rssi, (bool(flags & 0x01) if valid_flags else False), (
        bool(flags & 0x02) if valid_flags else False
    )


def _compute_dongle_warnings(
    *, fw: str, rssi: int | None, lock_vol: int | None, trig_red: int | None,
    mic_sel: int | None, spk_sel: int | None,
) -> tuple[str, ...]:
    fn = getattr(_reports_mod, "compute_ds5_dongle_warnings", None)
    if callable(fn):
        res: tuple[str, ...] = tuple(
            fn(
                firmware_version=fw, rssi_dbm=rssi, lock_volume=lock_vol,
                trigger_reduce=trig_red, mic_select=mic_sel, speaker_select=spk_sel,
            )
        )
        return res
    warns: list[str] = []
    if lock_vol is not None and lock_vol > 0:
        warns.append("DONGLE_LOCK_VOLUME")
    if trig_red is not None and trig_red > 0:
        warns.append("DONGLE_TRIGGER_REDUCE")
    if mic_sel is not None and mic_sel != 0:
        warns.append("DONGLE_FORCED_MIC")
    if spk_sel is not None and spk_sel != 0:
        warns.append("DONGLE_FORCED_SPEAKER")
    if (m := _SEMVER_RE.search(fw)) is not None and (
        (int(m[1]), int(m[2]), int(m[3])) < _DS5_DONGLE_MIN_FW
    ):
        warns.append("DONGLE_OUTDATED_FW")
    if rssi is not None and -127 <= rssi < _DS5_DONGLE_WEAK_RSSI_DBM:
        warns.append("DONGLE_WEAK_RSSI")
    return tuple(warns)


def enumerate_dualsense_hid_devices() -> list[DeviceInfo]:
    """Discover Sony DualSense / Edge gamepad HID collections (sorted USB before Bluetooth)."""
    if sys.platform != "win32":
        return []
    return _enumerate_dualsense_with_libs(_get_cached_win32_hid_libs())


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
        self._retiring_sessions: list[_HidSession] = []
        self._open_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._io_cond = threading.Condition(self._state_lock)
        self._bt_seq = 0
        self._bt_audio_pkt = 0
        self._input_report_length, self._output_report_length, self._feature_report_length = (
            self._default_report_lengths(device_info.connection_mode == "bluetooth")
        )
        self._raw_imu_calibration: bytes | None = None
        self._ds5_dongle: Any = _make_dongle_snapshot()
        self._last_dongle_poll_ts: float = -1e9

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
            session.retiring
            or session.closing
            or session.closed_slots
            or session.quarantined_slots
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
    def ds5_dongle_snapshot(self) -> Any:
        with self._state_lock:
            return self._ds5_dongle

    @property
    def output_report_length(self) -> int:
        with self._state_lock:
            return self._output_report_length

    @property
    def feature_report_length(self) -> int:
        with self._state_lock:
            return self._feature_report_length

    def _quarantine_orphaned_session(
        self, session: _HidSession, event_slot: _HandleSlot
    ) -> None:
        """Quarantine device + event handles after an interrupted IRP reap to prevent UAF."""
        with self._io_cond:
            session.retiring = True
            session.quarantined_slots.add("handle")
            session.quarantined_slots.add(event_slot)
            if self._session is session:
                self._session = None
                self._raw_imu_calibration = None
            if self._opening_session is session:
                self._opening_session = None
            if not session.is_fully_reaped() and session not in self._retiring_sessions:
                self._retiring_sessions.append(session)
            self._io_cond.notify_all()

    def _check_open_not_retiring(self, session: _HidSession) -> None:
        with self._state_lock:
            if session.retiring or self._opening_session is not session:
                raise OSError("DualSense HID device disconnected during open")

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

    def _get_feature_raw_overlapped(
        self, report_id: int, min_len: int
    ) -> tuple[bytes | None, int, int]:
        with self._state_lock:
            session = self._session
            if not self._is_session_usable_locked(session) or session is None:
                return None, 6, 0
        with session.write_lock:
            with self._state_lock:
                if self._session is not session or not self._is_session_usable_locked(session):
                    return None, 6, 0
                feat_len = max(min_len, self._feature_report_length)
                session.active_writes += 1
            try:
                data, err, actual_len, hard_disc = _session_get_feature_raw(
                    session,
                    report_id,
                    feat_len,
                    ioctl_code=_IOCTL_HID_GET_FEATURE,
                    on_orphan=lambda: self._quarantine_orphaned_session(session, "write_event"),
                )
            finally:
                _finish_session_io(
                    session,
                    is_read=False,
                    io_cond=self._io_cond,
                    retiring_sessions=self._retiring_sessions,
                )
        if hard_disc:
            self._close_session(session)
        return data, err, actual_len

    def _get_feature_report_overlapped(self, report_id: int, min_len: int) -> bytes | None:
        """Read an overlapped HID Feature Report, verifying BT trailing CRC-32 when applicable."""
        data, _err, _feat_len = self._get_feature_raw_overlapped(report_id, min_len)
        return _verify_feature_bytes(
            data, report_id, min_len, is_bt=self._base_info.connection_mode == "bluetooth"
        )

    def _get_open_feature_report(
        self,
        session: _HidSession,
        report_id: int,
        min_len: int,
        *,
        feat_cap: int,
        is_bt: bool,
    ) -> bytes | None:
        self._check_open_not_retiring(session)
        data, _err, _actual_len, hard_disc = _session_get_feature_raw(
            session,
            report_id,
            max(min_len, feat_cap),
            ioctl_code=_IOCTL_HID_GET_FEATURE,
            on_orphan=lambda: self._quarantine_orphaned_session(session, "write_event"),
        )
        self._check_open_not_retiring(session)
        if hard_disc:
            raise OSError("DualSense HID device disconnected during open")
        return _verify_feature_bytes(data, report_id, min_len, is_bt=is_bt)

    def _probe_open_ds5_dongle(
        self, session: _HidSession, *, feat_cap: int, is_bt: bool
    ) -> Any:
        """Read-only DS5Dongle 0xF8/0xF7/0xF9 probe gated strictly by HidP_GetValueCaps(0xF8)."""
        if is_bt or not supports_feature_report_id(
            session.handle, session.hid, _DS5_DONGLE_VERSION_ID
        ):
            return _make_dongle_snapshot(detected=False, feature_0xf8_supported=False)
        raw_f8 = self._get_open_feature_report(
            session, _DS5_DONGLE_VERSION_ID, 2, feat_cap=feat_cap, is_bt=False
        )
        fw = _parse_dongle_version_bytes(raw_f8) if raw_f8 is not None else ""
        raw_f7 = self._get_open_feature_report(
            session, _DS5_DONGLE_CONFIG_ID, 2, feat_cap=feat_cap, is_bt=False
        )
        cfg = _parse_dongle_config_bytes(raw_f7) if raw_f7 is not None else {}
        raw_f9 = self._get_open_feature_report(
            session, _DS5_DONGLE_TELEMETRY_ID, 3, feat_cap=feat_cap, is_bt=False
        )
        tel = _parse_dongle_telemetry_bytes(raw_f9) if raw_f9 is not None else None
        rssi, mic_act, spk_act = tel if tel is not None else (None, False, False)
        warns = _compute_dongle_warnings(
            fw=fw, rssi=rssi, lock_vol=cfg.get("lock_volume"),
            trig_red=cfg.get("trigger_reduce"), mic_sel=cfg.get("mic_select"),
            spk_sel=cfg.get("speaker_select"),
        )
        return _make_dongle_snapshot(
            detected=True, feature_0xf8_supported=True, firmware_version=fw,
            config_version=cfg.get("config_version"), rssi_dbm=rssi,
            lock_volume=cfg.get("lock_volume"), trigger_reduce=cfg.get("trigger_reduce"),
            mic_select=cfg.get("mic_select"), speaker_select=cfg.get("speaker_select"),
            mic_active=mic_act, speaker_active=spk_act, warnings=warns,
        )

    @staticmethod
    def _coerce_poll_now(now: float | None) -> float:
        if now is None:
            return time.monotonic()
        if isinstance(now, bool) or not isinstance(now, (int, float)):
            raise ValueError(f"now must be numeric, got {type(now).__name__}")
        try:
            ts = float(now)
        except OverflowError as exc:
            raise ValueError("now exceeds float range") from exc
        if not math.isfinite(ts):
            raise ValueError("now must be finite")
        return ts

    def poll_ds5_dongle_telemetry(self, *, now: float | None = None) -> Any:
        """Rate-limited 1Hz read-only 0xF9 RSSI/audio poll (0 transfers on Sony DualSense)."""
        ts = self._coerce_poll_now(now)
        with self._state_lock:
            cur = self._ds5_dongle
            if not cur.feature_0xf8_supported or not self._is_session_usable_locked(self._session):
                return cur
            if (ts - self._last_dongle_poll_ts) < _DS5_DONGLE_POLL_INTERVAL_S:
                return cur
            self._last_dongle_poll_ts = ts
        raw_f9 = self._get_feature_report_overlapped(_DS5_DONGLE_TELEMETRY_ID, 3)
        tel = _parse_dongle_telemetry_bytes(raw_f9) if raw_f9 is not None else None
        if tel is None:
            return self.ds5_dongle_snapshot
        rssi, mic_act, spk_act = tel
        with self._state_lock:
            cur = self._ds5_dongle
            if not cur.feature_0xf8_supported:
                return cur
            warns = _compute_dongle_warnings(
                fw=cur.firmware_version, rssi=rssi, lock_vol=cur.lock_volume,
                trig_red=cur.trigger_reduce, mic_sel=cur.mic_select, spk_sel=cur.speaker_select,
            )
            self._ds5_dongle = _make_dongle_snapshot(
                detected=True, feature_0xf8_supported=True,
                firmware_version=cur.firmware_version, config_version=cur.config_version,
                rssi_dbm=rssi, lock_volume=cur.lock_volume, trigger_reduce=cur.trigger_reduce,
                mic_select=cur.mic_select, speaker_select=cur.speaker_select,
                mic_active=mic_act, speaker_active=spk_act, warnings=warns,
            )
            return self._ds5_dongle

    def _init_bluetooth_session_on(
        self, session: _HidSession, *, out_len: int, feat_cap: int
    ) -> tuple[bytes | None, int]:
        """Run BT Feature 0x05 enhanced-mode switch + LIGHT_OUT on an unpublished session."""
        def _on_orphan() -> None:
            self._quarantine_orphaned_session(session, "write_event")

        self._check_open_not_retiring(session)
        data, err, feat_len, hard_disc = _session_get_feature_raw(
            session,
            FEATURE_REPORT_CALIBRATION_ID,
            max(FEATURE_REPORT_CALIBRATION_SIZE, feat_cap),
            on_orphan=_on_orphan,
        )
        self._check_open_not_retiring(session)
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

        # Clear PS5 Bluetooth boot lightbar fade animation once (Linux hid-playstation.c)
        raw = build_bt_output_report(OutputCommand(lightbar_fade_out=True), seq=0)
        try:
            ok, w_err, fail_msg = _session_write_raw(session, raw, out_len, on_orphan=_on_orphan)
        except OSError as exc:
            logger.debug("BT LIGHT_OUT init output failed: %s", exc)
            raise
        self._check_open_not_retiring(session)
        if ok:
            return bt_calib, 1
        logger.debug("BT LIGHT_OUT init output failed: %s", fail_msg)
        if w_err in _DISCONNECT_ERRORS:
            raise OSError(fail_msg)
        return bt_calib, 0

    def _collect_open_metadata(
        self, session: _HidSession, *, feat_cap: int, is_bt: bool
    ) -> tuple[DeviceInfo, bytes | None]:
        """Query 0x09/0x20 (and USB 0x05) on an unpublished session from immutable baseline."""
        raw_09 = self._get_open_feature_report(
            session, FEATURE_REPORT_PAIRING_ID, FEATURE_REPORT_PAIRING_SIZE,
            feat_cap=feat_cap, is_bt=is_bt,
        )
        raw_20 = self._get_open_feature_report(
            session, FEATURE_REPORT_FIRMWARE_ID, FEATURE_REPORT_FIRMWARE_SIZE,
            feat_cap=feat_cap, is_bt=is_bt,
        )
        updates = _decode_metadata_reports(raw_09, raw_20)
        fresh_info = (
            replace(self._base_info, **updates)  # type: ignore[arg-type]
            if updates
            else self._base_info
        )
        if is_bt:
            return fresh_info, None
        raw_05 = self._get_open_feature_report(
            session, FEATURE_REPORT_CALIBRATION_ID, FEATURE_REPORT_CALIBRATION_SIZE,
            feat_cap=feat_cap, is_bt=False,
        )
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

    def _publish_opened_session_locked(
        self, session: _HidSession, *, lengths: tuple[int, int, int], fresh_info: DeviceInfo,
        fresh_calib: bytes | None, bt_seq: int, dongle_snap: Any,
    ) -> None:
        with self._io_cond:
            if session.retiring or self._opening_session is not session:
                raise OSError("DualSense HID device disconnected during open")
            self._opening_session = None
            session.opening = False
            self._input_report_length, self._output_report_length, self._feature_report_length = (
                lengths
            )
            self._info, self._raw_imu_calibration = fresh_info, fresh_calib
            self._ds5_dongle, self._last_dongle_poll_ts = dongle_snap, time.monotonic()
            self._bt_seq, self._bt_audio_pkt = bt_seq, 0
            session.published = True
            self._session = session

    def _cleanup_failed_open_session(self, session: _HidSession) -> None:
        with self._io_cond:
            if self._opening_session is session:
                self._opening_session = None
            session.retiring, session.opening = True, False
            if not session.is_fully_reaped() and session not in self._retiring_sessions:
                self._retiring_sessions.append(session)
            self._io_cond.notify_all()
        if session.published:
            self._close_session(session)
        else:
            _retire_unpublished_session(session, self._io_cond, self._retiring_sessions)

    def _open_locked(self) -> None:
        self.close()
        libs = self._injected_libs or _get_cached_win32_hid_libs()
        h_int, read_evt, write_evt = _create_hid_os_handles(
            self._base_info.path, libs, libs.get_last_error
        )
        session = _HidSession(
            handle=h_int, read_event=read_evt, write_event=write_evt,
            hid=libs.hid, kernel32=libs.kernel32, get_last_error=libs.get_last_error, opening=True,
        )
        with self._io_cond:
            self._opening_session = session
        try:
            is_bt = self._base_info.connection_mode == "bluetooth"
            in_len, out_len, feat_len = self._query_report_lengths(session, is_bt=is_bt)
            self._set_num_input_buffers(session, _HID_INPUT_RING_BUFFERS)
            bt_calib, bt_seq = (
                self._init_bluetooth_session_on(session, out_len=out_len, feat_cap=feat_len)
                if is_bt else (None, 0)
            )
            fresh_info, usb_calib = self._collect_open_metadata(
                session, feat_cap=feat_len, is_bt=is_bt
            )
            dongle = self._probe_open_ds5_dongle(session, feat_cap=feat_len, is_bt=is_bt)
            self._publish_opened_session_locked(
                session, lengths=(in_len, out_len, feat_len), fresh_info=fresh_info,
                fresh_calib=(bt_calib if is_bt else usb_calib), bt_seq=bt_seq, dongle_snap=dongle,
            )
        except BaseException:
            self._cleanup_failed_open_session(session)
            raise

    def _close_session(self, target_session: _HidSession | None = None) -> None:
        opening_to_cancel: _HidSession | None = None
        with self._io_cond:
            if target_session is None and self._opening_session is not None:
                self._opening_session.retiring = True
                opening_to_cancel = self._opening_session
            active = self._session
            if active is not None and (target_session is None or active is target_session):
                active.retiring = True
                self._session = None
                self._raw_imu_calibration = None
                self._ds5_dongle = _make_dongle_snapshot()
                if not active.is_fully_reaped() and active not in self._retiring_sessions:
                    self._retiring_sessions.append(active)
                self._io_cond.notify_all()
        if opening_to_cancel is not None:
            _cancel_session_io(opening_to_cancel, self._io_cond, self._retiring_sessions)
        _reap_retiring_sessions(
            self._retiring_sessions, target_session, self._io_cond, self._close_drain_timeout_s
        )

    def close(self) -> None:
        self._close_session(None)

    def _read_raw_once(
        self, session: _HidSession, timeout_ms: int
    ) -> tuple[bytes | None, bool]:
        with self._state_lock:
            in_len = self._input_report_length
        is_bt = self._base_info.connection_mode == "bluetooth"
        expected = BT_INPUT_REPORT_SIZE if is_bt else USB_INPUT_REPORT_SIZE
        return _session_read_raw(
            session,
            max(expected, in_len),
            timeout_ms,
            on_orphan=lambda: self._quarantine_orphaned_session(session, "read_event"),
        )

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
                _finish_session_io(
                    session,
                    is_read=True,
                    io_cond=self._io_cond,
                    retiring_sessions=self._retiring_sessions,
                )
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

    def _run_write_success_locked(
        self, session: _HidSession, on_success: Callable[[], None] | None
    ) -> None:
        if on_success is None:
            return
        with self._state_lock:
            if self._session is session:
                on_success()

    def _execute_write(
        self,
        build_raw: Callable[[int, int], bytes],
        on_success: Callable[[], None] | None = None,
    ) -> bytes:
        """Serialize one HID output write on the active session's per-session write_lock."""
        with self._state_lock:
            session = self._session
            if not self._is_session_usable_locked(session) or session is None:
                raise OSError("HID device is not open")
        with session.write_lock:
            with self._state_lock:
                if self._session is not session or not self._is_session_usable_locked(session):
                    raise OSError("HID device is not open")
                out_len = self._output_report_length
                bt_seq, bt_audio_pkt = self._bt_seq, self._bt_audio_pkt
                session.active_writes += 1
            try:
                raw = build_raw(bt_seq, bt_audio_pkt)
                ok, err, fail_msg = _session_write_raw(
                    session,
                    raw,
                    out_len,
                    on_orphan=lambda: self._quarantine_orphaned_session(session, "write_event"),
                )
                if ok:
                    self._run_write_success_locked(session, on_success)
            finally:
                _finish_session_io(
                    session,
                    is_read=False,
                    io_cond=self._io_cond,
                    retiring_sessions=self._retiring_sessions,
                )
        if not ok:
            if _record_io_outcome(session, ok=False, err=err):
                self._close_session(session)
            raise OSError(fail_msg)
        _record_io_outcome(session, ok=True, err=0)
        return raw

    def send_output(self, command: OutputCommand) -> bytes:
        is_bt = self._base_info.connection_mode == "bluetooth"

        def _build(bt_seq: int, _audio_pkt: int) -> bytes:
            if is_bt:
                return build_bt_output_report(command, seq=bt_seq)
            return build_usb_output_report(command)

        def _advance() -> None:
            self._bt_seq = (self._bt_seq + 1) & 0x0F

        return self._execute_write(_build, _advance if is_bt else None)

    def prime_bt_audio(self) -> bytes:
        """Send mandatory 142B BT 0x32 init-prime report with monotonic seq & unlock flags."""
        if self._base_info.connection_mode != "bluetooth":
            raise RuntimeError("prime_bt_audio is only valid on a Bluetooth DualSense connection")
        prime_cmd = OutputCommand(
            speaker_volume=0,
            headphone_volume=0x7F,
            audio_control=AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
            audio_control2=AUDIO_CONTROL2_DEFAULT,
            motor_power_reduction=0,
            haptic_lpf=True,
        )

        def _advance() -> None:
            self._bt_seq = (self._bt_seq + 1) & 0x0F
            self._bt_audio_pkt = 0

        return self._execute_write(
            lambda bt_seq, _pkt: build_bt_output_report(
                prime_cmd, seq=bt_seq, report_id=0x32, include_state=True
            ),
            _advance,
        )

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        """Send 142B BT 0x32 haptics frame (0x91 0x07 sync + 0x92 0x40 64B 3kHz int8 + CRC32)."""
        if self._base_info.connection_mode != "bluetooth":
            raise RuntimeError("send_bt_haptics is only valid on a Bluetooth DualSense connection")

        def _advance() -> None:
            self._bt_seq = (self._bt_seq + 1) & 0x0F
            self._bt_audio_pkt = (self._bt_audio_pkt + 1) & 0xFF

        return self._execute_write(
            lambda bt_seq, audio_pkt: build_bt_haptics_report(bt_seq, audio_pkt, tlv_64b),
            _advance,
        )


__all__ = [
    "Win32HidTransport",
    "enumerate_dualsense_hid_devices",
    "infer_connection_mode",
]
