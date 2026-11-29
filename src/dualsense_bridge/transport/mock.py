"""Deterministic interactive Mock DualSense transport for testing and hardware-free Workbench."""

from __future__ import annotations

import threading
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, replace

from dualsense_bridge.protocol.calibration import build_feature_calibration_report
from dualsense_bridge.protocol.constants import (
    AUDIO_CONTROL2_DEFAULT,
    AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
    DUALSENSE_PID,
    SONY_VID,
)
from dualsense_bridge.protocol.crc32 import _validate_byte_buffer
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_haptics_report,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo

_VALID_WIRE_MODES: frozenset[str] = frozenset({"usb", "bluetooth"})
_DEFAULT_MOCK_CALIBRATION: bytes = build_feature_calibration_report(sign_bt_crc=True)


def _require_strict_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int (not bool), got {type(value).__name__}")
    return value


def _coerce_optional_calibration(raw: bytes | bytearray | memoryview | None) -> bytes | None:
    if raw is None:
        return None
    buf = _validate_byte_buffer(raw, "raw_imu_calibration")
    if type(buf) is bytes:
        return buf
    if isinstance(buf, memoryview):
        return buf.tobytes()
    with memoryview(buf) as mv:
        return mv.tobytes()


def _validate_wire_mode(wire_mode: ConnectionMode) -> ConnectionMode:
    if wire_mode not in _VALID_WIRE_MODES:
        raise ValueError(f"wire_mode must be 'usb' or 'bluetooth', got {wire_mode!r}")
    return wire_mode


def _normalize_gyro(gyro: object) -> tuple[int, int, int]:
    if isinstance(gyro, (str, bytes, bytearray)) or not isinstance(gyro, Sequence):
        raise ValueError("gyro must be a 3-element sequence of integers")
    if len(gyro) != 3 or any(
        not isinstance(axis, int) or isinstance(axis, bool) for axis in gyro
    ):
        raise ValueError("gyro must be a 3-element sequence of integers")
    return (
        max(-32768, min(32767, int(gyro[0]))),
        max(-32768, min(32767, int(gyro[1]))),
        max(-32768, min(32767, int(gyro[2]))),
    )


@dataclass(frozen=True, slots=True)
class SentReportRecord:
    """Captured outgoing command and raw wire bytes from MockDualSenseTransport."""

    sequence: int
    mode: ConnectionMode
    command: OutputCommand
    raw_bytes: bytes


class MockDualSenseTransport:
    """Interactive virtual DualSense device supporting USB or Bluetooth wire simulation."""

    def __init__(
        self,
        *,
        wire_mode: ConnectionMode = "usb",
        history_limit: int = 64,
        raw_imu_calibration: bytes | bytearray | memoryview | None = None,
    ) -> None:
        validated_mode = _validate_wire_mode(wire_mode)
        if (
            isinstance(history_limit, bool)
            or not isinstance(history_limit, int)
            or history_limit < 1
        ):
            raise ValueError(f"history_limit must be an int >= 1, got {history_limit!r}")
        self._raw_imu_calibration: bytes | None = (
            _DEFAULT_MOCK_CALIBRATION
            if raw_imu_calibration is None
            else _coerce_optional_calibration(raw_imu_calibration)
        )
        self._wire_mode: ConnectionMode = validated_mode
        self._info = DeviceInfo(
            path=f"mock://dualsense/{validated_mode}",
            vid=SONY_VID,
            pid=DUALSENSE_PID,
            product_name="DualSense Wireless Controller (Mock Simulator)",
            connection_mode="mock",
            serial="MOCK-DS5-0001",
        )
        self._connected = False
        self._lock = threading.Lock()
        self._seq = 0
        self._bt_seq = 0
        self._bt_audio_pkt = 0
        self._bt_primed = False
        self._bt_haptics_count = 0
        self._next_sequence = 0
        self._state = InputState(
            battery_raw=9,
            battery_percent=90,
            battery_status="charging" if validated_mode == "usb" else "discharging",
            usb_data=(validated_mode == "usb"),
            usb_power=(validated_mode == "usb"),
        )
        self._history: deque[SentReportRecord] = deque(maxlen=history_limit)

    @property
    def device_info(self) -> DeviceInfo:
        with self._lock:
            return self._info

    @property
    def wire_mode(self) -> ConnectionMode:
        """Return simulated wire protocol mode ('usb' or 'bluetooth')."""
        with self._lock:
            return self._wire_mode

    @property
    def bt_primed(self) -> bool:
        with self._lock:
            return self._bt_primed

    @property
    def bt_haptics_count(self) -> int:
        with self._lock:
            return self._bt_haptics_count

    def _reset_bt_session_locked(self) -> None:
        self._bt_primed = False
        self._bt_seq = 0
        self._bt_audio_pkt = 0

    def set_wire_mode(self, wire_mode: ConnectionMode) -> DeviceInfo:
        """Switch mock wire simulation between USB and Bluetooth."""
        validated_mode = _validate_wire_mode(wire_mode)
        with self._lock:
            self._wire_mode = validated_mode
            self._reset_bt_session_locked()
            self._info = replace(self._info, path=f"mock://dualsense/{validated_mode}")
            self._state = replace(
                self._state,
                battery_status="charging" if validated_mode == "usb" else "discharging",
                usb_data=(validated_mode == "usb"),
                usb_power=(validated_mode == "usb"),
            )
            return self._info

    @property
    def is_connected(self) -> bool:
        with self._lock:
            return self._connected

    @property
    def raw_imu_calibration(self) -> bytes | None:
        with self._lock:
            return self._raw_imu_calibration

    def set_raw_imu_calibration(self, raw: bytes | bytearray | memoryview | None) -> None:
        """Override or clear the mock Feature Report 0x05 IMU calibration bytes."""
        coerced = _coerce_optional_calibration(raw)
        with self._lock:
            self._raw_imu_calibration = coerced

    @property
    def sent_reports(self) -> tuple[SentReportRecord, ...]:
        """Return immutable snapshot of recently transmitted reports."""
        with self._lock:
            return tuple(self._history)

    def open(self) -> None:
        with self._lock:
            self._reset_bt_session_locked()
            self._connected = True

    def close(self) -> None:
        with self._lock:
            self._reset_bt_session_locked()
            self._connected = False

    def set_simulated_input(
        self,
        *,
        lx: int | None = None,
        ly: int | None = None,
        rx: int | None = None,
        ry: int | None = None,
        l2: int | None = None,
        r2: int | None = None,
        buttons_0: int | None = None,
        buttons_1: int | None = None,
        dpad: int | None = None,
        gyro: tuple[int, int, int] | None = None,
        battery_percent: int | None = None,
    ) -> InputState:
        """Update simulated controller telemetry immutably (for UI sliders and tests)."""
        updates: dict[str, object] = {}
        for key, val in (
            ("lx", lx),
            ("ly", ly),
            ("rx", rx),
            ("ry", ry),
            ("l2", l2),
            ("r2", r2),
            ("buttons_0", buttons_0),
            ("buttons_1", buttons_1),
        ):
            if val is not None:
                clamped = max(0, min(255, _require_strict_int(key, val)))
                updates[key] = clamped & 0xF0 if key == "buttons_0" else clamped
        if dpad is not None:
            updates["dpad"] = max(0, min(8, _require_strict_int("dpad", dpad)))
        if gyro is not None:
            updates["gyro"] = _normalize_gyro(gyro)
        if battery_percent is not None:
            pct = max(0, min(100, _require_strict_int("battery_percent", battery_percent)))
            updates["battery_percent"] = pct
            updates["battery_raw"] = min(10, pct // 10)
        with self._lock:
            self._state = replace(self._state, **updates)  # type: ignore[arg-type]
            return self._state

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        _require_strict_int("timeout_ms", timeout_ms)
        with self._lock:
            if not self._connected:
                return None
            self._seq = (self._seq + 1) & 0xFF
            self._state = replace(self._state, seq=self._seq)
            return self._state

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        _require_strict_int("timeout_ms", timeout_ms)
        _require_strict_int("max_drain", max_drain)
        return self.read_input(timeout_ms=timeout_ms)

    def send_output(self, command: OutputCommand) -> bytes:
        with self._lock:
            if not self._connected:
                raise OSError("HID device is not open")
            if self._wire_mode == "bluetooth":
                raw = build_bt_output_report(command, seq=self._bt_seq)
                self._bt_seq = (self._bt_seq + 1) & 0x0F
            else:
                raw = build_usb_output_report(command)
            seq = self._next_sequence
            self._next_sequence += 1
            self._history.append(
                SentReportRecord(
                    sequence=seq,
                    mode=self._wire_mode,
                    command=command,
                    raw_bytes=raw,
                )
            )
            return raw

    def prime_bt_audio(self) -> bytes:
        """Simulate mandatory 142B BT 0x32 init-prime report."""
        prime_cmd = OutputCommand(
            speaker_volume=0,
            headphone_volume=0x7F,
            audio_control=AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
            audio_control2=AUDIO_CONTROL2_DEFAULT,
            preserve_audio_haptics=True,
        )
        with self._lock:
            if self._wire_mode != "bluetooth":
                raise RuntimeError(
                    "prime_bt_audio is only valid on a Bluetooth DualSense connection"
                )
            if not self._connected:
                raise OSError("HID device is not open")
            raw = build_bt_output_report(prime_cmd, seq=1, report_id=0x32, include_state=True)
            self._bt_seq = 2
            self._bt_audio_pkt = 0
            self._bt_primed = True
            seq = self._next_sequence
            self._next_sequence += 1
            self._history.append(
                SentReportRecord(
                    sequence=seq,
                    mode="bluetooth",
                    command=prime_cmd,
                    raw_bytes=raw,
                )
            )
            return raw

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        """Simulate 142B BT 0x32 haptics frame (0x91 0x07 + 0x92 0x40 + CRC32)."""
        with self._lock:
            if self._wire_mode != "bluetooth":
                raise RuntimeError(
                    "send_bt_haptics is only valid on a Bluetooth DualSense connection"
                )
            if not self._connected:
                raise OSError("HID device is not open")
            raw = build_bt_haptics_report(self._bt_seq, self._bt_audio_pkt, tlv_64b)
            self._bt_seq = (self._bt_seq + 1) & 0x0F
            self._bt_audio_pkt = (self._bt_audio_pkt + 1) & 0xFF
            self._bt_haptics_count += 1
            return raw
