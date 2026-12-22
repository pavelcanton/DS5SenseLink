"""Battery eco guardian, idle trigger disarm, fuel bar & clean BT ACL disconnect (Layer 3)."""

from __future__ import annotations

import ctypes
import functools
import logging
import math
import re
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any, Protocol

from dualsense_bridge.protocol.constants import LedBrightness
from dualsense_bridge.protocol.reports import BatteryStatus, InputState, TouchPoint
from dualsense_bridge.transport.base import ConnectionMode

logger = logging.getLogger(__name__)
IOCTL_BTH_DISCONNECT_DEVICE: int = 0x0041000C

_INVALID_HANDLE_VALUE: int = ctypes.c_void_p(-1).value or -1
_STICK_DELTA, _TRIGGER_DELTA = 12, 8
_ERR_ACCESS_DENIED, _ERR_INVALID_PARAM = 5, 87
_ERR_NOT_SUPPORTED, _ERR_MOD_NOT_FOUND, _ERR_NO_MORE_ITEMS = 50, 126, 259
_FUEL_BANDS = ((5, 0x00), (20, 0x04), (40, 0x0A), (60, 0x15), (80, 0x1B))
_H2 = r"[0-9A-Fa-f]{2}"
_STRICT_MAC_RE = re.compile(rf"^{_H2}(?::{_H2}){{5}}$")
_FLEX_MAC_RE = re.compile(rf"^({_H2})([:-])({_H2})\2({_H2})(?:\2{_H2}){{3}}$")
_REDACTED_MAC = "**:**:**:**:**:**"
_MODE_ALIASES: dict[str, ConnectionMode] = {
    "usb": "usb", "bluetooth": "bluetooth", "bt": "bluetooth", "mock": "mock",
}
_CONFIG_KEYS: frozenset[str] = frozenset({
    "enabled", "idle_trigger_disarm_enabled", "idle_disarm_seconds",
    "auto_eco_throttle_enabled", "eco_battery_threshold_pct", "eco_hysteresis_pct",
    "eco_motor_power_reduction", "battery_fuel_bar_enabled", "auto_bt_disconnect_minutes",
    "low_battery_heartbeat_enabled",
})


def _require_bool(name: str, value: object) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a bool, got {type(value).__name__}")
    return value
def _require_int_in_range(name: str, value: object, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an int, got {type(value).__name__}")
    if not low <= value <= high:
        raise ValueError(f"{name} must be in [{low}, {high}], got {value}")
    return value
def _require_finite_float(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be numeric, got {type(value).__name__}")
    try:
        val = float(value)
    except OverflowError as exc:
        raise ValueError(f"{name} numeric value exceeds float range") from exc
    if not math.isfinite(val):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return val
def _normalize_connection_mode(mode: object) -> ConnectionMode:
    if not isinstance(mode, str):
        raise ValueError(f"connection_mode must be a str, got {type(mode).__name__}")
    resolved = _MODE_ALIASES.get(mode)
    if resolved is None:
        resolved = _MODE_ALIASES.get(mode.strip().lower())
    if resolved is None:
        raise ValueError(f"Unsupported connection_mode: {mode!r}")
    return resolved
def _valid_handle(raw: int | None) -> int | None:
    return None if raw is None or int(raw) in (0, -1, _INVALID_HANDLE_VALUE) else int(raw)


def battery_percent_to_fuel_bar(battery_percent: int) -> int:
    """Map battery percentage (0..100) to Sony 5-LED symmetric player indicator bitmask."""
    if isinstance(battery_percent, bool) or not isinstance(battery_percent, int):
        raise ValueError(f"battery_percent must be an int, got {type(battery_percent).__name__}")
    pct = max(0, min(100, battery_percent))
    for cutoff, mask in _FUEL_BANDS:
        if pct <= cutoff:
            return mask
    return 0x1F


def mask_mac_address(mac_address: str) -> str:
    """Mask a Bluetooth MAC address to its OUI prefix (AA:BB:CC:**:**:**) for PII safety."""
    m = _FLEX_MAC_RE.fullmatch(mac_address.strip()) if isinstance(mac_address, str) else None
    if m is None:
        return _REDACTED_MAC
    return f"{m[1].upper()}:{m[3].upper()}:{m[4].upper()}:**:**:**"


def parse_bth_addr(mac_address: str) -> int:
    """Parse strict AA:BB:CC:DD:EE:FF Bluetooth MAC to 64-bit unsigned BTH_ADDR integer."""
    if not isinstance(mac_address, str) or _STRICT_MAC_RE.fullmatch(mac_address) is None:
        raise ValueError("Invalid Bluetooth MAC address format (expected AA:BB:CC:DD:EE:FF)")
    addr = int(mac_address.replace(":", ""), 16)
    if addr in (0x000000000000, 0xFFFFFFFFFFFF):
        raise ValueError(f"Reserved Bluetooth MAC rejected ({mask_mac_address(mac_address)})")
    return addr


@dataclass(frozen=True, slots=True)
class PowerGuardianConfig:
    """Validated immutable configuration for DualSense battery and idle power protection."""

    enabled: bool = True
    idle_trigger_disarm_enabled: bool = True
    idle_disarm_seconds: float = 300.0
    auto_eco_throttle_enabled: bool = True
    eco_battery_threshold_pct: int = 20
    eco_hysteresis_pct: int = 10
    eco_motor_power_reduction: int = 0x44
    battery_fuel_bar_enabled: bool = False
    auto_bt_disconnect_minutes: int = 0
    low_battery_heartbeat_enabled: bool = False

    def __post_init__(self) -> None:
        for f in ("enabled", "idle_trigger_disarm_enabled", "auto_eco_throttle_enabled",
                  "battery_fuel_bar_enabled", "low_battery_heartbeat_enabled"):
            _require_bool(f, getattr(self, f))
        idle = _require_finite_float("idle_disarm_seconds", self.idle_disarm_seconds)
        if not 10.0 <= idle <= 7200.0:
            raise ValueError(f"idle_disarm_seconds must be in [10.0, 7200.0], got {idle}")
        object.__setattr__(self, "idle_disarm_seconds", idle)
        for name, lo, hi in (("eco_battery_threshold_pct", 5, 50), ("eco_hysteresis_pct", 5, 25),
                             ("eco_motor_power_reduction", 0, 0xFF)):
            _require_int_in_range(name, getattr(self, name), lo, hi)
        mins = self.auto_bt_disconnect_minutes
        if isinstance(mins, bool) or not isinstance(mins, int):
            raise ValueError(f"auto_bt_disconnect_minutes must be int, got {type(mins).__name__}")
        if mins != 0 and not 5 <= mins <= 180:
            raise ValueError(f"auto_bt_disconnect_minutes must be 0 or in [5, 180], got {mins}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled, "idle_disarm_seconds": self.idle_disarm_seconds,
            "idle_trigger_disarm_enabled": self.idle_trigger_disarm_enabled,
            "auto_eco_throttle_enabled": self.auto_eco_throttle_enabled,
            "eco_battery_threshold_pct": self.eco_battery_threshold_pct,
            "eco_hysteresis_pct": self.eco_hysteresis_pct,
            "eco_motor_power_reduction": self.eco_motor_power_reduction,
            "battery_fuel_bar_enabled": self.battery_fuel_bar_enabled,
            "auto_bt_disconnect_minutes": self.auto_bt_disconnect_minutes,
            "low_battery_heartbeat_enabled": self.low_battery_heartbeat_enabled}
    def with_patch(self, patch: Mapping[str, Any]) -> PowerGuardianConfig:
        if not isinstance(patch, Mapping):
            raise ValueError("patch must be a mapping")
        unknown = sorted(str(k) for k in patch if not isinstance(k, str) or k not in _CONFIG_KEYS)
        if unknown:
            raise ValueError(f"Unknown power_guardian config field(s): {', '.join(unknown)}")
        return PowerGuardianConfig(**{**self.to_dict(), **patch})
@dataclass(frozen=True, slots=True)
class PowerGuardianDecision:
    """Single evaluation output from PowerGuardian."""
    idle_seconds: float
    user_active: bool
    disarm_triggers: bool
    eco_active: bool
    motor_power_reduction: int | None
    led_brightness: LedBrightness | None
    player_leds_fuel_bar: int | None
    should_disconnect_bt: bool
    battery_percent: int
    battery_status: BatteryStatus
    low_battery_heartbeat_tier: int | None = None
    def to_dict(self) -> dict[str, Any]:
        lb = self.led_brightness
        return {
            "idle_seconds": round(self.idle_seconds, 3), "user_active": self.user_active,
            "disarm_triggers": self.disarm_triggers, "eco_active": self.eco_active,
            "motor_power_reduction": self.motor_power_reduction,
            "led_brightness": int(lb) if lb is not None else None,
            "player_leds_fuel_bar": self.player_leds_fuel_bar,
            "should_disconnect_bt": self.should_disconnect_bt,
            "battery_percent": self.battery_percent, "battery_status": self.battery_status,
            "low_battery_heartbeat_tier": self.low_battery_heartbeat_tier}


_Anchor = tuple[
    tuple[int, int, int, int], tuple[int, int], tuple[int, int, int, int], TouchPoint, TouchPoint
]
def _snapshot_anchor(s: InputState) -> _Anchor:
    return ((s.lx, s.ly, s.rx, s.ry), (s.l2, s.r2),
            (s.dpad, s.buttons_0, s.buttons_1, s.buttons_2), s.touch_0, s.touch_1)
def _touch_changed(prev: TouchPoint, cur: TouchPoint) -> bool:
    if prev is cur:
        return False
    return cur.active != prev.active or (
        cur.active and (cur.contact_id != prev.contact_id or cur.x != prev.x or cur.y != prev.y)
    )
def _detect_activity(anchor: _Anchor, s: InputState) -> bool:
    (lx, ly, rx, ry), (l2, r2), (dp, b0, b1, b2), t0, t1 = anchor
    if (abs(s.lx - lx) >= _STICK_DELTA or abs(s.ly - ly) >= _STICK_DELTA
            or abs(s.rx - rx) >= _STICK_DELTA or abs(s.ry - ry) >= _STICK_DELTA
            or abs(s.l2 - l2) >= _TRIGGER_DELTA or abs(s.r2 - r2) >= _TRIGGER_DELTA
            or s.dpad != dp or s.buttons_0 != b0 or s.buttons_1 != b1 or s.buttons_2 != b2):
        return True
    return _touch_changed(t0, s.touch_0) or _touch_changed(t1, s.touch_1)
class PowerGuardian:
    """Thread-safe power guardian for idle disarm, BT eco hysteresis, fuel bar, and idle BT off."""
    def __init__(self, config: PowerGuardianConfig | None = None) -> None:
        if config is not None and not isinstance(config, PowerGuardianConfig):
            raise ValueError(f"config must be PowerGuardianConfig, got {type(config).__name__}")
        self._lock = threading.Lock()
        self._config: PowerGuardianConfig = PowerGuardianConfig() if config is None else config
        self._anchor: _Anchor | None = None
        self._last_activity_ts: float | None = None
        self._eco_active, self._bt_disconnect_emitted = False, False
        self._hb_10, self._hb_5 = False, False
        self._last_decision: PowerGuardianDecision | None = None
    @property
    def config(self) -> PowerGuardianConfig:
        with self._lock:
            return self._config
    def reset(self) -> None:
        with self._lock:
            self._anchor = self._last_activity_ts = self._last_decision = None
            self._eco_active = self._bt_disconnect_emitted = self._hb_10 = self._hb_5 = False
    def _status_locked(self) -> dict[str, Any]:
        last = self._last_decision.to_dict() if self._last_decision is not None else None
        return {"config": self._config.to_dict(), "eco_active": self._eco_active,
                "bt_disconnect_emitted": self._bt_disconnect_emitted, "last_decision": last}
    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return self._status_locked()
    def update_config(self, patch: Mapping[str, Any]) -> dict[str, Any]:
        with self._lock:
            old, new = self._config, self._config.with_patch(patch)
            self._config = new
            if not new.enabled or new.auto_bt_disconnect_minutes != old.auto_bt_disconnect_minutes:
                self._bt_disconnect_emitted = False
            if not new.enabled:
                self._anchor = self._last_activity_ts = self._last_decision = None
                self._hb_10 = self._hb_5 = False
            if not new.enabled or not new.auto_eco_throttle_enabled:
                self._eco_active = False
                if (d := self._last_decision) is not None and d.eco_active:
                    self._last_decision = replace(
                        d, eco_active=False, motor_power_reduction=None, led_brightness=None)
            return self._status_locked()
    def _update_idle_locked(self, state: InputState, ts: float) -> tuple[bool, float]:
        if self._anchor is None or self._last_activity_ts is None:
            self._anchor, self._last_activity_ts = _snapshot_anchor(state), ts
            return False, 0.0
        if _detect_activity(self._anchor, state):
            self._anchor, self._last_activity_ts = _snapshot_anchor(state), ts
            self._bt_disconnect_emitted = False
            return True, 0.0
        if ts < self._last_activity_ts:
            self._last_activity_ts = ts
            return False, 0.0
        dt = ts - self._last_activity_ts
        return False, (dt if math.isfinite(dt) else sys.float_info.max)
    def _update_eco_locked(self, cfg: PowerGuardianConfig, is_bt: bool, state: InputState) -> bool:
        if not (cfg.auto_eco_throttle_enabled and is_bt and state.battery_status == "discharging"):
            self._eco_active = False
            return False
        pct = state.battery_percent
        if not self._eco_active and pct <= cfg.eco_battery_threshold_pct:
            self._eco_active = True
        elif self._eco_active and pct >= cfg.eco_battery_threshold_pct + cfg.eco_hysteresis_pct:
            self._eco_active = False
        return self._eco_active
    def _update_heartbeat_locked(self, cfg: PowerGuardianConfig, state: InputState) -> int | None:
        if not cfg.low_battery_heartbeat_enabled:
            return None
        if state.battery_status in ("charging", "full"):
            self._hb_10 = self._hb_5 = False
            return None
        if state.battery_status != "discharging":
            return None
        pct = state.battery_percent
        if pct >= 20:
            self._hb_10 = False
        if pct >= 10:
            self._hb_5 = False
        if pct <= 5 and not self._hb_5:
            self._hb_5 = self._hb_10 = True
            return 5
        if pct <= 15 and not self._hb_10:
            self._hb_10 = True
            return 10
        return None
    def _evaluate_enabled_locked(
        self, state: InputState, is_bt: bool, ts: float,
    ) -> PowerGuardianDecision:
        cfg, pct = self._config, state.battery_percent
        user_active, idle_s = self._update_idle_locked(state, ts)
        if not is_bt:
            self._bt_disconnect_emitted = False
        disarm = cfg.idle_trigger_disarm_enabled and idle_s >= cfg.idle_disarm_seconds
        eco = self._update_eco_locked(cfg, is_bt, state)
        hb_tier = self._update_heartbeat_locked(cfg, state)
        fuel = battery_percent_to_fuel_bar(pct) if cfg.battery_fuel_bar_enabled else None
        mins = cfg.auto_bt_disconnect_minutes
        disc = mins > 0 and is_bt and idle_s >= mins * 60.0 and not self._bt_disconnect_emitted
        if disc:
            self._bt_disconnect_emitted = True
        return PowerGuardianDecision(
            idle_s, user_active, disarm, eco, cfg.eco_motor_power_reduction if eco else None,
            LedBrightness.LOW if eco else None, fuel, disc, pct, state.battery_status, hb_tier,
        )
    def evaluate(
        self, state: InputState, *, connection_mode: ConnectionMode,
        connected: bool, now: float | None = None,
    ) -> PowerGuardianDecision:
        """Evaluate controller input/battery telemetry and emit a PowerGuardianDecision."""
        if not isinstance(state, InputState):
            raise ValueError(f"state must be InputState, got {type(state).__name__}")
        conn = _normalize_connection_mode(connection_mode)
        _require_bool("connected", connected)
        explicit_ts = None if now is None else _require_finite_float("now", now)
        with self._lock:
            ts = time.monotonic() if explicit_ts is None else explicit_ts
            if not connected or not self._config.enabled:
                self._anchor = self._last_activity_ts = None
                self._eco_active = self._bt_disconnect_emitted = self._hb_10 = self._hb_5 = False
                decision = PowerGuardianDecision(
                    0.0, False, False, False, None, None, None, False,
                    state.battery_percent, state.battery_status, None,
                )
            else:
                decision = self._evaluate_enabled_locked(state, conn == "bluetooth", ts)
            self._last_decision = decision
            return decision


@dataclass(frozen=True, slots=True)
class BtDisconnectResult:
    ok: bool
    masked_mac: str
    radios_tried: int
    error_code: int
    message: str
    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok, "masked_mac": self.masked_mac, "radios_tried": self.radios_tried,
            "error_code": self.error_code, "message": self.message,
        }
class BtDisconnectOps(Protocol):
    def find_first_radio(self) -> tuple[int | None, int | None, int]: ...
    def find_next_radio(self, find_handle: int) -> tuple[int | None, int]: ...
    def find_radio_close(self, find_handle: int) -> None: ...
    def disconnect_acl(self, radio_handle: int, bth_addr: int) -> tuple[bool, int]: ...
    def close_handle(self, handle: int) -> None: ...
class _BluetoothFindRadioParams(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_uint32)]
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800


@functools.lru_cache(maxsize=1)
def _load_win32_bt_libs() -> tuple[Any, Any]:
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        raise OSError("ctypes.WinDLL is unavailable on this platform")
    vp, u32, i32, wm = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, _LOAD_LIBRARY_SEARCH_SYSTEM32
    p_vp = ctypes.POINTER(vp)
    try:
        bth = win_dll("bthprops.cpl", use_last_error=True, winmode=wm)
    except OSError:
        bth = win_dll("BluetoothAPIs", use_last_error=True, winmode=wm)
    k32 = win_dll("kernel32", use_last_error=True, winmode=wm)
    for dll, name, args, res in (
        (bth, "BluetoothFindFirstRadio", [ctypes.POINTER(_BluetoothFindRadioParams), p_vp], vp),
        (bth, "BluetoothFindNextRadio", [vp, p_vp], i32),
        (bth, "BluetoothFindRadioClose", [vp], i32),
        (k32, "DeviceIoControl", [vp, u32, vp, u32, vp, u32, ctypes.POINTER(u32), vp], i32),
        (k32, "CloseHandle", [vp], i32),
    ):
        fn = getattr(dll, name)
        fn.argtypes, fn.restype = args, res
    return bth, k32


class Win32BtDisconnectOps:
    """Default Win32 Bluetooth ACL disconnect ops via IOCTL_BTH_DISCONNECT_DEVICE only."""
    def __init__(
        self, *, bthprops: Any, kernel32: Any,
        get_last_error: Callable[[], int] | None = None,
    ) -> None:
        self._bthprops, self._kernel32 = bthprops, kernel32
        self._get_last_error: Callable[[], int] = (
            get_last_error if get_last_error is not None
            else getattr(ctypes, "get_last_error", lambda: 0)
        )
    @classmethod
    def from_system(cls) -> Win32BtDisconnectOps:
        bth, k32 = _load_win32_bt_libs()
        return cls(bthprops=bth, kernel32=k32)
    def find_first_radio(self) -> tuple[int | None, int | None, int]:
        params = _BluetoothFindRadioParams(dwSize=ctypes.sizeof(_BluetoothFindRadioParams))
        radio, byref = ctypes.c_void_p(0), ctypes.byref
        fh = _valid_handle(self._bthprops.BluetoothFindFirstRadio(byref(params), byref(radio)))
        rh = _valid_handle(radio.value)
        return (fh, rh, 0) if fh is not None else (None, rh, int(self._get_last_error()))
    def find_next_radio(self, find_handle: int) -> tuple[int | None, int]:
        radio, c_vp = ctypes.c_void_p(0), ctypes.c_void_p(find_handle)
        ok = bool(self._bthprops.BluetoothFindNextRadio(c_vp, ctypes.byref(radio)))
        rh = _valid_handle(radio.value)
        if ok and rh is not None:
            return (rh, 0)
        err = int(self._get_last_error())
        if rh is not None:
            self.close_handle(rh)
        return (None, err)
    def find_radio_close(self, find_handle: int) -> None:
        self._bthprops.BluetoothFindRadioClose(ctypes.c_void_p(find_handle))
    def disconnect_acl(self, radio_handle: int, bth_addr: int) -> tuple[bool, int]:
        buf, ret = ctypes.c_uint64(bth_addr), ctypes.c_uint32(0)
        ok = bool(self._kernel32.DeviceIoControl(
            ctypes.c_void_p(radio_handle), IOCTL_BTH_DISCONNECT_DEVICE,
            ctypes.byref(buf), ctypes.sizeof(buf), None, 0, ctypes.byref(ret), None,
        ))
        return ok, (0 if ok else int(self._get_last_error()))
    def close_handle(self, handle: int) -> None:
        self._kernel32.CloseHandle(ctypes.c_void_p(handle))


def _disconnect_over_radios(
    active_ops: BtDisconnectOps, bth_addr: int, masked: str, find_h: int, radio_h: int | None
) -> BtDisconnectResult:
    radios_tried, last_err, cur = 0, 0, _valid_handle(radio_h)
    try:
        while cur is not None:
            try:
                radios_tried += 1
                ok, err = active_ops.disconnect_acl(cur, bth_addr)
                if ok:
                    logger.info("Disconnected Bluetooth ACL link for %s", masked)
                    msg = f"Disconnected Bluetooth ACL link for {masked}"
                    return BtDisconnectResult(True, masked, radios_tried, 0, msg)
                last_err = err
            finally:
                active_ops.close_handle(cur)
            raw_next, next_err = active_ops.find_next_radio(find_h)
            cur = _valid_handle(raw_next)
            if cur is None and last_err == 0 and next_err not in (0, _ERR_NO_MORE_ITEMS):
                last_err = next_err
    finally:
        active_ops.find_radio_close(find_h)
    msg = (
        f"Access denied disconnecting Bluetooth ACL link for {masked}"
        if last_err == _ERR_ACCESS_DENIED
        else f"Bluetooth ACL disconnect failed for {masked} (error {last_err})"
    )
    return BtDisconnectResult(False, masked, radios_tried, last_err, msg)


def disconnect_bluetooth_device(
    mac_address: str, *, ops: BtDisconnectOps | None = None
) -> BtDisconnectResult:
    """Cleanly drop a Bluetooth ACL link using IOCTL_BTH_DISCONNECT_DEVICE without unpairing."""
    masked = mask_mac_address(mac_address)
    try:
        bth_addr = parse_bth_addr(mac_address)
    except ValueError:
        msg = f"Invalid Bluetooth MAC address ({masked})"
        return BtDisconnectResult(False, masked, 0, _ERR_INVALID_PARAM, msg)
    active_ops = ops
    if active_ops is None:
        if sys.platform != "win32":
            msg = "Bluetooth ACL disconnect requires Windows"
            return BtDisconnectResult(False, masked, 0, _ERR_NOT_SUPPORTED, msg)
        try:
            active_ops = Win32BtDisconnectOps.from_system()
        except (OSError, AttributeError):
            msg = "Windows Bluetooth radio API unavailable"
            return BtDisconnectResult(False, masked, 0, _ERR_MOD_NOT_FOUND, msg)
    raw_find, raw_radio, first_err = active_ops.find_first_radio()
    find_h, radio_h = _valid_handle(raw_find), _valid_handle(raw_radio)
    if find_h is None:
        if radio_h is not None:
            active_ops.close_handle(radio_h)
        msg = f"No Bluetooth radio found for {masked} (error {first_err})"
        return BtDisconnectResult(False, masked, 0, first_err, msg)
    return _disconnect_over_radios(active_ops, bth_addr, masked, find_h, radio_h)
