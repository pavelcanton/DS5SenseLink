"""Multi-Controller Support: up to 4 simultaneous DualSense/Edge pads slot registry (Layer 3)."""

from __future__ import annotations

import hashlib
import logging
import re
import threading
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Any

from dualsense_bridge.core.profiles import BUILTIN_PROFILES, sanitize_profile_id
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect, validate_raw_trigger_block
from dualsense_bridge.transport.base import ConnectionMode, ControllerTransport, DeviceInfo
from dualsense_bridge.transport.win32_hid import Win32HidTransport

logger = logging.getLogger(__name__)
MAX_CONTROLLER_SLOTS: int = 4
SLOT_PLAYER_LED_MASKS: tuple[int, ...] = (0x04, 0x0A, 0x15, 0x1B)
SLOT_DEFAULT_RGB: tuple[tuple[int, int, int], ...] = (
    (0, 112, 243), (239, 68, 68), (34, 197, 94), (234, 179, 8),
)
BT_BANDWIDTH_ADVISORY: str = (
    "Multiple Bluetooth DualSense controllers detected: classic Bluetooth audio haptics "
    "(report 0x32 at 3 kHz) shares radio bandwidth across controllers, which can increase "
    "latency or drop packets. Prefer USB-C or limit Bluetooth audio haptics to Slot 0."
)
_MAX_ERR_LEN, _DEFAULT_INPUT, _OFF_TRIG = 200, InputState(), TriggerEffect(mode="off")
_MAC_RE = re.compile(r"^(?:[0-9A-Fa-f]{12}|(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]+")
_WS_RE = re.compile(r"\s+")
_REDACT_PATS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\\{2,}[?.]\\{1,2}[^\s\"'<>|,;)\]}]+"),
    re.compile(r"\\{2,}[A-Za-z0-9._-]+\\{1,2}[^\s\"'<>|,;)\]}]+"),
    re.compile(r"\b(?:hid|usb|bth|bthenum)#[^\s\"'<>|,;)\]}]+", re.IGNORECASE),
    re.compile(r"\b[A-Za-z]:(?:\\{1,2}|/)[^\s\"'<>|,;)\]}]+"),
    re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])"),
)
_CloseTarget = tuple[ControllerTransport, DeviceInfo | None]
_OpenPlan = tuple[int, DeviceInfo, int]


def _req_bool(name: str, val: object) -> bool:
    if not isinstance(val, bool):
        raise TypeError(f"{name} must be bool, got {type(val).__name__}")
    return val
def _req_int(name: str, val: object, low: int, high: int | None = None) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{name} must be an int (not bool), got {type(val).__name__}")
    if val < low or (high is not None and val > high):
        raise ValueError(f"{name} out of range: {val}")
    return val
def _validate_devices(devices: object) -> list[DeviceInfo]:
    if isinstance(devices, (str, bytes, bytearray)) or not isinstance(devices, Sequence):
        raise TypeError("devices must be a Sequence of DeviceInfo")
    out = [item for item in devices if isinstance(item, DeviceInfo)]
    if len(out) != len(devices):
        raise TypeError("devices entries must all be DeviceInfo")
    return out
def compute_device_key(device_path: str) -> str:
    """Return deterministic 12-hex-char SHA-256 device key, or '' for empty paths."""
    if not isinstance(device_path, str):
        raise TypeError(f"device_path must be str, got {type(device_path).__name__}")
    return hashlib.sha256(device_path.encode("utf-8")).hexdigest()[:12] if device_path else ""
def _expand_tokens(tokens: Iterable[str]) -> list[str]:
    if isinstance(tokens, (str, bytes, bytearray)):
        raise TypeError("sensitive_tokens must be an iterable of strings, not str/bytes")
    expanded: set[str] = set()
    for raw in tokens:
        if not isinstance(raw, str) or not (tok := raw.strip()):
            continue
        expanded.update((raw, tok))
        if "\\" in tok:
            expanded.update((tok.replace("\\", "\\\\"), tok.replace("\\", "/")))
        if _MAC_RE.fullmatch(tok):
            compact = tok.replace(":", "").replace("-", "")
            pairs = [compact[i : i + 2] for i in range(0, 12, 2)]
            expanded.update((compact, ":".join(pairs), "-".join(pairs)))
    return sorted(expanded, key=len, reverse=True)
def scrub_slot_error(exc: BaseException | str, *, sensitive_tokens: Iterable[str] = ()) -> str:
    """Redact raw HID/FS paths, MACs, serials, and control chars from slot errors."""
    if isinstance(exc, BaseException):
        text = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
    elif isinstance(exc, str):
        text = exc
    else:
        raise TypeError(f"exc must be BaseException or str, got {type(exc).__name__}")
    for token in _expand_tokens(sensitive_tokens):
        text = re.sub(re.escape(token), "[redacted]", text, flags=re.IGNORECASE)
    for pat in _REDACT_PATS:
        text = pat.sub("[redacted]", text)
    text = _WS_RE.sub(" ", _CTRL_RE.sub(" ", text)).strip()
    return text[: _MAX_ERR_LEN - 3].rstrip() + "..." if len(text) > _MAX_ERR_LEN else text
def _scrub_dev(exc: BaseException, info: DeviceInfo | None) -> str:
    toks = () if info is None else tuple(t for t in (info.path, info.serial, info.mac_address) if t)
    return scrub_slot_error(exc, sensitive_tokens=toks)


@dataclass(frozen=True, slots=True)
class ControllerSlotSnapshot:
    """Immutable, zero-PII runtime snapshot of a single controller slot (0..3)."""
    slot_id: int
    is_primary: bool
    device_key: str
    product_name: str
    pid: int
    connection_mode: ConnectionMode
    connected: bool
    battery_percent: int
    battery_status: str
    player_led_mask: int
    profile_id: str
    last_error: str | None
    def to_dict(self) -> dict[str, Any]:
        """Serialize to strict JSON primitives with zero PII (no path, MAC, or serial)."""
        return {
            "slot_id": int(self.slot_id), "is_primary": bool(self.is_primary),
            "device_key": self.device_key, "product_name": self.product_name, "pid": int(self.pid),
            "connection_mode": self.connection_mode, "connected": bool(self.connected),
            "battery_percent": int(self.battery_percent), "battery_status": self.battery_status,
            "player_led_mask": int(self.player_led_mask), "profile_id": self.profile_id,
            "last_error": self.last_error,
        }


@dataclass(slots=True)
class _SlotRecord:
    slot_id: int
    device_info: DeviceInfo | None = None
    transport: ControllerTransport | None = None
    connected: bool = False
    latest_input: InputState | None = None
    player_led_mask: int = 0x04
    profile_id: str = "default"
    last_error: str | None = None
    def reset_secondary(self, *, clear_device: bool = True) -> None:
        if clear_device:
            self.device_info, self.player_led_mask = None, SLOT_PLAYER_LED_MASKS[self.slot_id]
        self.transport, self.connected, self.latest_input, self.last_error = None, False, None, None


def _close_all_safe(transports: Sequence[_CloseTarget]) -> None:
    if not transports:
        return
    tx, info = transports[0]
    try:
        tx.close()
    except OSError as exc:
        key = compute_device_key(info.path) if info is not None else ""
        logger.debug("Secondary transport close failed (%s): %s", key, _scrub_dev(exc, info))
    finally:
        if len(transports) > 1:
            _close_all_safe(transports[1:])
class MultiControllerHub:
    """Thread-safe 4-slot DualSense/Edge registry with Slot 0 isolation and lock-free I/O."""
    def __init__(
        self, *, max_slots: int = MAX_CONTROLLER_SLOTS,
        transport_factory: Callable[[DeviceInfo], ControllerTransport] | None = None,
        profile_lookup: Callable[[str], OutputCommand] | None = None,
        auto_assign_player_leds: bool = True, allow_unofficial_triggers: bool = False,
    ) -> None:
        self._max_slots = _req_int("max_slots", max_slots, 1, MAX_CONTROLLER_SLOTS)
        self._auto_leds = _req_bool("auto_assign_player_leds", auto_assign_player_leds)
        self._allow_unofficial = _req_bool("allow_unofficial_triggers", allow_unofficial_triggers)
        if (transport_factory is not None and not callable(transport_factory)) or (
            profile_lookup is not None and not callable(profile_lookup)
        ):
            raise TypeError("transport_factory and profile_lookup must be callable or None")
        self._factory: Callable[[DeviceInfo], ControllerTransport] = (
            transport_factory if transport_factory is not None else Win32HidTransport
        )
        self._lookup, self._lock = profile_lookup, threading.Lock()
        self._active_slot, self._epoch, self._pref_slots = 0, 0, dict[str, int]()
        self._synced_paths: set[str] | None = None
        self._opening_paths, self._opening_slots = set[str](), set[int]()
        self._slots = [
            _SlotRecord(i, player_led_mask=SLOT_PLAYER_LED_MASKS[i]) for i in range(self._max_slots)
        ]
    def _snap_locked(self, s: _SlotRecord) -> ControllerSlotSnapshot:
        info, inp = s.device_info, (s.latest_input if s.connected else None)
        return ControllerSlotSnapshot(
            s.slot_id, s.slot_id == 0, compute_device_key(info.path) if info else "",
            info.product_name if info else "", info.pid if info else 0,
            info.connection_mode if info else "usb", s.connected,
            inp.battery_percent if inp else 0, inp.battery_status if inp else "unknown",
            s.player_led_mask, s.profile_id, s.last_error,
        )
    def _resolve_profile_cmd(
        self, sid: int, safe_id: str, *, default_slot_rgb: bool
    ) -> OutputCommand:
        if self._lookup is not None:
            cmd = self._lookup(safe_id)
            if not isinstance(cmd, OutputCommand):
                raise TypeError(f"profile_lookup must return OutputCommand, got {type(cmd)}")
            return cmd
        if safe_id in BUILTIN_PROFILES and not (default_slot_rgb and safe_id == "default"):
            return BUILTIN_PROFILES[safe_id].to_output_command()
        return OutputCommand(
            left_trigger=_OFF_TRIG, right_trigger=_OFF_TRIG, lightbar_rgb=SLOT_DEFAULT_RGB[sid],
            player_leds=SLOT_PLAYER_LED_MASKS[sid], preserve_audio_haptics=True,
            allow_unofficial_triggers=self._allow_unofficial,
        )
    def _sanitize_cmd(self, sid: int, cmd: OutputCommand, *, force_leds: bool) -> OutputCommand:
        if not isinstance(cmd, OutputCommand):
            raise TypeError(f"command must be OutputCommand, got {type(cmd).__name__}")
        allow = self._allow_unofficial and cmd.allow_unofficial_triggers
        for t in (cmd.left_trigger, cmd.right_trigger):
            if t is not None:
                validate_raw_trigger_block(t.encode(allow_unofficial=allow), allow_unofficial=allow)
        use_slot_led = self._auto_leds and (force_leds or cmd.player_leds is None)
        leds = SLOT_PLAYER_LED_MASKS[sid] if use_slot_led else cmd.player_leds
        return replace(
            cmd, preserve_audio_haptics=True, allow_unofficial_triggers=allow, player_leds=leds
        )
    def _fail_tx(self, sid: int, tx: ControllerTransport, dev: DeviceInfo | None, err: str) -> None:
        with self._lock:
            if (s := self._slots[sid]).transport is tx:
                s.reset_secondary(clear_device=False)
                s.last_error = err
        _close_all_safe(((tx, dev),))
    def update_primary_slot(
        self, *, device_info: DeviceInfo | None, connected: bool,
        input_state: InputState | None, profile_id: str,
    ) -> None:
        """Synchronize Slot 0 metadata/input/profile without opening or closing any handle."""
        if device_info is not None and not isinstance(device_info, DeviceInfo):
            raise TypeError(f"device_info must be DeviceInfo or None, got {type(device_info)}")
        conn = _req_bool("connected", connected)
        if input_state is not None and not isinstance(input_state, InputState):
            raise TypeError(f"input_state must be InputState or None, got {type(input_state)}")
        safe_pid = sanitize_profile_id(profile_id)
        with self._lock:
            s0 = self._slots[0]
            s0.device_info, s0.connected = device_info, conn
            s0.latest_input, s0.profile_id, s0.last_error = input_state, safe_pid, None
    def _yield_slots_locked(self, primary_path: str) -> list[_CloseTarget]:
        self._epoch, self._synced_paths = self._epoch + 1, None
        if primary_path:
            self._pref_slots.pop(primary_path, None)
        to_close: list[_CloseTarget] = []
        for s in self._slots[1:]:
            if s.transport is not None:
                to_close.append((s.transport, s.device_info))
            promoted = bool(primary_path and s.device_info and s.device_info.path == primary_path)
            if s.device_info is not None and not promoted:
                self._pref_slots[s.device_info.path] = s.slot_id
            s.reset_secondary(clear_device=promoted)
        return to_close
    def _reserve_locked(self, sid: int, dev: DeviceInfo, epoch: int) -> _OpenPlan:
        s = self._slots[sid]
        s.device_info, s.connected, s.last_error = dev, False, None
        self._pref_slots[dev.path] = sid
        self._opening_slots.add(sid)
        self._opening_paths.add(dev.path)
        return (sid, dev, epoch)
    def _reconcile_and_allocate_locked(
        self, cands: dict[str, DeviceInfo], epoch: int
    ) -> tuple[list[_CloseTarget], list[_OpenPlan]]:
        to_close, to_open, assigned = list[_CloseTarget](), list[_OpenPlan](), set[str]()
        for s in self._slots[1:]:
            if s.slot_id in self._opening_slots or s.device_info is None:
                continue
            if (path := s.device_info.path) not in cands:
                if s.transport is not None:
                    to_close.append((s.transport, s.device_info))
                s.reset_secondary(clear_device=True)
                self._pref_slots.pop(path, None)
                continue
            s.device_info, self._pref_slots[path] = cands[path], s.slot_id
            assigned.add(path)
            if not s.connected or s.transport is None:
                to_open.append(self._reserve_locked(s.slot_id, cands[path], epoch))
        rem: list[DeviceInfo] = []
        for path, dev in cands.items():
            if path in assigned or path in self._opening_paths:
                continue
            pref = self._pref_slots.get(path)
            ok = pref and 1 <= pref < self._max_slots and not self._slots[pref].device_info
            if ok and pref is not None and pref not in self._opening_slots:
                to_open.append(self._reserve_locked(pref, dev, epoch))
            else:
                rem.append(dev)
        free = [
            s.slot_id for s in self._slots[1:]
            if not s.device_info and s.slot_id not in self._opening_slots
        ]
        to_open.extend(self._reserve_locked(i, d, epoch) for d, i in zip(rem, free, strict=False))
        return to_close, to_open
    def _commit_open_locked(
        self, sid: int, dev: DeviceInfo, epoch: int, tx: ControllerTransport | None = None
    ) -> bool:
        s, paths = self._slots[sid], self._synced_paths
        if self._epoch != epoch or (paths is not None and dev.path not in paths):
            if self._epoch == epoch and not s.transport and s.device_info and (
                s.device_info.path == dev.path
            ):
                s.reset_secondary(clear_device=True)
                self._pref_slots.pop(dev.path, None)
            return False
        if tx is not None:
            s.device_info, s.transport, s.connected, s.last_error = dev, tx, True, None
            if self._auto_leds:
                s.player_led_mask = SLOT_PLAYER_LED_MASKS[sid]
            self._pref_slots[dev.path] = sid
        return True
    def _open_slot(self, sid: int, dev: DeviceInfo, epoch: int) -> None:
        tx: ControllerTransport | None = None
        try:
            with self._lock:
                if not self._commit_open_locked(sid, dev, epoch):
                    return
            tx = self._factory(dev)
            tx.open()
            with self._lock:
                pid = self._slots[sid].profile_id
                if not self._commit_open_locked(sid, dev, epoch):
                    return
            if self._auto_leds:
                raw = self._resolve_profile_cmd(sid, pid, default_slot_rgb=True)
                tx.send_output(self._sanitize_cmd(sid, raw, force_leds=True))
            with self._lock:
                tx = None if self._commit_open_locked(sid, dev, epoch, tx=tx) else tx
        except OSError as exc:
            err = _scrub_dev(exc, dev)
            logger.warning("Secondary slot %d open/init failed: %s", sid, err)
            with self._lock:
                s = self._slots[sid]
                if self._epoch == epoch and s.device_info and s.device_info.path == dev.path:
                    s.reset_secondary(clear_device=False)
                    s.last_error = err
        finally:
            if tx is not None:
                _close_all_safe(((tx, dev),))
            with self._lock:
                self._opening_slots.discard(sid)
                self._opening_paths.discard(dev.path)
    def sync_discovered_devices(
        self, devices: Sequence[DeviceInfo], *, primary_device_path: str = "",
        yield_active: bool = False,
    ) -> list[ControllerSlotSnapshot]:
        """Reconcile discovered DualSense pads into stable slots 1..max_slots-1."""
        valid_devs = _validate_devices(devices)
        if not isinstance(primary_device_path, str):
            raise TypeError(f"primary_device_path must be str, got {type(primary_device_path)}")
        is_yield, to_open = _req_bool("yield_active", yield_active), list[_OpenPlan]()
        with self._lock:
            s0 = self._slots[0]
            primary = primary_device_path or (
                s0.device_info.path if (s0.connected and s0.device_info) else ""
            )
            if is_yield:
                to_close = self._yield_slots_locked(primary)
            else:
                cands: dict[str, DeviceInfo] = {}
                for dev in valid_devs:
                    if dev.path and dev.path != primary:
                        cands.setdefault(dev.path, dev)
                if primary:
                    self._pref_slots.pop(primary, None)
                self._synced_paths = set(cands)
                to_close, to_open = self._reconcile_and_allocate_locked(cands, self._epoch)
        _close_all_safe(to_close)
        for sid, dev, epoch in to_open:
            self._open_slot(sid, dev, epoch)
        with self._lock:
            return [self._snap_locked(s) for s in self._slots]
    def poll_secondary_inputs(self, timeout_ms: int = 1) -> dict[int, InputState]:
        """Poll connected secondary slots 1..max_slots-1 outside lock with per-slot isolation."""
        timeout = _req_int("timeout_ms", timeout_ms, 0)
        with self._lock:
            targets = [
                (s.slot_id, s.transport, s.device_info)
                for s in self._slots[1:] if s.connected and s.transport is not None
            ]
        polled: dict[int, InputState] = {}
        for sid, tx, dev in targets:
            try:
                state = tx.read_input(timeout_ms=timeout)
            except OSError as exc:
                self._fail_tx(sid, tx, dev, _scrub_dev(exc, dev))
                continue
            if state is not None:
                with self._lock:
                    if (s := self._slots[sid]).transport is tx and s.connected:
                        s.latest_input, s.last_error = state, None
                polled[sid] = state
            elif not tx.is_connected:
                self._fail_tx(sid, tx, dev, "Controller disconnected")
        return polled
    def _send_and_record(
        self, sid: int, tx: ControllerTransport, dev: DeviceInfo | None, cmd: OutputCommand
    ) -> bool:
        try:
            tx.send_output(cmd)
        except OSError as exc:
            self._fail_tx(sid, tx, dev, _scrub_dev(exc, dev))
            return False
        with self._lock:
            if (s := self._slots[sid]).transport is tx:
                s.last_error = None
                if cmd.player_leds is not None:
                    s.player_led_mask = cmd.player_leds
        return True
    def select_slot_profile(self, slot_id: int, profile_id: str) -> ControllerSlotSnapshot:
        """Select a validated profile for a slot; enforces Opcode Firewall before mutation."""
        sid = _req_int("slot_id", slot_id, 0, self._max_slots - 1)
        safe_id = sanitize_profile_id(profile_id)
        if sid == 0:
            with self._lock:
                self._slots[0].profile_id = safe_id
                return self._snap_locked(self._slots[0])
        raw = self._resolve_profile_cmd(sid, safe_id, default_slot_rgb=False)
        safe_cmd = self._sanitize_cmd(sid, raw, force_leds=True)
        with self._lock:
            s = self._slots[sid]
            s.profile_id = safe_id
            tx, dev = (s.transport if s.connected else None), s.device_info
            if tx is None:
                return self._snap_locked(s)
        self._send_and_record(sid, tx, dev, safe_cmd)
        with self._lock:
            return self._snap_locked(self._slots[sid])
    def apply_slot_output(self, slot_id: int, command: OutputCommand) -> bool:
        """Validate via Opcode Firewall and transmit an OutputCommand to a secondary slot."""
        sid = _req_int("slot_id", slot_id, 0, self._max_slots - 1)
        safe_cmd = self._sanitize_cmd(sid, command, force_leds=False)
        if sid == 0:
            return False
        with self._lock:
            if not (s := self._slots[sid]).connected or s.transport is None:
                return False
            tx, dev = s.transport, s.device_info
        return self._send_and_record(sid, tx, dev, safe_cmd)
    def get_dsu_slot_states(self) -> dict[int, tuple[InputState, ConnectionMode, bool]]:
        """Return thread-safe DSU snapshot for all currently connected slots 0..max_slots-1."""
        with self._lock:
            return {
                s.slot_id: (
                    s.latest_input or _DEFAULT_INPUT,
                    s.device_info.connection_mode if s.device_info else "usb", True,
                )
                for s in self._slots if s.connected
            }
    def get_status(self) -> dict[str, Any]:
        """Return strict-JSON, zero-PII multi-controller hub status with BT bandwidth advisory."""
        with self._lock:
            snaps, active = [self._snap_locked(s) for s in self._slots], self._active_slot
        bt_count = sum(1 for s in snaps if s.connected and s.connection_mode == "bluetooth")
        return {
            "max_slots": self._max_slots, "active_slot": active,
            "connected_count": sum(1 for s in snaps if s.connected),
            "bt_connected_count": bt_count, "bt_bandwidth_warning": bt_count >= 2,
            "bt_bandwidth_advisory": BT_BANDWIDTH_ADVISORY if bt_count >= 2 else "",
            "slots": [s.to_dict() for s in snaps],
        }
    def set_active_slot(self, slot_id: int) -> int:
        """Select the currently active UI/focus controller slot (0..max_slots-1)."""
        sid = _req_int("slot_id", slot_id, 0, self._max_slots - 1)
        with self._lock:
            self._active_slot = sid
            return sid
    def close_all(self) -> None:
        """Idempotently close all secondary handles outside lock (never touches Slot 0)."""
        with self._lock:
            self._epoch, self._synced_paths = self._epoch + 1, None
            to_close = [(s.transport, s.device_info) for s in self._slots[1:] if s.transport]
            for s in self._slots[1:]:
                s.reset_secondary(clear_device=True)
        _close_all_safe(to_close)
__all__ = [
    "BT_BANDWIDTH_ADVISORY", "MAX_CONTROLLER_SLOTS", "SLOT_DEFAULT_RGB", "SLOT_PLAYER_LED_MASKS",
    "ControllerSlotSnapshot", "MultiControllerHub", "compute_device_key", "scrub_slot_error",
]
