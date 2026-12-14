"""Multi-Controller Support: up to 4 simultaneous DualSense/Edge pads slot registry (Layer 3)."""

from __future__ import annotations

import hashlib
import logging
import re
import threading
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, replace
from typing import Any

from dualsense_bridge.core._runtime._pii import (
    ANSI_ESCAPE_RE,
    DISALLOWED_CTRL_RE,
    SERIAL_KV_RE,
    scrub_local_identity,
)
from dualsense_bridge.core.profiles import BUILTIN_PROFILES, sanitize_profile_id
from dualsense_bridge.doctor import scrub_pii_text
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import (
    TriggerEffect,
    UnsafeTriggerOpcodeError,
    validate_raw_trigger_block,
)
from dualsense_bridge.transport.base import ConnectionMode, ControllerTransport, DeviceInfo
from dualsense_bridge.transport.win32_hid import Win32HidTransport

logger = logging.getLogger(__name__)
MAX_CONTROLLER_SLOTS: int = 4
SLOT_PLAYER_LED_MASKS: tuple[int, ...] = (0x04, 0x0A, 0x15, 0x1B)
SLOT_DEFAULT_RGB: tuple[tuple[int, int, int], ...] = (
    (0, 112, 243), (239, 68, 68), (34, 197, 94), (234, 179, 8))
BT_BANDWIDTH_ADVISORY: str = (
    "Multiple Bluetooth DualSense controllers detected: classic Bluetooth audio haptics "
    "(report 0x32 at 3 kHz) shares radio bandwidth across controllers, increasing latency "
    "or dropping packets. Prefer USB-C or limit Bluetooth audio haptics to Slot 0.")
_LEDS, _MAX_ERR_LEN = SLOT_PLAYER_LED_MASKS, 200
_DEFAULT_INPUT, _OFF_TRIG = InputState(), TriggerEffect(mode="off")
_MAC_RE = re.compile(r"^(?:[0-9A-Fa-f]{12}|(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})$")
_ANSI_CSI_RE = ANSI_ESCAPE_RE
_CTRL_RE = DISALLOWED_CTRL_RE
_WS_RE = re.compile(r"\s+")
_KV_PATH_SEP_RE = re.compile(
    r"[ \t]+(?=[A-Za-z_][\w-]*=(?:\\\\|[A-Za-z]:[\\/]"
    r"|\\(?:Device|SystemRoot|\?\?)\\|/(?:Users|home)/|%))", re.I)
_OCT = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_SEG = r"(?:[^\s/\\]+(?:[ \t]+[^\s/\\]+){0,2}[\\/])"
_SERIAL_RE = SERIAL_KV_RE
_REDACT_PATS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:\\{2,}[?.]|\\\?\?)\\{1,2}[^\s\"'<>|,;)]+"),
    re.compile(r"""(?i)(?P<q>["'])(?:file://|(?:\$\{?HOME\}?|~[^\s/\\'"]*)[\\/])[^\r\n"']+(?P=q)"""),
    re.compile(
        rf"(?i)(?:file://[^\s\"'<>|,;)]+|(?<![A-Za-z0-9_])(?:~[^\s/\\]*|\$\{{?HOME\}}?)"
        rf"[\\/]{_SEG}*[^\s\"'<>|,;)]+)"
    ),
    re.compile(r"\b(?:hid|usb|bth|bthenum)[#\\][^\s\"'<>|,;)]+", re.I),
    re.compile(r"(?<![A-Za-z0-9_])/dev/[^\s\"'<>|,;)]+"),
    re.compile(
        rf"(?<![0-9])(?<![0-9]\.)(?:{_OCT}\.){{3}}{_OCT}(?::\d{{1,5}})?(?![0-9])(?!\.[0-9])"
    ),
    re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])"),
    re.compile(
        r"(?<![0-9A-Za-z])(?:[0-9A-Fa-f]{2}([:-]))"
        r"(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Za-z])"
    ),
    re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f])"),
    re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{12}(?![0-9A-Fa-f])"),
)
_TxFactory = Callable[[DeviceInfo], ControllerTransport]
_CloseTarget = tuple[ControllerTransport, DeviceInfo | None]
_OpenPlan = tuple[int, DeviceInfo, int, int]

def _req_bool(name: str, val: object) -> bool:
    if not isinstance(val, bool):
        raise TypeError(f"{name} must be bool, got {type(val).__name__}")
    return val
def _req_int(name: str, val: object, low: int, high: int | None = None) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < low or (
        high is not None and val > high
    ):
        raise ValueError(f"{name} invalid: {val!r}")
    return val
def _validate_devices(devices: object) -> list[DeviceInfo]:
    if isinstance(devices, (str, bytes, bytearray)) or not isinstance(devices, Sequence):
        raise TypeError("devices must be a Sequence of DeviceInfo")
    out = [item for item in devices if isinstance(item, DeviceInfo)]
    if len(out) != len(devices):
        raise TypeError("devices entries must all be DeviceInfo")
    return out
def _path_key(path: str) -> str:
    return path.casefold()
def _sanitize_text(text: str) -> str:
    return _WS_RE.sub(" ", _CTRL_RE.sub(" ", _ANSI_CSI_RE.sub(" ", text))).strip()
def _merge_dev(a: DeviceInfo, b: DeviceInfo | None) -> DeviceInfo:
    if b is None or _path_key(b.path) != _path_key(a.path):
        return a
    return replace(
        a, serial=a.serial or b.serial, mac_address=a.mac_address or b.mac_address,
        firmware_version=a.firmware_version or b.firmware_version,
        update_version=a.update_version or b.update_version,
        hardware_info=a.hardware_info or b.hardware_info, build_date=a.build_date or b.build_date)
def _tx_dev(tx: ControllerTransport | None, fb: DeviceInfo) -> DeviceInfo:
    if tx and _path_key(tx.device_info.path) == _path_key(fb.path):
        return _merge_dev(tx.device_info, fb)
    return fb
def compute_device_key(device_path: str) -> str:
    """Return deterministic 12-hex-char SHA-256 device key, or '' for empty paths."""
    if not isinstance(device_path, str):
        raise TypeError(f"device_path must be str, got {type(device_path).__name__}")
    return hashlib.sha256(device_path.encode("utf-8")).hexdigest()[:12] if device_path else ""
def _expand_tokens(tokens: Iterable[str]) -> list[str]:
    if isinstance(tokens, (str, bytes, bytearray)):
        raise TypeError("sensitive_tokens must be an iterable of strings, not str/bytes")
    out: set[str] = set()
    for raw in tokens:
        if not isinstance(raw, str) or not (tok := raw.strip()):
            continue
        out.update((raw, tok))
        if "\\" in tok:
            out.update((tok.replace("\\", "\\\\"), tok.replace("\\", "/")))
        if _MAC_RE.fullmatch(tok):
            c = tok.replace(":", "").replace("-", "")
            p = [c[i : i + 2] for i in range(0, 12, 2)]
            out.update((c, ":".join(p), "-".join(p)))
    return sorted(out, key=len, reverse=True)
def scrub_slot_error(exc: BaseException | str, *, sensitive_tokens: Iterable[str] = ()) -> str:
    """Redact raw HID/FS paths, MACs, serials, ANSI CSI, and control chars from slot errors."""
    if isinstance(exc, BaseException):
        text = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
    elif isinstance(exc, str):
        text = exc
    else:
        raise TypeError(f"exc must be BaseException or str, got {type(exc).__name__}")
    text = _SERIAL_RE.sub("[redacted]", _CTRL_RE.sub(" ", _ANSI_CSI_RE.sub(" ", text)))
    for tok in _expand_tokens(sensitive_tokens):
        text = re.sub(re.escape(tok), "[redacted]", text, flags=re.IGNORECASE)
    text = _SERIAL_RE.sub("[redacted]", scrub_pii_text(_KV_PATH_SEP_RE.sub("\n", text)))
    for pat in _REDACT_PATS:
        text = pat.sub("[redacted]", text)
    text = scrub_local_identity(text, "[redacted]")
    text = _sanitize_text(text)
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
        return {name: getattr(self, name) for name in self.__slots__}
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
    profile_gen: int = 0
    sent_profile_gen: int = 0
    pending_cmd: OutputCommand | None = None
    sent_transport: ControllerTransport | None = None
    def reset_secondary(self, *, clear_device: bool = True) -> None:
        if clear_device:
            self.device_info, self.player_led_mask = None, _LEDS[self.slot_id]
        self.transport, self.connected, self.latest_input, self.last_error = None, False, None, None
        self.sent_transport, self.pending_cmd = None, None
def _same_unopened(s: _SlotRecord, path: str) -> bool:
    return (
        not s.transport
        and s.device_info is not None
        and _path_key(s.device_info.path) == _path_key(path)
    )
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
        self, *, max_slots: int = MAX_CONTROLLER_SLOTS, transport_factory: _TxFactory | None = None,
        profile_lookup: Callable[[str], OutputCommand] | None = None,
        auto_assign_player_leds: bool = True, allow_unofficial_triggers: bool = False,
    ) -> None:
        self._max_slots = _req_int("max_slots", max_slots, 1, MAX_CONTROLLER_SLOTS)
        self._auto_leds = _req_bool("auto_assign_player_leds", auto_assign_player_leds)
        self._allow_unofficial = _req_bool("allow_unofficial_triggers", allow_unofficial_triggers)
        for fn in (transport_factory, profile_lookup):
            if fn is not None and not callable(fn):
                raise TypeError("transport_factory and profile_lookup must be callable or None")
        self._factory: _TxFactory = transport_factory or Win32HidTransport
        self._lookup, self._lock = profile_lookup, threading.Lock()
        self._active_slot = self._epoch = self._open_seq = 0
        self._synced_paths: set[str] | None = None
        self._opening: dict[int, tuple[str, int, int]] = {}
        self._slots = [_SlotRecord(i, player_led_mask=_LEDS[i]) for i in range(self._max_slots)]
        self._slot_io_locks = [threading.Lock() for _ in range(self._max_slots)]
    def _snap_locked(self, s: _SlotRecord) -> ControllerSlotSnapshot:
        info, inp = s.device_info, (s.latest_input if s.connected else None)
        return ControllerSlotSnapshot(
            s.slot_id, s.slot_id == 0, compute_device_key(info.path) if info else "",
            _sanitize_text(info.product_name) if info else "", info.pid if info else 0,
            info.connection_mode if info else "usb", s.connected,
            inp.battery_percent if inp else 0, inp.battery_status if inp else "unknown",
            s.player_led_mask, s.profile_id, s.last_error)
    def _resolve_profile_cmd(self, sid: int, safe_id: str) -> OutputCommand:
        if self._lookup is not None:
            cmd = self._lookup(safe_id)
            if not isinstance(cmd, OutputCommand):
                raise TypeError(f"profile_lookup must return OutputCommand, got {type(cmd)}")
        elif safe_id in BUILTIN_PROFILES:
            cmd = BUILTIN_PROFILES[safe_id].to_output_command()
        else:
            cmd = OutputCommand(
                left_trigger=_OFF_TRIG, right_trigger=_OFF_TRIG, lightbar_rgb=SLOT_DEFAULT_RGB[sid],
                player_leds=_LEDS[sid], preserve_audio_haptics=True,
                allow_unofficial_triggers=self._allow_unofficial)
        if safe_id == "default" and sid > 0 and cmd.lightbar_rgb in (None, SLOT_DEFAULT_RGB[0]):
            return replace(cmd, lightbar_rgb=SLOT_DEFAULT_RGB[sid])
        return cmd
    def _sanitize_cmd(self, sid: int, cmd: OutputCommand, *, force_leds: bool) -> OutputCommand:
        if not isinstance(cmd, OutputCommand):
            raise TypeError(f"command must be OutputCommand, got {type(cmd).__name__}")
        allow = self._allow_unofficial and cmd.allow_unofficial_triggers
        for t in (cmd.left_trigger, cmd.right_trigger):
            if t is not None:
                validate_raw_trigger_block(t.encode(allow_unofficial=allow), allow_unofficial=allow)
        use = self._auto_leds and (force_leds or cmd.player_leds is None)
        leds = _LEDS[sid] if use else cmd.player_leds
        return replace(
            cmd, preserve_audio_haptics=True, allow_unofficial_triggers=allow, player_leds=leds)
    def _fail_tx(self, sid: int, tx: ControllerTransport, dev: DeviceInfo | None, err: str) -> None:
        owned = False
        with self._lock:
            if (s := self._slots[sid]).transport is tx:
                s.reset_secondary(clear_device=False)
                s.last_error, owned = err, True
        if owned:
            _close_all_safe(((tx, dev),))
    def update_primary_slot(
        self, *, device_info: DeviceInfo | None, connected: bool, input_state: InputState | None,
        profile_id: str) -> None:
        """Synchronize Slot 0 metadata/input/profile without opening or closing any handle."""
        if (device_info is not None and not isinstance(device_info, DeviceInfo)) or (
            input_state is not None and not isinstance(input_state, InputState)):
            raise TypeError("device_info/input_state type mismatch")
        conn = _req_bool("connected", connected)
        with self._lock:
            s0 = self._slots[0]
            safe_pid = (
                s0.profile_id
                if type(profile_id) is str and profile_id == s0.profile_id
                else sanitize_profile_id(profile_id)
            )
            s0.device_info, s0.connected = device_info, conn
            s0.latest_input, s0.profile_id, s0.last_error = input_state, safe_pid, None
    def _yield_slots_locked(self, primary_key: str) -> list[_CloseTarget]:
        self._epoch, self._synced_paths = self._epoch + 1, None
        self._opening.clear()
        to_close = [(s.transport, s.device_info) for s in self._slots[1:] if s.transport]
        for s in self._slots[1:]:
            promoted = bool(
                primary_key and s.device_info and _path_key(s.device_info.path) == primary_key
            )
            s.reset_secondary(clear_device=promoted)
        return to_close
    def _reserve_locked(self, sid: int, dev: DeviceInfo, epoch: int) -> _OpenPlan:
        self._open_seq += 1
        tok, s = self._open_seq, self._slots[sid]
        s.device_info, s.connected, s.last_error = dev, False, None
        self._opening[sid] = (_path_key(dev.path), epoch, tok)
        return (sid, dev, epoch, tok)
    def _reset_unopened_locked(
        self, sid: int, dev: DeviceInfo, epoch: int, token: int | None = None
    ) -> None:
        cur = self._opening.get(sid)
        if token is not None and (cur is None or cur[2] != token):
            return
        if self._epoch == epoch and _same_unopened(s := self._slots[sid], dev.path):
            s.reset_secondary(clear_device=True)
    def _release_opening_locked(
        self, sid: int, dev: DeviceInfo, epoch: int, token: int, *, reset: bool) -> None:
        owned = (cur := self._opening.get(sid)) is not None and cur[2] == token
        if owned:
            del self._opening[sid]
            if reset:
                self._reset_unopened_locked(sid, dev, epoch)
    def _reconcile_and_allocate_locked(
        self, cands: dict[str, DeviceInfo], ep: int) -> tuple[list[_CloseTarget], list[_OpenPlan]]:
        to_close, to_open, assigned = list[_CloseTarget](), list[_OpenPlan](), set[str]()
        opening = self._opening
        for s in self._slots[1:]:
            if s.slot_id in opening or (info := s.device_info) is None:
                continue
            pk = _path_key(info.path)
            if pk not in cands:
                if s.transport is not None:
                    to_close.append((s.transport, info))
                s.reset_secondary(clear_device=True)
                continue
            s.device_info = merged = _merge_dev(cands[pk], info)
            assigned.add(pk)
            if not s.connected or s.transport is None:
                to_open.append(self._reserve_locked(s.slot_id, merged, ep))
        busy = assigned | {entry[0] for entry in opening.values()}
        new_d = [d for p, d in cands.items() if p not in busy]
        free = [s.slot_id for s in self._slots[1:] if not (s.device_info or s.slot_id in opening)]
        to_open.extend(self._reserve_locked(i, d, ep) for d, i in zip(new_d, free, strict=False))
        return to_close, to_open
    def _is_primary_path_locked(self, path_key: str) -> bool:
        s0 = self._slots[0]
        return bool(
            s0.connected and s0.device_info is not None
            and _path_key(s0.device_info.path) == path_key
        )
    def get_secondary_device_paths(self) -> set[str]:
        """Return lowercase HID paths currently assigned to secondary slots (1..N)."""
        with self._lock:
            return {
                s.device_info.path.lower()
                for s in self._slots[1:]
                if s.device_info is not None and s.device_info.path
            }
    def evict_secondary_path(self, device_path: str) -> None:
        """Close and clear any secondary slot or in-flight open matching device_path."""
        if not isinstance(device_path, str):
            raise TypeError(f"device_path must be str, got {type(device_path).__name__}")
        if not (key := _path_key(device_path)):
            return
        to_close: list[_CloseTarget] = []
        with self._lock:
            if self._synced_paths is not None:
                self._synced_paths.discard(key)
            for s in self._slots[1:]:
                if s.device_info is not None and _path_key(s.device_info.path) == key:
                    if s.transport is not None:
                        to_close.append((s.transport, s.device_info))
                    s.reset_secondary(clear_device=True)
            for sid in [k for k, v in self._opening.items() if v[0] == key]:
                del self._opening[sid]
        _close_all_safe(to_close)
    def _commit_open_locked(
        self, sid: int, dev: DeviceInfo, epoch: int, token: int,
        tx: ControllerTransport | None = None, leds: int | None = None,
        sent_gen: int | None = None,
    ) -> bool:
        pk, paths, cur = _path_key(dev.path), self._synced_paths, self._opening.get(sid)
        owned = cur is not None and cur[2] == token
        stale = (
            self._epoch != epoch
            or not owned
            or (paths is not None and pk not in paths)
            or self._is_primary_path_locked(pk)
        )
        if stale:
            if owned:
                self._reset_unopened_locked(sid, dev, epoch, token)
            return False
        if tx is not None:
            s = self._slots[sid]
            s.device_info, s.transport, s.connected, s.last_error = dev, tx, True, None
            if sent_gen is not None:
                s.sent_transport, s.sent_profile_gen = tx, sent_gen
                if s.profile_gen == sent_gen:
                    s.pending_cmd = None
            else:
                s.sent_transport = None
            if leds is not None:
                s.player_led_mask = leds
        return True
    def _resolve_open_cmd(
        self, sid: int, cur_pid: str, cur_gen: int, cur_cmd: OutputCommand | None
    ) -> OutputCommand:
        if cur_cmd is not None:
            return cur_cmd
        try:
            return self._sanitize_cmd(sid, self._resolve_profile_cmd(sid, cur_pid), force_leds=True)
        except UnsafeTriggerOpcodeError:
            raise
        except (KeyError, ValueError, TypeError):
            if cur_pid == "default":
                raise
            fb_cmd = self._sanitize_cmd(
                sid, self._resolve_profile_cmd(sid, "default"), force_leds=True
            )
            with self._lock:
                s = self._slots[sid]
                if s.profile_gen == cur_gen and s.profile_id == cur_pid:
                    s.profile_id = "default"
            return fb_cmd
    def _apply_and_commit_open(
        self, sid: int, dev: DeviceInfo, eff: DeviceInfo, epoch: int, token: int,
        tx: ControllerTransport,
    ) -> bool:
        sent_gen: int | None = None
        sent_leds: int | None = None
        for _ in range(64):
            with self._lock:
                if not self._commit_open_locked(sid, dev, epoch, token):
                    return False
                s = self._slots[sid]
                cur_gen, cur_pid, cur_cmd = s.profile_gen, s.profile_id, s.pending_cmd
                skip_init = (
                    sent_gen is None
                    and cur_gen == 0
                    and cur_pid == "default"
                    and not self._auto_leds
                )
                if skip_init or cur_gen == sent_gen:
                    return self._commit_open_locked(
                        sid, eff, epoch, token, tx=tx, leds=sent_leds, sent_gen=cur_gen
                    )
            cmd = self._resolve_open_cmd(sid, cur_pid, cur_gen, cur_cmd)
            tx.send_output(cmd)
            sent_gen, sent_leds = cur_gen, cmd.player_leds
        with self._lock:
            return self._commit_open_locked(
                sid, eff, epoch, token, tx=tx, leds=sent_leds, sent_gen=sent_gen
            )
    def _record_open_failure_locked(
        self, sid: int, dev: DeviceInfo, epoch: int, token: int, err: str
    ) -> None:
        s, paths, cur = self._slots[sid], self._synced_paths, self._opening.get(sid)
        pk = _path_key(dev.path)
        if cur is None or cur[2] != token:
            return
        if (paths is not None and pk not in paths) or self._is_primary_path_locked(pk):
            self._reset_unopened_locked(sid, dev, epoch, token)
        elif self._epoch == epoch and _same_unopened(s, dev.path):
            s.reset_secondary(clear_device=False)
            s.last_error = err
    def _open_slot(self, sid: int, dev: DeviceInfo, epoch: int, token: int) -> None:
        tx: ControllerTransport | None = None
        eff_dev, handled = dev, False
        try:
            with self._lock:
                if not self._commit_open_locked(sid, dev, epoch, token):
                    handled = True
                    return
            tx = self._factory(dev)
            tx.open()
            eff_dev = _tx_dev(tx, dev)
            if self._apply_and_commit_open(sid, dev, eff_dev, epoch, token, tx):
                tx = None
            handled = True
        except UnsafeTriggerOpcodeError:
            raise
        except (OSError, KeyError, ValueError, TypeError) as exc:
            handled, eff_dev = True, _tx_dev(tx, eff_dev)
            err = _scrub_dev(exc, eff_dev)
            logger.warning("Secondary slot %d open/init failed: %s", sid, err)
            with self._lock:
                self._record_open_failure_locked(sid, dev, epoch, token, err)
        finally:
            try:
                if tx is not None:
                    _close_all_safe(((tx, eff_dev),))
            finally:
                with self._lock:
                    self._release_opening_locked(sid, dev, epoch, token, reset=not handled)
    def sync_discovered_devices(
        self, devices: Sequence[DeviceInfo], *, primary_device_path: str = "",
        yield_active: bool = False) -> list[ControllerSlotSnapshot]:
        """Reconcile discovered DualSense pads into stable slots 1..max_slots-1."""
        valid_devs = _validate_devices(devices)
        if not isinstance(primary_device_path, str):
            raise TypeError(f"primary_device_path must be str, got {type(primary_device_path)}")
        is_yield, to_open, started = _req_bool("yield_active", yield_active), list[_OpenPlan](), 0
        with self._lock:
            s0 = self._slots[0]
            s0_path = s0.device_info.path if (s0.connected and s0.device_info) else ""
            primary_key = _path_key(
                (primary_device_path or s0_path) if is_yield else (s0_path or primary_device_path)
            )
            if is_yield:
                to_close = self._yield_slots_locked(primary_key)
            else:
                cands: dict[str, DeviceInfo] = {}
                for dev in valid_devs:
                    if dev.path and (pk := _path_key(dev.path)) != primary_key:
                        cands.setdefault(pk, dev)
                self._synced_paths = set(cands)
                to_close, to_open = self._reconcile_and_allocate_locked(cands, self._epoch)
        try:
            _close_all_safe(to_close)
            for idx, plan in enumerate(to_open):
                started = idx + 1
                self._open_slot(*plan)
        finally:
            if started < len(to_open):
                with self._lock:
                    for plan in to_open[started:]:
                        self._release_opening_locked(*plan, reset=True)
        with self._lock:
            return [self._snap_locked(s) for s in self._slots]
    def poll_secondary_inputs(self, timeout_ms: int = 1) -> dict[int, InputState]:
        """Poll connected secondary slots 1..max_slots-1 outside lock with per-slot isolation."""
        timeout, polled = _req_int("timeout_ms", timeout_ms, 0), dict[int, InputState]()
        with self._lock:
            targets = [
                (s.slot_id, s.transport, s.device_info)
                for s in self._slots[1:] if s.connected and s.transport is not None]
        for sid, tx, dev in targets:
            try:
                state = tx.read_input(timeout_ms=timeout)
                still_conn = True if state is not None else bool(tx.is_connected)
            except OSError as exc:
                self._fail_tx(sid, tx, dev, _scrub_dev(exc, dev))
                continue
            if state is not None:
                with self._lock:
                    if (s := self._slots[sid]).transport is tx and s.connected:
                        s.latest_input, s.last_error, polled[sid] = state, None, state
            elif not still_conn:
                self._fail_tx(sid, tx, dev, "Controller disconnected")
        return polled
    def _send_and_record(
        self, sid: int, tx: ControllerTransport, dev: DeviceInfo | None, c: OutputCommand) -> bool:
        try:
            tx.send_output(c)
        except OSError as exc:
            self._fail_tx(sid, tx, dev, _scrub_dev(exc, dev))
            return False
        with self._lock:
            if (s := self._slots[sid]).transport is tx:
                s.last_error = None
                if c.player_leds is not None:
                    s.player_led_mask = c.player_leds
        return True
    def select_slot_profile(self, slot_id: int, profile_id: str) -> ControllerSlotSnapshot:
        """Select a validated profile for a slot; enforces Opcode Firewall before mutation."""
        sid = _req_int("slot_id", slot_id, 0, self._max_slots - 1)
        safe_id = sanitize_profile_id(profile_id)
        if sid == 0:
            with self._lock:
                self._slots[0].profile_id = safe_id
                return self._snap_locked(self._slots[0])
        safe_cmd = self._sanitize_cmd(sid, self._resolve_profile_cmd(sid, safe_id), force_leds=True)
        with self._lock:
            s = self._slots[sid]
            s.profile_id = safe_id
            s.profile_gen += 1
            s.pending_cmd = safe_cmd if (s.connected or sid in self._opening) else None
            if not s.connected or s.transport is None:
                return self._snap_locked(s)
        with self._slot_io_locks[sid]:
            while True:
                with self._lock:
                    s = self._slots[sid]
                    if not s.connected or s.transport is None:
                        return self._snap_locked(s)
                    if s.sent_transport is s.transport and s.sent_profile_gen == s.profile_gen:
                        return self._snap_locked(s)
                    gen, cur_pid, cur_cmd = s.profile_gen, s.profile_id, s.pending_cmd
                    tx, dev = s.transport, s.device_info
                cmd = (
                    cur_cmd
                    if cur_cmd is not None
                    else self._sanitize_cmd(
                        sid, self._resolve_profile_cmd(sid, cur_pid), force_leds=True
                    )
                )
                if not self._send_and_record(sid, tx, dev, cmd):
                    break
                with self._lock:
                    s = self._slots[sid]
                    if s.transport is tx and s.profile_gen == gen:
                        s.sent_transport, s.sent_profile_gen = tx, gen
                        return self._snap_locked(s)
        with self._lock:
            return self._snap_locked(self._slots[sid])
    def apply_slot_output(self, slot_id: int, command: OutputCommand) -> bool:
        """Validate via Opcode Firewall and transmit an OutputCommand to a secondary slot."""
        sid = _req_int("slot_id", slot_id, 0, self._max_slots - 1)
        safe_cmd = self._sanitize_cmd(sid, command, force_leds=False)
        if sid == 0:
            return False
        with self._slot_io_locks[sid]:
            with self._lock:
                if not (s := self._slots[sid]).connected or s.transport is None:
                    return False
                tx, dev = s.transport, s.device_info
            return self._send_and_record(sid, tx, dev, safe_cmd)
    def get_dsu_slot_states(self) -> dict[int, tuple[InputState, ConnectionMode, bool]]:
        """Return thread-safe DSU snapshot for all currently connected slots 0..max_slots-1."""
        with self._lock:
            return {
                s.slot_id: (s.latest_input or _DEFAULT_INPUT,
                    s.device_info.connection_mode if s.device_info else "usb", True)
                for s in self._slots if s.connected}
    def get_status(self) -> dict[str, Any]:
        """Return strict-JSON, zero-PII multi-controller hub status with BT bandwidth advisory."""
        with self._lock:
            snaps, active = [self._snap_locked(s) for s in self._slots], self._active_slot
        bt = sum(1 for s in snaps if s.connected and s.connection_mode == "bluetooth")
        return {
            "max_slots": self._max_slots, "active_slot": active,
            "connected_count": sum(1 for s in snaps if s.connected), "bt_connected_count": bt,
            "bt_bandwidth_warning": bt >= 2,
            "bt_bandwidth_advisory": BT_BANDWIDTH_ADVISORY if bt >= 2 else "",
            "slots": [s.to_dict() for s in snaps]}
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
            self._opening.clear()
            to_close = [(s.transport, s.device_info) for s in self._slots[1:] if s.transport]
            for s in self._slots[1:]:
                s.reset_secondary(clear_device=True)
        _close_all_safe(to_close)
__all__ = [
    "BT_BANDWIDTH_ADVISORY", "MAX_CONTROLLER_SLOTS", "SLOT_DEFAULT_RGB", "SLOT_PLAYER_LED_MASKS",
    "ControllerSlotSnapshot", "MultiControllerHub", "compute_device_key", "scrub_slot_error"]
