"""Read-only DualSense Bridge Wiretap ring buffer with PII scrubbing and HID diffs (Layer 3)."""

from __future__ import annotations

import functools
import getpass
import math
import os
import pathlib
import re
import socket
import threading
import time
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

import dualsense_bridge.protocol.constants as _c
from dualsense_bridge.doctor._scrub import _scrub_pii_text

WiretapChannel = Literal["arbitration", "hid_diff", "dsx_packet"]
HidByteSection = Literal["report_id", "valid_flags", "rumble", "audio_mixer", "triggers_r2",
                         "triggers_l2", "leds", "bt_crc32", "other"]
VALID_WIRETAP_CHANNELS: tuple[WiretapChannel, ...] = ("arbitration", "hid_diff", "dsx_packet")
_VALID_CH: frozenset[str] = frozenset(VALID_WIRETAP_CHANNELS)
_MIN_EVENTS, _MAX_EVENTS, _MAX_DIFFS, _MAX_DSX_TYPES, _MAX_BASELINES = 10, 500, 32, 16, 16
_MAX_TEXT_LEN, _MAX_JSON_DEPTH, _MAX_HID_REPORT_BYTES = 256, 16, 4096
_BT_STATE_TAG, _BT_WIRE_MODES = int(_c.BtTlvTag.STATE), frozenset({"bluetooth", "bt"})
_BYTES_STR = (str, bytes, bytearray, memoryview)
_BT_AUDIO_TLV_TAGS: frozenset[int] = frozenset({0x11, 0x12, 0x13, 0x16})
_ENV_ID_KEYS = ("USERNAME", "USER", "COMPUTERNAME", "HOSTNAME", "USERDOMAIN")
_ANSI_RE, _WS_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]"), re.compile(r"\s+")
_SEP_RE = re.compile(r"([\s._-]+)")
_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff\ufeff]+")
_SEG, _OCT = r"(?:[^\s/\\]+(?:[ \t]+[^\s/\\]+){0,2}[\\/])", r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4 = rf"{_OCT}(?:\.{_OCT}){{3}}"
_QPATH_RE = re.compile(
    r"""(?i)(?P<q>["'])(?:file://|(?:\$\{?HOME\}?|~[^\s/\\'"]*)[\\/])[^\r\n"']+(?P=q)""")
_FILE_URL_RE = re.compile(r"(?i)file://[^\s'\"<>|;,?*]+")
_SER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?:serial(?:[\s_-]?(?:no|num|number))?|s/n|sn)\s*[:=#]\s*"
    r"['\"]?[^\s\"'<>|,;)]+['\"]?")
_SCRUB_PATS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(
        rf"(?i)(?:(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\s'\"<>|;,?*]+"
        rf"|(?<![A-Za-z0-9_])(?:~[^\s/\\]*|\$\{{?HOME\}}?)[\\/]{_SEG}*[^\s'\"<>|;,?*]+"
        rf"|(?<![A-Za-z0-9_\\])\\(?:Users|home)\\{_SEG}*[^\s'\"<>|;,?*]+"
        r"|(?<![A-Za-z0-9])(?:hid|usb|bth|bthenum)[#\\][^\s'\"<>|,;)]+"
        r"|(?<![A-Za-z0-9_])/dev/[^\s'\"<>|,;)]+)"), "<path>"),
    (re.compile(
        rf"\[(?:[0-9A-Fa-f]{{0,4}}:){{2,8}}(?:{_IPV4}|[0-9A-Fa-f]{{0,4}})(?:%[0-9A-Za-z._-]+)?\]"
        rf"(?::\d{{1,5}})?|(?<![0-9A-Za-z])(?:(?:[0-9A-Fa-f]{{1,4}}:){{7}}[0-9A-Fa-f]{{1,4}}"
        rf"|(?:[0-9A-Fa-f]{{1,4}}:){{6}}{_IPV4}|(?:[0-9A-Fa-f]{{1,4}}:){{0,6}}[0-9A-Fa-f]{{1,4}}::"
        rf"(?:(?:[0-9A-Fa-f]{{1,4}}:){{0,6}}(?:{_IPV4}|[0-9A-Fa-f]{{1,4}}))?"
        rf"|::(?:[0-9A-Fa-f]{{1,4}}:){{0,6}}(?:{_IPV4}|[0-9A-Fa-f]{{1,4}}))"
        rf"(?:%[0-9A-Za-z._-]+)?(?![0-9A-Za-z])"
        rf"|(?<![0-9])(?<![0-9]\.)(?:{_IPV4})(?::\d{{1,5}})?(?![0-9])(?!\.[0-9])"), "<ip>"),
    (re.compile(
        r"(?i)(?<![A-Za-z0-9])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])"),
        "<redacted>"),
    (re.compile(
        r"(?i)(?<![A-Za-z0-9])mac(?:[\s_-]?address)?\s*[:=#]\s*['\"]?(?:(?:[0-9A-Fa-f]{2}[:-]){5}"
        r"[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|[0-9A-Fa-f]{12})['\"]?"
        r"(?![0-9A-Fa-f])|(?<![0-9A-Fa-f])(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|"
        r"(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}|[0-9A-Fa-f]{12})(?![0-9A-Fa-f])"), "<mac>"),
)
_COMMON_SECTION_MAP: tuple[HidByteSection, ...] = tuple(
    "valid_flags" if i in (0, 1, 38) else "rumble" if i in (2, 3, 36)
    else "audio_mixer" if i in (4, 5, 6, 7, 37) else "leds" if i in (8, 41, 42, 43, 44, 45, 46)
    else "triggers_r2" if 10 <= i <= 20 else "triggers_l2" if 21 <= i <= 31 else "other"
    for i in range(_c.COMMON_OUTPUT_PAYLOAD_SIZE)
)
def _cap_text(text: str, max_len: int = _MAX_TEXT_LEN) -> str:
    return (text[: max_len - 3].rstrip() + "...") if len(text) > max_len else text
@functools.lru_cache(maxsize=16)
def _identity_re(items: tuple[str, ...]) -> re.Pattern[str] | None:
    toks: set[str] = set()
    for raw in items:
        if len(c := raw.strip()) >= 2:
            toks.add(c)
        parts = _SEP_RE.split(c)
        for w in parts[::2]:
            if len(w) >= 4 or (len(w) >= 3 and any(x.isalpha() for x in w)
                               and any(x.isdigit() for x in w)):
                toks.add(w)
        toks.update(p for i in range(0, len(parts) - 2, 2)
                    if len(p := "".join(parts[i : i + 3]).strip()) >= 4)
    if not toks:
        return None
    alts = "|".join(re.escape(t) for t in sorted(toks, key=len, reverse=True))
    return re.compile(rf"(?i)(?<![A-Za-z0-9])(?:{alts})(?![A-Za-z0-9])")
def _get_identity_re() -> re.Pattern[str] | None:
    raw = [v for k in _ENV_ID_KEYS if (v := os.environ.get(k))]
    for fn in (getpass.getuser, socket.gethostname, lambda: pathlib.Path.home().name):
        try:
            if v := fn():
                raw.append(v)
        except (OSError, RuntimeError):
            continue
    return _identity_re(tuple(raw))
def _scrub_wiretap_text(text: str, *, max_len: int = _MAX_TEXT_LEN) -> str:
    """Scrub file/HID paths, IPv4/IPv6, MACs, serials, emails, identity, ANSI & control chars."""
    if not text:
        return ""
    c = _SER_RE.sub("<redacted>", _CTRL_RE.sub(" ", _ANSI_RE.sub(" ", text)))
    cleaned = _scrub_pii_text(_FILE_URL_RE.sub("<path>", _QPATH_RE.sub(r"\g<q><path>\g<q>", c)))
    for pat, repl in _SCRUB_PATS:
        cleaned = pat.sub(repl, cleaned)
    if (id_re := _get_identity_re()) is not None:
        cleaned = id_re.sub("<redacted>", cleaned)
    return _cap_text(_WS_RE.sub(" ", cleaned).strip(), max_len)
def _scrub_req_str(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a str, got {type(value).__name__}")
    return _scrub_wiretap_text(value)
def _finite_float(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    try:
        fval = float(value)
    except OverflowError:
        return 0.0
    return fval if math.isfinite(fval) else 0.0
def _sanitize_container(
    value: dict[Any, Any] | list[Any] | tuple[Any, ...],
    *, scrub: bool, depth: int, seen: set[int] | None,
) -> Any:
    if depth >= _MAX_JSON_DEPTH:
        return "<truncated>"
    vid, active = id(value), set() if seen is None else seen
    if vid in active:
        return "<cycle>"
    active.add(vid)
    try:
        if isinstance(value, dict):
            return {(_scrub_wiretap_text(str(k)) if scrub else str(k)):
                    _sanitize_json_value(v, scrub=scrub, depth=depth + 1, seen=active)
                    for k, v in value.items()}
        return [_sanitize_json_value(i, scrub=scrub, depth=depth + 1, seen=active) for i in value]
    finally:
        active.discard(vid)
def _sanitize_json_value(
    value: Any, *, scrub: bool = True, depth: int = 0, seen: set[int] | None = None
) -> Any:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, str):
        return _scrub_wiretap_text(value) if scrub else value
    if isinstance(value, float):
        return value if math.isfinite(value) else 0.0
    if isinstance(value, (bytes, bytearray, memoryview)):
        txt = bytes(value).decode("utf-8", errors="replace")
        return _scrub_wiretap_text(txt) if scrub else txt
    if isinstance(value, (dict, list, tuple)):
        return _sanitize_container(value, scrub=scrub, depth=depth, seen=seen)
    return _scrub_wiretap_text(str(value)) if scrub else str(value)
def _sanitize_json_dict(raw: dict[str, Any], *, scrub: bool = True) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError(f"details must be a dict, got {type(raw).__name__}")
    out = _sanitize_container(raw, scrub=scrub, depth=0, seen=set())
    return out if isinstance(out, dict) else {}
def _require_bool(name: str, value: object) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{name} must be a bool, got {type(value).__name__}")
    return value
def _require_int(name: str, val: object, low: int | None = None, high: int | None = None) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{name} must be an int (not {type(val).__name__})")
    if (low is not None and val < low) or (high is not None and val > high):
        raise ValueError(f"{name} out of range: {val}")
    return val
def _validate_now(now: float | None) -> float | None:
    if now is None:
        return None
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ValueError(f"now must be numeric or None, got {type(now).__name__}")
    try:
        ts = float(now)
    except OverflowError as exc:
        raise ValueError("now numeric value exceeds float range") from exc
    if not math.isfinite(ts):
        raise ValueError(f"now must be finite, got {now!r}")
    return ts
def _validate_rgb(rgb: tuple[int, int, int] | None) -> tuple[int, int, int] | None:
    if rgb is None:
        return None
    if not isinstance(rgb, tuple) or len(rgb) != 3:
        raise ValueError("lightbar_rgb must be None or a 3-tuple of ints in [0, 255]")
    r, g, b = (_require_int(f"rgb[{i}]", c, 0, 255) for i, c in enumerate(rgb))
    return (r, g, b)
def _snapshot_byte_buffer(raw_report: bytes | bytearray | memoryview) -> bytes:
    is_mv = isinstance(raw_report, memoryview) and raw_report.ndim == 1 and raw_report.itemsize == 1
    if not (isinstance(raw_report, (bytes, bytearray)) or is_mv):
        raise ValueError(f"raw_report must be bytes/bytearray/1-D memoryview: {type(raw_report)}")
    if len(raw_report) > _MAX_HID_REPORT_BYTES:
        raise ValueError(f"raw_report exceeds {_MAX_HID_REPORT_BYTES}B limit")
    return bytes(raw_report)
def _mark_bt_sections(buf: bytes, sections: list[HidByteSection]) -> None:
    pkt_len = len(buf)
    body_end = pkt_len - 4 if pkt_len >= 5 else pkt_len
    if pkt_len >= 5:
        sections[body_end:pkt_len] = ["bt_crc32"] * 4
    c_off: int | None = 3 if pkt_len >= 50 and buf[0] == 0x31 and buf[2] == _BT_STATE_TAG else None
    cursor = pkt_len if c_off is not None else 2
    while cursor + 2 <= body_end:
        tag_byte, tlv_len = buf[cursor], buf[cursor + 1]
        tlv_end = cursor + 2 + tlv_len
        if (tag_byte & _c.BT_TLV_SIZED_FLAG) == 0 or tlv_end > body_end:
            break
        base_tag = tag_byte & 0x7F
        if base_tag == _BT_STATE_TAG and tlv_len >= _c.COMMON_OUTPUT_PAYLOAD_SIZE:
            c_off = cursor + 2 if c_off is None else c_off
        elif base_tag in _BT_AUDIO_TLV_TAGS:
            sections[cursor:tlv_end] = ["audio_mixer"] * (tlv_end - cursor)
        cursor = tlv_end
    if c_off is not None:
        end_c = min(body_end, c_off + _c.COMMON_OUTPUT_PAYLOAD_SIZE)
        sections[c_off:end_c] = _COMMON_SECTION_MAP[: end_c - c_off]
def _compute_hid_diffs(
    prev_bytes: bytes, raw_bytes: bytes, wire_mode_norm: str
) -> tuple[list[dict[str, Any]], int, bool]:
    changed = [i for i, (a, b) in enumerate(zip(prev_bytes, raw_bytes, strict=True)) if a != b]
    if not changed:
        return [], 0, False
    pkt_len = len(raw_bytes)
    secs: list[HidByteSection] = ["other"] * pkt_len
    secs[0] = "report_id"
    if (raw_bytes[0] in _c.BT_OUTPUT_REPORT_SIZES) or (wire_mode_norm in _BT_WIRE_MODES):
        _mark_bt_sections(raw_bytes, secs)
    elif raw_bytes[0] == _c.USB_OUTPUT_REPORT_ID and pkt_len >= 1 + _c.COMMON_OUTPUT_PAYLOAD_SIZE:
        secs[1 : 1 + _c.COMMON_OUTPUT_PAYLOAD_SIZE] = _COMMON_SECTION_MAP
    diffs = [{"offset": i, "old": f"0x{prev_bytes[i]:02X}", "new": f"0x{raw_bytes[i]:02X}",
              "section": secs[i]} for i in changed[:_MAX_DIFFS]]
    return diffs, len(changed), len(changed) > _MAX_DIFFS
def _set_bounded(cache: dict[Any, Any], key: Any, value: Any, max_keys: int) -> None:
    cache.pop(key, None)
    if len(cache) >= max_keys:
        cache.pop(next(iter(cache)))
    cache[key] = value
@dataclass(frozen=True, slots=True)
class WiretapEvent:
    """Immutable, copy-isolated, strict JSON-safe wiretap event."""
    seq: int
    timestamp_s: float
    channel: WiretapChannel
    summary: str
    details: dict[str, Any]
    def __post_init__(self) -> None:
        object.__setattr__(self, "timestamp_s", _finite_float(self.timestamp_s))
        object.__setattr__(self, "summary", _scrub_req_str("summary", self.summary))
        object.__setattr__(self, "details", _sanitize_json_dict(self.details))
    def to_dict(self, *, _scrub: bool = True) -> dict[str, Any]:
        """Return a fresh deep-copied, strictly JSON-safe dictionary representation."""
        return {"seq": self.seq, "timestamp_s": _finite_float(self.timestamp_s),
                "channel": self.channel, "summary": self.summary,
                "details": _sanitize_json_dict(self.details, scrub=_scrub)}
    def _clone(self) -> WiretapEvent:
        d = _sanitize_json_dict(self.details, scrub=False)
        return self._new_clean(self.seq, self.timestamp_s, self.channel, self.summary, d)
    @classmethod
    def _new_clean(
        cls, seq: int, ts: float, ch: WiretapChannel, summary: str, details: dict[str, Any]
    ) -> WiretapEvent:
        ev = object.__new__(cls)
        for k, v in (("seq", seq), ("timestamp_s", _finite_float(ts)), ("channel", ch),
                     ("summary", summary), ("details", details)):
            object.__setattr__(ev, k, v)
        return ev
class BridgeWiretap:
    """Thread-safe, read-only, bounded ring-buffer wiretap for arbitration, HID diffs, and DSX."""
    def __init__(self, *, max_events: int = 100, enabled: bool = False) -> None:
        self._max_events = _require_int("max_events", max_events, _MIN_EVENTS, _MAX_EVENTS)
        self._enabled: bool = _require_bool("enabled", enabled)
        self._lock = threading.Lock()
        self._events: deque[WiretapEvent] = deque(maxlen=self._max_events)
        self._seq, self._dropped_total = 0, 0
        self._counts: dict[WiretapChannel, int] = dict.fromkeys(VALID_WIRETAP_CHANNELS, 0)
        self._last_arb_state: tuple[Any, ...] | None = None
        self._hid_baselines: dict[tuple[str, int], bytes] = {}
        self._hid_last_meta: dict[str, tuple[int, int | None]] = {}
    @property
    def is_enabled(self) -> bool:
        """Whether the wiretap is currently capturing events."""
        return self._enabled
    def _reset_dedup_locked(self) -> None:
        self._last_arb_state = None
        self._hid_baselines.clear()
        self._hid_last_meta.clear()
    def set_enabled(self, enabled: bool) -> bool:
        """Enable or disable capture; clears dedup baselines when disabled."""
        flag = _require_bool("enabled", enabled)
        with self._lock:
            self._enabled = flag
            if not flag:
                self._reset_dedup_locked()
            return self._enabled
    def clear(self) -> None:
        """Clear buffered events, counters, and dedup baselines while preserving monotonic seq."""
        with self._lock:
            self._events.clear()
            self._dropped_total, self._counts = 0, dict.fromkeys(VALID_WIRETAP_CHANNELS, 0)
            self._reset_dedup_locked()
    def _append_locked(
        self, ch: WiretapChannel, summary: str, details: dict[str, Any], exp_ts: float | None
    ) -> WiretapEvent:
        self._dropped_total += len(self._events) >= self._max_events
        self._seq += 1
        ts = time.monotonic() if exp_ts is None else exp_ts
        ev = WiretapEvent._new_clean(self._seq, ts, ch, summary, details)
        self._events.append(ev)
        self._counts[ch] += 1
        return ev
    def record_arbitration(
        self, *, source: str, label: str, l2_mode: str, r2_mode: str, motor_left: int,
        motor_right: int, lightbar_rgb: tuple[int, int, int] | None, yield_active: bool,
        now: float | None = None,
    ) -> WiretapEvent | None:
        """Record an arbitration winner state change (O(1) no-op when disabled)."""
        if not self._enabled:
            return None
        c_src, c_lbl = _scrub_req_str("source", source), _scrub_req_str("label", label)
        c_l2, c_r2 = _scrub_req_str("l2_mode", l2_mode), _scrub_req_str("r2_mode", r2_mode)
        ml, mr = _require_int("ml", motor_left, 0, 255), _require_int("mr", motor_right, 0, 255)
        rgb, yld = _validate_rgb(lightbar_rgb), _require_bool("yield_active", yield_active)
        exp_ts, state_key = _validate_now(now), (c_src, c_lbl, c_l2, c_r2, ml, mr, rgb, yld)
        summary = _scrub_wiretap_text(
            f"{c_src}: {c_lbl} (L2={c_l2}, R2={c_r2}, rumble={ml}/{mr}, yield={yld})")
        details: dict[str, Any] = {
            "source": c_src, "label": c_lbl, "l2_mode": c_l2, "r2_mode": c_r2, "motor_left": ml,
            "motor_right": mr, "lightbar_rgb": None if rgb is None else list(rgb),
            "yield_active": yld}
        with self._lock:
            if not self._enabled or self._last_arb_state == state_key:
                return None
            self._last_arb_state = state_key
            ev = self._append_locked("arbitration", summary, details, exp_ts)
        return ev._clone()
    def record_hid_output(
        self, raw_report: bytes | bytearray | memoryview, *, wire_mode: str,
        note: str = "", now: float | None = None,
    ) -> WiretapEvent | None:
        """Record exact HID output byte diffs by protocol section (read-only, O(1) if disabled)."""
        if not self._enabled:
            return None
        raw_bytes, exp_ts = _snapshot_byte_buffer(raw_report), _validate_now(now)
        c_mode, c_note = _scrub_req_str("wire_mode", wire_mode), _scrub_req_str("note", note)
        pkt_len, rid = len(raw_bytes), raw_bytes[0] if raw_bytes else None
        meta_now, base_key = (pkt_len, rid), (c_mode, pkt_len)
        with self._lock:
            if not self._enabled:
                return None
            prev = self._hid_baselines.get(base_key)
            changed_ly = self._hid_last_meta.get(c_mode) != meta_now
            diffs, chg, trunc = (
                _compute_hid_diffs(prev, raw_bytes, c_mode.lower())
                if prev is not None else ([], 0, False))
            _set_bounded(self._hid_baselines, base_key, raw_bytes, _MAX_BASELINES)
            _set_bounded(self._hid_last_meta, c_mode, meta_now, _MAX_BASELINES)
            if prev is not None and chg == 0 and not changed_ly:
                return None
            rid_hex = f"0x{rid:02X}" if rid is not None else "empty"
            sfx = f" - {c_note}" if c_note else ""
            summary = _cap_text(f"{c_mode} {rid_hex} ({pkt_len}B): {chg}B changed{sfx}")
            details: dict[str, Any] = {
                "wire_mode": c_mode, "report_id": rid, "report_id_hex": rid_hex, "length": pkt_len,
                "baseline": prev is None, "layout_changed": changed_ly, "diffs": diffs,
                "total_changed_bytes": chg, "truncated": trunc, "note": c_note}
            ev = self._append_locked("hid_diff", summary, details, exp_ts)
        return ev._clone()
    def record_dsx_packet(
        self, *, instruction_count: int, instruction_types: Sequence[int], applied: int,
        errors: int, note: str = "", now: float | None = None,
    ) -> WiretapEvent | None:
        """Record a sanitized DSX UDP packet summary without peer IPs or raw payloads."""
        if not self._enabled:
            return None
        cnt = _require_int("instruction_count", instruction_count, 0)
        app, err = _require_int("applied", applied, 0), _require_int("errors", errors, 0)
        if not isinstance(instruction_types, Sequence) or isinstance(instruction_types, _BYTES_STR):
            raise ValueError("instruction_types must be a Sequence of ints (not str/bytes)")
        validated = [_require_int("instruction_types element", t)
                     for t in instruction_types[:_MAX_DSX_TYPES]]
        c_note, exp_ts = _scrub_req_str("note", note), _validate_now(now)
        sfx = f" - {c_note}" if c_note else ""
        summary = _scrub_wiretap_text(f"DSX packet: {cnt} instr ({app} applied, {err} errors){sfx}")
        details: dict[str, Any] = {
            "instruction_count": cnt, "instruction_types": validated,
            "types_truncated": len(instruction_types) > _MAX_DSX_TYPES, "applied": app,
            "errors": err, "note": c_note}
        with self._lock:
            if not self._enabled:
                return None
            ev = self._append_locked("dsx_packet", summary, details, exp_ts)
        return ev._clone()
    def get_events(
        self, *, channel: WiretapChannel | None = None, since_seq: int = 0, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Return copy-isolated JSON-safe events in chronological sequence order."""
        ch = channel
        if ch is not None and (not isinstance(ch, str) or ch not in _VALID_CH):
            raise ValueError(f"channel must be None or one of {VALID_WIRETAP_CHANNELS}")
        since, lim = _require_int("since_seq", since_seq, 0), _require_int("limit", limit, 0)
        if lim == 0:
            return []
        with self._lock:
            m = [e for e in self._events if e.seq > since and (ch is None or e.channel == ch)]
            selected = m[:lim] if since > 0 else m[-lim:]
        return [ev.to_dict(_scrub=False) for ev in selected]
    def get_status(self) -> dict[str, Any]:
        """Return a fresh JSON-safe wiretap status snapshot."""
        with self._lock:
            return {"enabled": self._enabled, "max_events": self._max_events,
                    "latest_seq": self._seq, "buffered_count": len(self._events),
                    "counts_by_channel": dict(self._counts), "dropped_total": self._dropped_total}
__all__ = [
    "VALID_WIRETAP_CHANNELS", "BridgeWiretap", "HidByteSection", "WiretapChannel", "WiretapEvent",
]
