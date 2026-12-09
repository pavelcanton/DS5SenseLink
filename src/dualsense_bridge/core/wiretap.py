"""Read-only DualSense Bridge Wiretap ring buffer with PII scrubbing and HID diffs (Layer 3)."""

from __future__ import annotations

import itertools
import math
import os
import re
import threading
import time
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

import dualsense_bridge.protocol.constants as _c
from dualsense_bridge.core._runtime._pii import scrub_local_identity
from dualsense_bridge.doctor import scrub_pii_text

WiretapChannel = Literal["arbitration", "hid_diff", "dsx_packet"]
HidByteSection = Literal["report_id", "valid_flags", "rumble", "audio_mixer", "triggers_r2",
                         "triggers_l2", "leds", "bt_crc32", "other"]
VALID_WIRETAP_CHANNELS: tuple[WiretapChannel, ...] = ("arbitration", "hid_diff", "dsx_packet")
_VALID_CH: frozenset[str] = frozenset(VALID_WIRETAP_CHANNELS)
_MIN_EVENTS, _MAX_EVENTS, _MAX_DIFFS, _MAX_DSX_TYPES, _MAX_BASELINES = 10, 500, 32, 16, 16
_MAX_TEXT_LEN, _MAX_JSON_DEPTH, _MAX_HID_REPORT_BYTES = 256, 16, 4096
_MAX_JSON_NODES, _MAX_INT, _SCRUB_CACHE_MAX = 256, (1 << 53) - 1, 512
_ID_ENV_KEYS = ("USERNAME", "USER", "LOGNAME", "COMPUTERNAME", "HOSTNAME", "USERDOMAIN",
                "USERPROFILE", "HOME")
_SCRUB_CACHE_LOCK, _SCRUB_CACHE = threading.Lock(), dict[tuple[str, int, tuple[str, ...]], str]()
_BT_STATE_TAG, _BT_WIRE_MODES = int(_c.BtTlvTag.STATE), frozenset({"bluetooth", "bt"})
_BYTES_STR, _BT_AUD_TLVS = (str, bytes, bytearray, memoryview), frozenset({0x11, 0x12, 0x13, 0x16})
_ANSI_RE, _WS_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]"), re.compile(r"\s+")
_CTRL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff\ufeff]+")
_SEG, _OCT = r"(?:[^\s/\\]+(?:[ \t]+[^\s/\\]+){0,2}[\\/])", r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4 = rf"{_OCT}(?:\.{_OCT}){{3}}"
_QPATH_RE = re.compile(
    r"""(?i)(?P<q>["'])(?:file://|(?:\$\{?HOME\}?|~[^\s/\\'"]*)[\\/])[^\r\n"']+(?P=q)""")
_FILE_URL_RE = re.compile(r"(?i)file://[^\s'\"<>|;,?*]+")
_SER_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9])(?:serial(?:[\s_-]?(?:no|num|number))?|s/n|sn)\s*[:=#]\s*"""
    r"""(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s"'<>|,;)]+)""")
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
    for i in range(_c.COMMON_OUTPUT_PAYLOAD_SIZE))
def _cap_text(text: str, max_len: int = _MAX_TEXT_LEN) -> str:
    return (text[: max_len - 3].rstrip() + "...") if len(text) > max_len else text
def _scrub_wiretap_text(text: str, *, max_len: int = _MAX_TEXT_LEN) -> str:
    if not text:
        return ""
    ckey = (text, max_len, tuple(os.environ.get(k, "") for k in _ID_ENV_KEYS))
    with _SCRUB_CACHE_LOCK:
        if (cached := _SCRUB_CACHE.get(ckey)) is not None:
            return cached
    base = _CTRL_RE.sub(" ", _ANSI_RE.sub(" ", text))
    cleaned = _SER_RE.sub("<redacted>", scrub_pii_text(
        _FILE_URL_RE.sub("<path>", _QPATH_RE.sub(r"\g<q><path>\g<q>", base))))
    for pat, repl in _SCRUB_PATS:
        cleaned = pat.sub(repl, cleaned)
    res = _cap_text(_WS_RE.sub(" ", scrub_local_identity(cleaned, "<redacted>")).strip(), max_len)
    with _SCRUB_CACHE_LOCK:
        if len(_SCRUB_CACHE) >= _SCRUB_CACHE_MAX:
            _SCRUB_CACHE.clear()
        _SCRUB_CACHE[ckey] = res
    return res
def _scrub_req_str(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a str, got {type(value).__name__}")
    return _scrub_wiretap_text(value)
def _finite_float(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    try:
        return fv if math.isfinite(fv := float(value)) else 0.0
    except OverflowError:
        return 0.0
def _sanitize_container(
    val: dict[Any, Any] | list[Any] | tuple[Any, ...],
    *, scrub: bool, depth: int, seen: set[int] | None, b: list[int],
) -> Any:
    if depth >= _MAX_JSON_DEPTH or b[0] <= 0:
        return "<truncated>"
    vid, active = id(val), set() if seen is None else seen
    if vid in active:
        return "<cycle>"
    b[0] -= 1
    active.add(vid)
    try:
        if isinstance(val, dict):
            out: dict[str, Any] = {}
            for k, v in val.items():
                if b[0] <= 0:
                    return out | {"<truncated>": True}
                out[_scrub_wiretap_text(str(k)) if scrub else str(k)] = _sanitize_json_value(
                    v, scrub=scrub, depth=depth + 1, seen=active, budget=b)
            return out
        items: list[Any] = []
        for el in val:
            if b[0] <= 0:
                return [*items, "<truncated>"]
            items.append(_sanitize_json_value(el, scrub=scrub, depth=depth + 1, seen=active, b=b))
        return items
    finally:
        active.discard(vid)
def _sanitize_json_value(
    value: Any, *, scrub: bool = True, depth: int = 0, seen: set[int] | None = None,
    b: list[int] | None = None, budget: list[int] | None = None,
) -> Any:
    rem = [_MAX_JSON_NODES] if (b is None and budget is None) else (b if b is not None else budget)
    if rem is None or rem[0] <= 0:
        return "<truncated>"
    if isinstance(value, (dict, list, tuple)):
        return _sanitize_container(value, scrub=scrub, depth=depth, seen=seen, b=rem)
    rem[0] -= 1
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if abs(value) <= _MAX_INT else "<int_overflow>"
    if isinstance(value, float):
        return value if math.isfinite(value) else 0.0
    txt = (bytes(value).decode("utf-8", errors="replace")
           if isinstance(value, (bytes, bytearray, memoryview)) else str(value))
    return _scrub_wiretap_text(txt) if scrub else txt
def _sanitize_json_dict(raw: dict[str, Any], *, scrub: bool = True) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError(f"details must be a dict, got {type(raw).__name__}")
    out = _sanitize_container(raw, scrub=scrub, depth=0, seen=set(), b=[_MAX_JSON_NODES])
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
    return (_require_int("rgb[0]", rgb[0], 0, 255), _require_int("rgb[1]", rgb[1], 0, 255),
            _require_int("rgb[2]", rgb[2], 0, 255))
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
        elif base_tag in _BT_AUD_TLVS:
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
        if not isinstance(self.channel, str) or self.channel not in _VALID_CH:
            raise ValueError(f"channel must be one of {VALID_WIRETAP_CHANNELS}")
        for k, v in (("seq", _require_int("seq", self.seq, 0, _MAX_INT)),
                     ("timestamp_s", _finite_float(self.timestamp_s)),
                     ("summary", _scrub_req_str("summary", self.summary)),
                     ("details", _sanitize_json_dict(self.details))):
            object.__setattr__(self, k, v)
    def to_dict(self, *, _scrub: bool = True) -> dict[str, Any]:
        return {"seq": self.seq, "timestamp_s": _finite_float(self.timestamp_s),
                "channel": self.channel, "summary": self.summary,
                "details": _sanitize_json_dict(self.details, scrub=_scrub)}
    def _clone(self) -> WiretapEvent:
        return self._new_clean(
            self.seq, self.timestamp_s, self.channel, self.summary,
            _sanitize_json_dict(self.details, scrub=False))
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
        self._enabled, self._lock = _require_bool("enabled", enabled), threading.Lock()
        self._events: deque[WiretapEvent] = deque(maxlen=self._max_events)
        self._seq, self._dropped_total = 0, 0
        self._counts: dict[WiretapChannel, int] = dict.fromkeys(VALID_WIRETAP_CHANNELS, 0)
        self._last_arb_state: tuple[Any, ...] | None = None
        self._last_raw_arb: tuple[Any, ...] | None = None
        self._hid_baselines: dict[tuple[str, int], bytes] = {}
        self._hid_last_meta: dict[str, tuple[int, int | None]] = {}
        self._hid_raw_last: dict[str, tuple[bytes, int, int | None]] = {}
    @property
    def is_enabled(self) -> bool: return self._enabled
    def _reset_dedup_locked(self) -> None:
        self._last_arb_state = self._last_raw_arb = None
        for d in (self._hid_baselines, self._hid_last_meta, self._hid_raw_last):
            d.clear()
    def set_enabled(self, enabled: bool) -> bool:
        flag = _require_bool("enabled", enabled)
        with self._lock:
            self._enabled = flag
            if not flag:
                self._reset_dedup_locked()
            return self._enabled
    def clear(self) -> None:
        with self._lock:
            self._events.clear()
            self._dropped_total, self._counts = 0, dict.fromkeys(VALID_WIRETAP_CHANNELS, 0)
            self._reset_dedup_locked()
    def _append_locked(
        self, ch: WiretapChannel, summary: str, details: dict[str, Any], exp_ts: float | None
    ) -> WiretapEvent:
        self._dropped_total += len(self._events) >= self._max_events
        self._seq += 1
        ev = WiretapEvent._new_clean(
            self._seq, time.monotonic() if exp_ts is None else exp_ts, ch, summary, details)
        self._events.append(ev)
        self._counts[ch] += 1
        return ev
    def record_arbitration(
        self, *, source: str, label: str, l2_mode: str, r2_mode: str, motor_left: int,
        motor_right: int, lightbar_rgb: tuple[int, int, int] | None, yield_active: bool,
        now: float | None = None,
    ) -> WiretapEvent | None:
        if not self._enabled:
            return None
        if not all(isinstance(v, str) for v in (source, label, l2_mode, r2_mode)):
            raise ValueError("source, label, l2_mode, r2_mode must be str")
        ml, mr = _require_int("ml", motor_left, 0, 255), _require_int("mr", motor_right, 0, 255)
        rgb, yld = _validate_rgb(lightbar_rgb), _require_bool("yield_active", yield_active)
        exp_ts, raw_key = _validate_now(now), (source, label, l2_mode, r2_mode, ml, mr, rgb, yld)
        with self._lock:
            if not self._enabled or self._last_raw_arb == raw_key:
                return None
        c_src, c_lbl = _scrub_wiretap_text(source), _scrub_wiretap_text(label)
        c_l2, c_r2 = _scrub_wiretap_text(l2_mode), _scrub_wiretap_text(r2_mode)
        skey = (c_src, c_lbl, c_l2, c_r2, ml, mr, rgb, yld)
        summary = _scrub_wiretap_text(
            f"{c_src}: {c_lbl} (L2={c_l2}, R2={c_r2}, rumble={ml}/{mr}, yield={yld})")
        det: dict[str, Any] = {
            "source": c_src, "label": c_lbl, "l2_mode": c_l2, "r2_mode": c_r2, "motor_left": ml,
            "motor_right": mr, "lightbar_rgb": None if rgb is None else list(rgb),
            "yield_active": yld}
        with self._lock:
            if not self._enabled or self._last_arb_state == skey:
                self._last_raw_arb = raw_key
                return None
            self._last_arb_state, self._last_raw_arb = skey, raw_key
            return self._append_locked("arbitration", summary, det, exp_ts)._clone()
    def record_hid_output(
        self, raw_report: bytes | bytearray | memoryview, *, wire_mode: str,
        note: str = "", now: float | None = None,
    ) -> WiretapEvent | None:
        if not self._enabled:
            return None
        if not isinstance(wire_mode, str) or not isinstance(note, str):
            raise ValueError("wire_mode and note must be str")
        raw_bytes, exp_ts = _snapshot_byte_buffer(raw_report), _validate_now(now)
        pkt_len, rid = len(raw_bytes), raw_bytes[0] if raw_bytes else None
        meta_now, raw_rec = (pkt_len, rid), (raw_bytes, pkt_len, rid)
        with self._lock:
            if not self._enabled or self._hid_raw_last.get(wire_mode) == raw_rec:
                return None
        c_mode, c_note = _scrub_wiretap_text(wire_mode), _scrub_wiretap_text(note)
        bkey = (c_mode, pkt_len)
        with self._lock:
            if not self._enabled:
                return None
            prev = self._hid_baselines.get(bkey)
            chg_ly = self._hid_last_meta.get(c_mode) != meta_now
            diffs, chg, trunc = (
                _compute_hid_diffs(prev, raw_bytes, c_mode.lower())
                if prev is not None else ([], 0, False))
            for cache, k, v in ((self._hid_baselines, bkey, raw_bytes),
                                (self._hid_last_meta, c_mode, meta_now),
                                (self._hid_raw_last, wire_mode, raw_rec)):
                _set_bounded(cache, k, v, _MAX_BASELINES)
            if prev is not None and chg == 0 and not chg_ly:
                return None
            rid_hex = f"0x{rid:02X}" if rid is not None else "empty"
            sfx = f" - {c_note}" if c_note else ""
            summary = _cap_text(f"{c_mode} {rid_hex} ({pkt_len}B): {chg}B changed{sfx}")
            det: dict[str, Any] = {
                "wire_mode": c_mode, "report_id": rid, "report_id_hex": rid_hex, "length": pkt_len,
                "baseline": prev is None, "layout_changed": chg_ly, "diffs": diffs,
                "total_changed_bytes": chg, "truncated": trunc, "note": c_note}
            return self._append_locked("hid_diff", summary, det, exp_ts)._clone()
    def record_dsx_packet(
        self, *, instruction_count: int, instruction_types: Sequence[int], applied: int,
        errors: int, note: str = "", now: float | None = None,
    ) -> WiretapEvent | None:
        if not self._enabled:
            return None
        cnt = _require_int("instruction_count", instruction_count, 0, _MAX_INT)
        app, err = _require_int("applied", applied, 0, _MAX_INT), _require_int("errors", errors, 0)
        if err > _MAX_INT:
            raise ValueError(f"errors out of range: {err}")
        if not isinstance(instruction_types, Sequence) or isinstance(instruction_types, _BYTES_STR):
            raise ValueError("instruction_types must be a Sequence of ints (not str/bytes)")
        sample = list(itertools.islice(iter(instruction_types), _MAX_DSX_TYPES + 1))
        vals = [_require_int("instruction_types element", t, -_MAX_INT, _MAX_INT)
                for t in sample[:_MAX_DSX_TYPES]]
        c_note, exp_ts = _scrub_req_str("note", note), _validate_now(now)
        sfx = f" - {c_note}" if c_note else ""
        summary = _scrub_wiretap_text(f"DSX packet: {cnt} instr ({app} applied, {err} errors){sfx}")
        det: dict[str, Any] = {
            "instruction_count": cnt, "instruction_types": vals,
            "types_truncated": len(sample) > _MAX_DSX_TYPES, "applied": app,
            "errors": err, "note": c_note}
        with self._lock:
            return None if not self._enabled else self._append_locked(
                "dsx_packet", summary, det, exp_ts)._clone()
    def get_events(
        self, *, channel: WiretapChannel | None = None, since_seq: int = 0, limit: int = 100
    ) -> list[dict[str, Any]]:
        ch = channel
        if ch is not None and (not isinstance(ch, str) or ch not in _VALID_CH):
            raise ValueError(f"channel must be None or one of {VALID_WIRETAP_CHANNELS}")
        since, lim = _require_int("since_seq", since_seq, 0), _require_int("limit", limit, 0)
        if lim == 0:
            return []
        with self._lock:
            m = [e for e in self._events if e.seq > since and (ch is None or e.channel == ch)]
            return [ev.to_dict(_scrub=False) for ev in (m[:lim] if since > 0 else m[-lim:])]
    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {"enabled": self._enabled, "max_events": self._max_events,
                    "latest_seq": self._seq, "buffered_count": len(self._events),
                    "counts_by_channel": dict(self._counts), "dropped_total": self._dropped_total}
__all__ = ["VALID_WIRETAP_CHANNELS", "BridgeWiretap", "HidByteSection", "WiretapChannel",
           "WiretapEvent"]
