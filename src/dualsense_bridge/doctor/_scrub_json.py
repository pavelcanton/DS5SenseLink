"""Pure-stdlib bounded O(N) structural JSON scrubber & key policy helpers."""

from __future__ import annotations

import functools
import json
import math
import re
from collections.abc import Callable
from typing import Any

from ._scrub_obf import _CTRL_SPACE_RE, _ESCAPE_OR_ZW_RE, scan_edq_val, scan_quoted_val

_JSON_STRUCT_MAX_DEPTH = 32
_JSON_MAX_BYTES = 524288
_JSON_SAFE_VALS: frozenset[str] = frozenset(
    {"", "n/a", "none", "<redacted>", "[redacted]", "redacted"}
)
_JSON_OUTSIDE_STR_CHARS: frozenset[str] = frozenset(
    ' \t\r\n{}[],:"-0123456789.eE+truefalsn'
)
_JSON_ARR_START_CHARS: frozenset[str] = frozenset('"{}[]-0123456789tfn')
_NOT_JSON: object = object()

_ACRONYM_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_MULTI_US_RE = re.compile(r"_+")
_KEY_CTRL_WS_RE = re.compile(r"[\t\r\n]+")
_SLASH_SPACE_RE = re.compile(r"\s*([/\\])\s*")
_KEY_SEP_TRANS = str.maketrans({"-": "_", " ": "_", ".": "_", "\u00a0": "_"})
_NON_MAC_WORDS: frozenset[str] = frozenset({"tarmac", "sumac", "emacs", "imac", "imacs", "macos"})
_SENSITIVE_EXACT_KEYS: frozenset[str] = frozenset({"user", "pass", "pwd", "sn", "s/n", "s_n"})
_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "serial", "token", "secret", "api_key", "apikey", "password", "passwd", "private_key",
    "privatekey", "authorization", "cookie", "credential", "username", "user_name", "hostname",
    "host_name", "endpoint_id", "endpointid", "instance_id", "instanceid", "install_dir",
    "installdir", "target_dir", "targetdir", "staged_path", "stagedpath", "backup_dir",
    "backupdir", "device_path", "devicepath", "hid_path", "hidpath",
)
_JSON_TEXT_SECRET_TOKENS: tuple[str, ...] = (
    "serial", "api_key", "apikey", "token", "password", "passwd", "secret",
    "private_key", "privatekey", "authorization", "cookie", "credential",
)
_SENSITIVE_SHORT_TOK_RE = re.compile(
    r"(?:^|[_/\\])(?:s/n|s_n|sn|pwd)(?:[0-9]{0,3})(?:$|[_/\\])"
)
_NON_MAC_PHRASE_RE = re.compile(
    r"(?:^|(?<=[_/\\]))(?:"
    r"mac_?os[0-9]{0,3}|i_?macs?[0-9]{0,2}"
    r"|mac_?(?:book(?:s|_?pro|_?air)?|(?:mini|studio|pro)[0-9]{0,2})"
    r")(?=[_/\\]|$)"
)
_MAC_TOKEN_RE = re.compile(
    r"^(?:[a-z0-9]*(?:(?<!h)|(?<=[tcsw]h)))?mac(?:s|addr(?:ess(?:es)?|s)?)?[0-9]{0,3}$"
)
_KEY_TOKEN_SPLIT_RE = re.compile(r"[_/\\]+")


@functools.lru_cache(maxsize=512)
def _normalize_policy_key(key: str) -> str:
    if not (key.isascii() and key.isprintable()):
        key = _KEY_CTRL_WS_RE.sub("", _CTRL_SPACE_RE.sub("", _ESCAPE_OR_ZW_RE.sub("", key)))
    norm = _ACRONYM_RE.sub(r"\1_\2", key.strip())
    norm = _SLASH_SPACE_RE.sub(r"\1", _CAMEL_RE.sub(r"\1_\2", norm))
    return _MULTI_US_RE.sub("_", norm.lower().translate(_KEY_SEP_TRANS)).strip("_")


@functools.lru_cache(maxsize=512)
def _policy_key_and_leaf(key: str) -> tuple[str, str]:
    lower = _normalize_policy_key(key)
    unified = lower.replace("\\", "/").rstrip("/")
    if unified == "s/n" or unified.endswith("/s/n"):
        return lower, "s/n"
    return lower, unified.rsplit("/", 1)[-1].strip("_")


@functools.lru_cache(maxsize=512)
def _is_json_text_secret_key(key: str) -> bool:
    lower, _ = _policy_key_and_leaf(key)
    return (
        _SENSITIVE_SHORT_TOK_RE.search(lower) is not None
        or any(tok in lower for tok in _JSON_TEXT_SECRET_TOKENS)
    )


@functools.lru_cache(maxsize=512)
def _is_sensitive_key(key: str | None) -> bool:
    if key is None:
        return False
    lower, leaf = _policy_key_and_leaf(key)
    return (
        lower in _SENSITIVE_EXACT_KEYS
        or leaf in _SENSITIVE_EXACT_KEYS
        or _SENSITIVE_SHORT_TOK_RE.search(lower) is not None
        or any(tok in lower for tok in _SENSITIVE_KEY_TOKENS)
    )


@functools.lru_cache(maxsize=512)
def _is_mac_key(key: str | None) -> bool:
    if key is None:
        return False
    lower, _ = _policy_key_and_leaf(key)
    cleaned = _NON_MAC_PHRASE_RE.sub("_", lower)
    return any(
        tok not in _NON_MAC_WORDS and _MAC_TOKEN_RE.match(tok) is not None
        for tok in _KEY_TOKEN_SPLIT_RE.split(cleaned)
        if tok
    )


def may_be_top_level_json(text: str) -> bool:
    """O(1) pre-check: True only when text could be a top-level JSON object/array."""
    if not text or len(text) > _JSON_MAX_BYTES:
        return False
    c0, c1 = text[0], text[-1]
    top_start = c0 in "{[ \t\r\n\x0b\x0c\x1b\x85\x9b\x9d\ufeff" or not c0.isprintable()
    if not top_start:
        return False
    top_end = c1 in "}] \t\r\n\x0b\x0c\x00\x85\ufeffm" or not c1.isprintable()
    return top_end and (("{" in text and "}" in text) or ("[" in text and "]" in text))


def _reject_json_const(_val: str) -> Any:
    raise ValueError("Non-standard JSON constant")


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError("Non-finite JSON float")
    return val


def _check_json_depth(text: str) -> bool:
    depth, in_s, esc = 0, False, False
    for ch in text:
        if in_s:
            in_s = not (not esc and ch == '"')
            esc = (not esc) and ch == "\\"
            continue
        if ch == '"':
            in_s = True
            continue
        if ch in "{[":
            depth += 1
            if depth > _JSON_STRUCT_MAX_DEPTH:
                return False
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0 and not in_s


def _parse_strict_json_bounded(text: str) -> Any:
    if len(text) > _JSON_MAX_BYTES or len(text) < 2:
        return _NOT_JSON
    if (text[0], text[-1]) not in (("{", "}"), ("[", "]")):
        return _NOT_JSON
    if not _check_json_depth(text):
        return _NOT_JSON
    try:
        return json.loads(
            text, parse_constant=_reject_json_const, parse_float=_parse_finite_float
        )
    except (ValueError, RecursionError):
        return _NOT_JSON


def _dump_json_like(obj: Any, orig: str, *, single_line: bool = False) -> str:
    ensure_ascii = orig.isascii()
    if not single_line and "\n" in orig:
        return json.dumps(obj, ensure_ascii=ensure_ascii, indent=2, allow_nan=False)
    seps = (", ", ": ") if (": " in orig or ", " in orig) else (",", ":")
    return json.dumps(obj, ensure_ascii=ensure_ascii, separators=seps, allow_nan=False)


def _looks_like_json_open(text: str, start: int) -> bool:
    n, j = len(text), start + 1
    lim = min(n, start + 17)
    while j < lim and text[j] in " \t\r\n":
        j += 1
    if j >= n:
        return False
    nxt = text[j]
    return (nxt in ('"', "}")) if text[start] == "{" else (nxt in _JSON_ARR_START_CHARS)


def _find_balanced_json_span(text: str, start: int, limit: int) -> tuple[int, int]:
    open_ch = text[start]
    close_ch = "}" if open_ch == "{" else "]"
    depth, in_s, esc = 0, False, False
    for i in range(start, limit):
        ch = text[i]
        if in_s:
            if ch in ("\r", "\n"):
                return -1, i - start + 1
            in_s = not (not esc and ch == '"')
            esc = (not esc) and ch == "\\"
            continue
        if ch not in _JSON_OUTSIDE_STR_CHARS:
            return -1, i - start + 1
        if ch == '"':
            in_s = True
            continue
        if ch == open_ch:
            depth += 1
            if depth > _JSON_STRUCT_MAX_DEPTH:
                return -1, i - start + 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1, i - start + 1
    return -1, limit - start


def _scrub_mac_json_val(val: Any, mask_mac: Callable[[str], str]) -> Any:
    if val is None or isinstance(val, bool):
        return val
    if isinstance(val, str):
        if val.strip().lower() in _JSON_SAFE_VALS:
            return val
        return mask_mac(val)
    return "[REDACTED]"


def _scrub_secret_json_val(val: Any) -> Any:
    if val is None or isinstance(val, bool):
        return val
    if isinstance(val, str) and val.strip().lower() in _JSON_SAFE_VALS:
        return val
    return "[REDACTED]"


def _scrub_json_str(
    node: str,
    scrub_leaf: Callable[[str], str],
    norm_fn: Callable[[str], str] | None,
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    mask_mac: Callable[[str], str],
    rem_depth: int,
) -> str:
    if rem_depth > 0 and may_be_top_level_json(node):
        need_norm = norm_fn is not None and not (node.isascii() and node.isprintable())
        cand = norm_fn(node) if (need_norm and norm_fn is not None) else node
        nested = scrub_json_text(
            cand,
            scrub_leaf=scrub_leaf,
            norm_fn=norm_fn,
            is_secret_key=is_secret_key,
            is_mac_key=is_mac_key,
            mask_mac=mask_mac,
            max_depth=rem_depth - 1,
        )
        if nested is not None:
            return nested
    plain = scrub_leaf(node)
    if rem_depth > 0 and ('"' in plain) and ("{" in plain or "[" in plain):
        embedded = scrub_embedded_json_text(
            plain,
            scrub_leaf=scrub_leaf,
            norm_fn=norm_fn,
            is_secret_key=is_secret_key,
            is_mac_key=is_mac_key,
            mask_mac=mask_mac,
            max_depth=rem_depth - 1,
        )
        if embedded is not None:
            return embedded
    return plain


def _scrub_json_node(
    node: Any,
    scrub_leaf: Callable[[str], str],
    norm_fn: Callable[[str], str] | None,
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    mask_mac: Callable[[str], str],
    rem_depth: int,
) -> Any:
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            nk = _scrub_json_str(
                k, scrub_leaf, norm_fn, is_secret_key, is_mac_key, mask_mac, min(rem_depth, 2)
            )
            k_low = k.lower()
            is_http_url_k = k_low.startswith(("http://", "https://")) or (
                k.startswith("/") and "?" in k
            )
            sec_k = is_secret_key(nk) if is_http_url_k else (is_secret_key(k) or is_secret_key(nk))
            mac_k = is_mac_key(nk) if is_http_url_k else (is_mac_key(k) or is_mac_key(nk))
            if sec_k:
                out[nk] = _scrub_secret_json_val(v)
            elif mac_k:
                out[nk] = _scrub_mac_json_val(v, mask_mac)
            else:
                out[nk] = _scrub_json_node(
                    v, scrub_leaf, norm_fn, is_secret_key, is_mac_key, mask_mac, rem_depth
                )
        return out
    if isinstance(node, list):
        return [
            _scrub_json_node(
                it, scrub_leaf, norm_fn, is_secret_key, is_mac_key, mask_mac, rem_depth
            )
            for it in node
        ]
    if isinstance(node, str):
        return _scrub_json_str(
            node, scrub_leaf, norm_fn, is_secret_key, is_mac_key, mask_mac, rem_depth
        )
    return node


def scrub_json_text(
    text: str,
    *,
    scrub_leaf: Callable[[str], str],
    norm_fn: Callable[[str], str] | None = None,
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    mask_mac: Callable[[str], str],
    max_depth: int = 4,
    single_line: bool = False,
) -> str | None:
    """Structurally parse, scrub, and re-serialize a valid JSON object/array string."""
    if not text or len(text) > _JSON_MAX_BYTES:
        return None
    s = text.strip(" \t\r\n")
    if len(s) < 2 or (s[0], s[-1]) not in (("{", "}"), ("[", "]")):
        return None
    parsed = _parse_strict_json_bounded(s)
    if parsed is _NOT_JSON:
        return None
    cleaned = _scrub_json_node(
        parsed, scrub_leaf, norm_fn, is_secret_key, is_mac_key, mask_mac, max_depth
    )
    dumped = _dump_json_like(cleaned, s, single_line=single_line)
    if single_line:
        return dumped
    lead_n = len(text) - len(text.lstrip(" \t\r\n"))
    trail_n = len(text) - len(text.rstrip(" \t\r\n"))
    lead = text[:lead_n]
    trail = text[len(text) - trail_n :] if trail_n else ""
    return f"{lead}{dumped}{trail}"


def scrub_embedded_json_text(
    text: str,
    *,
    scrub_leaf: Callable[[str], str],
    norm_fn: Callable[[str], str] | None = None,
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    mask_mac: Callable[[str], str],
    max_depth: int = 3,
    single_line: bool = False,
) -> str | None:
    """Post-pass O(N) in-place structural scrub of surviving JSON spans in scrubbed text."""
    if not text or len(text) > _JSON_MAX_BYTES or '"' not in text:
        return None
    if "{" not in text and "[" not in text:
        return None
    n, out, cursor, i, fail_budget = len(text), [], 0, 0, max(4096, len(text) * 2)
    while i < n and fail_budget > 0:
        if text[i] not in "{[" or not _looks_like_json_open(text, i):
            i += 1
            continue
        end, scanned = _find_balanced_json_span(text, i, min(n, i + fail_budget))
        if end == -1:
            fail_budget, i = fail_budget - scanned, i + 1
            continue
        cand = text[i:end]
        if '"' not in cand:
            i = end
            continue
        res = scrub_json_text(
            cand, scrub_leaf=scrub_leaf, norm_fn=norm_fn, is_secret_key=is_secret_key,
            is_mac_key=is_mac_key, mask_mac=mask_mac, max_depth=max_depth, single_line=single_line,
        )
        if res is None:
            fail_budget, i = fail_budget - scanned, i + 1
            continue
        if res != cand:
            out.append(text[cursor:i])
            out.append(res)
            cursor = end
        i = end
    if not out:
        return None
    out.append(text[cursor:])
    return "".join(out)


def _unclosed_eol(text: str, first_eol: int, stop: int, budget: list[int] | None) -> int:
    if first_eol == -1:
        eol = text.find("\n", stop)
        return len(text) if eol == -1 else eol
    if budget is not None and stop > first_eol:
        budget[0] -= stop - first_eol
    return first_eol


def _scan_balanced_json_val(
    text: str, start: int, *, last_close: int | None = None, budget: list[int] | None = None
) -> tuple[int, bool]:
    n, depth, in_q, esc, first_eol, i = len(text), 0, "", False, -1, start
    if (last_close is not None and last_close < start) or (budget is not None and budget[0] <= 0):
        eol = text.find("\n", start)
        return (n if eol == -1 else eol), False
    max_i = n if last_close is None else min(n, last_close + 1)
    while i < max_i:
        ch = text[i]
        if first_eol == -1 and ch in ("\r", "\n"):
            first_eol = i
        if in_q:
            if ch in ("\r", "\n"):
                return _unclosed_eol(text, first_eol, i, budget), False
            in_q = "" if (not esc and ch == in_q) else in_q
            esc, i = (ch == "\\") and not esc, i + 1
            continue
        i += 1
        if ch in ('"', "'"):
            in_q, esc = ch, False
            continue
        if ch in ("{", "[", "("):
            depth += 1
            if depth > 32:
                return _unclosed_eol(text, first_eol, i, budget), False
            continue
        if ch in ("}", "]", ")"):
            depth -= 1
            if depth <= 0:
                return i, True
    return _unclosed_eol(text, first_eol, i, budget), False


def _scan_balanced_edq_container(
    text: str, start: int, *, last_close: int | None = None, budget: list[int] | None = None
) -> tuple[int, bool]:
    n, depth, in_s, bs, first_eol, i = len(text), 0, False, 0, -1, start
    if (last_close is not None and last_close < start) or (budget is not None and budget[0] <= 0):
        eol = text.find("\n", start)
        return (n if eol == -1 else eol), False
    max_i = n if last_close is None else min(n, last_close + 1)
    while i < max_i:
        ch = text[i]
        if first_eol == -1 and ch in ("\r", "\n"):
            first_eol = i
        if in_s and ch in ("\r", "\n"):
            return _unclosed_eol(text, first_eol, i, budget), False
        if ch == "\\":
            bs, i = bs + 1, i + 1
            continue
        if ch == '"':
            if bs == 0:
                return i, False
            in_s = (not in_s) if bs % 4 == 1 else in_s
            bs, i = 0, i + 1
            continue
        bs, i = 0, i + 1
        if in_s:
            continue
        if ch in ("{", "[", "("):
            depth += 1
            if depth > 32:
                return _unclosed_eol(text, first_eol, i, budget), False
        elif ch in ("}", "]", ")"):
            depth -= 1
            if depth <= 0:
                return i, True
    return _unclosed_eol(text, first_eol, i, budget), False


def scan_balanced_container(
    text: str,
    start: int,
    *,
    escaped_dq: bool,
    last_close: int | None = None,
    budget: list[int] | None = None,
) -> tuple[int, bool]:
    """Scan balanced JSON/Python/double-JSON container literals ({}, [], ()) in bounded O(N)."""
    if escaped_dq:
        return _scan_balanced_edq_container(text, start, last_close=last_close, budget=budget)
    return _scan_balanced_json_val(text, start, last_close=last_close, budget=budget)


_UQ_VAL_RE = re.compile(r"""[^\s,;)"'&}]+""")
_JSON_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$")
_SEP_SCAN_RE = re.compile(r"[:=#]\s*")
_KEY_END_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-/\"'"
)


def scan_prefix_value(
    text: str,
    val_start: int,
    quoted_only: bool,
    *,
    kq: str | None = None,
    crossed_nl: bool = False,
    last_close: int | None = None,
    budget: list[int] | None = None,
) -> tuple[int, str, str, str] | None:
    """Scan quoted, balanced-container, next-line-container, or unquoted KV value."""
    if text.startswith('\\"', val_start):
        return scan_edq_val(text, val_start)
    if val_start < len(text) and text[val_start] in ('"', "'"):
        return scan_quoted_val(text, val_start)
    if (
        val_start < len(text)
        and text[val_start] in ("{", "[", "(")
        and (kq is not None or not crossed_nl)
    ):
        end_pos, closed = scan_balanced_container(
            text, val_start, escaped_dq=(kq == '\\"'), last_close=last_close, budget=budget
        )
        use_q = closed and (kq == "'" or (kq in ('"', '\\"') and text[val_start] in ("{", "[")))
        wrap = kq if (use_q and kq is not None) else ""
        return end_pos, text[val_start:end_pos], wrap, wrap
    if val_start < len(text) and text[val_start] in ("\r", "\n"):
        nl_i = val_start + (2 if text.startswith("\r\n", val_start) else 1)
        while nl_i < len(text) and text[nl_i] in (" ", "\t"):
            nl_i += 1
        if nl_i < len(text) and text[nl_i] in ("{", "["):
            end_pos, _ = scan_balanced_container(
                text, nl_i, escaped_dq=(kq == '\\"'), last_close=last_close, budget=budget
            )
            return end_pos, text[nl_i:end_pos], text[val_start:nl_i], ""
    if quoted_only:
        return None
    um = _UQ_VAL_RE.match(text, val_start)
    if um is None:
        return None
    raw = um.group(0)
    if crossed_nl and not _JSON_NUM_RE.match(raw):
        return None
    wrap = kq if (kq in ('"', '\\"') and _JSON_NUM_RE.match(raw)) else ""
    return um.end(), raw, wrap, wrap


def search_prefix_near_sep(
    text: str, prefix_re: re.Pattern[str], cursor: int
) -> re.Match[str] | None:
    """Find next prefix_re match anchored to [:=#] separators in O(N) time."""
    n = len(text)
    if n - cursor <= 512:
        return prefix_re.search(text, cursor)
    pos, floor = cursor, cursor
    while pos < n:
        sm = _SEP_SCAN_RE.search(text, pos)
        if sm is None:
            return None
        key_end = sm.start()
        while key_end > floor and text[key_end - 1].isspace():
            key_end -= 1
        if key_end <= cursor or text[key_end - 1] not in _KEY_END_CHARS:
            pos = floor = sm.end()
            continue
        last_ch = text[key_end - 1]
        if last_ch in ('"', "'"):
            open_q = text.rfind(last_ch, max(cursor, key_end - 160), key_end - 1)
            if open_q == -1:
                pos = floor = sm.end()
                continue
            win_lo = max(cursor, open_q - 1)
        else:
            win_lo = max(floor, key_end - 192)
            if key_end - win_lo < 2:
                pos = floor = sm.end()
                continue
        m = prefix_re.search(text, win_lo, min(n, sm.end() + 16))
        if m is not None:
            return m
        pos = floor = sm.end()
    return None


__all__ = [
    "_is_json_text_secret_key",
    "_is_mac_key",
    "_is_sensitive_key",
    "_normalize_policy_key",
    "_policy_key_and_leaf",
    "may_be_top_level_json",
    "scan_balanced_container",
    "scan_prefix_value",
    "scrub_embedded_json_text",
    "scrub_json_text",
    "search_prefix_near_sep",
]
