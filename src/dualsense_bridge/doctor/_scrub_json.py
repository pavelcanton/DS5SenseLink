"""Pure-stdlib bounded O(N) structural JSON scrubber & key policy helpers."""

from __future__ import annotations

import functools
import json
import math
import re
from collections.abc import Callable
from typing import Any

from ._scrub_obf import _CTRL_SPACE_RE, _ESCAPE_OR_ZW_RE

_JSON_STRUCT_MAX_DEPTH = 32
_JSON_MAX_BYTES = 524288
_JSON_SAFE_VALS: frozenset[str] = frozenset(
    {"", "n/a", "none", "<redacted>", "[redacted]", "redacted"}
)
_JSON_OUTSIDE_STR_CHARS: frozenset[str] = frozenset(
    ' \t\r\n{}[],:"-0123456789.eE+truefalsn'
)
_JSON_ARR_START_CHARS: frozenset[str] = frozenset('"{}[]-0123456789tfn')
_JSON_TRAIL_CHARS: frozenset[str] = frozenset(" \t\r\n,;)]}.!?")
_SQ_BEFORE_CHARS: frozenset[str] = frozenset(" \t\r\n=:,(;")
_NOT_JSON: object = object()
_RAW_HDR_LINE_RE = re.compile(
    r"(?:^|[\s\"',;])(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)[ \t\u00a0]*[:=]",
    re.IGNORECASE | re.MULTILINE,
)
_KEY_SEP_SPLIT_RE = re.compile(r"[\s,;(\[{\"'<>]+")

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


def _key_before_sep_is_sensitive(
    text: str,
    sep_pos: int,
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
) -> bool:
    lo = max(0, sep_pos - 64)
    nl = text.rfind("\n", lo, sep_pos)
    if nl != -1:
        lo = nl + 1
    left = text[lo:sep_pos].rstrip(" \t\u00a0")
    if not left:
        return False
    if left[-1] in ('"', "'"):
        q = left[-1]
        open_q = left.rfind(q, 0, len(left) - 1)
        if open_q != -1:
            qkey = left[open_q + 1 : -1]
            return is_secret_key(qkey) or is_mac_key(qkey)
    parts = [p for p in _KEY_SEP_SPLIT_RE.split(left) if p]
    if not parts:
        return False
    cands = (parts[-1], f"{parts[-2]} {parts[-1]}") if len(parts) >= 2 else (parts[-1],)
    return any(is_secret_key(c) or is_mac_key(c) for c in cands)


def _has_url_prefix_before(text: str, end_pos: int, line_start: int) -> bool:
    lo = max(line_start, end_pos - 96)
    j = end_pos
    while j > lo and text[j - 1] not in " \t\r\n":
        j -= 1
    tok = text[j:end_pos]
    return "://" in tok or "?" in tok or "&" in tok or "#" in tok


def _find_prev_sep_pos(text: str, end_pos: int) -> int:
    lo = max(0, end_pos - 64)
    j = end_pos - 1
    crossed_nl = False
    while j >= lo:
        ch = text[j]
        if ch in " \t\u00a0":
            j -= 1
            continue
        if ch in ("\r", "\n") and not crossed_nl:
            crossed_nl = True
            j -= 1
            continue
        return j if ch in ":=#" else -1
    return -1


def _advance_line_state(text: str, pos: int, state: list[int]) -> None:
    if pos <= state[1]:
        return
    n = len(text)
    nl_prev = text.rfind("\n", state[1], pos)
    state[0] = nl_prev + 1 if nl_prev != -1 else state[0]
    nl_next = text.find("\n", pos)
    state[1] = n if nl_next == -1 else nl_next
    state[2] = -2


def _can_start_embedded_json(
    text: str,
    start: int,
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    line_state: list[int],
) -> bool:
    if start == 0:
        return True
    prev = text[start - 1]
    if prev not in " \t\r\n=:('":
        return False
    _advance_line_state(text, start, line_state)
    if line_state[2] == -2:
        m_hdr = _RAW_HDR_LINE_RE.search(text, line_state[0], line_state[1])
        line_state[2] = m_hdr.start() if m_hdr is not None else -1
    if line_state[2] != -1 and line_state[2] < start:
        return False
    eff = start - 1 if prev in ("'", "(") else start
    if prev == "'" and eff > 0 and text[eff - 1] not in _SQ_BEFORE_CHARS:
        return False
    if _has_url_prefix_before(text, eff, line_state[0]):
        return False
    sep_pos = _find_prev_sep_pos(text, eff)
    return sep_pos == -1 or not _key_before_sep_is_sensitive(
        text, sep_pos, is_secret_key, is_mac_key
    )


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
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    mask_mac: Callable[[str], str],
    rem_depth: int,
) -> str:
    if rem_depth > 0:
        nested = scrub_json_text(
            node,
            scrub_leaf=scrub_leaf,
            is_secret_key=is_secret_key,
            is_mac_key=is_mac_key,
            mask_mac=mask_mac,
            max_depth=rem_depth - 1,
        )
        if nested is not None:
            return nested
        embedded = scrub_embedded_json_text(
            node,
            scrub_leaf=scrub_leaf,
            is_secret_key=is_secret_key,
            is_mac_key=is_mac_key,
            mask_mac=mask_mac,
            max_depth=rem_depth - 1,
        )
        if embedded is not None:
            return embedded
    return scrub_leaf(node)


def _scrub_json_node(
    node: Any,
    scrub_leaf: Callable[[str], str],
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    mask_mac: Callable[[str], str],
    rem_depth: int,
) -> Any:
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            nk = scrub_leaf(k)
            is_url_k = ("://" in k) or (k.startswith("/") and "?" in k)
            sec_k = is_secret_key(nk) if is_url_k else (is_secret_key(k) or is_secret_key(nk))
            mac_k = is_mac_key(nk) if is_url_k else (is_mac_key(k) or is_mac_key(nk))
            if sec_k:
                out[nk] = _scrub_secret_json_val(v)
            elif mac_k:
                out[nk] = _scrub_mac_json_val(v, mask_mac)
            else:
                out[nk] = _scrub_json_node(
                    v, scrub_leaf, is_secret_key, is_mac_key, mask_mac, rem_depth
                )
        return out
    if isinstance(node, list):
        return [
            _scrub_json_node(it, scrub_leaf, is_secret_key, is_mac_key, mask_mac, rem_depth)
            for it in node
        ]
    if isinstance(node, str):
        return _scrub_json_str(node, scrub_leaf, is_secret_key, is_mac_key, mask_mac, rem_depth)
    return node


def scrub_json_text(
    text: str,
    *,
    scrub_leaf: Callable[[str], str],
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
        parsed, scrub_leaf, is_secret_key, is_mac_key, mask_mac, max_depth
    )
    dumped = _dump_json_like(cleaned, s, single_line=single_line)
    if single_line:
        return dumped
    lead_n = len(text) - len(text.lstrip(" \t\r\n"))
    trail_n = len(text) - len(text.rstrip(" \t\r\n"))
    lead = text[:lead_n]
    trail = text[len(text) - trail_n :] if trail_n else ""
    return f"{lead}{dumped}{trail}"


def _valid_embed_tail(text: str, end: int, opened_sq: bool) -> bool:
    n = len(text)
    if opened_sq:
        if end >= n or text[end] != "'":
            return False
        return end + 1 == n or text[end + 1] in _JSON_TRAIL_CHARS
    return end == n or text[end] in _JSON_TRAIL_CHARS


def _try_scrub_embed(
    text: str,
    start: int,
    fail_budget: int,
    scrub_leaf: Callable[[str], str],
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    mask_mac: Callable[[str], str],
    max_depth: int,
    single_line: bool,
) -> tuple[int, str | None, int]:
    n = len(text)
    end, scanned = _find_balanced_json_span(text, start, min(n, start + fail_budget))
    if end == -1:
        return start + 1, None, fail_budget - scanned
    opened_sq = start > 0 and text[start - 1] == "'"
    if not _valid_embed_tail(text, end, opened_sq):
        return start + 1, None, fail_budget - scanned
    cand = text[start:end]
    if '"' not in cand:
        return end, None, fail_budget
    res = scrub_json_text(
        cand,
        scrub_leaf=scrub_leaf,
        is_secret_key=is_secret_key,
        is_mac_key=is_mac_key,
        mask_mac=mask_mac,
        max_depth=max_depth,
        single_line=single_line,
    )
    if res is not None:
        return end, res, fail_budget
    return start + 1, None, fail_budget - scanned


def scrub_embedded_json_text(
    text: str,
    *,
    scrub_leaf: Callable[[str], str],
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    mask_mac: Callable[[str], str],
    scrub_outer: Callable[[str], str] | None = None,
    max_depth: int = 3,
    single_line: bool = False,
) -> str | None:
    """Structurally scrub valid embedded JSON containers inside a plain log line in O(N)."""
    if not text or len(text) > _JSON_MAX_BYTES or '"' not in text:
        return None
    if "{" not in text and "[" not in text:
        return None
    n = len(text)
    first_nl = text.find("\n")
    line_state = [0, n if first_nl == -1 else first_nl, -2]
    outer_fn = scrub_outer if scrub_outer is not None else scrub_leaf
    out: list[str] = []
    cursor, i, fail_budget = 0, 0, max(4096, n * 2)
    while i < n and fail_budget > 0:
        if text[i] not in "{[" or not _looks_like_json_open(text, i):
            i += 1
            continue
        if not _can_start_embedded_json(text, i, is_secret_key, is_mac_key, line_state):
            i += 1
            continue
        nxt, res, fail_budget = _try_scrub_embed(
            text, i, fail_budget, scrub_leaf, is_secret_key, is_mac_key,
            mask_mac, max_depth, single_line,
        )
        if res is not None:
            out.append(outer_fn(text[cursor:i]))
            out.append(res)
            cursor = nxt
        i = nxt
    if not out:
        return None
    out.append(outer_fn(text[cursor:]))
    return "".join(out)


__all__ = [
    "_is_json_text_secret_key",
    "_is_mac_key",
    "_is_sensitive_key",
    "_normalize_policy_key",
    "_policy_key_and_leaf",
    "scrub_embedded_json_text",
    "scrub_json_text",
]
