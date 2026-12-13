"""Pure-stdlib bounded O(N) structural JSON scrubber & key policy helpers."""

from __future__ import annotations

import functools
import json
import re
from collections.abc import Callable
from typing import Any

from ._scrub_obf import _CTRL_SPACE_RE, _ESCAPE_OR_ZW_RE

_JSON_STRUCT_MAX_DEPTH = 32
_JSON_MAX_BYTES = 524288
_JSON_SAFE_VALS: frozenset[str] = frozenset(
    {"", "n/a", "none", "<redacted>", "[redacted]", "redacted"}
)
_NOT_JSON: object = object()
_EMBED_KEY_RE = re.compile(r"([A-Za-z0-9_./-]{1,48})=$")
_RAW_HDR_LINE_RE = re.compile(
    r"(?:^|[\s\"'])(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)[ \t\u00a0]*[:=]",
    re.IGNORECASE,
)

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
        return json.loads(text, parse_constant=_reject_json_const)
    except (ValueError, RecursionError):
        return _NOT_JSON


def _dump_json_like(obj: Any, orig: str) -> str:
    ensure_ascii = orig.isascii()
    if "\n" in orig:
        return json.dumps(obj, ensure_ascii=ensure_ascii, indent=2)
    seps = (", ", ": ") if (": " in orig or ", " in orig) else (",", ":")
    return json.dumps(obj, ensure_ascii=ensure_ascii, separators=seps)


def _find_balanced_json_span(text: str, start: int, limit: int) -> int:
    open_ch = text[start]
    close_ch = "}" if open_ch == "{" else "]"
    depth, in_s, esc = 0, False, False
    for i in range(start, limit):
        ch = text[i]
        if in_s:
            in_s = not (not esc and ch == '"')
            esc = (not esc) and ch == "\\"
            continue
        if ch == '"':
            in_s = True
            continue
        if ch == open_ch:
            depth += 1
            if depth > _JSON_STRUCT_MAX_DEPTH:
                return -1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i + 1
    return -1


def _can_start_embedded_json(
    text: str,
    start: int,
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    hdr_cache: list[int],
) -> bool:
    if start == 0:
        return True
    prev = text[start - 1]
    if prev not in ("'", "=") and not prev.isspace():
        return False
    line_start = text.rfind("\n", 0, start) + 1
    if hdr_cache[0] != line_start:
        hdr_cache[0] = line_start
        hdr_cache[1] = 1 if _RAW_HDR_LINE_RE.search(text, line_start, start) is not None else 0
    elif hdr_cache[1] == 0 and _RAW_HDR_LINE_RE.search(text, hdr_cache[2], start) is not None:
        hdr_cache[1] = 1
    hdr_cache[2] = start
    if hdr_cache[1]:
        return False
    if prev == "'":
        return True
    if prev.isspace():
        j = start - 1
        while j >= line_start and text[j].isspace():
            j -= 1
        return j < line_start or text[j] not in ":=#"
    tok_start = start - 1
    while (
        tok_start > line_start
        and not text[tok_start - 1].isspace()
        and text[tok_start - 1] not in "'\""
    ):
        tok_start -= 1
    prefix = text[tok_start:start]
    if "://" in prefix or "?" in prefix or "&" in prefix:
        return False
    m = _EMBED_KEY_RE.search(prefix)
    if m is None:
        return False
    key = m.group(1)
    return not is_secret_key(key) and not is_mac_key(key)


def _scrub_mac_json_val(
    val: Any,
    scrub_leaf: Callable[[str], str],
    is_mac_val: Callable[[str], bool],
) -> Any:
    if val is None or isinstance(val, bool):
        return val
    if isinstance(val, str):
        if val.strip().lower() in _JSON_SAFE_VALS:
            return val
        return "<mac>" if is_mac_val(val) else scrub_leaf(val)
    if isinstance(val, int):
        return "<mac>" if is_mac_val(str(val)) else val
    if isinstance(val, (list, dict)):
        return "[REDACTED]"
    return val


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
    is_mac_val: Callable[[str], bool],
    rem_depth: int,
) -> str:
    if rem_depth > 0:
        nested = scrub_json_text(
            node,
            scrub_leaf=scrub_leaf,
            is_secret_key=is_secret_key,
            is_mac_key=is_mac_key,
            is_mac_val=is_mac_val,
            max_depth=rem_depth - 1,
        )
        if nested is not None:
            return nested
        embedded = scrub_embedded_json_text(
            node,
            scrub_leaf=scrub_leaf,
            is_secret_key=is_secret_key,
            is_mac_key=is_mac_key,
            is_mac_val=is_mac_val,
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
    is_mac_val: Callable[[str], bool],
    rem_depth: int,
) -> Any:
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            is_url_k = "://" in k
            has_pii_k = any(t in k for t in ("://", "@", "\\", "/Users/", "/home/"))
            nk = scrub_leaf(k) if has_pii_k else k
            pol_k = nk if is_url_k else k
            if is_secret_key(pol_k):
                out[nk] = _scrub_secret_json_val(v)
            elif is_mac_key(pol_k):
                out[nk] = _scrub_mac_json_val(v, scrub_leaf, is_mac_val)
            else:
                out[nk] = _scrub_json_node(
                    v, scrub_leaf, is_secret_key, is_mac_key, is_mac_val, rem_depth
                )
        return out
    if isinstance(node, list):
        return [
            _scrub_json_node(it, scrub_leaf, is_secret_key, is_mac_key, is_mac_val, rem_depth)
            for it in node
        ]
    if isinstance(node, str):
        return _scrub_json_str(node, scrub_leaf, is_secret_key, is_mac_key, is_mac_val, rem_depth)
    return node


def scrub_json_text(
    text: str,
    *,
    scrub_leaf: Callable[[str], str],
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    is_mac_val: Callable[[str], bool],
    max_depth: int = 4,
) -> str | None:
    """Structurally parse, scrub, and re-serialize a valid JSON object/array string."""
    if not text or len(text) > _JSON_MAX_BYTES:
        return None
    s = text.strip()
    if len(s) < 2 or (s[0], s[-1]) not in (("{", "}"), ("[", "]")):
        return None
    parsed = _parse_strict_json_bounded(s)
    if parsed is _NOT_JSON:
        return None
    cleaned = _scrub_json_node(
        parsed, scrub_leaf, is_secret_key, is_mac_key, is_mac_val, max_depth
    )
    lead_n = len(text) - len(text.lstrip())
    trail_n = len(text) - len(text.rstrip())
    lead = text[:lead_n]
    trail = text[len(text) - trail_n :] if trail_n else ""
    return f"{lead}{_dump_json_like(cleaned, s)}{trail}"


def _try_scrub_embed(
    text: str,
    start: int,
    budget: int,
    scrub_leaf: Callable[[str], str],
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    is_mac_val: Callable[[str], bool],
    max_depth: int,
) -> tuple[int, str | None, int]:
    n = len(text)
    end = _find_balanced_json_span(text, start, min(n, start + budget))
    if end == -1:
        return -1, None, 0
    rem = budget - (end - start)
    if end < n and not (text[end].isspace() or text[end] in "',;)"):
        return start + 1, None, rem
    cand = text[start:end]
    if '"' not in cand:
        return end, None, rem
    res = scrub_json_text(
        cand,
        scrub_leaf=scrub_leaf,
        is_secret_key=is_secret_key,
        is_mac_key=is_mac_key,
        is_mac_val=is_mac_val,
        max_depth=max_depth,
    )
    return (end, res, rem) if res is not None else (start + 1, None, rem)


def scrub_embedded_json_text(
    text: str,
    *,
    scrub_leaf: Callable[[str], str],
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    is_mac_val: Callable[[str], bool],
    max_depth: int = 3,
) -> str | None:
    """Structurally scrub valid embedded JSON containers inside a plain log line in O(N)."""
    if not text or len(text) > _JSON_MAX_BYTES or '"' not in text:
        return None
    if "{" not in text and "[" not in text:
        return None
    n, out, cursor, i, attempts, budget = len(text), [], 0, 0, 0, len(text) * 2
    hdr_cache = [-1, 0, 0]
    while i < n and attempts < 16 and budget > 0:
        if text[i] not in "{[" or not _can_start_embedded_json(
            text, i, is_secret_key, is_mac_key, hdr_cache
        ):
            i += 1
            continue
        attempts += 1
        nxt, res, budget = _try_scrub_embed(
            text, i, budget, scrub_leaf, is_secret_key, is_mac_key, is_mac_val, max_depth
        )
        if nxt == -1:
            break
        if res is not None:
            out.append(scrub_leaf(text[cursor:i]))
            out.append(res)
            cursor = nxt
        i = nxt
    if not out:
        return None
    out.append(scrub_leaf(text[cursor:]))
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
