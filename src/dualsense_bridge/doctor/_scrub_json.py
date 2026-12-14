"""Pure-stdlib bounded O(N) structural JSON masker/scrubber, bracket map & key policy."""

from __future__ import annotations

import contextlib
import contextvars
import functools
import json
import math
import os
import re
from collections.abc import Callable, Iterator, Sequence
from typing import Any
from urllib.parse import quote, quote_plus

from ._scrub_core import obf as _obf
from ._scrub_core import url_bounds as _ub
from ._scrub_core import values as _sv
from ._scrub_core import yaml_scan as _ys

_JSON_STRUCT_MAX_DEPTH, _JSON_MAX_BYTES = 32, 524288
_JSON_SAFE_VALS = frozenset({"", "n/a", "none", "<redacted>", "[redacted]", "redacted"})
_JSON_SAFE_PRIMS = _JSON_SAFE_VALS | {"null", "true", "false"}
_JSON_OUTSIDE_STR_CHARS = frozenset(' \t\r\n{}[],:"-0123456789.eE+truefalsn')
_JSON_ARR_START_CHARS = frozenset('"{}[]-0123456789tfn')
_CLOSE_FOR, _NOT_JSON = {"{": "}", "[": "]", "(": ")"}, object()
_ACRONYM_RE, _CAMEL_RE = re.compile(r"([A-Z]+)([A-Z][a-z])"), re.compile(r"([a-z0-9])([A-Z])")
_MULTI_US_RE, _KEY_CTRL_WS_RE = re.compile(r"_+"), re.compile(r"[\t\r\n]+")
_SLASH_SPACE_RE = re.compile(r"\s*([/\\])\s*")
_KEY_SEP_TRANS = str.maketrans(dict.fromkeys("- .\u00a0\"':[]()$", "_"))
_NON_MAC_WORDS = frozenset({"tarmac", "sumac", "emacs", "imac", "imacs", "macos"})
_SENSITIVE_EXACT_KEYS = frozenset({"user", "pass", "pwd", "sn", "s/n", "s_n"})
_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "serial", "token", "secret", "api_key", "apikey", "password", "passwd", "private_key",
    "privatekey", "authorization", "cookie", "credential", "username", "user_name", "hostname",
    "host_name", "endpoint_id", "endpointid", "instance_id", "instanceid", "install_dir",
    "installdir", "target_dir", "targetdir", "staged_path", "stagedpath", "backup_dir", "backupdir",
    "device_path", "devicepath", "hid_path", "hidpath", "client_host", "clienthost",
    "session_id", "sessionid",
)
_JSON_TEXT_SECRET_TOKENS: tuple[str, ...] = (
    "serial", "api_key", "apikey", "token", "password", "passwd", "secret", "private_key",
    "privatekey", "authorization", "cookie", "credential",
)
_SENSITIVE_SHORT_TOK_RE = re.compile(r"(?:^|[_/\\])(?:s/n|s_n|sn|pwd)(?:[0-9]{0,3})(?:$|[_/\\])")
_NON_MAC_PHRASE_RE = re.compile(
    r"(?:^|(?<=[_/\\]))(?:mac_?os[0-9]{0,3}|i_?macs?[0-9]{0,2}"
    r"|mac_?(?:book(?:s|_?pro|_?air)?|(?:mini|studio|pro)[0-9]{0,2}))(?=[_/\\]|$)"
)
_MAC_TOKEN_RE = re.compile(
    r"^(?:[a-z0-9]*(?:(?<!h)|(?<=[tcsw]h)))?mac(?:s|addr(?:ess(?:es)?|s)?)?[0-9]{0,3}$"
)
_KEY_TOKEN_SPLIT_RE = re.compile(r"[_/\\]+")
_UQ_VAL_RE = re.compile(
    r"""(?:[^\s,;)"'&}\]«»「」『』【】（）“”„‘’\\]"""
    r"""|\\["'](?![\s,;)\]}]|$)|\\(?!["'])|'(?=[A-Za-z0-9_]))++"""
)
_UQ_NEXT_CRED_RE = re.compile(
    r"""[ \t]+(?!\[|<|\(|\{|v?\d+(?:\.\d+)+(?=$|[\s,;)\]}])|\d{1,5}(?=$|[\s,;)\]}])"""
    r"""|[-—–|/+=]+(?=$|[\s,;)\]}])|\d{4}-\d{2}-\d{2}|\d{2}:\d{2}"""
    r"""|HTTP/\d|\d+(?:ms|s)\b|(?:INFO|WARN(?:ING)?|ERROR|DEBUG|CRITICAL|TRACE)\b"""
    r"""|[A-Za-z_][\w.-]{0,32}[ \t]*[:=#])"""
    r"""((?:[^\s,;)"'&}\]«»「」『』【】（）“”„‘’\\]"""
    r"""|\\["'](?![\s,;)\]}]|$)|\\(?!["'])|'(?=[A-Za-z0-9_]))++)"""
)
_UQ_SCHEME_TOK_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,39}")
_UQ_TERMINAL_STATUS = frozenset({
    "ok", "none", "null", "empty", "missing", "unknown", "unset", "absent",
    "disabled", "enabled", "ready", "done", "true", "false", "valid",
})
_UQ_AUTH_SCHEMES = frozenset({
    "bearer", "basic", "token", "digest", "apikey", "oauth", "oauth2", "hmac", "aws4", "ntlm",
    "negotiate", "jwt", "dpop", "bot", "prod", "dev", "primary", "old", "new", "live", "raw",
    "bad", "expired", "invalid", "revoked", "rejected",
})
_MAC_SEP_TRANS = str.maketrans("", "", ":-. \t")
_HEX_LOW = frozenset("0123456789abcdef")
_UQ_SAFE_AFTER = frozenset({
    "format", "token", "key", "password", "secret", "signature", "value", "auth", "header",
    "error", "status", "failed", "ok", "true", "false", "null", "none", "and", "or", "for",
    "with", "from", "into", "in", "on", "at", "to", "not", "by", "of", "is", "was", "are",
    "retrying", "done", "ready", "suffix", "controller", "disconnected", "connected", "device",
    "bridge", "service", "profile",
})
_JSON_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$")
_NEXT_HDR_LINE_RE = re.compile(r"\w[\w.-]{0,64}:[ \t]")
_QUOTED_NEXT_KEY_FOLLOW_RE = re.compile(r"[ \t\u00a0]*:[ \t\u00a0]*(?=\S)")
_QUOTED_NL_KEY_FOLLOW_RE = re.compile(r"[ \t\u00a0]*[:=][ \t\u00a0]*")
_CHAINED_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_./ -]{0,48}$")


@functools.lru_cache(maxsize=512)
def _normalize_policy_key(key: str) -> str:
    if not (key.isascii() and key.isprintable()):
        key = _KEY_CTRL_WS_RE.sub(
            "", _obf.CTRL_SPACE_RE.sub("", _obf.ESCAPE_OR_ZW_RE.sub("", key))
        )
    s = _ACRONYM_RE.sub(r"\1_\2", key.strip())
    norm = _SLASH_SPACE_RE.sub(r"\1", _CAMEL_RE.sub(r"\1_\2", s))
    return _MULTI_US_RE.sub("_", norm.lower().translate(_KEY_SEP_TRANS)).strip("_")


@functools.lru_cache(maxsize=512)
def _policy_key_and_leaf(key: str) -> tuple[str, str]:
    k = _normalize_policy_key(key)
    u = k.replace("\\", "/").rstrip("/")
    return (k, "s/n") if u == "s/n" or u.endswith("/s/n") else (k, u.rsplit("/", 1)[-1].strip("_"))


@functools.lru_cache(maxsize=512)
def _is_json_text_secret_key(key: str) -> bool:
    low = _policy_key_and_leaf(key)[0]
    return bool(
        _SENSITIVE_SHORT_TOK_RE.search(low) or any(t in low for t in _JSON_TEXT_SECRET_TOKENS)
    )


@functools.lru_cache(maxsize=512)
def _is_sensitive_key(key: str | None) -> bool:
    if key is None:
        return False
    lo, leaf = _policy_key_and_leaf(key)
    return (
        lo in _SENSITIVE_EXACT_KEYS or leaf in _SENSITIVE_EXACT_KEYS
        or bool(_SENSITIVE_SHORT_TOK_RE.search(lo)) or any(t in lo for t in _SENSITIVE_KEY_TOKENS)
    )


@functools.lru_cache(maxsize=512)
def _is_mac_key(key: str | None) -> bool:
    if key is None:
        return False
    c = _NON_MAC_PHRASE_RE.sub("_", _policy_key_and_leaf(key)[0])
    return any(
        t not in _NON_MAC_WORDS and _MAC_TOKEN_RE.match(t)
        for t in _KEY_TOKEN_SPLIT_RE.split(c) if t
    )


def may_be_top_level_json(text: str) -> bool:
    """O(1) pre-check: True only when text could be top-level JSON (incl. ANSI CSI/OSC)."""
    if not text or len(text) > _JSON_MAX_BYTES or not (
        ("{" in text and "}" in text) or ("[" in text and "]" in text)
    ):
        return False
    c0, c1 = text[0], text[-1]
    if not (c0 in "{[ \t\r\n\x0b\x0c\x1b\x85\x9b\x9d\ufeff" or not c0.isprintable()):
        return False
    if c1 in "}] \t\r\n\x0b\x0c\x00\x07\x85\x9c\ufeff" or not c1.isprintable():
        return True
    return ("\x1b" in text or "\x9b" in text or "\x9d" in text) and (
        c1 == "\\" or 0x40 <= ord(c1) <= 0x7E
    )


class _BadJsonTokenError(ValueError):
    def __init__(self, tok: str) -> None:
        super().__init__(tok)
        self.tok = tok


def _reject_json_const(val: str) -> Any:
    raise _BadJsonTokenError(val)


def _parse_finite_float(token: str) -> float:
    if not math.isfinite(val := float(token)):
        raise _BadJsonTokenError(token)
    return val


def _check_json_depth(text: str) -> bool:
    depth, in_s, esc = 0, False, False
    for ch in text:
        if in_s:
            in_s, esc = not (not esc and ch == '"'), (not esc) and ch == "\\"
        elif ch == '"':
            in_s = True
        elif (ch in "{[" and (depth := depth + 1) > _JSON_STRUCT_MAX_DEPTH) or (
            ch in "}]" and (depth := depth - 1) < 0
        ):
            return False
    return depth == 0 and not in_s


def _parse_strict_json_bounded(text: str, *, depth_checked: bool = False) -> Any:
    if (
        len(text) > _JSON_MAX_BYTES or len(text) < 2
        or (text[0], text[-1]) not in (("{", "}"), ("[", "]"))
        or (not depth_checked and not _check_json_depth(text))
    ):
        return _NOT_JSON
    try:
        return json.loads(
            text, strict=False, parse_constant=_reject_json_const, parse_float=_parse_finite_float
        )
    except (ValueError, RecursionError):
        return _NOT_JSON


def _dump_json_like(obj: Any, orig: str, *, single_line: bool = False) -> str:
    ea = orig.isascii()
    if not single_line and "\n" in orig:
        return json.dumps(obj, ensure_ascii=ea, indent=2, allow_nan=False)
    seps = (", ", ": ") if (": " in orig or ", " in orig) else (",", ":")
    return json.dumps(obj, ensure_ascii=ea, separators=seps, allow_nan=False)


def _looks_like_json_open(text: str, start: int) -> tuple[bool, int]:
    j = start + 1
    while j < len(text) and text[j] in " \t\r\n":
        j += 1
    return (False, j) if j >= len(text) else (
        ((text[j] in '"}') if text[start] == "{" else (text[j] in _JSON_ARR_START_CHARS)), j
    )


_JSON_OPEN_SQ_RUN_RE, _JSON_CLOSE_SQ_RUN_RE, _JSON_STR_EVENT_RE = (
    re.compile(r"\[{34,}"), re.compile(r"\]{2,}"), re.compile(r'["\\{\[\r\n]')
)
_LOG_LINE_START_RE = re.compile(
    r"(?:\d{4}-\d{2}-\d{2}|\d{2}:\d{2}:\d{2}"
    r"|(?:INFO|WARN(?:ING)?|ERROR|DEBUG|CRITICAL|TRACE)(?=[\s:\[\]|-]))"
)
_JStack = list[tuple[str, int, list[Any], int, bool, int]]


def _update_parent_depth(stack: _JStack, dep: int, has_q: bool) -> None:
    if not stack:
        return
    p_cl, p_st, p_ch, p_dep, p_hq, p_rep = stack[-1]
    if dep > p_dep or (has_q and not p_hq):
        stack[-1] = (p_cl, p_st, p_ch, max(p_dep, dep), p_hq or has_q, p_rep)


def _flush_stack_children(stack: _JStack, roots: list[Any]) -> None:
    roots.extend(ch for _, _, ch_list, _, _, _ in stack for ch in ch_list)
    stack.clear()


def _attach_closed_node(stack: _JStack, roots: list[Any], end: int) -> None:
    _, st, ch_list, ch_dep, has_q, _ = stack.pop()
    new_dep = ch_dep + 1
    if new_dep > _JSON_STRUCT_MAX_DEPTH:
        roots.extend(ch_list)
    else:
        (stack[-1][2] if stack else roots).append((st, end, ch_list, new_dep, has_q))
    _update_parent_depth(stack, new_dep, has_q)


def _flush_and_rewind(
    text: str, stack: _JStack, roots: list[Any], str_open: int, last_open: int,
    rfloor: int, pos: int, budget: list[int],
) -> tuple[int, int]:
    _flush_stack_children(stack, roots)
    target = last_open if (last_open > rfloor and pos - last_open <= 256) else str_open
    if target > rfloor and budget[0] > 0:
        budget[0] -= max(1, pos - target)
        return target, target
    return (pos, rfloor) if (pos < len(text) and text[pos] in "{[") else (pos + 1, rfloor)


def _scan_json_str_body(
    text: str, start: int, *, allow_nl: bool = True
) -> tuple[int, int, int, bool]:
    """Scan JSON string body; returns (next_i, first_open, last_open, closed)."""
    lim, i, first_op, last_op = min(len(text), start + _JSON_MAX_BYTES), start, -1, -1
    while (m := _JSON_STR_EVENT_RE.search(text, i, lim)) is not None:
        p, ch = m.start(), m.group(0)
        if ch == '"':
            return p + 1, first_op, last_op, True
        if ch == "\\":
            i = (p + 2) if (p + 1 < lim and text[p + 1] in '"\\') else (p + 1)
        elif ch in "{[":
            first_op, last_op, i = (p if first_op == -1 else first_op), p, p + 1
        else:
            nxt_i = p + (2 if text.startswith("\r\n", p) else 1)
            if not allow_nl or (nxt_i < lim and _LOG_LINE_START_RE.match(text, nxt_i) is not None):
                return p, first_op, last_op, False
            i = nxt_i
    return lim, first_op, last_op, False


def _seek_json_root(text: str, i: int, stack: _JStack) -> tuple[int, str]:
    p1, p2 = text.find("{", i), text.find("[", i)
    if (j := p2 if p1 == -1 else (p1 if p2 == -1 else min(p1, p2))) == -1:
        return len(text), ""
    ok, ws_end = _looks_like_json_open(text, j)
    if not ok:
        return (ws_end if ws_end > j else j + 1), ""
    stack.append((_CLOSE_FOR[text[j]], j, [], 0, False, 1))
    return j + 1, text[j]


def _push_json_open(text: str, i: int, stack: _JStack) -> int:
    if (ch := text[i]) == "[" and text.startswith("[[", i) and (
        rm := _JSON_OPEN_SQ_RUN_RE.match(text, i)
    ) is not None:
        end = rm.end()
        stack.append(("]", -1, [], _JSON_STRUCT_MAX_DEPTH + 1, False, end - i - 33))
        stack.extend(("]", k, [], 0, False, 1) for k in range(end - 33, end))
        return end
    stack.append((_CLOSE_FOR[ch], i, [], 0, False, 1))
    return i + 1


def _pop_json_close(text: str, i: int, stack: _JStack, roots: list[Any]) -> int:
    if stack[-1][5] <= 1:
        _attach_closed_node(stack, roots, i + 1)
        return i + 1
    rm = _JSON_CLOSE_SQ_RUN_RE.match(text, i)
    c, s, chs, d, hq, rep = stack[-1]
    take = min((rm.end() - i) if rm is not None else 1, rep)
    if take == rep:
        stack.pop()
        roots.extend(chs)
        _update_parent_depth(stack, max(d, _JSON_STRUCT_MAX_DEPTH + 1), hq)
    else:
        stack[-1] = (c, s, chs, d, hq, rep - take)
    return i + take


def _parse_json_candidate_tree(text: str, *, allow_nl: bool = True) -> list[Any]:
    """Single-pass strictly O(N) stack parser building (st, en, children, depth, has_q) trees."""
    roots: list[Any] = []
    stack: _JStack = []
    n, i, prev_nws, s_op, l_op, rf, bgt = len(text), 0, "", -1, -1, -1, [max(4096, len(text) * 2)]
    while True:
        if i >= n:
            if not stack:
                break
            nxt, rf = _flush_and_rewind(text, stack, roots, s_op, l_op, rf, n, bgt)
            if nxt >= n:
                break
            i, prev_nws, s_op, l_op = nxt, "", -1, -1
            continue
        if not stack:
            i, prev_nws = _seek_json_root(text, i, stack)
            s_op = l_op = -1
            continue
        ch = text[i]
        if ch == '"' and prev_nws in "{[:,":
            p_cl, p_st, p_ch, p_dep, _, p_rep = stack[-1]
            stack[-1] = (p_cl, p_st, p_ch, p_dep, True, p_rep)
            ni, f_op, sl_op, ok = _scan_json_str_body(text, i + 1, allow_nl=allow_nl)
            s_op = f_op if (f_op > rf and (s_op == -1 or f_op < s_op)) else s_op
            l_op = sl_op if sl_op > rf else l_op
            if ok:
                i, prev_nws = ni, '"'
                continue
            i, rf = _flush_and_rewind(text, stack, roots, s_op, l_op, rf, ni, bgt)
            prev_nws, s_op, l_op = "", -1, -1
            continue
        if ch in "{[" and prev_nws != '"':
            prev_nws, i = ch, _push_json_open(text, i, stack)
        elif ch in "}]" and stack[-1][0] == ch:
            i, prev_nws = _pop_json_close(text, i, stack, roots), ch
            if not stack:
                s_op = l_op = -1
        elif (prev_nws == '"' and ch not in " \t\r\n:,}]") or ch == '"' or (
            ch not in _JSON_OUTSIDE_STR_CHARS or ch in "}]"
        ):
            i, rf = _flush_and_rewind(text, stack, roots, s_op, l_op, rf, i, bgt)
            prev_nws, s_op, l_op = "", -1, -1
        else:
            prev_nws, i = (ch if ch not in " \t\r\n" else prev_nws), i + 1
    return roots


def _find_unquoted_json_tok(text: str, st: int, en: int, tok: str) -> int:
    tail_g = r"(?!\d)" if tok[-1:].isdigit() else r"(?![A-Za-z])"
    pat = re.compile(rf'"(?:\\.|[^"\\])*"|(?<![A-Za-z0-9_.])({re.escape(tok)}){tail_g}')
    return next((m.start(1) for m in pat.finditer(text, st, en) if m.group(1) is not None), -1)


def _select_valid_json_spans(
    text: str, roots: list[Any], *, nl_retry: bool = True
) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    valid_raw: set[str] = set()
    work: list[tuple[Any, int]] = [(node, -1) for node in reversed(roots)]
    while work:
        (st, en, ch_list, dep, has_q), err_pos = work.pop()
        if not has_q:
            continue
        if dep > _JSON_STRUCT_MAX_DEPTH or st < err_pos < en:
            work.extend((ch, err_pos) for ch in reversed(ch_list))
            continue
        raw = text[st:en]
        if len(raw) <= 256 and raw in valid_raw:
            out.append((st, en))
            continue
        try:
            json.loads(
                raw, strict=False, parse_constant=_reject_json_const,
                parse_float=_parse_finite_float,
            )
            if len(raw) <= 256 and len(valid_raw) < 4096:
                valid_raw.add(raw)
            out.append((st, en))
            continue
        except json.JSONDecodeError as exc:
            next_err = st + exc.pos
        except _BadJsonTokenError as exc:
            next_err = _find_unquoted_json_tok(text, st, en, exc.tok)
        except (ValueError, RecursionError):
            next_err = -1
        work.extend((ch, next_err) for ch in reversed(ch_list))
        if nl_retry and err_pos == -1 and ("\n" in raw or "\r" in raw):
            sub_r = _parse_json_candidate_tree(sub_s := raw[1:], allow_nl=False)
            out.extend(
                (st + 1 + a, st + 1 + b)
                for a, b in _select_valid_json_spans(sub_s, sub_r, nl_retry=False)
            )
    if len(out) > 1:
        out.sort(key=lambda sp: (sp[0], -sp[1]))
    return out


_MASK_PREF_ALPHA, _MASK_FALLBACK_ALPHA, _MASK_SEQ_MIN_LEN = (
    "jmnpqvwxz", "jmnpqvwxzbcdfghklrtuy0123456789", 6
)


def _expand_secret_needles(extra_secrets: Sequence[str]) -> tuple[str, ...]:
    needles: set[str] = set()
    for secret in extra_secrets:
        if not isinstance(secret, str) or not secret:
            continue
        needles.add(secret.lower())
        if (s := secret.strip()):
            needles.update(
                e.lower() for e in (
                    s, quote(s, safe=""), quote(s, safe="/"), quote_plus(s), quote_plus(s, safe="/")
                ) if e
            )
    return tuple(needles)


def _encode_seq_base(seq: int, alpha: str, width: int) -> str:
    base, v, chars = len(alpha), seq, []
    for _ in range(width):
        v, r = divmod(v, base)
        chars.append(alpha[r])
    return "".join(chars)


def _pick_unique_stem(text: str, alpha: str, low_secs: tuple[str, ...], *, pure: bool) -> str:
    n = len(alpha)
    bl = 10 if n >= 8 else (16 if n >= 4 else 24)
    for step in range(64):
        cand = "".join(alpha[b % n] for b in os.urandom(bl + (step // 16) * 4))
        if not cand.startswith(("gh", "sk")) and cand not in text and (
            pure or not any(s in cand for s in low_secs)
        ):
            return cand
    return ""


def _choose_mask_spec(
    text: str, low_secs: tuple[str, ...], span_count: int
) -> tuple[str, str, int, int, bool]:
    used = {ch for s in low_secs for ch in s}
    pure = "".join(ch for ch in _MASK_PREF_ALPHA if ch not in used)
    pure = pure if len(pure) >= 2 else "".join(ch for ch in _MASK_FALLBACK_ALPHA if ch not in used)
    is_pure = len(pure) >= 2
    alpha = pure if is_pure else "".join(
        ch for ch in _MASK_FALLBACK_ALPHA if ch not in {s for s in low_secs if len(s) == 1}
    )
    if len(alpha) < 2 or not (stem := _pick_unique_stem(text, alpha, low_secs, pure=is_pure)):
        return "", "", 0, 0, False
    guaranteed = is_pure and not any(s in "{}[]" for s in low_secs)
    needed = span_count * (1 if guaranteed else 33) + 64
    width, cap = _MASK_SEQ_MIN_LEN, len(alpha) ** _MASK_SEQ_MIN_LEN
    while cap <= needed:
        width, cap = width + 1, cap * len(alpha)
    return stem, alpha, width, cap, guaranteed


def mask_embedded_json_spans(
    text: str, *, extra_secrets: Sequence[str] = ()
) -> tuple[str, list[tuple[str, str]]]:
    """Mask outermost valid RFC-8259 JSON spans as collision-free placeholders in O(N)."""
    if (
        not text or len(text) > _JSON_MAX_BYTES or '"' not in text
        or ("{" not in text and "[" not in text)
        or not (roots := _parse_json_candidate_tree(text))
        or not (cands := _select_valid_json_spans(text, roots))
    ):
        return text, []
    low_secs = _expand_secret_needles(extra_secrets)
    stem, alpha, width, cap, guaranteed = _choose_mask_spec(text, low_secs, len(cands))
    if not stem:
        return text, []
    out: list[str] = []
    pairs: list[tuple[str, str]] = []
    cursor = seq = 0
    for st, en in cands:
        if st < cursor:
            continue
        if seq >= cap:
            break
        raw, close_ch = text[st:en], ("}" if text[st] == "{" else "]")
        ph, seq = f"{raw[0]}{stem}{_encode_seq_base(seq, alpha, width)}{close_ch}", seq + 1
        if not guaranteed:
            tries = 0
            while tries < 32 and seq < cap and any(s in ph for s in low_secs):
                ph = f"{raw[0]}{stem}{_encode_seq_base(seq, alpha, width)}{close_ch}"
                seq, tries = seq + 1, tries + 1
            if any(s in ph for s in low_secs):
                continue
        out.extend((text[cursor:st], ph))
        pairs.append((ph, raw))
        cursor = en
    return (text, []) if not pairs else ("".join((*out, text[cursor:])), pairs)


def _compile_placeholder_restore_re(pairs: list[tuple[str, str]]) -> re.Pattern[str]:
    if len(pairs) == 1:
        return re.compile(re.escape(pairs[0][0]))
    ph_len, b0, b1 = len(pairs[0][0]), pairs[0][0][1:-1], pairs[-1][0][1:-1]
    pref_len = next(
        (k for k, (a, b) in enumerate(zip(b0, b1, strict=False)) if a != b), min(len(b0), len(b1))
    )
    if pref_len >= 4 and all(
        len(ph) == ph_len and ph[1 : 1 + pref_len] == b0[:pref_len] for ph, _ in pairs
    ):
        stem_esc, rem = re.escape(b0[:pref_len]), ph_len - 2 - pref_len
        return re.compile(rf"(?:\{{{stem_esc}[a-z0-9]{{{rem}}}\}}|\[{stem_esc}[a-z0-9]{{{rem}}}\])")
    return re.compile("|".join(re.escape(ph) for ph, _ in pairs))


def restore_masked_json_spans(
    scrubbed: str, pairs: list[tuple[str, str]], *,
    scrub_leaf: Callable[[str], str], norm_fn: Callable[[str], str] | None = None,
    is_secret_key: Callable[[str], bool], is_mac_key: Callable[[str], bool],
    mask_mac: Callable[[str], str], extra_secrets: Sequence[str] = (),
    max_depth: int = 3, single_line: bool = False,
) -> str:
    """Restore only masked placeholders that survived Plain-First in a single O(N) pass."""
    if not pairs:
        return scrubbed
    ph_map, pat = dict(pairs), _compile_placeholder_restore_re(pairs)
    scrub_cache: dict[str, str] = {}

    def _repl(m: re.Match[str]) -> str:
        if (raw := ph_map.get(m.group(0))) is None:
            return m.group(0)
        if (cached := scrub_cache.get(raw)) is not None:
            return cached
        clean_j = scrub_json_text(
            raw, scrub_leaf=scrub_leaf, norm_fn=norm_fn, is_secret_key=is_secret_key,
            is_mac_key=is_mac_key, mask_mac=mask_mac, extra_secrets=extra_secrets,
            max_depth=max_depth, single_line=single_line, _depth_checked=True,
        )
        res = clean_j if clean_j is not None else scrub_leaf(raw)
        if len(raw) <= 512 and len(scrub_cache) < 4096:
            scrub_cache[raw] = res
        return res

    return pat.sub(_repl, scrubbed)


def _scrub_mac_json_val(val: Any, mask_mac: Callable[[str], str], ctx: _JsonCtx) -> Any:
    if val is None or isinstance(val, bool):
        return val
    if not isinstance(val, str):
        return "[REDACTED]"
    mv = val if val.strip().lower() in _JSON_SAFE_VALS else mask_mac(val)
    if not ctx[5]:
        return mv
    v_n = val.lower().replace("-", ":")
    v_hex = v_n.removeprefix("0x").translate(_MAC_SEP_TRANS)
    for s in ctx[5]:
        t = s.strip().lower().replace("-", ":")
        th = t.removeprefix("0x").translate(_MAC_SEP_TRANS)
        if t and (t in v_n or (len(th) >= 6 and all(c in _HEX_LOW for c in th) and th in v_hex)):
            return "<redacted>"
    return ctx[0](mv)


def _scrub_secret_json_val(val: Any) -> Any:
    return val if (
        val is None or isinstance(val, bool)
        or (isinstance(val, str) and val.strip().lower() in _JSON_SAFE_VALS)
    ) else "[REDACTED]"


_JsonCtx = tuple[
    Callable[[str], str], Callable[[str], str] | None,
    Callable[[str], bool], Callable[[str], bool], Callable[[str], str], Sequence[str],
]
_JSON_PH_MAP: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "_JSON_PH_MAP", default=None
)


@contextlib.contextmanager
def masked_json_context(pairs: list[tuple[str, str]]) -> Iterator[None]:
    tok = _JSON_PH_MAP.set(dict(pairs)) if pairs else None
    try:
        yield
    finally:
        if tok is not None:
            _JSON_PH_MAP.reset(tok)


def _scrub_json_str(node: str, ctx: _JsonCtx, rem_depth: int) -> str:
    scrub_leaf, norm_fn, is_sec, is_mac, mask_mac, extra_secrets = ctx
    if rem_depth <= 0:
        return scrub_leaf(node)
    work = norm_fn(node) if (norm_fn is not None and _obf.OBF_STRIP_RE.search(node)) else node
    if may_be_top_level_json(work) and (
        nested := scrub_json_text(
            work, scrub_leaf=scrub_leaf, norm_fn=norm_fn, is_secret_key=is_sec, is_mac_key=is_mac,
            mask_mac=mask_mac, extra_secrets=extra_secrets, max_depth=rem_depth - 1,
        )
    ) is not None:
        return nested
    masked, pairs = mask_embedded_json_spans(work, extra_secrets=extra_secrets)
    if not pairs:
        return scrub_leaf(work)
    with masked_json_context(pairs):
        plain = scrub_leaf(masked)
    return restore_masked_json_spans(
        plain, pairs, scrub_leaf=scrub_leaf, norm_fn=norm_fn, is_secret_key=is_sec,
        is_mac_key=is_mac, mask_mac=mask_mac, extra_secrets=extra_secrets, max_depth=rem_depth - 1,
    )


def _scrub_json_node(node: Any, ctx: _JsonCtx, rem_depth: int, tree_depth: int = 0) -> Any:
    if tree_depth > _JSON_STRUCT_MAX_DEPTH + 4:
        raise _BadJsonTokenError("depth")
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            nk, k_low = _scrub_json_str(k, ctx, min(rem_depth, 2)), k.lower()
            is_url_k = k_low.startswith(("http://", "https://")) or (k.startswith("/") and "?" in k)
            sec_k = ctx[2](nk) if is_url_k else (ctx[2](k) or ctx[2](nk))
            mac_k = ctx[3](nk) if is_url_k else (ctx[3](k) or ctx[3](nk))
            out[nk] = _scrub_secret_json_val(v) if sec_k else (
                _scrub_mac_json_val(v, ctx[4], ctx) if mac_k
                else _scrub_json_node(v, ctx, rem_depth, tree_depth + 1)
            )
        return out
    if isinstance(node, list):
        return [_scrub_json_node(it, ctx, rem_depth, tree_depth + 1) for it in node]
    if isinstance(node, str):
        return _scrub_json_str(node, ctx, rem_depth)
    return "<redacted>" if (
        isinstance(node, (int, float)) and not isinstance(node, bool) and ctx[5]
        and any((t := s.strip()) and t in str(node) for s in ctx[5])
    ) else node


def scrub_json_text(
    text: str, *, scrub_leaf: Callable[[str], str], norm_fn: Callable[[str], str] | None = None,
    is_secret_key: Callable[[str], bool], is_mac_key: Callable[[str], bool],
    mask_mac: Callable[[str], str], extra_secrets: Sequence[str] = (),
    max_depth: int = 4, single_line: bool = False, _depth_checked: bool = False,
) -> str | None:
    """Structurally parse, scrub, and re-serialize a valid JSON object/array string."""
    s = text.strip(" \t\r\n") if text and len(text) <= _JSON_MAX_BYTES else ""
    if (parsed := _parse_strict_json_bounded(s, depth_checked=_depth_checked)) is _NOT_JSON:
        return None
    ctx: _JsonCtx = (scrub_leaf, norm_fn, is_secret_key, is_mac_key, mask_mac, extra_secrets)
    try:
        dumped = _dump_json_like(
            _scrub_json_node(parsed, ctx, max_depth), s, single_line=single_line
        )
    except (ValueError, RecursionError):
        return None
    if single_line:
        return dumped
    ln, tn = len(text) - len(text.lstrip(" \t\r\n")), len(text) - len(text.rstrip(" \t\r\n"))
    return f"{text[:ln]}{dumped}{text[len(text) - tn :] if tn else ''}"


_StackState = tuple[list[tuple[str, int, int]], dict[str, int], dict[str, int]]


def _next_line_is_log_header(text: str, lim: int) -> bool:
    pos = lim + int(lim < len(text) and text[lim] == "\n")
    pos += int(pos < len(text) and text[pos] == "\r")
    return pos < len(text) and _LOG_LINE_START_RE.match(text, pos) is not None


def _unwind_enclosing_frame(st: _StackState, ch: str, line_no: int) -> int | None:
    stack, counts, same_cnt = st
    if not stack or counts[ch] == 0:
        return None
    if stack[-1][0] == ch:
        _, open_i, open_ln = stack.pop()
        counts[ch], same_cnt[ch] = counts[ch] - 1, same_cnt[ch] - int(open_ln == line_no)
        return open_i
    if counts[ch] <= same_cnt[ch]:
        return None
    while stack:
        cl, open_i, open_ln = stack.pop()
        counts[cl], same_cnt[cl] = counts[cl] - 1, same_cnt[cl] - int(open_ln == line_no)
        if cl == ch and open_ln < line_no:
            return open_i
    return None


def _next_line_limit(text: str, pos: int) -> int:
    return len(text) if (lim := text.find("\n", pos)) == -1 else lim


def _abort_on_unclosed_quote(text: str, lim: int, st: _StackState, line_no: int) -> bool:
    if not st[0] or not _next_line_is_log_header(text, lim):
        return False
    stack, counts, same_cnt = st
    while stack and stack[-1][2] == line_no:
        cl = stack.pop()[0]
        counts[cl], same_cnt[cl] = counts[cl] - 1, same_cnt[cl] - 1
    return not stack


def _push_frame(st: _StackState, ch: str, pos: int, line_no: int) -> None:
    cl = _CLOSE_FOR[ch]
    st[0].append((cl, pos, line_no))
    st[1][cl], st[2][cl] = st[1][cl] + 1, st[2][cl] + 1


def _record_closer(st: _StackState, cmap: dict[int, int], ch: str, pos: int, ln: int) -> int | None:
    if (open_i := _unwind_enclosing_frame(st, ch, ln)) is not None:
        cmap[open_i] = pos + 1
    return open_i


def _scan_plain_from(text: str, start: int) -> tuple[int | None, dict[int, int], int, bool]:
    cmap: dict[int, int] = {}
    st: _StackState = ([], {"}": 0, "]": 0, ")": 0}, {"}": 0, "]": 0, ")": 0})
    n, i, line_no = len(text), start, 0
    lim, no_q = _next_line_limit(text, start), {"'": -1, '"': -1}
    while i < n:
        if i == lim:
            line_no, i, lim = line_no + 1, i + 1, _next_line_limit(text, i + 1)
            st[2]["}"], st[2]["]"], st[2][")"] = 0, 0, 0
            continue
        ch = text[i]
        if ch in no_q and no_q[ch] != line_no and _obf.is_quote_opener(text, i):
            if (close_j := _obf.find_line_quote_close(text, i, lim, ch)) != -1:
                i = close_j + 1
                continue
            no_q[ch] = line_no
            if _abort_on_unclosed_quote(text, lim, st, line_no):
                return None, cmap, n, False
        elif ch in "{[(":
            _push_frame(st, ch, i, line_no)
        elif ch in "}])" and _record_closer(st, cmap, ch, i, line_no) == start:
            return i + 1, cmap, i + 1, False
        i += 1
    return cmap.get(start), cmap, n, True


def _scan_edq_from(
    text: str, start: int, q: str = '"'
) -> tuple[int | None, dict[int, int], int, bool]:
    cmap: dict[int, int] = {}
    st: _StackState = ([], {"}": 0, "]": 0, ")": 0}, {"}": 0, "]": 0, ")": 0})
    n, i, bs, line_no, lim, no_edq = len(text), start, 0, 0, _next_line_limit(text, start), -1
    last_esq = text.rfind("\\'", start, lim) if q == "'" else -1
    while i < n:
        if i == lim:
            line_no, i, bs, lim = line_no + 1, i + 1, 0, _next_line_limit(text, i + 1)
            last_esq = text.rfind("\\'", i, lim) if q == "'" else -1
            st[2]["}"], st[2]["]"], st[2][")"] = 0, 0, 0
            continue
        ch = text[i]
        if ch == "\\":
            bs, i = bs + 1, i + 1
            continue
        if ch == q:
            cur_bs, bs = bs, 0
            is_inner_apos = q == "'" and (
                (i + 1 < lim and text[i + 1].isalnum())
                or (i < last_esq and i > start and text[i + 1 : i + 2] not in ",;&)}]\r\n")
            )
            if cur_bs == 0 and not is_inner_apos:
                return None, cmap, i, False
            if cur_bs % 4 == 1 and no_edq != line_no:
                if (close_j := _obf.find_line_edq_close(text, i, lim, q)) != -1:
                    i = close_j + 1
                    continue
                no_edq = line_no
                if _abort_on_unclosed_quote(text, lim, st, line_no):
                    return None, cmap, lim, False
            i += 1
            continue
        bs = 0
        if ch in "{[(":
            _push_frame(st, ch, i, line_no)
        elif ch in "}])" and _record_closer(st, cmap, ch, i, line_no) == start:
            return i + 1, cmap, i + 1, False
        i += 1
    return cmap.get(start), cmap, n, True


def scan_balanced_container(
    text: str, start: int, *, escaped_dq: bool = False, esc_q: str = "",
    close_cache: list[Any] | None = None,
) -> tuple[int, bool]:
    """Scan balanced container literals ({}, [], ()) in O(N) for plain, \\\", and \\'."""
    eq = esc_q or ('"' if escaped_dq else "")
    idx = 0 if not eq else (1 if eq == '"' else 2)
    if close_cache is not None and len(close_cache) <= idx:
        close_cache.extend([None] * (idx + 1 - len(close_cache)))
    if close_cache is not None and close_cache[idx] is not None:
        c_start, c_end, cmap = close_cache[idx]
        if c_start <= start < c_end:
            return (ep, True) if (ep := cmap.get(start)) is not None else (
                min(c_end, _next_line_limit(text, start)), False
            )
    ep, cmap, stop_at, reached_eof = (
        _scan_edq_from(text, start, eq) if eq else _scan_plain_from(text, start)
    )
    if ep is not None:
        return ep, True
    eol = _next_line_limit(text, start)
    if close_cache is not None and (reached_eof or (bool(eq) and stop_at > eol)):
        close_cache[idx] = (start, stop_at, cmap)
    return min(stop_at, eol), False


def _is_chained_next_key(
    text: str, res: tuple[int, str, str, str], *, kq: str | None, crossed_nl: bool
) -> bool:
    if kq is None or "\n" in res[1] or not res[1]:
        return False
    pat = _QUOTED_NL_KEY_FOLLOW_RE if crossed_nl else _QUOTED_NEXT_KEY_FOLLOW_RE
    if (
        (m := pat.match(text, res[0])) is None or _CHAINED_ID_RE.match(res[1].strip()) is None
        or not (_is_json_text_secret_key(res[1]) or _is_mac_key(res[1]) or _is_sn_key(res[1]))
    ):
        return False
    rhs_pos = m.end()
    if (pmap := _JSON_PH_MAP.get()) is not None:
        p = rhs_pos
        while p < len(text) and text[p] in " \t":
            p += 1
        if p < len(text) and text[p] == "{" and (eb := text.find("}", p, p + 64)) != -1 and (
            orig := pmap.get(text[p : eb + 1])
        ) is not None:
            return _obf.is_chained_rhs_value(orig, 0)
    return _obf.is_chained_rhs_value(text, rhs_pos)


def _scan_next_line_val(
    text: str, val_start: int, quoted_only: bool, kq: str | None,
    close_cache: list[Any] | None, *, key_pos: int = -1,
) -> tuple[int, str, str, str] | None:
    if _ys.is_commented_line(text, key_pos) or (
        lead := _ys.skip_yaml_lead_lines(text, val_start, close_cache=close_cache)
    ) is None:
        return None
    indent_s, nl_i = lead
    eq = kq[1] if kq in ('\\"', "\\'") else ""
    if text[nl_i] in "{[(":
        ep, _ = scan_balanced_container(text, nl_i, esc_q=eq, close_cache=close_cache)
        return ep, text[nl_i:ep], text[val_start:nl_i], ""
    if not quoted_only and _ys.is_yaml_dash_item(text, nl_i):
        return _ys.scan_yaml_list(text, val_start, nl_i, nl_i - indent_s, close_cache=close_cache)
    p_ind = _ys.parent_indent(text, key_pos, val_start)
    if quoted_only or nl_i - indent_s <= p_ind or _sv.ML_LOG_ONLY_RE.match(text, nl_i):
        return None
    if _ys.YAML_CHILD_KV_RE.match(text, nl_i) is not None:
        return _ys.scan_yaml_indented_map(text, val_start, nl_i, p_ind, close_cache=close_cache)
    sub = scan_prefix_value(
        text, nl_i, False, kq=kq, crossed_nl=False, close_cache=close_cache, key_pos=key_pos
    )
    return (sub[0], sub[1], text[val_start:nl_i] + sub[2], sub[3]) if sub is not None else None


def _scan_py_str_val(
    text: str, val_start: int, plen: int, close_cache: list[Any] | None = None
) -> tuple[int, str, str, str]:
    q_pos = val_start + plen
    if text.startswith(('\\"', "\\'"), q_pos):
        ep, inner, wo, wc = _sv.scan_edq_val(text, q_pos, text[q_pos + 1], close_cache=close_cache)
    else:
        ep, inner, wo, wc = _sv.scan_quoted_val(text, q_pos, close_cache=close_cache)
    return ep, inner, text[val_start:q_pos] + wo, wc


def _scan_uq_val(
    text: str, val_start: int, kq: str | None, crossed_nl: bool
) -> tuple[int, str, str, str] | None:
    if (um := _UQ_VAL_RE.match(text, val_start)) is None:
        return None
    raw, end_pos = um.group(0), um.end()
    if (gt := _ub.angle_url_gt_cut(text, val_start, raw)) is not None:
        raw, end_pos = raw[:gt], val_start + gt
    if raw.endswith("`") and raw.count("`") == 1:
        raw, end_pos = raw[:-1], end_pos - 1
    if (not raw) or (crossed_nl and (
        (kq is None and not _JSON_NUM_RE.match(raw)) or _NEXT_HDR_LINE_RE.match(text, val_start)
    )):
        return None
    low_r = raw.lower()
    if low_r == "bearer" and text.startswith(" [REDACTED]", end_pos):
        return end_pos + 11, text[val_start : end_pos + 11], "", ""
    if (
        low_r not in _UQ_TERMINAL_STATUS
        and (low_r in _UQ_AUTH_SCHEMES or _UQ_SCHEME_TOK_RE.fullmatch(raw) is not None)
        and (nm := _UQ_NEXT_CRED_RE.match(text, end_pos)) is not None
    ):
        nt = nm.group(1)
        is_plain = nt.isalpha() and (nt.islower() or nt.isupper() or nt.istitle())
        ok_nt = (not is_plain) or (
            len(nt) >= 8 and nt.lower() not in _UQ_SAFE_AFTER
            and (kq is not None or low_r in _UQ_AUTH_SCHEMES)
        )
        if ok_nt and ":" not in nt and ("=" not in nt or nt.endswith("=")):
            raw, end_pos = text[val_start : nm.end()], nm.end()
    wrap = kq if (kq in ('"', '\\"') and _JSON_NUM_RE.match(raw)) else ""
    return end_pos, raw, wrap, wrap


def _scan_crossed_nl_yaml(
    text: str, val_start: int, quoted_only: bool,
    key_pos: int, close_cache: list[Any] | None,
) -> tuple[bool, tuple[int, str, str, str] | None]:
    if _ys.is_commented_line(text, key_pos):
        return True, None
    ls = text.rfind("\n", 0, val_start) + 1
    if text[ls:val_start].strip(" \t"):
        return False, None
    if _ys.is_yaml_dash_item(text, val_start):
        return True, None if quoted_only else _ys.scan_yaml_list(
            text, val_start, val_start, val_start - ls, close_cache=close_cache
        )
    if _ys.YAML_CHILD_KV_RE.match(text, val_start) is not None:
        p_ind = _ys.parent_indent(text, key_pos, max(0, ls - 1))
        if val_start - ls > p_ind:
            return True, None if quoted_only else _ys.scan_yaml_indented_map(
                text, val_start, val_start, p_ind, close_cache=close_cache
            )
    return False, None


def scan_prefix_value(
    text: str, val_start: int, quoted_only: bool, *,
    kq: str | None = None, crossed_nl: bool = False,
    close_cache: list[Any] | None = None, key_pos: int = -1,
) -> tuple[int, str, str, str] | None:
    """Scan quoted, wrapped, balanced-container, YAML block/list/map, or unquoted KV value."""
    n = len(text)
    if crossed_nl and val_start < n:
        handled, yres = _scan_crossed_nl_yaml(text, val_start, quoted_only, key_pos, close_cache)
        if handled:
            return yres
    if text.startswith(('\\"', "\\'"), val_start) or (val_start < n and text[val_start] in "\"'"):
        is_edq = text.startswith(('\\"', "\\'"), val_start)
        res = (_sv.scan_edq_val(text, val_start, text[val_start + 1], close_cache=close_cache)
               if is_edq else _sv.scan_quoted_val(text, val_start, close_cache=close_cache))
        return None if _is_chained_next_key(text, res, kq=kq, crossed_nl=crossed_nl) else res
    if (plen := _sv.match_py_str_prefix(text, val_start)) > 0:
        res = _scan_py_str_val(text, val_start, plen, close_cache=close_cache)
        return None if _is_chained_next_key(text, res, kq=kq, crossed_nl=crossed_nl) else res
    if val_start < n and text[val_start] in _sv.WRAP_VAL_CLOSE:
        return _sv.scan_wrapped_val(text, val_start)
    if val_start < n and text[val_start] in "{[(" and (kq is not None or not crossed_nl):
        eq = kq[1] if kq in ('\\"', "\\'") else ""
        ep, closed = scan_balanced_container(text, val_start, esc_q=eq, close_cache=close_cache)
        wrap = kq if (
            closed and kq is not None
            and (kq in ("'", "\\'") or (kq in ('"', '\\"') and text[val_start] in "{["))
        ) else ""
        return ep, text[val_start:ep], wrap, wrap
    if not quoted_only and val_start < n and (
        text[val_start] in "|>" and _ys.YAML_BLOCK_SCALAR_RE.match(text, val_start) is not None
    ):
        return None if _ys.is_commented_line(text, key_pos) else _ys.scan_yaml_block(
            text, val_start, p_ind=_ys.parent_indent(text, key_pos, val_start),
            close_cache=close_cache,
        )
    if val_start < n and (
        text[val_start] in "\r\n" or (not quoted_only and text[val_start] == "#")
    ):
        return _scan_next_line_val(text, val_start, quoted_only, kq, close_cache, key_pos=key_pos)
    return None if quoted_only else _scan_uq_val(text, val_start, kq, crossed_nl)


_SN_HASH_KEY_RE = re.compile(r"(?:^|[_/\\])(?:s/n|s_n|sn)(?:[0-9]{0,3})(?:$|[_/\\])")


@functools.lru_cache(maxsize=512)
def _is_sn_key(key: str) -> bool:
    return "serial" in (low := _policy_key_and_leaf(key)[0]) or bool(_SN_HASH_KEY_RE.search(low))


__all__ = [
    "_is_json_text_secret_key", "_is_mac_key", "_is_sensitive_key", "_is_sn_key",
    "_normalize_policy_key", "_policy_key_and_leaf", "mask_embedded_json_spans",
    "masked_json_context", "may_be_top_level_json", "restore_masked_json_spans",
    "scan_balanced_container", "scan_prefix_value", "scrub_json_text",
]
