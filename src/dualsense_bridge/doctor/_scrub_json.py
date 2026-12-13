"""Pure-stdlib bounded O(N) structural JSON masker/scrubber, bracket map & key policy."""

from __future__ import annotations

import functools
import json
import math
import os
import re
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import quote, quote_plus

from ._scrub_obf import _CTRL_SPACE_RE, _ESCAPE_OR_ZW_RE, _OBF_STRIP_RE
from ._scrub_values import (
    _WRAP_VAL_CLOSE,
    match_py_str_prefix,
    scan_edq_val,
    scan_quoted_val,
    scan_wrapped_val,
)

_JSON_STRUCT_MAX_DEPTH, _JSON_MAX_BYTES = 32, 524288
_JSON_SAFE_VALS = frozenset({"", "n/a", "none", "<redacted>", "[redacted]", "redacted"})
_JSON_OUTSIDE_STR_CHARS = frozenset(' \t\r\n{}[],:"-0123456789.eE+truefalsn')
_JSON_ARR_START_CHARS = frozenset('"{}[]-0123456789tfn')
_CLOSE_FOR: dict[str, str] = {"{": "}", "[": "]", "(": ")"}
_NOT_JSON: object = object()

_ACRONYM_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_MULTI_US_RE = re.compile(r"_+")
_KEY_CTRL_WS_RE = re.compile(r"[\t\r\n]+")
_SLASH_SPACE_RE = re.compile(r"\s*([/\\])\s*")
_KEY_SEP_TRANS = str.maketrans(dict.fromkeys("- .\u00a0\"':[]()$", "_"))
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
_SENSITIVE_SHORT_TOK_RE = re.compile(r"(?:^|[_/\\])(?:s/n|s_n|sn|pwd)(?:[0-9]{0,3})(?:$|[_/\\])")
_NON_MAC_PHRASE_RE = re.compile(
    r"(?:^|(?<=[_/\\]))(?:mac_?os[0-9]{0,3}|i_?macs?[0-9]{0,2}"
    r"|mac_?(?:book(?:s|_?pro|_?air)?|(?:mini|studio|pro)[0-9]{0,2}))(?=[_/\\]|$)"
)
_MAC_TOKEN_RE = re.compile(
    r"^(?:[a-z0-9]*(?:(?<!h)|(?<=[tcsw]h)))?mac(?:s|addr(?:ess(?:es)?|s)?)?[0-9]{0,3}$"
)
_KEY_TOKEN_SPLIT_RE = re.compile(r"[_/\\]+")
_UQ_VAL_RE = re.compile(r"""(?:[^\s,;)"'&}\]«»「」『』【】（）“”„‘’\\]|\\(?!"))++""")
_JSON_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$")
_NEXT_HDR_LINE_RE = re.compile(r"\w[\w.-]{0,64}:[ \t]")
_QUOTED_NEXT_KEY_FOLLOW_RE = re.compile(
    r"[ \t]*[:=][ \t]*(?:\\\"|[\"'{\[(`]|(?:[bBrRuUfF]{1,2})[\"'])"
)
_QUOTED_NL_KEY_FOLLOW_RE = re.compile(r"[ \t]*[:=]")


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
    """O(1) pre-check: True only when text could be top-level JSON (incl. ANSI CSI/OSC)."""
    if not text or len(text) > _JSON_MAX_BYTES:
        return False
    if not (("{" in text and "}" in text) or ("[" in text and "]" in text)):
        return False
    c0, c1 = text[0], text[-1]
    top_start = c0 in "{[ \t\r\n\x0b\x0c\x1b\x85\x9b\x9d\ufeff" or not c0.isprintable()
    if not top_start:
        return False
    if c1 in "}] \t\r\n\x0b\x0c\x00\x07\x85\x9c\ufeff" or not c1.isprintable():
        return True
    has_ansi = "\x1b" in text or "\x9b" in text or "\x9d" in text
    return has_ansi and (c1 == "\\" or 0x40 <= ord(c1) <= 0x7E)


class _BadJsonTokenError(ValueError):
    def __init__(self, tok: str) -> None:
        super().__init__(tok)
        self.tok = tok


def _reject_json_const(val: str) -> Any:
    raise _BadJsonTokenError(val)


def _parse_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise _BadJsonTokenError(token)
    return val


def _check_json_depth(text: str) -> bool:
    depth, in_s, esc = 0, False, False
    for ch in text:
        if in_s:
            in_s, esc = not (not esc and ch == '"'), (not esc) and ch == "\\"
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


def _parse_strict_json_bounded(text: str, *, depth_checked: bool = False) -> Any:
    if len(text) > _JSON_MAX_BYTES or len(text) < 2:
        return _NOT_JSON
    if (text[0], text[-1]) not in (("{", "}"), ("[", "]")):
        return _NOT_JSON
    if not depth_checked and not _check_json_depth(text):
        return _NOT_JSON
    try:
        return json.loads(
            text, strict=False, parse_constant=_reject_json_const, parse_float=_parse_finite_float
        )
    except (ValueError, RecursionError):
        return _NOT_JSON


def _dump_json_like(obj: Any, orig: str, *, single_line: bool = False) -> str:
    ensure_ascii = orig.isascii()
    if not single_line and "\n" in orig:
        return json.dumps(obj, ensure_ascii=ensure_ascii, indent=2, allow_nan=False)
    seps = (", ", ": ") if (": " in orig or ", " in orig) else (",", ":")
    return json.dumps(obj, ensure_ascii=ensure_ascii, separators=seps, allow_nan=False)


def _looks_like_json_open(text: str, start: int) -> tuple[bool, int]:
    n, j = len(text), start + 1
    while j < n and text[j] in " \t\r\n":
        j += 1
    if j >= n:
        return False, j
    nxt = text[j]
    ok = (nxt in ('"', "}")) if text[start] == "{" else (nxt in _JSON_ARR_START_CHARS)
    return ok, j


_JSON_OPEN_SQ_RUN_RE = re.compile(r"\[{34,}")
_JSON_CLOSE_SQ_RUN_RE = re.compile(r"\]{2,}")
_LOG_LINE_START_RE = re.compile(
    r"(?:\d{4}-\d{2}-\d{2}|\d{2}:\d{2}:\d{2}|(?:INFO|WARN(?:ING)?|ERROR|DEBUG|CRITICAL|TRACE)(?=[\s:\[\]|-]))"
)


def _flush_stack_children(
    stack: list[tuple[str, int, list[Any], int, bool, int]], roots: list[Any]
) -> None:
    for _, _, ch_list, _, _, _ in stack:
        roots.extend(ch_list)
    stack.clear()


def _attach_closed_node(
    stack: list[tuple[str, int, list[Any], int, bool, int]], roots: list[Any], end: int
) -> None:
    _, st, ch_list, ch_dep, has_q, _ = stack.pop()
    new_dep = ch_dep + 1
    if new_dep > _JSON_STRUCT_MAX_DEPTH:
        roots.extend(ch_list)
        if stack:
            p_cl, p_st, p_ch, p_dep, p_hq, p_rep = stack[-1]
            if new_dep > p_dep or (has_q and not p_hq):
                stack[-1] = (p_cl, p_st, p_ch, max(p_dep, new_dep), p_hq or has_q, p_rep)
        return
    node = (st, end, ch_list, new_dep, has_q)
    if not stack:
        roots.append(node)
        return
    p_cl, p_st, p_ch, p_dep, p_hq, p_rep = stack[-1]
    p_ch.append(node)
    if new_dep > p_dep or (has_q and not p_hq):
        stack[-1] = (p_cl, p_st, p_ch, max(p_dep, new_dep), p_hq or has_q, p_rep)


def _flush_and_rewind(
    text: str, stack: list[tuple[str, int, list[Any], int, bool, int]],
    roots: list[Any], str_open: int, last_open: int, rfloor: int, pos: int, budget: list[int],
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
    lim, i, esc = min(len(text), start + _JSON_MAX_BYTES), start, False
    first_open, last_open = -1, -1
    while i < lim:
        ch = text[i]
        if ch in ("\r", "\n"):
            if not allow_nl:
                return i, first_open, last_open, False
            nxt_i = i + (2 if text.startswith("\r\n", i) else 1)
            if nxt_i < lim and _LOG_LINE_START_RE.match(text, nxt_i) is not None:
                return i, first_open, last_open, False
            esc, i = False, nxt_i
            continue
        if ch in "{[":
            if first_open == -1:
                first_open = i
            last_open = i
        if not esc and ch == '"':
            return i + 1, first_open, last_open, True
        esc, i = (not esc) and ch == "\\", i + 1
    return i, first_open, last_open, False


def _seek_json_root(
    text: str, i: int, stack: list[tuple[str, int, list[Any], int, bool, int]]
) -> tuple[int, str]:
    ch = text[i]
    if ch not in "{[":
        return i + 1, ""
    ok, ws_end = _looks_like_json_open(text, i)
    if ok:
        stack.append((_CLOSE_FOR[ch], i, [], 0, False, 1))
        return i + 1, ch
    return (ws_end if ws_end > i else i + 1), ""


def _push_json_open(
    text: str, i: int, stack: list[tuple[str, int, list[Any], int, bool, int]]
) -> int:
    ch = text[i]
    if ch == "[" and text.startswith("[[", i):
        rm = _JSON_OPEN_SQ_RUN_RE.match(text, i)
        if rm is not None:
            end = rm.end()
            stack.append(("]", -1, [], _JSON_STRUCT_MAX_DEPTH + 1, False, end - i - 33))
            for k in range(end - 33, end):
                stack.append(("]", k, [], 0, False, 1))
            return end
    stack.append((_CLOSE_FOR[ch], i, [], 0, False, 1))
    return i + 1


def _pop_json_close(
    text: str, i: int, stack: list[tuple[str, int, list[Any], int, bool, int]], roots: list[Any]
) -> int:
    if stack[-1][5] > 1:
        rm = _JSON_CLOSE_SQ_RUN_RE.match(text, i)
        avail = (rm.end() - i) if rm is not None else 1
        c, s, chs, d, hq, rep = stack[-1]
        take = min(avail, rep)
        if take == rep:
            stack.pop()
            roots.extend(chs)
            if stack:
                p_cl, p_st, p_ch, p_dep, p_hq, p_rep = stack[-1]
                new_d = max(d, _JSON_STRUCT_MAX_DEPTH + 1)
                if new_d > p_dep or (hq and not p_hq):
                    stack[-1] = (p_cl, p_st, p_ch, max(p_dep, new_d), p_hq or hq, p_rep)
        else:
            stack[-1] = (c, s, chs, d, hq, rep - take)
        return i + take
    _attach_closed_node(stack, roots, i + 1)
    return i + 1


def _parse_json_candidate_tree(text: str, *, allow_nl: bool = True) -> list[Any]:
    """Single-pass strictly O(N) stack parser building (st, en, children, depth, has_q) trees."""
    roots: list[Any] = []
    stack: list[tuple[str, int, list[Any], int, bool, int]] = []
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
            if f_op > rf:
                s_op = f_op if (s_op == -1 or f_op < s_op) else s_op
            if sl_op > rf:
                l_op = sl_op
            if ok:
                i, prev_nws = ni, '"'
                continue
            i, rf = _flush_and_rewind(text, stack, roots, s_op, l_op, rf, ni, bgt)
            prev_nws, s_op, l_op = "", -1, -1
            continue
        if (prev_nws == '"' and ch not in " \t\r\n:,}]") or ch == '"':
            i, rf = _flush_and_rewind(text, stack, roots, s_op, l_op, rf, i, bgt)
            prev_nws, s_op, l_op = "", -1, -1
            continue
        if ch in "{[":
            prev_nws, i = ch, _push_json_open(text, i, stack)
        elif ch in "}]" and stack[-1][0] == ch:
            i, prev_nws = _pop_json_close(text, i, stack, roots), ch
            if not stack:
                s_op = l_op = -1
        elif ch not in _JSON_OUTSIDE_STR_CHARS or ch in "}]":
            i, rf = _flush_and_rewind(text, stack, roots, s_op, l_op, rf, i, bgt)
            prev_nws, s_op, l_op = "", -1, -1
        else:
            prev_nws, i = (ch if ch not in " \t\r\n" else prev_nws), i + 1
    return roots


def _find_unquoted_json_tok(text: str, st: int, en: int, tok: str) -> int:
    tail_g = r"(?!\d)" if tok[-1:].isdigit() else r"(?![A-Za-z])"
    pat = re.compile(rf'"(?:\\.|[^"\\])*"|(?<![A-Za-z0-9_.])({re.escape(tok)}){tail_g}')
    for m in pat.finditer(text, st, en):
        if m.group(1) is not None:
            return m.start(1)
    return -1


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
            if ch_list:
                work.extend((ch, err_pos) for ch in reversed(ch_list))
            continue
        raw = text[st:en]
        if len(raw) <= 256 and raw in valid_raw:
            out.append((st, en))
            continue
        try:
            json.loads(
                raw,
                strict=False,
                parse_constant=_reject_json_const,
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
        if ch_list:
            work.extend((ch, next_err) for ch in reversed(ch_list))
        if nl_retry and err_pos == -1 and ("\n" in raw or "\r" in raw):
            sub_s = raw[1:]
            sub_r = _parse_json_candidate_tree(sub_s, allow_nl=False)
            for a, b in _select_valid_json_spans(sub_s, sub_r, nl_retry=False):
                out.append((st + 1 + a, st + 1 + b))
    if len(out) > 1:
        out.sort(key=lambda sp: (sp[0], -sp[1]))
    return out


_MASK_PREF_ALPHA = "jmnpqvwxz"
_MASK_FALLBACK_ALPHA = "jmnpqvwxzbcdfghklrtuy0123456789"
_MASK_SEQ_MIN_LEN = 6


def _expand_secret_needles(extra_secrets: Sequence[str]) -> tuple[str, ...]:
    needles: set[str] = set()
    for secret in extra_secrets:
        if not isinstance(secret, str):
            continue
        if secret:
            needles.add(secret.lower())
        if not (stripped := secret.strip()):
            continue
        needles.add(stripped.lower())
        for enc in (
            quote(stripped, safe=""), quote(stripped, safe="/"),
            quote_plus(stripped), quote_plus(stripped, safe="/"),
        ):
            if enc:
                needles.add(enc.lower())
    return tuple(needles)


def _encode_seq_base(seq: int, alpha: str, width: int) -> str:
    base, v, chars = len(alpha), seq, []
    for _ in range(width):
        chars.append(alpha[v % base])
        v //= base
    return "".join(chars)


def _pick_unique_stem(text: str, alpha: str, low_secs: tuple[str, ...], *, pure: bool) -> str:
    n = len(alpha)
    base_len = 10 if n >= 8 else (16 if n >= 4 else 24)
    for step in range(64):
        cand = "".join(alpha[b % n] for b in os.urandom(base_len + (step // 16) * 4))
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
    if len(pure) < 2:
        pure = "".join(ch for ch in _MASK_FALLBACK_ALPHA if ch not in used)
    is_pure, alpha = len(pure) >= 2, pure
    if not is_pure:
        one_ch = {s for s in low_secs if len(s) == 1}
        alpha = "".join(ch for ch in _MASK_FALLBACK_ALPHA if ch not in one_ch)
        if len(alpha) < 2:
            return "", "", 0, 0, False
    if not (stem := _pick_unique_stem(text, alpha, low_secs, pure=is_pure)):
        return "", "", 0, 0, False
    guaranteed = is_pure and not any(s in "{}[]" for s in low_secs)
    needed = span_count + 64 if guaranteed else span_count * 33 + 64
    width, cap = _MASK_SEQ_MIN_LEN, len(alpha) ** _MASK_SEQ_MIN_LEN
    while cap <= needed:
        width, cap = width + 1, cap * len(alpha)
    return stem, alpha, width, cap, guaranteed


def mask_embedded_json_spans(
    text: str, *, extra_secrets: Sequence[str] = ()
) -> tuple[str, list[tuple[str, str]]]:
    """Mask outermost valid RFC-8259 JSON spans as collision-free placeholders in O(N)."""
    if not text or len(text) > _JSON_MAX_BYTES or '"' not in text or (
        "{" not in text and "[" not in text
    ):
        return text, []
    if not (roots := _parse_json_candidate_tree(text)):
        return text, []
    if not (cands := _select_valid_json_spans(text, roots)):
        return text, []
    low_secs = _expand_secret_needles(extra_secrets)
    stem, alpha, width, cap, guaranteed = _choose_mask_spec(text, low_secs, len(cands))
    if not stem:
        return text, []
    out: list[str] = []
    pairs: list[tuple[str, str]] = []
    cursor, seq = 0, 0
    for st, en in cands:
        if st < cursor:
            continue
        if seq >= cap:
            break
        raw = text[st:en]
        close_ch = "}" if raw[0] == "{" else "]"
        ph = f"{raw[0]}{stem}{_encode_seq_base(seq, alpha, width)}{close_ch}"
        seq += 1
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
    if not pairs:
        return text, []
    out.append(text[cursor:])
    return "".join(out), pairs


def _compile_placeholder_restore_re(pairs: list[tuple[str, str]]) -> re.Pattern[str]:
    if len(pairs) == 1:
        return re.compile(re.escape(pairs[0][0]))
    first_ph, last_ph = pairs[0][0], pairs[-1][0]
    ph_len = len(first_ph)
    b0, b1 = first_ph[1:-1], last_ph[1:-1]
    pref_len = 0
    for c0, c1 in zip(b0, b1, strict=False):
        if c0 != c1:
            break
        pref_len += 1
    if pref_len >= 4 and all(
        len(ph) == ph_len and ph[1 : 1 + pref_len] == b0[:pref_len] for ph, _ in pairs
    ):
        stem_esc = re.escape(b0[:pref_len])
        rem = ph_len - 2 - pref_len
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
        raw = ph_map.get(m.group(0))
        if raw is None:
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


def _scrub_mac_json_val(val: Any, mask_mac: Callable[[str], str]) -> Any:
    if val is None or isinstance(val, bool):
        return val
    if isinstance(val, str):
        return val if val.strip().lower() in _JSON_SAFE_VALS else mask_mac(val)
    return "[REDACTED]"


def _scrub_secret_json_val(val: Any) -> Any:
    if val is None or isinstance(val, bool) or (
        isinstance(val, str) and val.strip().lower() in _JSON_SAFE_VALS
    ):
        return val
    return "[REDACTED]"


_JsonCtx = tuple[
    Callable[[str], str], Callable[[str], str] | None,
    Callable[[str], bool], Callable[[str], bool], Callable[[str], str], Sequence[str],
]


def _scrub_json_str(node: str, ctx: _JsonCtx, rem_depth: int) -> str:
    scrub_leaf, norm_fn, is_sec, is_mac, mask_mac, extra_secrets = ctx
    if rem_depth <= 0:
        return scrub_leaf(node)
    need_norm = norm_fn is not None and _OBF_STRIP_RE.search(node) is not None
    work = norm_fn(node) if (need_norm and norm_fn is not None) else node
    if may_be_top_level_json(work):
        nested = scrub_json_text(
            work, scrub_leaf=scrub_leaf, norm_fn=norm_fn, is_secret_key=is_sec,
            is_mac_key=is_mac, mask_mac=mask_mac, extra_secrets=extra_secrets,
            max_depth=rem_depth - 1,
        )
        if nested is not None:
            return nested
    masked, pairs = mask_embedded_json_spans(work, extra_secrets=extra_secrets)
    if pairs:
        return restore_masked_json_spans(
            scrub_leaf(masked), pairs, scrub_leaf=scrub_leaf, norm_fn=norm_fn,
            is_secret_key=is_sec, is_mac_key=is_mac, mask_mac=mask_mac,
            extra_secrets=extra_secrets, max_depth=rem_depth - 1,
        )
    return scrub_leaf(work)


def _scrub_json_node(node: Any, ctx: _JsonCtx, rem_depth: int, tree_depth: int = 0) -> Any:
    if tree_depth > _JSON_STRUCT_MAX_DEPTH + 4:
        raise _BadJsonTokenError("depth")
    _, _, is_sec, is_mac, mask_mac, _ = ctx
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for k, v in node.items():
            nk = _scrub_json_str(k, ctx, min(rem_depth, 2))
            k_low = k.lower()
            is_url_k = k_low.startswith(("http://", "https://")) or (k.startswith("/") and "?" in k)
            sec_k = is_sec(nk) if is_url_k else (is_sec(k) or is_sec(nk))
            mac_k = is_mac(nk) if is_url_k else (is_mac(k) or is_mac(nk))
            if sec_k:
                out[nk] = _scrub_secret_json_val(v)
            elif mac_k:
                out[nk] = _scrub_mac_json_val(v, mask_mac)
            else:
                out[nk] = _scrub_json_node(v, ctx, rem_depth, tree_depth + 1)
        return out
    if isinstance(node, list):
        return [_scrub_json_node(it, ctx, rem_depth, tree_depth + 1) for it in node]
    return _scrub_json_str(node, ctx, rem_depth) if isinstance(node, str) else node


def scrub_json_text(
    text: str, *, scrub_leaf: Callable[[str], str], norm_fn: Callable[[str], str] | None = None,
    is_secret_key: Callable[[str], bool], is_mac_key: Callable[[str], bool],
    mask_mac: Callable[[str], str], extra_secrets: Sequence[str] = (),
    max_depth: int = 4, single_line: bool = False, _depth_checked: bool = False,
) -> str | None:
    """Structurally parse, scrub, and re-serialize a valid JSON object/array string."""
    if not text or len(text) > _JSON_MAX_BYTES:
        return None
    s = text.strip(" \t\r\n")
    if len(s) < 2 or (s[0], s[-1]) not in (("{", "}"), ("[", "]")):
        return None
    parsed = _parse_strict_json_bounded(s, depth_checked=_depth_checked)
    if parsed is _NOT_JSON:
        return None
    ctx: _JsonCtx = (scrub_leaf, norm_fn, is_secret_key, is_mac_key, mask_mac, extra_secrets)
    try:
        cleaned = _scrub_json_node(parsed, ctx, max_depth)
    except (ValueError, RecursionError):
        return None
    dumped = _dump_json_like(cleaned, s, single_line=single_line)
    if single_line:
        return dumped
    lead_n = len(text) - len(text.lstrip(" \t\r\n"))
    trail_n = len(text) - len(text.rstrip(" \t\r\n"))
    return f"{text[:lead_n]}{dumped}{text[len(text) - trail_n :] if trail_n else ''}"


_PY_STR_PREFS_1: frozenset[str] = frozenset("bBrRuUfF")
_PY_STR_PREFS_2: frozenset[str] = frozenset({"rb", "br", "rf", "fr"})
_QUOTE_NO_OPEN_PREV: frozenset[str] = frozenset(")]}`")
_WIN_PATH_CLOSE_NEXT: frozenset[str] = frozenset(" \t,;)[]}")


_StackState = tuple[list[tuple[str, int, int]], dict[str, int], dict[str, int]]


def _pop_line_frames(st: _StackState, line_no: int) -> None:
    stack, counts, same_cnt = st
    while stack and stack[-1][2] == line_no:
        cl = stack.pop()[0]
        counts[cl] -= 1
        same_cnt[cl] -= 1


def _is_quote_opener(text: str, i: int) -> bool:
    if i == 0:
        return True
    prev = text[i - 1]
    if prev in _QUOTE_NO_OPEN_PREV:
        return False
    if not prev.isalnum() or (prev in _PY_STR_PREFS_1 and (i == 1 or not text[i - 2].isalnum())):
        return True
    return (
        i >= 2
        and text[i - 2 : i].lower() in _PY_STR_PREFS_2
        and (i == 2 or not text[i - 3].isalnum())
    )


def _is_unescaped_win_path_body(text: str, start: int, lim: int) -> bool:
    if start + 4 < lim and text[start + 1].isalpha() and text[start + 2 : start + 4] == ":\\":
        return text[start + 4] != "\\"
    return start + 3 < lim and text[start + 1 : start + 3] == "\\\\" and text[start + 3] != "\\"


def _find_line_quote_close(text: str, start: int, lim: int, q: str) -> int:
    win_bs_ok = q == '"' and _is_unescaped_win_path_body(text, start, lim)
    bs = 0
    for j in range(start + 1, lim):
        ch = text[j]
        if ch == "\\":
            bs += 1
            continue
        if ch == q and (
            bs % 2 == 0
            or (win_bs_ok and bs == 1 and (j + 1 >= lim or text[j + 1] in _WIN_PATH_CLOSE_NEXT))
        ):
            return j
        bs = 0
    return -1


def _find_line_edq_close(text: str, start: int, lim: int) -> int:
    bs = 0
    for j in range(start + 1, lim):
        ch = text[j]
        if ch == "\\":
            bs += 1
            continue
        if ch == '"':
            if bs == 0:
                return -1
            if bs % 4 == 1:
                return j
        bs = 0
    return -1


def _next_line_is_log_header(text: str, lim: int) -> bool:
    n = len(text)
    pos = lim + 1 if (lim < n and text[lim] == "\n") else lim
    if pos < n and text[pos] == "\r":
        pos += 1
    return pos < n and _LOG_LINE_START_RE.match(text, pos) is not None


def _unwind_enclosing_frame(st: _StackState, ch: str, line_no: int) -> int | None:
    stack, counts, same_cnt = st
    if not stack or counts[ch] == 0:
        return None
    if stack[-1][0] == ch:
        _, open_i, open_ln = stack.pop()
        counts[ch] -= 1
        if open_ln == line_no:
            same_cnt[ch] -= 1
        return open_i
    if counts[ch] <= same_cnt[ch]:
        return None
    while stack:
        cl, open_i, open_ln = stack.pop()
        counts[cl] -= 1
        if open_ln == line_no:
            same_cnt[cl] -= 1
        if cl == ch and open_ln < line_no:
            return open_i
    return None


def _next_line_limit(text: str, pos: int) -> int:
    lim = text.find("\n", pos)
    return len(text) if lim == -1 else lim


def _abort_on_unclosed_quote(text: str, lim: int, st: _StackState, line_no: int) -> bool:
    if not st[0] or not _next_line_is_log_header(text, lim):
        return False
    _pop_line_frames(st, line_no)
    return not st[0]


def _push_frame(st: _StackState, ch: str, pos: int, line_no: int) -> None:
    cl = _CLOSE_FOR[ch]
    st[0].append((cl, pos, line_no))
    st[1][cl] += 1
    st[2][cl] += 1


def _record_closer(
    st: _StackState, cmap: dict[int, int], ch: str, pos: int, line_no: int
) -> int | None:
    open_i = _unwind_enclosing_frame(st, ch, line_no)
    if open_i is not None:
        cmap[open_i] = pos + 1
    return open_i


def _scan_plain_from(text: str, start: int) -> tuple[int | None, dict[int, int], bool]:
    cmap: dict[int, int] = {}
    st: _StackState = ([], {"}": 0, "]": 0, ")": 0}, {"}": 0, "]": 0, ")": 0})
    n, i, line_no, lim = len(text), start, 0, _next_line_limit(text, start)
    no_q = {"'": -1, '"': -1}
    while i < n:
        if i == lim:
            line_no, i = line_no + 1, i + 1
            st[2]["}"], st[2]["]"], st[2][")"] = 0, 0, 0
            lim = _next_line_limit(text, i)
            continue
        ch = text[i]
        if ch in no_q and no_q[ch] != line_no and _is_quote_opener(text, i):
            close_j = _find_line_quote_close(text, i, lim, ch)
            if close_j != -1:
                i = close_j + 1
                continue
            no_q[ch] = line_no
            if _abort_on_unclosed_quote(text, lim, st, line_no):
                return None, cmap, False
        elif ch in "{[(":
            _push_frame(st, ch, i, line_no)
        elif ch in "}])" and _record_closer(st, cmap, ch, i, line_no) == start:
            return i + 1, cmap, False
        i += 1
    return cmap.get(start), cmap, True


def _scan_edq_from(text: str, start: int) -> tuple[int | None, dict[int, int], int, bool]:
    cmap: dict[int, int] = {}
    st: _StackState = ([], {"}": 0, "]": 0, ")": 0}, {"}": 0, "]": 0, ")": 0})
    n, i, bs, line_no, lim, no_edq = len(text), start, 0, 0, _next_line_limit(text, start), -1
    while i < n:
        if i == lim:
            line_no, i, bs = line_no + 1, i + 1, 0
            st[2]["}"], st[2]["]"], st[2][")"] = 0, 0, 0
            lim = _next_line_limit(text, i)
            continue
        ch = text[i]
        if ch == "\\":
            bs, i = bs + 1, i + 1
            continue
        if ch == '"':
            cur_bs, bs = bs, 0
            if cur_bs == 0:
                return None, cmap, i, False
            if cur_bs % 4 == 1 and no_edq != line_no:
                close_j = _find_line_edq_close(text, i, lim)
                if close_j != -1:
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
    text: str, start: int, *, escaped_dq: bool, close_cache: list[Any] | None = None
) -> tuple[int, bool]:
    """Scan balanced container literals ({}, [], ()) in strictly O(N) with zero fail-open."""
    idx = 1 if escaped_dq else 0
    if close_cache is not None and close_cache[idx] is not None:
        c_start, c_end, cmap = close_cache[idx]
        if c_start <= start < c_end:
            end_pos = cmap.get(start)
            return (end_pos, True) if end_pos is not None else (
                min(c_end, _next_line_limit(text, start)), False
            )
    if escaped_dq:
        end_pos, cmap, stop_at, reached_eof = _scan_edq_from(text, start)
        if end_pos is not None:
            return end_pos, True
        eol = _next_line_limit(text, start)
        if close_cache is not None and (reached_eof or stop_at > eol):
            close_cache[idx] = (start, stop_at, cmap)
        return min(stop_at, eol), False
    end_pos, cmap, reached_eof = _scan_plain_from(text, start)
    if end_pos is not None:
        return end_pos, True
    if close_cache is not None and reached_eof:
        close_cache[idx] = (start, len(text), cmap)
    return _next_line_limit(text, start), False


def _is_chained_next_key(
    text: str, res: tuple[int, str, str, str], *, kq: str | None, crossed_nl: bool
) -> bool:
    if kq is None or "\n" in res[1]:
        return False
    if crossed_nl:
        return _QUOTED_NL_KEY_FOLLOW_RE.match(text, res[0]) is not None
    return _QUOTED_NEXT_KEY_FOLLOW_RE.match(text, res[0]) is not None and (
        _is_json_text_secret_key(res[1]) or _is_mac_key(res[1])
    )


def scan_prefix_value(
    text: str, val_start: int, quoted_only: bool, *,
    kq: str | None = None, crossed_nl: bool = False, close_cache: list[Any] | None = None,
) -> tuple[int, str, str, str] | None:
    """Scan quoted, wrapped, balanced-container, next-line-container, or unquoted KV value."""
    if text.startswith('\\"', val_start):
        res = scan_edq_val(text, val_start)
        return None if _is_chained_next_key(text, res, kq=kq, crossed_nl=crossed_nl) else res
    if val_start < len(text) and text[val_start] in ('"', "'"):
        res = scan_quoted_val(text, val_start)
        return None if _is_chained_next_key(text, res, kq=kq, crossed_nl=crossed_nl) else res
    if (plen := match_py_str_prefix(text, val_start)) > 0:
        end_p, inner, w_open, w_close = scan_quoted_val(text, val_start + plen)
        return end_p, inner, text[val_start : val_start + plen] + w_open, w_close
    if val_start < len(text) and text[val_start] in _WRAP_VAL_CLOSE:
        return scan_wrapped_val(text, val_start)
    is_cont = val_start < len(text) and text[val_start] in ("{", "[", "(")
    if is_cont and (kq is not None or not crossed_nl):
        end_pos, closed = scan_balanced_container(
            text, val_start, escaped_dq=(kq == '\\"'), close_cache=close_cache
        )
        use_q = closed and (kq == "'" or (kq in ('"', '\\"') and text[val_start] in ("{", "[")))
        wrap = kq if (use_q and kq is not None) else ""
        return end_pos, text[val_start:end_pos], wrap, wrap
    if val_start < len(text) and text[val_start] in ("\r", "\n"):
        nl_i = val_start + (2 if text.startswith("\r\n", val_start) else 1)
        while nl_i < len(text) and text[nl_i] in (" ", "\t"):
            nl_i += 1
        if nl_i < len(text) and text[nl_i] in ("{", "[", "("):
            ep, _ = scan_balanced_container(
                text, nl_i, escaped_dq=(kq == '\\"'), close_cache=close_cache
            )
            return ep, text[nl_i:ep], text[val_start:nl_i], ""
    if quoted_only or (um := _UQ_VAL_RE.match(text, val_start)) is None:
        return None
    raw, end_pos = um.group(0), um.end()
    if raw.endswith("`") and raw.count("`") == 1:
        raw, end_pos = raw[:-1], end_pos - 1
    if not raw or (crossed_nl and (
        (kq is None and not _JSON_NUM_RE.match(raw)) or _NEXT_HDR_LINE_RE.match(text, val_start)
    )):
        return None
    wrap = kq if (kq in ('"', '\\"') and _JSON_NUM_RE.match(raw)) else ""
    return end_pos, raw, wrap, wrap


_SN_HASH_KEY_RE = re.compile(r"(?:^|[_/\\])(?:s/n|s_n|sn)(?:[0-9]{0,3})(?:$|[_/\\])")


@functools.lru_cache(maxsize=512)
def _is_sn_key(key: str) -> bool:
    lower, _ = _policy_key_and_leaf(key)
    return "serial" in lower or _SN_HASH_KEY_RE.search(lower) is not None


__all__ = [
    "_is_json_text_secret_key", "_is_mac_key", "_is_sensitive_key", "_is_sn_key",
    "_normalize_policy_key", "_policy_key_and_leaf", "mask_embedded_json_spans",
    "may_be_top_level_json", "restore_masked_json_spans", "scan_balanced_container",
    "scan_prefix_value", "scrub_json_text",
]
