"""Pure-stdlib bounded O(N) structural JSON masker/scrubber, bracket map & key policy."""

from __future__ import annotations

import functools
import json
import math
import re
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import quote, quote_plus

from ._scrub_obf import (
    _CTRL_SPACE_RE,
    _ESCAPE_OR_ZW_RE,
    _OBF_STRIP_RE,
    scan_edq_val,
    scan_quoted_val,
)

_JSON_STRUCT_MAX_DEPTH = 32
_JSON_MAX_BYTES = 524288
_JSON_SAFE_VALS: frozenset[str] = frozenset(
    {"", "n/a", "none", "<redacted>", "[redacted]", "redacted"}
)
_JSON_OUTSIDE_STR_CHARS: frozenset[str] = frozenset(
    ' \t\r\n{}[],:"-0123456789.eE+truefalsn'
)
_JSON_ARR_START_CHARS: frozenset[str] = frozenset('"{}[]-0123456789tfn')
_CLOSE_FOR: dict[str, str] = {"{": "}", "[": "]", "(": ")"}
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
_UQ_VAL_RE = re.compile(r"""(?:[^\s,;)"'&}`«»「」『』【】（）“”„‘’\\]|\\(?!"))++""")
_JSON_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$")
_NEXT_HDR_LINE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}:[ \t]")
_SEP_SCAN_RE = re.compile(r"[:=#]\s*")
_KEY_END_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-/\"'"
)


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


def _parse_strict_json_bounded(text: str, *, depth_checked: bool = False) -> Any:
    if len(text) > _JSON_MAX_BYTES or len(text) < 2:
        return _NOT_JSON
    if (text[0], text[-1]) not in (("{", "}"), ("[", "]")):
        return _NOT_JSON
    if not depth_checked and not _check_json_depth(text):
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


def _looks_like_json_open(text: str, start: int) -> tuple[bool, int]:
    n, j = len(text), start + 1
    while j < n and text[j] in " \t\r\n":
        j += 1
    if j >= n:
        return False, j
    nxt = text[j]
    ok = (nxt in ('"', "}")) if text[start] == "{" else (nxt in _JSON_ARR_START_CHARS)
    return ok, j


def _flush_stack_children(
    stack: list[tuple[str, int, list[Any], int, bool]], roots: list[Any]
) -> None:
    for _, _, ch_list, _, _ in stack:
        roots.extend(ch_list)
    stack.clear()


def _attach_closed_node(
    stack: list[tuple[str, int, list[Any], int, bool]], roots: list[Any], end: int
) -> None:
    _, st, ch_list, ch_dep, has_q = stack.pop()
    new_dep = ch_dep + 1
    if new_dep > _JSON_STRUCT_MAX_DEPTH:
        if not stack:
            roots.extend(ch_list)
            return
        p_cl, p_st, p_ch, p_dep, p_hq = stack[-1]
        p_ch.extend(ch_list)
        if new_dep > p_dep or (has_q and not p_hq):
            stack[-1] = (p_cl, p_st, p_ch, max(p_dep, new_dep), p_hq or has_q)
        return
    node = (st, end, ch_list, new_dep, has_q)
    if not stack:
        roots.append(node)
        return
    p_cl, p_st, p_ch, p_dep, p_hq = stack[-1]
    p_ch.append(node)
    if new_dep > p_dep or (has_q and not p_hq):
        stack[-1] = (p_cl, p_st, p_ch, max(p_dep, new_dep), p_hq or has_q)


def _parse_json_candidate_tree(text: str) -> list[Any]:
    """Single-pass strictly O(N) stack parser building (st, en, children, depth, has_q) trees."""
    roots: list[Any] = []
    stack: list[tuple[str, int, list[Any], int, bool]] = []
    in_s, esc, n, i = False, False, len(text), 0
    while i < n:
        ch = text[i]
        if not stack:
            if ch in "{[":
                ok, ws_end = _looks_like_json_open(text, i)
                if ok:
                    stack.append((_CLOSE_FOR[ch], i, [], 0, False))
                    i += 1
                    continue
                i = ws_end if ws_end > i else i + 1
                continue
            i += 1
            continue
        if in_s:
            if ch in ("\r", "\n"):
                _flush_stack_children(stack, roots)
                in_s, esc = False, False
            else:
                in_s, esc = not (not esc and ch == '"'), (not esc) and ch == "\\"
            i += 1
            continue
        if ch == '"':
            p_cl, p_st, p_ch, p_dep, _ = stack[-1]
            stack[-1] = (p_cl, p_st, p_ch, p_dep, True)
            in_s, esc, i = True, False, i + 1
            continue
        if ch in "{[":
            stack.append((_CLOSE_FOR[ch], i, [], 0, False))
        elif ch in "}]" and stack[-1][0] == ch:
            _attach_closed_node(stack, roots, i + 1)
        elif ch not in _JSON_OUTSIDE_STR_CHARS or ch in "}]":
            _flush_stack_children(stack, roots)
        i += 1
    if stack:
        _flush_stack_children(stack, roots)
    return roots


def _find_unquoted_json_tok(text: str, st: int, en: int, tok: str) -> int:
    pat = re.compile(
        rf'"(?:\\.|[^"\\])*"|(?<![A-Za-z0-9_.])({re.escape(tok)})(?![A-Za-z0-9_.+-])'
    )
    for m in pat.finditer(text, st, en):
        if m.group(1) is not None:
            return m.start(1)
    return -1


def _select_valid_json_spans(text: str, roots: list[Any]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    work: list[tuple[Any, int]] = [(node, -1) for node in reversed(roots)]
    while work:
        (st, en, ch_list, dep, has_q), err_pos = work.pop()
        if not has_q:
            continue
        if dep > _JSON_STRUCT_MAX_DEPTH or st < err_pos < en:
            if ch_list:
                work.extend((ch, err_pos) for ch in reversed(ch_list))
            continue
        try:
            json.loads(
                text[st:en], parse_constant=_reject_json_const, parse_float=_parse_finite_float
            )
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
    return out


_MASK_PREF_ALPHA = "jmnpqvwxz"
_MASK_FALLBACK_ALPHA = "jmnpqvwxzbcdfghklrtuy0123456789"
_MASK_SEQ_MIN_LEN = 6


def _expand_secret_needles(extra_secrets: Sequence[str]) -> tuple[str, ...]:
    needles: set[str] = set()
    for secret in extra_secrets:
        if not isinstance(secret, str):
            continue
        stripped = secret.strip()
        if secret:
            needles.add(secret.lower())
        if not stripped:
            continue
        needles.add(stripped.lower())
        for enc in (
            quote(stripped, safe=""),
            quote(stripped, safe="/"),
            quote_plus(stripped),
            quote_plus(stripped, safe="/"),
        ):
            if enc:
                needles.add(enc.lower())
    return tuple(needles)


def _encode_seq_base(seq: int, alpha: str, width: int) -> str:
    base = len(alpha)
    chars: list[str] = []
    v = seq
    for _ in range(width):
        chars.append(alpha[v % base])
        v //= base
    return "".join(chars)


def _pick_unique_stem(
    text: str, alpha: str, low_secs: tuple[str, ...], *, pure: bool
) -> str:
    n = len(alpha)
    for step in range(48):
        stem_len = 6 + (step // 8) * 2
        cand = "".join(alpha[(step + k * 3) % n] for k in range(stem_len))
        if cand.startswith(("gh", "sk")):
            continue
        if cand in text:
            continue
        if not pure and any(s in cand for s in low_secs):
            continue
        return cand
    return ""


def _choose_mask_spec(
    text: str, low_secs: tuple[str, ...], span_count: int
) -> tuple[str, str, int, bool]:
    used = {ch for s in low_secs for ch in s}
    pure = "".join(ch for ch in _MASK_PREF_ALPHA if ch not in used)
    if len(pure) < 2:
        pure = "".join(ch for ch in _MASK_FALLBACK_ALPHA if ch not in used)
    is_pure = len(pure) >= 2
    alpha = pure
    if not is_pure:
        one_ch = {s for s in low_secs if len(s) == 1}
        alpha = "".join(ch for ch in _MASK_FALLBACK_ALPHA if ch not in one_ch)
        if len(alpha) < 2:
            return "", "", 0, False
    stem = _pick_unique_stem(text, alpha, low_secs, pure=is_pure)
    if not stem:
        return "", "", 0, False
    width = _MASK_SEQ_MIN_LEN
    cap = len(alpha) ** width
    while cap <= span_count + 64:
        width += 1
        cap *= len(alpha)
    no_brace_sec = not any(s in "{}[]" for s in low_secs)
    return stem, alpha, width, is_pure and no_brace_sec


def mask_embedded_json_spans(
    text: str, *, extra_secrets: Sequence[str] = ()
) -> tuple[str, list[tuple[str, str]]]:
    """Mask outermost valid RFC-8259 JSON spans as collision-free placeholders in O(N)."""
    if not text or len(text) > _JSON_MAX_BYTES or '"' not in text:
        return text, []
    if "{" not in text and "[" not in text:
        return text, []
    roots = _parse_json_candidate_tree(text)
    if not roots:
        return text, []
    cands = _select_valid_json_spans(text, roots)
    if not cands:
        return text, []
    low_secs = _expand_secret_needles(extra_secrets)
    stem, alpha, width, guaranteed = _choose_mask_spec(text, low_secs, len(cands))
    if not stem:
        return text, []
    out: list[str] = []
    pairs: list[tuple[str, str]] = []
    cursor, seq = 0, 0
    for st, en in cands:
        raw = text[st:en]
        close_ch = "}" if raw[0] == "{" else "]"
        ph = f"{raw[0]}{stem}{_encode_seq_base(seq, alpha, width)}{close_ch}"
        seq += 1
        if not guaranteed:
            tries = 0
            while tries < 32 and any(s in ph for s in low_secs):
                ph = f"{raw[0]}{stem}{_encode_seq_base(seq, alpha, width)}{close_ch}"
                seq += 1
                tries += 1
            if any(s in ph for s in low_secs):
                continue
        out.append(text[cursor:st])
        out.append(ph)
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
    scrubbed: str,
    pairs: list[tuple[str, str]],
    *,
    scrub_leaf: Callable[[str], str],
    norm_fn: Callable[[str], str] | None = None,
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    mask_mac: Callable[[str], str],
    extra_secrets: Sequence[str] = (),
    max_depth: int = 3,
    single_line: bool = False,
) -> str:
    """Restore only masked placeholders that survived Plain-First in a single O(N) pass."""
    if not pairs:
        return scrubbed
    ph_map = dict(pairs)
    pat = _compile_placeholder_restore_re(pairs)

    def _repl(m: re.Match[str]) -> str:
        raw = ph_map.get(m.group(0))
        if raw is None:
            return m.group(0)
        clean_j = scrub_json_text(
            raw,
            scrub_leaf=scrub_leaf,
            norm_fn=norm_fn,
            is_secret_key=is_secret_key,
            is_mac_key=is_mac_key,
            mask_mac=mask_mac,
            extra_secrets=extra_secrets,
            max_depth=max_depth,
            single_line=single_line,
            _depth_checked=True,
        )
        return clean_j if clean_j is not None else scrub_leaf(raw)

    return pat.sub(_repl, scrubbed)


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


_JsonCtx = tuple[
    Callable[[str], str],
    Callable[[str], str] | None,
    Callable[[str], bool],
    Callable[[str], bool],
    Callable[[str], str],
    Sequence[str],
]


def _scrub_json_str(node: str, ctx: _JsonCtx, rem_depth: int) -> str:
    scrub_leaf, norm_fn, is_sec, is_mac, mask_mac, extra_secrets = ctx
    if rem_depth > 0 and may_be_top_level_json(node):
        need_norm = norm_fn is not None and _OBF_STRIP_RE.search(node) is not None
        cand = norm_fn(node) if (need_norm and norm_fn is not None) else node
        nested = scrub_json_text(
            cand, scrub_leaf=scrub_leaf, norm_fn=norm_fn, is_secret_key=is_sec,
            is_mac_key=is_mac, mask_mac=mask_mac, extra_secrets=extra_secrets,
            max_depth=rem_depth - 1,
        )
        if nested is not None:
            return nested
    if rem_depth > 0:
        masked, pairs = mask_embedded_json_spans(node, extra_secrets=extra_secrets)
        if pairs:
            plain = scrub_leaf(masked)
            return restore_masked_json_spans(
                plain, pairs, scrub_leaf=scrub_leaf, norm_fn=norm_fn, is_secret_key=is_sec,
                is_mac_key=is_mac, mask_mac=mask_mac, extra_secrets=extra_secrets,
                max_depth=rem_depth - 1,
            )
    return scrub_leaf(node)


def _scrub_json_node(node: Any, ctx: _JsonCtx, rem_depth: int) -> Any:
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
                out[nk] = _scrub_json_node(v, ctx, rem_depth)
        return out
    if isinstance(node, list):
        return [_scrub_json_node(it, ctx, rem_depth) for it in node]
    if isinstance(node, str):
        return _scrub_json_str(node, ctx, rem_depth)
    return node


def scrub_json_text(
    text: str,
    *,
    scrub_leaf: Callable[[str], str],
    norm_fn: Callable[[str], str] | None = None,
    is_secret_key: Callable[[str], bool],
    is_mac_key: Callable[[str], bool],
    mask_mac: Callable[[str], str],
    extra_secrets: Sequence[str] = (),
    max_depth: int = 4,
    single_line: bool = False,
    _depth_checked: bool = False,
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
    cleaned = _scrub_json_node(parsed, ctx, max_depth)
    dumped = _dump_json_like(cleaned, s, single_line=single_line)
    if single_line:
        return dumped
    lead_n = len(text) - len(text.lstrip(" \t\r\n"))
    trail_n = len(text) - len(text.rstrip(" \t\r\n"))
    lead = text[:lead_n]
    trail = text[len(text) - trail_n :] if trail_n else ""
    return f"{lead}{dumped}{trail}"


_PY_STR_PREFS_1: frozenset[str] = frozenset("bBrRuUfF")
_PY_STR_PREFS_2: frozenset[str] = frozenset({"rb", "br", "rf", "fr"})
_QUOTE_NO_OPEN_PREV: frozenset[str] = frozenset(")]}`")
_WIN_PATH_CLOSE_NEXT: frozenset[str] = frozenset(" \t,;)[]}")
_CONT_START_CHARS: frozenset[str] = frozenset(" \t\"'})]")


def _pop_line_frames(stack: list[tuple[str, int, int]], line_no: int) -> None:
    while stack and stack[-1][2] == line_no:
        stack.pop()


def _is_quote_opener(text: str, i: int) -> bool:
    if i == 0:
        return True
    prev = text[i - 1]
    if prev in _QUOTE_NO_OPEN_PREV:
        return False
    if not prev.isalnum():
        return True
    if prev in _PY_STR_PREFS_1 and (i == 1 or not text[i - 2].isalnum()):
        return True
    return (
        i >= 2
        and text[i - 2 : i].lower() in _PY_STR_PREFS_2
        and (i == 2 or not text[i - 3].isalnum())
    )


def _find_line_quote_close(text: str, start: int, lim: int, q: str) -> int:
    win_bs_ok = q == '"' and (
        (start > 0 and text[start - 1] == "=")
        or text[start + 1 : start + 5].startswith("\\\\")
        or (
            start + 3 < lim
            and text[start + 1].isalpha()
            and text[start + 2 : start + 4] == ":\\"
        )
    )
    bs = 0
    for j in range(start + 1, lim):
        ch = text[j]
        if ch == "\\":
            bs += 1
            continue
        if ch == q and (
            bs % 2 == 0 or (win_bs_ok and (j + 1 >= lim or text[j + 1] in _WIN_PATH_CLOSE_NEXT))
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


def _next_line_continues_container(text: str, lim: int) -> bool:
    n = len(text)
    pos = lim + 1 if (lim < n and text[lim] == "\n") else lim
    if pos < n and text[pos] == "\r":
        pos += 1
    return pos < n and text[pos] in _CONT_START_CHARS


def _unwind_enclosing_frame(
    stack: list[tuple[str, int, int]], ch: str, line_no: int
) -> int | None:
    if not stack:
        return None
    if stack[-1][0] == ch:
        return stack.pop()[1]
    lo = max(0, len(stack) - 16)
    for k in range(len(stack) - 2, lo - 1, -1):
        if stack[k][0] == ch and stack[k][2] < line_no:
            open_i = stack[k][1]
            del stack[k:]
            return open_i
    return None


def _next_line_limit(text: str, pos: int) -> int:
    lim = text.find("\n", pos)
    return len(text) if lim == -1 else lim


def _abort_on_unclosed_quote(
    text: str, lim: int, stack: list[tuple[str, int, int]], line_no: int
) -> bool:
    if not stack or _next_line_continues_container(text, lim):
        return False
    _pop_line_frames(stack, line_no)
    return not stack


def _record_closer(
    stack: list[tuple[str, int, int]], cmap: dict[int, int], ch: str, pos: int, line_no: int
) -> int | None:
    open_i = _unwind_enclosing_frame(stack, ch, line_no)
    if open_i is not None:
        cmap[open_i] = pos + 1
    return open_i


def _scan_plain_from(text: str, start: int) -> tuple[int | None, dict[int, int], bool]:
    cmap: dict[int, int] = {}
    stack: list[tuple[str, int, int]] = []
    n, i, line_no = len(text), start, 0
    lim = _next_line_limit(text, start)
    no_q = {"'": -1, '"': -1}
    while i < n:
        if i == lim:
            line_no, i = line_no + 1, i + 1
            lim = _next_line_limit(text, i)
            continue
        ch = text[i]
        if ch in no_q and no_q[ch] != line_no and _is_quote_opener(text, i):
            close_j = _find_line_quote_close(text, i, lim, ch)
            if close_j != -1:
                i = close_j + 1
                continue
            no_q[ch] = line_no
            if _abort_on_unclosed_quote(text, lim, stack, line_no):
                return None, cmap, False
        elif ch in "{[(":
            stack.append((_CLOSE_FOR[ch], i, line_no))
        elif ch in "}])" and _record_closer(stack, cmap, ch, i, line_no) == start:
            return i + 1, cmap, False
        i += 1
    return cmap.get(start), cmap, True


def _scan_edq_from(text: str, start: int) -> tuple[int | None, dict[int, int], int, bool]:
    cmap: dict[int, int] = {}
    stack: list[tuple[str, int, int]] = []
    n, i, bs, line_no = len(text), start, 0, 0
    lim = _next_line_limit(text, start)
    no_edq_line = -1
    while i < n:
        if i == lim:
            line_no, i, bs = line_no + 1, i + 1, 0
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
            if cur_bs % 4 == 1 and no_edq_line != line_no:
                close_j = _find_line_edq_close(text, i, lim)
                if close_j != -1:
                    i = close_j + 1
                    continue
                no_edq_line = line_no
                if _abort_on_unclosed_quote(text, lim, stack, line_no):
                    return None, cmap, lim, False
            i += 1
            continue
        bs = 0
        if ch in "{[(":
            stack.append((_CLOSE_FOR[ch], i, line_no))
        elif ch in "}])" and _record_closer(stack, cmap, ch, i, line_no) == start:
            return i + 1, cmap, i + 1, False
        i += 1
    return cmap.get(start), cmap, n, True


def scan_balanced_container(
    text: str,
    start: int,
    *,
    escaped_dq: bool,
    close_cache: list[Any] | None = None,
) -> tuple[int, bool]:
    """Scan balanced container literals ({}, [], ()) in strictly O(N) with zero fail-open."""
    idx = 1 if escaped_dq else 0
    if close_cache is not None and close_cache[idx] is not None:
        c_start, c_end, cmap = close_cache[idx]
        if c_start <= start < c_end:
            end_pos = cmap.get(start)
            if end_pos is not None:
                return end_pos, True
            eol = min(c_end, _next_line_limit(text, start))
            return eol, False
    if escaped_dq:
        end_pos, cmap, stop_at, reached_eof = _scan_edq_from(text, start)
        if end_pos is not None:
            return end_pos, True
        if close_cache is not None and (reached_eof or stop_at > _next_line_limit(text, start)):
            close_cache[idx] = (start, stop_at, cmap)
        return min(stop_at, _next_line_limit(text, start)), False
    end_pos, cmap, reached_eof = _scan_plain_from(text, start)
    if end_pos is not None:
        return end_pos, True
    if close_cache is not None and reached_eof:
        close_cache[idx] = (start, len(text), cmap)
    return _next_line_limit(text, start), False


def scan_prefix_value(
    text: str,
    val_start: int,
    quoted_only: bool,
    *,
    kq: str | None = None,
    crossed_nl: bool = False,
    close_cache: list[Any] | None = None,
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
            end_pos, _ = scan_balanced_container(
                text, nl_i, escaped_dq=(kq == '\\"'), close_cache=close_cache
            )
            return end_pos, text[nl_i:end_pos], text[val_start:nl_i], ""
    if quoted_only:
        return None
    um = _UQ_VAL_RE.match(text, val_start)
    if um is None:
        return None
    raw = um.group(0)
    if crossed_nl and (
        (kq is None and not _JSON_NUM_RE.match(raw))
        or _NEXT_HDR_LINE_RE.match(text, val_start) is not None
    ):
        return None
    wrap = kq if (kq in ('"', '\\"') and _JSON_NUM_RE.match(raw)) else ""
    return um.end(), raw, wrap, wrap


def search_prefix_near_sep(
    text: str, prefix_re: re.Pattern[str], cursor: int
) -> re.Match[str] | None:
    """Find next prefix_re match covering the current [:=#] separator in O(N) time."""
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
        if m is not None and m.start() <= sm.start() < m.end() <= sm.end():
            return m
        pos = floor = sm.end()
    return None


__all__ = [
    "_is_json_text_secret_key",
    "_is_mac_key",
    "_is_sensitive_key",
    "_normalize_policy_key",
    "_policy_key_and_leaf",
    "mask_embedded_json_spans",
    "may_be_top_level_json",
    "restore_masked_json_spans",
    "scan_balanced_container",
    "scan_prefix_value",
    "scrub_json_text",
    "search_prefix_near_sep",
]
