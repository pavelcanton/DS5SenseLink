"""Strictly O(N) bounded YAML lead-line, block-scalar, list & indented-map scanners."""

from __future__ import annotations

import re
from typing import Any

from .values import ML_LOG_ONLY_RE

_YAML_BENIGN_CHILD_KEYS: frozenset[str] = frozenset({
    "host", "port", "url", "status", "enabled", "disabled", "mode", "type", "name",
    "region", "env", "timeout", "retries", "version", "provider", "source", "issuer", "scope",
})
YAML_CHILD_KV_RE = re.compile(
    r'(?:(?:\\"(?:[^"\\\r\n]++|\\\\[^\r\n]|\\(?!")[^\r\n])*+\\"'
    r"|\\'(?:[^'\\\r\n]++|''|\\\\[^\r\n]|\\(?!')[^\r\n])*+\\'"
    r'|"(?:[^"\\\r\n]++|\\[^\r\n])*+"'
    r"|'(?:[^'\\\r\n]++|''|\\[^\r\n])*+')[ \t]*:"
    r"""|(?!(?:-(?:[ \t\r\n]|$)))(?![\[\]{}#"'])"""
    r"""[^\r\n:#]++(?:(?:(?<!\s)#|:(?=\S))[^\r\n:#]++)*+"""
    r"[ \t]*:(?=[ \t\r\n]|$))"
)
YAML_BLOCK_SCALAR_RE = re.compile(
    r"[|>](?:[+-](?P<ind1>[1-9])?|(?P<ind2>[1-9])[+-]?)?[ \t]*(?:#[^\r\n]*)?\r?\n"
)


def _skip_ws(text: str, pos: int, lim: int) -> int:
    while pos < lim and text[pos] in " \t":
        pos += 1
    return pos


def _line_lim(text: str, pos: int) -> int:
    return len(text) if (lim := text.find("\n", pos)) == -1 else lim


def _yaml_child_key_name(text: str, start: int, end: int) -> str:
    raw = text[start:end].rstrip(" \t\r\n:")
    if len(raw) >= 4 and (
        (raw.startswith('\\"') and raw.endswith('\\"'))
        or (raw.startswith("\\'") and raw.endswith("\\'"))
    ):
        raw = raw[2:-2]
    elif len(raw) >= 2 and raw[0] in ('"', "'") and raw[-1] == raw[0]:
        raw = raw[1:-1]
    return raw.strip().lower()


def is_commented_line(text: str, key_pos: int) -> bool:
    """True when key_pos sits on a '#' comment line."""
    if key_pos < 0:
        return False
    ls = text.rfind("\n", 0, key_pos) + 1
    i = _skip_ws(text, ls, key_pos)
    return i < key_pos and text[i] == "#"


def parent_indent(text: str, key_pos: int, val_start: int) -> int:
    """Compute indentation of the parent YAML key line (using key_pos when available)."""
    ref = key_pos if key_pos >= 0 else val_start
    pls = text.rfind("\n", 0, ref) + 1
    return _skip_ws(text, pls, ref) - pls


def is_yaml_dash_item(text: str, pos: int) -> bool:
    """True when pos begins a YAML block sequence item ('- ', '-\\t', '-\\n', or trailing '-')."""
    return pos < len(text) and text[pos] == "-" and (
        pos + 1 >= len(text) or text[pos + 1] in " \t\r\n"
    )


def _ensure_cache(close_cache: list[Any] | None, idx: int) -> bool:
    if close_cache is None:
        return False
    if len(close_cache) <= idx:
        close_cache.extend([None] * (idx + 1 - len(close_cache)))
    return True


def skip_yaml_lead_lines(
    text: str, start: int, *, close_cache: list[Any] | None = None
) -> tuple[int, int] | None:
    """Skip optional inline '# comment' and leading blank/comment lines before YAML value."""
    n, pos = len(text), start
    if pos >= n or text[pos] not in "\r\n#":
        return None
    if _ensure_cache(close_cache, 6) and close_cache is not None and close_cache[6] is not None:
        c_start, c_end, c_res = close_cache[6]
        if c_start <= start < c_end:
            return (int(c_res[0]), int(c_res[1])) if c_res is not None else None
    if text[pos] == "#" and (pos := text.find("\n", pos)) == -1:
        if close_cache is not None:
            close_cache[6] = (start, n, None)
        return None
    if pos >= n or text[pos] not in "\r\n":
        return None
    pos += 2 if text.startswith("\r\n", pos) else 1
    while pos < n:
        i, eol = _skip_ws(text, pos, n), _line_lim(text, pos)
        if i == eol or text[i] in "\r#":
            pos = eol + 1
            continue
        if close_cache is not None:
            close_cache[6] = (start, pos, (pos, i))
        return pos, i
    if close_cache is not None:
        close_cache[6] = (start, n, None)
    return None


def _scan_yaml_indented_cont(text: str, eol: int, min_gt: int, lim: int) -> tuple[int, int, int]:
    first_i, last_end = -1, eol - int(eol > 0 and text[eol - 1] == "\r")
    while eol < lim:
        cs = eol + 1
        ci, ceol = _skip_ws(text, cs, lim), min(lim, _line_lim(text, cs))
        cend = ceol - int(ceol > ci and text[ceol - 1] == "\r")
        if ci == cend or text[ci] == "#":
            eol = ceol
            continue
        if ci - cs <= min_gt or is_yaml_dash_item(text, ci) or ML_LOG_ONLY_RE.match(text, ci):
            break
        first_i, last_end, eol = (ci if first_i == -1 else first_i), cend, ceol
    return first_i, last_end, eol


def _next_yaml_list_item(text: str, eol: int, min_ind: int, lim: int) -> int:
    scan_p = eol + 1
    while scan_p < lim:
        nxt_i, nxt_eol = _skip_ws(text, scan_p, lim), min(lim, _line_lim(text, scan_p))
        if nxt_i == nxt_eol or (nxt_i < lim and text[nxt_i] in "\r#"):
            scan_p = nxt_eol + 1
            continue
        return nxt_i if nxt_i - scan_p >= min_ind and is_yaml_dash_item(text, nxt_i) else -1
    return -1


def scan_yaml_block(
    text: str, val_start: int, *, p_ind: int = -1, close_cache: list[Any] | None = None
) -> tuple[int, str, str, str] | None:
    """Scan YAML literal/folded block scalar (| / >) honoring parent & explicit indent."""
    if (m := YAML_BLOCK_SCALAR_RE.match(text, val_start)) is None:
        return None
    ind_s, ls = m.group("ind1") or m.group("ind2"), text.rfind("\n", 0, val_start) + 1
    base_ind = p_ind if p_ind >= 0 else (_skip_ws(text, ls, val_start) - ls)
    if _ensure_cache(close_cache, 5) and close_cache is not None and close_cache[5] is not None:
        c_ind, c_start, c_end = close_cache[5]
        if c_start <= m.end() < c_end and base_ind >= c_ind:
            return None
    min_ind = (base_ind + int(ind_s)) if ind_s else 0
    lim, pos, first_v, last_end = len(text), m.end(), -1, -1
    while pos < lim:
        i, eol = _skip_ws(text, pos, lim), _line_lim(text, pos)
        line_end = eol - int(eol > i and text[eol - 1] == "\r")
        if i == line_end:
            pos = eol + 1
            continue
        ind = i - pos
        if ind <= base_ind or (min_ind and ind < min_ind) or ML_LOG_ONLY_RE.match(text, i):
            break
        first_v, min_ind = (i if first_v == -1 else first_v), (ind if min_ind == 0 else min_ind)
        last_end, pos = min(line_end, lim), eol + 1
    if first_v == -1:
        if close_cache is not None and pos > m.end():
            close_cache[5] = (base_ind, m.end(), pos)
        return None
    return last_end, text[first_v:last_end], text[val_start:first_v], ""


def scan_yaml_list(
    text: str, val_start: int, nl_i: int, min_ind: int,
    *, close_cache: list[Any] | None = None,
) -> tuple[int, str, str, str] | None:
    """Scan YAML list items (- val, - |, -\\n, - # cmt, empty items) in strict O(N)."""
    if close_cache is not None and len(close_cache) > 3 and close_cache[3] is not None:
        c_ind, c_start, c_end = close_cache[3]
        if c_start <= nl_i < c_end and min_ind >= c_ind:
            return None
    lim, pos, first_v, last_end = len(text), nl_i, -1, -1
    while pos < lim:
        v = _skip_ws(text, pos + 1, lim)
        if v < lim and text[v] == "*":
            break
        item_ind = pos - (text.rfind("\n", 0, pos) + 1)
        if v >= lim or text[v] in "#\r\n":
            cur_eol = min(lim, _line_lim(text, pos))
            fi, le, eol = _scan_yaml_indented_cont(text, cur_eol, item_ind, lim)
            if fi != -1:
                first_v, last_end = (fi if first_v == -1 else first_v), le
        elif ML_LOG_ONLY_RE.match(text, v):
            break
        elif text[v] in "|>" and (
            blk := scan_yaml_block(text, v, p_ind=item_ind, close_cache=close_cache)
        ) is not None:
            first_v = v if first_v == -1 else first_v
            last_end, eol = blk[0], _line_lim(text, blk[0])
        else:
            first_v = v if first_v == -1 else first_v
            _, last_end, eol = _scan_yaml_indented_cont(
                text, min(lim, _line_lim(text, v)), item_ind, lim
            )
        if eol >= lim or (pos := _next_yaml_list_item(text, eol, min_ind, lim)) == -1:
            break
    if first_v == -1:
        if close_cache is not None and len(close_cache) > 3:
            close_cache[3] = (min_ind, nl_i, max(pos, eol if "eol" in locals() else nl_i))
        return None
    return last_end, text[first_v:last_end], text[val_start:first_v], ""


def scan_yaml_indented_map(
    text: str, val_start: int, nl_i: int, p_ind: int,
    *, close_cache: list[Any] | None = None,
) -> tuple[int, str, str, str] | None:
    """Scan indented YAML child map under secret key in strict O(N) using benign fail-floor."""
    pos = text.rfind("\n", 0, nl_i) + 1
    if nl_i - pos <= p_ind or ML_LOG_ONLY_RE.match(text, nl_i):
        return None
    if close_cache is not None and len(close_cache) > 4 and close_cache[4] is not None:
        c_pind, c_start, c_end = close_cache[4]
        if c_start <= nl_i < c_end and p_ind >= c_pind:
            return None
    n, first_sec, last_end = len(text), -1, -1
    while pos < n:
        ci, ceol = _skip_ws(text, pos, n), _line_lim(text, pos)
        cend = ceol - int(ceol > ci and text[ceol - 1] == "\r")
        if ci == cend or text[ci] == "#":
            pos = ceol + 1
            continue
        if ci - pos <= p_ind or ML_LOG_ONLY_RE.match(text, ci):
            break
        if first_sec == -1:
            cm = YAML_CHILD_KV_RE.match(text, ci)
            cname = _yaml_child_key_name(text, ci, cm.end()) if cm is not None else ""
            rhs = _skip_ws(text, cm.end(), cend) if cm is not None else ci
            is_benign = (
                cm is not None and cname in _YAML_BENIGN_CHILD_KEYS
                and rhs < cend and text[rhs] not in "|>"
            )
            if not is_benign:
                first_sec = rhs if (cm is not None and rhs < cend) else ci
        last_end, pos = cend, ceol + 1
    if first_sec == -1:
        if close_cache is not None and len(close_cache) > 4 and pos > nl_i:
            close_cache[4] = (p_ind, nl_i, pos)
        return None
    return last_end, text[first_sec:last_end], text[val_start:first_sec], ""


__all__ = [
    "YAML_BLOCK_SCALAR_RE", "YAML_CHILD_KV_RE", "is_commented_line", "is_yaml_dash_item",
    "parent_indent", "scan_yaml_block", "scan_yaml_indented_map", "scan_yaml_list",
    "skip_yaml_lead_lines",
]
