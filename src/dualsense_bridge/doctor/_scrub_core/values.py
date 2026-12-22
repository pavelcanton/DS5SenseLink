"""Pure-stdlib leaf quoted/multiline value scanners, quoted-key walker & env token sets."""

from __future__ import annotations

import contextvars
import re
from collections.abc import Callable
from typing import Any

_OPEN_QUOTE_STOP_CHARS: frozenset[str] = frozenset(" \t\r\n,;)}]\"'.!?")
_QUOTED_NEXT_KEY_RE = re.compile(r"""^(?:\\"|["'])[A-Za-z0-9_/-]{1,64}(?:\\"|["'])[ \t]*[:=#]""")
_BEFORE_KV_ASSIGN_RE = re.compile(
    r"""(?:^|[\s,;&({\[])(?:\*{1,3})?[A-Za-z0-9_/-]{1,64}"""
    r"""(?:\\"|["']|\*{1,3})?[ \t]*[:=#](?:\*{1,3})?[ \t]*$"""
)
_NEXT_JSON_KEY_RE = re.compile(r"""^[ \t]*,[ \t]*"[^"\r\n]{1,64}"[ \t]*:""")
_KV_AFTER_ESC_RE = re.compile(
    r"""^(?:[ \t]*[,;&)}\]]|[ \t]+(?:(?:\\"|["'])[A-Za-z0-9_/-]{1,64}(?:\\"|["'])"""
    r"""|[A-Za-z0-9_-]{1,64})[ \t]*[:=#])"""
)
_ONLY_CLOSERS_EOL_RE = re.compile(r"""[ \t]*[}\])]*[ \t]*(?:$|[\r\n])""")
_EDQ_NEXT_JSON_RE = re.compile(r"""^[ \t]*(?:,[ \t]*\\"(?![\\])|[}\]][ \t]*")""")
_EDQ_CLOSERS_EOL_RE = re.compile(r"""[ \t]*[}\])]*[ \t]*"?[ \t]*(?:$|[\r\n])""")
_ML_TS_LEVEL_RE = re.compile(
    r"[ \t]*(?:\[?(?:\d{4}-\d{2}-\d{2}[ T\t]\d{2}:\d{2}:\d{2}|\d{2}:\d{2}:\d{2})"
    r"[^\r\n]{0,24}?(?:INFO|WARN(?:ING)?|ERROR|DEBUG|CRITICAL|TRACE)(?=[\s:\[\]|])"
    r"|Traceback \(most recent call last\):)"
)
_ML_LOG_ENTRY_RE = re.compile(
    r"[ \t]*(?:\[?(?:\d{4}-\d{2}-\d{2}[ T\t]|\d{2}:\d{2}:\d{2})"
    r"|\[(?:INFO|WARN(?:ING)?|ERROR|DEBUG|CRITICAL|TRACE)\][ \t]+"
    r"|(?:INFO|WARN(?:ING)?|ERROR|DEBUG|CRITICAL|TRACE)"
    r"(?:[ \t]+\[|:[A-Za-z_][\w.-]+:|[ \t]+[A-Za-z_][\w.-]+\.[A-Za-z_][\w.-]*:"
    r"|[ \t]+[A-Za-z_][\w.-]*=))"
)
_ML_LOG_ONLY_RE = re.compile(
    r"[ \t]*(?:\[?(?:\d{4}-\d{2}-\d{2}[ T\t]|\d{2}:\d{2}:\d{2})"
    r"|\[?(?:INFO|WARN(?:ING)?|ERROR|DEBUG|CRITICAL|TRACE)(?=[\s:\[\]|]))"
)
_ML_OPT_LOG_PREF = (
    r"[ \t]*(?:\[?(?:\d{4}-\d{2}-\d{2}[ T\t]|\d{2}:\d{2}:\d{2})[^\r\n]{0,32}?"
    r"|(?:INFO|WARN(?:ING)?|ERROR|DEBUG|CRITICAL|TRACE)[\s:\[\]|]+)?"
)
_ML_KEY_PAT = (
    r"(?:-[ \t]+)?(?:\*{1,3})?\w[\w./-]{0,48}(?:[ \t]+\w[\w./-]{0,32})?(?:\*{1,3})?"
    r"[ \t]*[:=](?:\*{1,3})?[ \t]*(?:[bBrRuUfF]{1,2})?"
)
_ML_SAME_Q_KEY_RES: dict[tuple[str, bool], re.Pattern[str]] = {
    ('"', True): re.compile(
        _ML_OPT_LOG_PREF + r'\\"(?:[^"\r\n\\]++|\\\\[^\r\n]|\\(?!"))++\\"[ \t]*[:=]'
    ),
    ('"', False): re.compile(_ML_OPT_LOG_PREF + r'"(?:[^"\r\n\\]++|\\[^\r\n])++"[ \t]*[:=]'),
    ("'", True): re.compile(
        _ML_OPT_LOG_PREF + r"\\'(?:[^'\r\n\\]++|\\\\[^\r\n]|\\(?!'))++\\'[ \t]*[:=]"
    ),
    ("'", False): re.compile(_ML_OPT_LOG_PREF + r"'(?:[^'\r\n\\]++|\\[^\r\n])++'[ \t]*[:=]"),
}
_ML_SAME_Q_KV_RES: dict[tuple[str, bool], re.Pattern[str]] = {
    ('"', True): re.compile(_ML_OPT_LOG_PREF + _ML_KEY_PAT + r'\\"'),
    ('"', False): re.compile(_ML_OPT_LOG_PREF + _ML_KEY_PAT + r'"'),
    ("'", True): re.compile(_ML_OPT_LOG_PREF + _ML_KEY_PAT + r"\\'"),
    ("'", False): re.compile(_ML_OPT_LOG_PREF + _ML_KEY_PAT + r"'"),
}
_ML_BLOCK_NEW_KV_RE = re.compile(
    r"^" + _ML_OPT_LOG_PREF
    + r"""(?:\\?["'][^"'\r\n]{1,64}\\?["'][ \t]*[:=][ \t]*(?:[bBrRuUfF]{1,2})?|"""
    + _ML_KEY_PAT + r")$"
)
_ML_UNQUOTED_KV_RE = re.compile(r"^\w[\w.-]{0,64}=[^=\s]")
_WRAP_VAL_CLOSE: dict[str, str] = {
    "`": "`", "«": "»", "「": "」", "『": "』", "【": "】", "（": "）",
    "“": "”", "\u201e": "\u201c", "‘": "’",
}


def _is_opening_kv_quote(text: str, quote_pos: int, after_pos: int, q_tok: str) -> bool:
    if _QUOTED_NEXT_KEY_RE.match(text[quote_pos : quote_pos + 80]):
        return True
    if after_pos >= len(text) or text[after_pos] in _OPEN_QUOTE_STOP_CHARS:
        return False
    if not _BEFORE_KV_ASSIGN_RE.search(text[max(0, quote_pos - 72) : quote_pos]):
        return False
    win_end = min(len(text), after_pos + 256)
    nl_pos = text.find("\n", after_pos, win_end)
    if nl_pos != -1:
        return text.find(q_tok, after_pos, nl_pos) != -1
    if text.find(q_tok, after_pos, win_end) != -1:
        return True
    q_pos = text.find(q_tok, win_end)
    return q_pos != -1 and text.find("\n", win_end, q_pos) == -1


_ESQ_OUTER_DELIM_RE = re.compile(
    r"""^(?:[ \t]*[&)}\]]|[ \t]*[,;][ \t]*(?:[}\])]"""
    r"""|(?:\\?["'])?[A-Za-z_][A-Za-z0-9_./-]{0,32}(?:\\?["'])?[ \t]*[:=#])"""
    r"""|[ \t]+(?:(?:\\["']|["'])[A-Za-z0-9_/-]{1,64}(?:\\["']|["'])"""
    r"""|[A-Za-z0-9_-]{1,64})[ \t]*[:=#])"""
)


def _is_esq_inner_apos(text: str, pos: int, start: int, lim: int, last_esq: int) -> bool:
    if pos + 1 < lim and text[pos + 1].isalnum():
        return True
    if pos >= last_esq or pos <= start:
        return False
    return _ESQ_OUTER_DELIM_RE.match(text[pos + 1 : min(lim, pos + 80)]) is None


def scan_edq_val(
    text: str, start: int, q: str = '"', *, close_cache: list[Any] | None = None
) -> tuple[int, str, str, str]:
    """Scan escaped-quoted (\\\" or \\') values with triple-quote, PEM & mod-4 parity."""
    tok = f"\\{q}"
    if text.startswith(tok * 3, start):
        return _scan_triple_quoted_val(text, start, tok * 3)
    i, n, bs, cand = start + 2, len(text), 0, -1
    eol = n if (nl := text.find("\n", i)) == -1 else nl
    last_esq = text.rfind("\\'", i, eol) if q == "'" else -1
    while i < eol and text[i] != "\r":
        if text[i] == "\\":
            bs, i = bs + 1, i + 1
            continue
        if text[i] == q:
            if bs % 2 == 0 and not (
                q == "'" and _is_esq_inner_apos(text, i, start + 2, eol, last_esq)
            ):
                return i, text[start + 2 : i], tok, tok
            if bs % 4 == 1:
                if cand != -1 and _is_opening_kv_quote(text, i - 1, i + 1, tok):
                    return cand, text[start + 2 : max(start + 2, cand - 2)], tok, tok
                return i + 1, text[start + 2 : i - 1], tok, tok
            if bs % 4 == 3:
                tail = text[i + 1 : i + 96]
                if q == '"' and _EDQ_NEXT_JSON_RE.match(tail):
                    return i + 1, text[start + 2 : i - 1], tok, tok
                if cand == -1 and (_KV_AFTER_ESC_RE.match(tail) or _EDQ_CLOSERS_EOL_RE.match(tail)):
                    cand = i + 1
        bs, i = 0, i + 1
    if cand == -1 and i < n and text[i] in "\r\n" and (
        ml_end := _scan_ml_val_end(text, start, i, q, edq=True, close_cache=close_cache)
    ) != -1:
        has_cl = ml_end >= start + 4 and text[ml_end - 2 : ml_end] == tok
        return ml_end, text[start + 2 : (ml_end - 2 if has_cl else ml_end)], tok, tok
    use_cand = cand != -1 and bool(_EDQ_CLOSERS_EOL_RE.match(text, cand))
    end_pos = cand if use_cand else i
    in_end = max(start + 2, end_pos - 2) if use_cand else end_pos
    return end_pos, text[start + 2 : in_end], tok, tok


def _starts_pem_armor(text: str, start: int, nl_pos: int, *, edq: bool) -> bool:
    first_s = text[start + (2 if edq else 1) : nl_pos].strip()
    if first_s.startswith("-----BEGIN "):
        return True
    if first_s:
        return False
    lim, pos, blanks = min(len(text), start + 8192), nl_pos, 0
    while pos < lim and blanks <= 3:
        pos += 2 if text.startswith("\r\n", pos) else 1
        eol = pos
        while eol < lim and text[eol] not in ("\r", "\n"):
            eol += 1
        seg = text[pos:eol].strip()
        if seg:
            return seg.startswith("-----BEGIN ")
        blanks, pos = blanks + 1, eol
    return False


def _scan_ml_line_quotes(
    text: str, line_s: int, lim: int, q: str, *, edq: bool, is_pem: bool = False
) -> tuple[int, int, int, int]:
    j, bs, cnt, first_q, bare_dq = line_s, 0, 0, -1, -1
    eol = lim if (nl := text.find("\n", line_s, lim)) == -1 else nl
    last_esq = text.rfind("\\'", line_s, eol) if (edq and q == "'") else -1
    while j < lim and text[j] not in ("\r", "\n"):
        ch = text[j]
        if ch == "\\":
            bs, j = bs + 1, j + 1
            continue
        if (
            edq and ch == q and bs % 2 == 0 and bare_dq == -1
            and not (
                q == "'" and (
                    (j + 1 < eol and text[j + 1].isalnum())
                    or (
                        (is_pem or j < last_esq)
                        and _ESQ_OUTER_DELIM_RE.match(text[j + 1 : min(eol, j + 80)]) is None
                    )
                )
            )
        ):
            bare_dq = j
            break
        if ch == q and ((bs % 4 == 1) if edq else (bs % 2 == 0)):
            if q == "'" and not edq and j + 1 < lim and text[j + 1] == "'":
                bs, j = 0, j + 2
                continue
            is_apos = q == "'" and not edq and j > line_s and (
                (j + 1 < lim and text[j - 1].isalnum() and text[j + 1].isalnum())
                or (
                    is_pem and text[j - 1] in "sS"
                    and j + 2 < lim and text[j + 1] == " " and text[j + 2].isalpha()
                )
            )
            if not is_apos:
                if first_q == -1:
                    first_q = j
                cnt += 1
        bs, j = 0, j + 1
    return j, cnt, first_q, bare_dq


def _is_ml_closing_quote(
    text: str, line_s: int, eol: int, cnt: int, first_q: int, *, edq: bool, is_log: bool = False
) -> bool:
    tok_s = first_q - 1 if edq else first_q
    if is_log and (tok_s <= line_s or text[tok_s - 1] in " \t{[(:,="):
        return False
    if cnt % 2 == 1:
        return True
    if cnt < 2 or tok_s <= line_s:
        return False
    prev_ok = text[tok_s - 1] not in " \t{[(:,="
    next_ok = first_q + 1 >= eol or text[first_q + 1] in " \t,;)}]"
    return prev_ok and next_ok


def _rewind_unclosed_ml(
    last_eol: int, first_log_eol: int, first_blank_eol: int,
    *, all_tok: bool, tok_log: bool, tok_blk: bool,
) -> tuple[int, bool]:
    ok_tok = all_tok
    if first_log_eol != -1 and first_log_eol < last_eol:
        last_eol, ok_tok = first_log_eol, tok_log
    if first_blank_eol != -1 and first_blank_eol < last_eol:
        last_eol, ok_tok = first_blank_eol, tok_blk
    return last_eol, ok_tok


def _ml_cache_hit(
    text: str, close_cache: list[Any] | None, slot: int, nl_pos: int,
    sk: re.Pattern[str], sv: re.Pattern[str], *, is_pem: bool,
) -> tuple[bool, int]:
    if close_cache is None or len(close_cache) <= slot or close_cache[slot] is None:
        return False, -1
    entry = close_cache[slot]
    c_start, c_end, ret_eol, frontier = entry
    if not (c_start <= nl_pos < c_end):
        return False, -1
    if ret_eol != -1:
        return True, (ret_eol if nl_pos < ret_eol else -1)
    if not is_pem and nl_pos < frontier:
        return True, -1
    j, last_eol = nl_pos, nl_pos
    while (j := j + (2 if text.startswith("\r\n", j) else 1)) < c_end:
        nl = text.find("\n", j, c_end)
        eol = c_end if nl == -1 else (nl - 1 if nl > j and text[nl - 1] == "\r" else nl)
        seg = text[j:eol].strip()
        lg = _ML_LOG_ONLY_RE.match(text, j) is not None
        if lg or _ml_hard_break(text, j, sk, sv, is_pem=is_pem, lg=lg):
            break
        if not seg:
            if not is_pem:
                break
            last_eol, j = eol, eol
            continue
        if not is_pem and (
            " " in seg or "\t" in seg or seg[0] in "{[" or _ML_UNQUOTED_KV_RE.match(seg)
        ):
            entry[3] = j
            return True, -1
        last_eol, j = eol, eol
    return True, (last_eol if last_eol > nl_pos else -1)


def _ml_cache_set(
    close_cache: list[Any] | None, slot: int, nl_pos: int,
    safe_stop: int, ret_eol: int, first_prose: int,
) -> None:
    if close_cache is None or safe_stop <= nl_pos:
        return
    if len(close_cache) <= slot:
        close_cache.extend([None] * (slot + 1 - len(close_cache)))
    close_cache[slot] = [nl_pos, safe_stop, ret_eol, first_prose]


def _is_line_opening_kv(text: str, line_s: int, tok_s: int, after_pos: int, eol: int) -> bool:
    if tok_s <= line_s or after_pos >= eol:
        return False
    qch = text[after_pos - 1]
    if text[after_pos] in _OPEN_QUOTE_STOP_CHARS and not text.startswith(qch * 2, after_pos):
        return False
    p = tok_s
    if p - line_s >= 2 and text[p - 2 : p].lower() in _PY_PREFIX_SET:
        p -= 2
    elif p - line_s >= 1 and text[p - 1].lower() in _PY_PREFIX_SET:
        p -= 1
    return _BEFORE_KV_ASSIGN_RE.search(text[max(line_s, p - 72) : p]) is not None


def _is_block_new_kv(text: str, pos: int, j: int) -> bool:
    p = j
    if p - pos >= 2 and text[p - 2 : p].lower() in _PY_PREFIX_SET:
        p -= 2
    elif p - pos >= 1 and text[p - 1].lower() in _PY_PREFIX_SET:
        p -= 1
    return p > pos and _BEFORE_KV_ASSIGN_RE.search(text[max(pos, p - 72) : p]) is not None


def _ml_update_state(
    text: str, line_s: int, eol: int, last_eol: int, st: list[Any], *, is_pem: bool, lg: bool
) -> bool:
    if lg:
        if st[2] == -1:
            st[2], st[6] = last_eol, st[5]
        st[8] = line_s if st[3] == 0 else st[8]
        st[3], st[4], st[9], st[5] = st[3] + 1, 0, -1, False
        return False
    seg = text[line_s:eol].strip()
    st[3], st[8] = 0, -1
    if not seg:
        st[9] = line_s if st[4] == 0 else st[9]
        st[4] += 1
        if not is_pem and st[1] == -1:
            st[1], st[7] = last_eol, st[5]
        return not is_pem and st[4] > 4
    st[4], st[9] = 0, -1
    if not is_pem and (
        " " in seg or "\t" in seg or seg[0] in "{[" or _ML_UNQUOTED_KV_RE.match(seg)
    ):
        if st[5]:
            st[10] = line_s
        st[5] = False
    return False


def _ml_hard_break(
    text: str, j: int, sk: re.Pattern[str], sv: re.Pattern[str], *, is_pem: bool, lg: bool
) -> bool:
    return bool(
        sk.match(text, j)
        or sv.match(text, j)
        or _ML_TS_LEVEL_RE.match(text, j)
        or (is_pem and lg and _ML_LOG_ENTRY_RE.match(text, j))
    )


def _scan_ml_val_end(
    text: str, start: int, nl_pos: int, q: str,
    *, edq: bool = False, close_cache: list[Any] | None = None,
) -> int:
    is_pem = _starts_pem_armor(text, start, nl_pos, edq=edq)
    slot = 7 + 2 * int(q == "'") + int(edq) + 4 * int(is_pem)
    sk, sv = _ML_SAME_Q_KEY_RES[(q, edq)], _ML_SAME_Q_KV_RES[(q, edq)]
    if (hit := _ml_cache_hit(text, close_cache, slot, nl_pos, sk, sv, is_pem=is_pem))[0]:
        return hit[1]
    lim, j, last_eol, safe_stop = len(text), nl_pos, nl_pos, len(text)
    st: list[Any] = [0, -1, -1, 0, 0, True, False, False, -1, -1, -1]
    while (j := j + (2 if text.startswith("\r\n", j) else 1)) < lim:
        lg = _ML_LOG_ONLY_RE.match(text, j) is not None
        if _ml_hard_break(text, j, sk, sv, is_pem=is_pem, lg=lg):
            safe_stop = min(safe_stop, j)
            break
        if lg and st[3] > 4:
            safe_stop = min(safe_stop, st[8])
            break
        line_s = j
        j, cnt, fq, bare_dq = _scan_ml_line_quotes(text, line_s, lim, q, edq=edq, is_pem=is_pem)
        if bare_dq != -1:
            return bare_dq
        if cnt % 2 == 1 and _is_line_opening_kv(text, line_s, fq - int(edq), fq + 1, j):
            safe_stop = min(safe_stop, line_s)
            break
        if cnt > 0 and lg and st[3] >= 1:
            safe_stop = min(safe_stop, st[8])
            break
        if cnt > 0 and _is_ml_closing_quote(text, line_s, j, cnt, fq, edq=edq, is_log=lg):
            return fq + 1
        stop_b = _ml_update_state(text, line_s, j, last_eol, st, is_pem=is_pem, lg=lg)
        last_eol = j
        if stop_b:
            safe_stop = min(safe_stop, st[9])
            break
    last_eol, ok_tok = _rewind_unclosed_ml(
        last_eol, st[2], -1 if is_pem else st[1], all_tok=st[5], tok_log=st[6], tok_blk=st[7]
    )
    ret = last_eol if (last_eol > nl_pos and (is_pem or ok_tok)) else -1
    _ml_cache_set(close_cache, slot, nl_pos, safe_stop, ret, st[10])
    return ret


def _scan_block_delim_end(
    text: str, body_s: int, tok: str, lim: int, *, check_bs: bool = False
) -> tuple[int, bool]:
    """Line-by-line O(N) block delimiter finder that NEVER crosses log entry or KV headers."""
    pos, last_eol, first_log_eol = body_s, body_s, -1
    seen_body, is_pem, tlen = False, False, len(tok)
    while pos < lim:
        nl, cr = text.find("\n", pos, lim), text.find("\r", pos, lim)
        eol = min(lim, nl if nl != -1 else lim, cr if cr != -1 else lim)
        if pos > body_s and _ML_LOG_ENTRY_RE.match(text, pos) is not None:
            return (first_log_eol if first_log_eol != -1 else last_eol), False
        cur = pos
        while (j := text.find(tok, cur, eol)) != -1:
            if pos > body_s and (
                _is_block_new_kv(text, pos, j)
                or (0 < j - pos <= 128 and _ML_BLOCK_NEW_KV_RE.match(text[pos:j]))
            ):
                return (first_log_eol if first_log_eol != -1 else last_eol), False
            if not check_bs:
                return j + tlen, True
            bs, k = 0, j - 1
            while k >= body_s and text[k] == "\\":
                bs, k = bs + 1, k - 1
            if bs % 2 == 0:
                return j + tlen, True
            cur = j + 1
        if pos > body_s and first_log_eol == -1 and _ML_LOG_ONLY_RE.match(text, pos) is not None:
            first_log_eol = last_eol
        seg = text[pos:eol].strip()
        if not seg and seen_body and not is_pem:
            return (first_log_eol if first_log_eol != -1 else last_eol), False
        if seg:
            seen_body, is_pem = True, is_pem or seg.startswith("-----BEGIN ")
        last_eol = eol
        if eol >= lim:
            break
        pos = eol + (2 if text.startswith("\r\n", eol) else 1)
    return (first_log_eol if first_log_eol != -1 else last_eol), False


_EMPTY_BT_AFTER_RE = re.compile(
    r"[ \t]*(?:$|[|,;)\]}]|[A-Za-z_][\w.-]{0,32}(?:=[^=\s]|:[ \t]))"
)


def scan_wrapped_val(text: str, start: int) -> tuple[int, str, str, str]:
    """Scan backtick (1..N inline/fenced/PEM) or Unicode-quoted/bracketed KV value."""
    op, n = text[start], len(text)
    if op == "`":
        run = 1
        while run < 16 and start + run < n and text[start + run] == "`":
            run += 1
        tok, body_s = "`" * run, start + run
        is_pem = text[body_s : body_s + 48].lstrip().startswith("-----BEGIN ")
        allow_ml = run >= 3 or is_pem
        lim = n if is_pem else min(n, body_s + (65536 if allow_ml else 4096))
        if not allow_ml:
            nl, cr = text.find("\n", body_s, lim), text.find("\r", body_s, lim)
            lim = min(lim, nl if nl != -1 else lim, cr if cr != -1 else lim)
            j = text.find(tok, body_s, lim)
            if j != -1:
                return j + run, text[body_s:j], tok, tok
        else:
            end, closed = _scan_block_delim_end(text, body_s, tok, lim)
            if closed:
                return end, text[body_s : end - run], tok, tok
            empty_after = (
                body_s >= n or text[body_s] in "\r\n|,;)]}"
                or (text[body_s] in " \t" and _EMPTY_BT_AFTER_RE.match(text, body_s) is not None)
            )
            if run >= 3 and empty_after and not any(c in text[body_s:end] for c in "\r\n"):
                return body_s, "", tok, ""
            return end, text[body_s:end], tok, ""
        empty_after = (
            body_s >= n or text[body_s] in "\r\n|,;)]}"
            or (text[body_s] in " \t" and _EMPTY_BT_AFTER_RE.match(text, body_s) is not None)
        )
        if run == 2 and empty_after:
            return body_s, "", "`", "`"
        return lim, text[body_s:lim], tok, ""
    cl, lim = _WRAP_VAL_CLOSE[op], min(n, start + 4096)
    nl, cr = text.find("\n", start + 1, lim), text.find("\r", start + 1, lim)
    lim = min(lim, nl if nl != -1 else lim, cr if cr != -1 else lim)
    j = text.find(cl, start + 1, lim)
    return (j + 1, text[start + 1 : j], op, cl) if j != -1 else (lim, text[start + 1 : lim], op, "")


def _scan_triple_quoted_val(text: str, start: int, tok: str) -> tuple[int, str, str, str]:
    tlen, body_s = len(tok), start + len(tok)
    is_pem = text[body_s : body_s + 48].lstrip().startswith("-----BEGIN ")
    lim = len(text) if is_pem else min(len(text), body_s + 65536)
    end, closed = _scan_block_delim_end(text, body_s, tok, lim, check_bs=True)
    return (
        (end, text[body_s : end - tlen], tok, tok) if closed else (end, text[body_s:end], tok, "")
    )


_YAML_SQ_AFTER_RE = re.compile(r"[ \t]*(?:$|[\r\n#,;)}\]])")


def _is_yaml_sq_leading_apos(text: str, start: int) -> bool:
    n = len(text)
    nl = text.find("\n", start + 3)
    eol = n if nl == -1 else (nl - 1 if nl > start and text[nl - 1] == "\r" else nl)
    if "'''" in text[start + 3 : eol] or (nl != -1 and "'''" in text[eol : min(n, eol + 4096)]):
        return False
    i = start + 1
    while i < eol:
        if text[i] == "'":
            if i + 1 < eol and text[i + 1] == "'":
                i += 2
                continue
            return _YAML_SQ_AFTER_RE.match(text, i + 1) is not None
        i += 1
    return False


def scan_quoted_val(
    text: str, start: int, *, close_cache: list[Any] | None = None
) -> tuple[int, str, str, str]:
    """Scan single-, double-, or triple-quoted KV/header values with multiline recovery."""
    q = text[start]
    if text.startswith(q * 3, start) and not (q == "'" and _is_yaml_sq_leading_apos(text, start)):
        return _scan_triple_quoted_val(text, start, q * 3)
    i, n, bs, cand = start + 1, len(text), 0, -1
    while i < n and text[i] not in ("\r", "\n"):
        ch = text[i]
        if ch == "\\":
            bs, i = bs + 1, i + 1
            continue
        if ch == q:
            if bs % 2 == 0:
                if q == "'" and i + 1 < n and text[i + 1] == "'":
                    bs, i = 0, i + 2
                    continue
                if cand != -1 and _is_opening_kv_quote(text, i, i + 1, q):
                    return cand, text[start + 1 : max(start + 1, cand - 1)], q, q
                return i + 1, text[start + 1 : i], q, q
            tail = text[i + 1 : i + 96]
            if q == '"' and _NEXT_JSON_KEY_RE.match(tail):
                return i + 1, text[start + 1 : i], q, q
            if cand == -1 and (_KV_AFTER_ESC_RE.match(tail) or _ONLY_CLOSERS_EOL_RE.match(tail)):
                cand = i + 1
        bs, i = 0, i + 1
    if cand == -1 and i < n and text[i] in ("\r", "\n"):
        ml_end = _scan_ml_val_end(text, start, i, q, edq=False, close_cache=close_cache)
        if ml_end != -1:
            in_end = ml_end - 1 if (ml_end > start + 1 and text[ml_end - 1] == q) else ml_end
            return ml_end, text[start + 1 : in_end], q, q
    use_cand = cand != -1 and bool(_ONLY_CLOSERS_EOL_RE.match(text, cand))
    end_pos = cand if use_cand else i
    inner_end = max(start + 1, end_pos - 1) if use_cand else end_pos
    return end_pos, text[start + 1 : inner_end], q, q


_ACTIVE_ENV_SKIP: frozenset[str] = frozenset({
    "user", "port", "host", "root", "test", "admin", "local", "system", "windows", "localhost",
    "workgroup", "default", "mock", "audio", "game", "home", "sony", "bridge", "dualsense", "dev",
    "app", "win", "usb", "hid", "web", "api", "run", "log", "tmp", "bin", "src", "sys", "net",
    "tcp", "udp", "mac", "cpu", "gpu", "ram", "led", "mic", "pad", "ps5", "ds5", "dsx", "mod",
    "exe", "dll", "inf", "com", "org", "all", "any", "one", "two", "new", "old", "set", "get",
    "put", "add", "end", "top", "key", "off", "out", "err", "info", "warn", "warning", "error",
    "debug", "critical",
})
_AMBIGUOUS_ENGLISH_WORDS: frozenset[str] = frozenset({
    "will", "may", "can", "mark", "bill", "pat", "art", "max", "grant", "grace", "hope", "joy",
    "rob", "ray", "don", "kit", "van", "wade", "ward", "chase", "clay", "dale", "dean", "drew",
    "ford", "gene", "gray", "grey", "jack", "jade", "june", "lane", "link", "long", "miles",
    "nick", "page", "reed", "rich", "rose", "ruby", "rush", "sage", "shaw", "west", "wood",
    "amber", "angel", "april", "august", "brook", "cliff", "dawn", "faith", "frank", "hazel",
    "holly", "iris", "ivory", "lance", "lily", "mason", "mercy", "olive", "pearl", "penny",
    "robin", "roman", "sandy", "stone", "storm", "sunny", "victor", "violet", "winter",
})

_KEY_ESC_MAP: dict[str, str] = {
    "a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
    "\\": "\\", "'": "'", '"': '"', "/": "/",
}
_KEY_ESC_RE = re.compile(
    r"\\(?:u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|x([0-9A-Fa-f]{2})|([0-7]{1,3})|([abfnrtv\\'\"/]))"
)
_QUOTED_KEY_SEP_RE = re.compile(
    r"(?:\*{1,3})?[ \t\u00a0\r\n]*([:=#])"
    r"(?:\*{1,3}(?!\*)[ \t\u00a0]*(?:\r?\n[ \t]*)?|[ \t\u00a0\r\n]*)"
)
_PY_STR_PREFIX_RE = re.compile(r"(?:[rR][bBfF]|[bBfF][rR]|[bBrRuUfF])(?=(?:\\[\"']|[\"']))")
_PY_PREFIX_SET: frozenset[str] = frozenset({"b", "r", "u", "f", "rb", "br", "rf", "fr"})
_PURE_AFTER_QHDR_RE = re.compile(
    r"""[ \t]*(?:[})\]]|\r?\n|$|,[ \t\r\n]*(?:\\?["'])[^"'\r\n]{1,64}(?:\\?["'])[ \t]*:)"""
)


def match_py_str_prefix(text: str, pos: int) -> int:
    m = _PY_STR_PREFIX_RE.match(text, pos)
    return (m.end() - pos) if m is not None else 0


def _is_valid_key_open_quote(text: str, tok_start: int, q: str) -> bool:
    if tok_start <= 0:
        return True
    prev = text[tok_start - 1]
    if (not prev.isalnum() and prev != "_") or (
        tok_start >= 2 and text[tok_start - 2] == "\\" and prev in "nrtfb"
    ) or (tok_start >= 6 and text[tok_start - 6 : tok_start - 4] == "\\u"):
        return True
    for plen in (1, 2):
        ps = tok_start - plen
        if ps >= 0 and text[ps:tok_start].lower() in _PY_PREFIX_SET and (
            ps == 0 or (not text[ps - 1].isalnum() and text[ps - 1] not in ("_", q))
        ):
            return True
    return False


def _unesc_key_match(m: re.Match[str]) -> str:
    hx = m.group(1) or m.group(2) or m.group(3)
    if hx is not None:
        cp = int(hx, 16)
        return chr(cp) if (0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF)) else ""
    return chr(int(m.group(4), 8) & 0xFF) if m.group(4) is not None else _KEY_ESC_MAP[m.group(5)]


def _decode_quoted_key(raw_body: str, *, unescape_sq: bool = False) -> str:
    dec = raw_body.replace("''", "'") if (unescape_sq and "''" in raw_body) else raw_body
    for _ in range(3):
        if "\\" not in dec or (nxt := _KEY_ESC_RE.sub(_unesc_key_match, dec)) == dec:
            break
        dec = nxt
    return dec


def _find_unesc_quote(
    text: str, pos: int, limit: int, q: str,
    *, edq: bool, stop_nl: bool, allow_doubled: bool = False,
) -> tuple[int, int]:
    if stop_nl:
        nl, cr = text.find("\n", pos, limit), text.find("\r", pos, limit)
        limit = min(limit, nl if nl != -1 else limit, cr if cr != -1 else limit)
    cur = pos
    while cur < limit:
        j = text.find(q, cur, limit)
        if j == -1:
            return -1, limit
        bs, k = 0, j - 1
        while k >= 0 and text[k] == "\\":
            bs, k = bs + 1, k - 1
        if (bs % 4 == 1) if edq else (bs % 2 == 0):
            if allow_doubled and bs == 0 and j > pos and j + 1 < limit and text[j + 1] == q:
                cur = j + 2
                continue
            return j, limit
        cur = j + 1
    return -1, limit


def _key_matches_policy(
    dec: str, sep_ch: str, *, is_secret: Callable[[str], bool],
    is_mac: Callable[[str], bool], is_sn: Callable[[str], bool],
) -> bool:
    if sep_ch == "#":
        return is_mac(dec) or is_sn(dec)
    return is_secret(dec) or is_mac(dec)


_NEXT_HDR_KV_LINE_RE = re.compile(r"\w[\w.-]{0,64}:[ \t]")


def _scrub_quoted_val_at(
    text: str, val_start: int, *, key_pos: int, kq: str, crossed_nl: bool, quoted_only: bool,
    is_raw_hdr: bool, scan_val: Callable[..., tuple[int, str, str, str] | None],
    scan_raw_hdr: Callable[[str, int, int, str, list[Any]], tuple[int, str]] | None,
    safe_vals: frozenset[str], safe_hdr_vals: frozenset[str], close_cache: list[Any],
) -> tuple[int, str] | None:
    use_raw = quoted_only and scan_raw_hdr is not None and is_raw_hdr and val_start < len(text)
    if (
        use_raw and scan_raw_hdr is not None
        and not text.startswith(('\\"', "\\'"), val_start)
        and text[val_start] not in ('"', "'", "{", "[", "(")
        and text[val_start] not in _WRAP_VAL_CLOSE
        and match_py_str_prefix(text, val_start) == 0
    ):
        if crossed_nl and _NEXT_HDR_KV_LINE_RE.match(text, val_start) is not None:
            vls = text.rfind("\n", 0, val_start) + 1
            kls = text.rfind("\n", 0, key_pos) + 1
            if (val_start - vls) <= (key_pos - kls):
                return None
        end_pos, repl = scan_raw_hdr(text, val_start, key_pos, kq, close_cache)
        return max(val_start, end_pos), repl
    scanned = scan_val(
        text, val_start, quoted_only, kq=kq, crossed_nl=crossed_nl,
        close_cache=close_cache, key_pos=key_pos,
    )
    if scanned is None:
        return None
    end_pos, inner, w_open, w_close = scanned
    if (
        use_raw and scan_raw_hdr is not None
        and (w_open or text[val_start] in ("{", "[", "("))
        and _PURE_AFTER_QHDR_RE.match(text, end_pos) is None
    ):
        r_end, repl = scan_raw_hdr(text, val_start, key_pos, kq, close_cache)
        return max(end_pos, r_end), repl
    low_in = inner.strip().lower()
    keep = (
        (w_open and inner == "")
        or low_in in safe_vals
        or (not w_open and low_in in safe_hdr_vals)
    )
    return end_pos, (text[val_start:end_pos] if keep else f"{w_open}[REDACTED]{w_close}")


def _next_after_non_key(text: str, q2: int, q: str, *, edq: bool) -> int:
    return q2 if _is_valid_key_open_quote(text, q2 - 1 if edq else q2, q) else q2 + 1


def _quote_bs_ok(text: str, pos: int, *, edq: bool) -> bool:
    bs, k = 0, pos - 1
    while k >= 0 and text[k] == "\\":
        bs, k = bs + 1, k - 1
    return (bs % 4 == 1) if edq else (bs % 2 == 0)


def _next_qkey_close(
    text: str, scan: int, n: int, seps: list[int], q: str, *, edq: bool
) -> tuple[int, int]:
    cur = scan
    while cur < n:
        best = n
        for idx, ch in ((0, ":"), (1, "="), (2, "#")):
            p = seps[idx]
            if p != -1 and p < cur:
                p = text.find(ch, cur)
                seps[idx] = p
            if p != -1 and p < best:
                best = p
        if best == n:
            return -1, n
        b = best
        while b > cur and text[b - 1] in " \t\u00a0\r\n*":
            b -= 1
        if (
            b > cur and text[b - 1] == q
            and (not edq or (b >= 2 and text[b - 2] == "\\"))
            and _quote_bs_ok(text, b - 1, edq=edq)
        ):
            return b - 1, best
        cur = best + 1
    return -1, n


def _find_q1_for_q2(text: str, line_lo: int, q2: int, q: str, *, edq: bool) -> int:
    cur = q2
    while cur > line_lo:
        j = text.rfind(q, line_lo, cur)
        if j == -1:
            return -1
        if q == "'" and not edq and j > line_lo and text[j - 1] == "'":
            cur = j - 1
            continue
        if _quote_bs_ok(text, j, edq=edq):
            return j
        cur = j
    return -1


def _match_qkey_sep(text: str, q2: int, n: int) -> re.Match[str] | None:
    if q2 + 1 >= n or text[q2 + 1] not in ":=#* \t\u00a0\r\n":
        return None
    return _QUOTED_KEY_SEP_RE.match(text, q2 + 1)


def _decode_matched_qkey(text: str, q1: int, q2: int, q: str, *, edq: bool) -> str:
    raw = text[q1 + 1 : (q2 - 1 if edq else q2)]
    return _decode_quoted_key(raw, unescape_sq=(q == "'" and not edq)) if len(raw) >= 2 else ""


def _scrub_quoted_key_pass(
    text: str, q: str, *, edq: bool, quoted_only: bool,
    scan_val: Callable[..., tuple[int, str, str, str] | None],
    scan_raw_hdr: Callable[[str, int, int, str, list[Any]], tuple[int, str]] | None,
    norm_key: Callable[[str], str], is_secret: Callable[[str], bool],
    is_mac: Callable[[str], bool], is_sn: Callable[[str], bool],
    safe_vals: frozenset[str], safe_hdr_vals: frozenset[str],
) -> str:
    n, pos, scan, emitted, kq = len(text), 0, 0, 0, (f"\\{q}" if edq else q)
    close_cache: list[Any] = [None, None, None, None, None]
    out: list[str] = []
    seps, min_span = [-2, -2, -2], (4 if edq else 3)
    while scan < n:
        q2, best = _next_qkey_close(text, scan, n, seps, q, edq=edq)
        if q2 == -1:
            break
        lo = max(pos, q2 - 1028)
        line_lo = max(lo, text.rfind("\n", lo, q2) + 1, text.rfind("\r", lo, q2) + 1)
        q1 = _find_q1_for_q2(text, line_lo, q2, q, edq=edq)
        if (
            q1 == -1 or (q2 - q1) < min_span
            or not _is_valid_key_open_quote(text, q1 - 1 if edq else q1, q)
            or (sm := _match_qkey_sep(text, q2, n)) is None
        ):
            scan = best + 1
            continue
        dec = _decode_matched_qkey(text, q1, q2, q, edq=edq)
        if not dec or not _key_matches_policy(
            dec, sm.group(1), is_secret=is_secret, is_mac=is_mac, is_sn=is_sn
        ):
            pos = scan = sm.end()
            continue
        val_start, is_hdr = sm.end(), ("authorization" in (nk := norm_key(dec)) or "cookie" in nk)
        res = _scrub_quoted_val_at(
            text, val_start, key_pos=q1 - 1 if edq else q1, kq=kq,
            crossed_nl="\n" in text[q2 + 1 : val_start], quoted_only=quoted_only,
            is_raw_hdr=is_hdr, scan_val=scan_val, scan_raw_hdr=scan_raw_hdr,
            safe_vals=safe_vals, safe_hdr_vals=safe_hdr_vals, close_cache=close_cache,
        )
        if res is None:
            pos = scan = val_start
            continue
        out.extend((text[emitted:val_start], res[1]))
        pos = scan = emitted = res[0]
    return text if not out else "".join((*out, text[emitted:]))


def scrub_quoted_keys(
    text: str, *, quoted_only: bool,
    scan_val: Callable[..., tuple[int, str, str, str] | None],
    scan_raw_hdr: Callable[[str, int, int, str, list[Any]], tuple[int, str]] | None,
    norm_key: Callable[[str], str], is_secret: Callable[[str], bool],
    is_mac: Callable[[str], bool], is_sn: Callable[[str], bool],
    safe_vals: frozenset[str], safe_hdr_vals: frozenset[str],
) -> str:
    """Strictly O(N) forward quoted-key scrubber for \\\"...\\\", \"...\", and '...' keys."""
    if not (":" in text or "=" in text or "#" in text):
        return text
    cleaned = text
    passes = (
        ('"', True, '\\"' in text), ('"', False, '"' in text),
        ("'", True, "\\'" in text), ("'", False, "'" in text),
    )
    for q, edq, ok in passes:
        if ok:
            cleaned = _scrub_quoted_key_pass(
                cleaned, q, edq=edq, quoted_only=quoted_only, scan_val=scan_val,
                scan_raw_hdr=scan_raw_hdr, norm_key=norm_key, is_secret=is_secret,
                is_mac=is_mac, is_sn=is_sn, safe_vals=safe_vals, safe_hdr_vals=safe_hdr_vals,
            )
    return cleaned


_SEP_SCAN_RE = re.compile(
    r"(?<=[\w./*-])[ \t\u00a0]*+([:=#](?:[ \t\u00a0]*[:=])?)"
    r"(?:\*{1,3}[ \t\u00a0]*(?:\r?\n[ \t]*)?|\s*)"
)


def search_prefix_near_sep(
    text: str, prefix_re: re.Pattern[str], cursor: int,
    *, hint_re: re.Pattern[str] | None = None, skip_redacted: bool = False,
) -> re.Match[str] | None:
    """Find next prefix_re match covering the current [:=#] separator in strict O(N) time."""
    n = len(text)
    if n - cursor <= 512:
        return prefix_re.search(text, cursor)
    pos, floor = cursor, cursor
    while pos < n and (sm := _SEP_SCAN_RE.search(text, pos)) is not None:
        if (
            skip_redacted
            and "\n" not in text[sm.start(1) : sm.end()]
            and (
                text.startswith('"[REDACTED]"', sm.end())
                or (
                    text.startswith("'[REDACTED]'", sm.end())
                    and (sm.end() + 12 >= n or text[sm.end() + 12] != "'")
                )
            )
        ):
            pos = floor = sm.end() + 12
            continue
        key_end = sm.start()
        line_s = text.rfind("\n", max(floor, key_end - 192), key_end) + 1
        win_lo = max(floor, line_s)
        if key_end - win_lo >= 2 and (
            hint_re is None or hint_re.search(text, win_lo, key_end) is not None
        ):
            end_lim = min(n, sm.end() + 16)
            if sm.end() < n and text[sm.end()] in "|>":
                j = sm.end() + 1
                while j < n and text[j] in " \t+-123456789":
                    j += 1
                end_lim = min(n, j + 4)
            m = prefix_re.search(text, win_lo, end_lim)
            if m is not None and m.start() <= sm.start(1) < m.end() <= sm.end():
                return m
        pos = floor = sm.end()
    return None


def check_json_depth(obj: Any, *, max_depth: int = 32) -> None:
    """Reject deeply nested decoded JSON structures iteratively (1-based depth, zero recursion)."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON exceeds maximum nesting depth of {max_depth}")
        if isinstance(cur, dict):
            stack.extend(
                (v, depth + 1) for v in cur.values() if isinstance(v, (dict, list, tuple))
            )
        elif isinstance(cur, (list, tuple)):
            stack.extend((v, depth + 1) for v in cur if isinstance(v, (dict, list, tuple)))


IdentitySnapshot = tuple[
    list[tuple[str, str]],
    tuple[str, ...],
    tuple[tuple[str, re.Pattern[str], Any], ...],
]


class ScrubCallScope:
    """Per-top-level-call cache for local identity tokens and home directory."""

    __slots__ = ("home_raw", "identity")

    def __init__(self) -> None:
        self.identity: IdentitySnapshot | None = None
        self.home_raw: str | None = None


_SCRUB_CALL_SCOPE: contextvars.ContextVar[ScrubCallScope | None] = contextvars.ContextVar(
    "ds5_scrub_call_scope", default=None
)


def get_scrub_scope() -> ScrubCallScope | None:
    """Return the active top-level scrub scope, if any."""
    return _SCRUB_CALL_SCOPE.get()


def enter_scrub_scope() -> contextvars.Token[ScrubCallScope | None] | None:
    """Open a per-call identity/home snapshot scope if none is active."""
    if _SCRUB_CALL_SCOPE.get() is not None:
        return None
    return _SCRUB_CALL_SCOPE.set(ScrubCallScope())


def exit_scrub_scope(tok: contextvars.Token[ScrubCallScope | None] | None) -> None:
    """Close a per-call scrub scope opened by enter_scrub_scope()."""
    if tok is not None:
        _SCRUB_CALL_SCOPE.reset(tok)


def _make_ambiguous_repl(placeholder: str) -> Callable[[re.Match[str]], str]:
    return lambda m: m.group(0) if m.group(0).islower() else placeholder


def compile_identity_entries(
    tokens: list[tuple[str, str]],
) -> tuple[tuple[str, ...], tuple[tuple[str, re.Pattern[str], Any], ...]]:
    """Precompile boundary-guarded identity token regexes once per identity snapshot."""
    active_lows: list[str] = []
    compiled: list[tuple[str, re.Pattern[str], Any]] = []
    for val, ph in tokens:
        vlow = val.lower()
        active_lows.append(vlow)
        lb, rb = (
            (r"(?<![A-Za-z0-9_])", r"(?![A-Za-z0-9_])")
            if val.isascii()
            else (r"(?<!\w)", r"(?!\w)")
        )
        repl: Any = _make_ambiguous_repl(ph) if vlow in _AMBIGUOUS_ENGLISH_WORDS else ph
        compiled.append((vlow, re.compile(lb + re.escape(val) + rb, re.IGNORECASE), repl))
    return tuple(active_lows), tuple(compiled)


def build_identity_snapshot(raw_items: list[tuple[str, str]]) -> IdentitySnapshot:
    """Deduplicate, sort, and precompile local identity token regexes once per snapshot."""
    dedup: dict[str, tuple[str, str]] = {}
    for raw, placeholder in raw_items:
        val = raw.strip()
        if len(val) >= 3 and (lo := val.lower()) not in _ACTIVE_ENV_SKIP and lo not in dedup:
            dedup[lo] = (val, placeholder)
    tokens = sorted(dedup.values(), key=lambda item: len(item[0]), reverse=True)
    active_lows, compiled = compile_identity_entries(tokens)
    return tokens, active_lows, compiled


ACTIVE_ENV_SKIP = _ACTIVE_ENV_SKIP
AMBIGUOUS_ENGLISH_WORDS = _AMBIGUOUS_ENGLISH_WORDS
ML_LOG_ONLY_RE = _ML_LOG_ONLY_RE
WRAP_VAL_CLOSE = _WRAP_VAL_CLOSE

__all__ = [
    "ACTIVE_ENV_SKIP", "AMBIGUOUS_ENGLISH_WORDS", "ML_LOG_ONLY_RE", "WRAP_VAL_CLOSE",
    "IdentitySnapshot", "ScrubCallScope", "build_identity_snapshot", "check_json_depth",
    "compile_identity_entries", "enter_scrub_scope", "exit_scrub_scope", "get_scrub_scope",
    "match_py_str_prefix", "scan_edq_val", "scan_quoted_val", "scan_wrapped_val",
    "scrub_quoted_keys", "search_prefix_near_sep",
]
