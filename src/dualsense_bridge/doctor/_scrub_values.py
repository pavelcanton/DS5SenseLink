"""Pure-stdlib leaf quoted/multiline value scanners, URL boundary splitters & env token sets."""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from typing import Any

_KNOWN_SCHEME_PREFIX_RE = re.compile(
    r"(?:https?|ftp|sftp|ws|wss|file|ssh|ldaps?|smtp|imap|pop3|redis|postgres(?:ql)?"
    r"|mysql|mongodb|amqps?|socks5?|smb|rdp)://",
    re.IGNORECASE,
)
_OPEN_QUOTE_STOP_CHARS: frozenset[str] = frozenset(" \t\r\n,;)}]\"'.!?")
_QUOTED_NEXT_KEY_RE = re.compile(r"""^(?:\\"|["'])[A-Za-z0-9_/-]{1,64}(?:\\"|["'])[ \t]*[:=#]""")
_BEFORE_KV_ASSIGN_RE = re.compile(
    r"""(?:^|[\s,;&({\[])[A-Za-z0-9_/-]{1,64}(?:\\"|["'])?[ \t]*[:=#][ \t]*$"""
)
_NEXT_JSON_KEY_RE = re.compile(r"""^[ \t]*,[ \t]*"[^"\r\n]{1,64}"[ \t]*:""")
_KV_AFTER_ESC_RE = re.compile(
    r"""^(?:[ \t]*[,;&)}\]]|[ \t]+(?:(?:\\"|["'])[A-Za-z0-9_/-]{1,64}(?:\\"|["'])"""
    r"""|[A-Za-z0-9_-]{1,64})[ \t]*[:=#])"""
)
_ONLY_CLOSERS_EOL_RE = re.compile(r"""[ \t]*[}\])]*[ \t]*(?:$|[\r\n])""")
_EDQ_NEXT_JSON_RE = re.compile(r"""^[ \t]*(?:,[ \t]*\\"(?![\\])|[}\]][ \t]*")""")
_EDQ_CLOSERS_EOL_RE = re.compile(r"""[ \t]*[}\])]*[ \t]*"?[ \t]*(?:$|[\r\n])""")
_ML_LOG_ONLY_RE = re.compile(
    r"[ \t]*(?:\d{4}-\d{2}-\d{2}[ T\t]|\d{2}:\d{2}:\d{2}"
    r"|(?:INFO|WARN(?:ING)?|ERROR|DEBUG|CRITICAL|TRACE)(?=[\s:\[\]|]))"
)
_ML_SAME_Q_KEY_RES: dict[tuple[str, bool], re.Pattern[str]] = {
    ('"', True): re.compile(r'[ \t]*\\"(?:[^"\r\n\\]++|\\\\[^\r\n]|\\(?!"))++\\"[ \t]*[:=]'),
    ('"', False): re.compile(r'[ \t]*"(?:[^"\r\n\\]++|\\[^\r\n])++"[ \t]*[:=]'),
    ("'", False): re.compile(r"[ \t]*'(?:[^'\r\n\\]++|\\[^\r\n])++'[ \t]*[:=]"),
}
_ML_SAME_Q_KV_RES: dict[tuple[str, bool], re.Pattern[str]] = {
    ('"', True): re.compile(r'[ \t]*\w[\w.-]{0,64}[ \t]*[:=][ \t]*\\"'),
    ('"', False): re.compile(r'[ \t]*\w[\w.-]{0,64}[ \t]*[:=][ \t]*"'),
    ("'", False): re.compile(r"[ \t]*\w[\w.-]{0,64}[ \t]*[:=][ \t]*'"),
}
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


def scan_edq_val(text: str, start: int) -> tuple[int, str, str, str]:
    """Scan escaped-double-quoted JSON string values with trailing-backslash recovery."""
    i, n, bs, cand = start + 2, len(text), 0, -1
    while i < n and text[i] not in ("\r", "\n"):
        ch = text[i]
        if ch == "\\":
            bs += 1
            i += 1
            continue
        if ch == '"':
            if bs == 0:
                return i, text[start + 2 : i], '\\"', '\\"'
            if bs % 4 == 1:
                if cand != -1 and _is_opening_kv_quote(text, i - 1, i + 1, '\\"'):
                    return cand, text[start + 2 : max(start + 2, cand - 2)], '\\"', '\\"'
                return i + 1, text[start + 2 : i - 1], '\\"', '\\"'
            if bs % 4 == 3:
                tail = text[i + 1 : i + 96]
                if _EDQ_NEXT_JSON_RE.match(tail):
                    return i + 1, text[start + 2 : i - 1], '\\"', '\\"'
                if cand == -1 and (
                    _KV_AFTER_ESC_RE.match(tail) or _EDQ_CLOSERS_EOL_RE.match(tail)
                ):
                    cand = i + 1
        bs = 0
        i += 1
    if cand == -1 and i < n and text[i] in ("\r", "\n"):
        ml_end = _scan_ml_val_end(text, start, i, '"', edq=True)
        if ml_end != -1:
            has_cl = ml_end >= start + 4 and text[ml_end - 2 : ml_end] == '\\"'
            in_end = ml_end - 2 if has_cl else ml_end
            return ml_end, text[start + 2 : in_end], '\\"', '\\"'
    use_cand = cand != -1 and bool(_EDQ_CLOSERS_EOL_RE.match(text, cand))
    end_pos = cand if use_cand else i
    inner_end = max(start + 2, end_pos - 2) if use_cand else end_pos
    return end_pos, text[start + 2 : inner_end], '\\"', '\\"'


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
    text: str, line_s: int, lim: int, q: str, *, edq: bool
) -> tuple[int, int, int, int]:
    j, bs, cnt, first_q, bare_dq = line_s, 0, 0, -1, -1
    while j < lim and text[j] not in ("\r", "\n"):
        ch = text[j]
        if ch == "\\":
            bs, j = bs + 1, j + 1
            continue
        if edq and ch == '"' and bs % 2 == 0 and bare_dq == -1:
            bare_dq = j
            break
        if ch == q and ((bs % 4 == 1) if edq else (bs % 2 == 0)):
            is_apos = (
                q == "'" and not edq and j > line_s and j + 1 < lim
                and text[j - 1].isalnum() and text[j + 1].isalnum()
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


def _rewind_unclosed_ml(last_eol: int, first_log_eol: int, first_blank_eol: int) -> int:
    if first_log_eol != -1 and first_log_eol < last_eol:
        last_eol = first_log_eol
    if first_blank_eol != -1 and first_blank_eol < last_eol:
        last_eol = first_blank_eol
    return last_eol


def _scan_ml_val_end(text: str, start: int, nl_pos: int, q: str, *, edq: bool = False) -> int:
    is_pem = _starts_pem_armor(text, start, nl_pos, edq=edq)
    same_q_key, same_q_kv = _ML_SAME_Q_KEY_RES[(q, edq)], _ML_SAME_Q_KV_RES[(q, edq)]
    all_tok, lim, j, last_eol = True, min(len(text), start + 8192), nl_pos, nl_pos
    first_log_eol, first_blank_eol, log_streak = -1, -1, 0
    while j < lim:
        j += 2 if text.startswith("\r\n", j) else 1
        if j >= lim:
            break
        is_log = _ML_LOG_ONLY_RE.match(text, j) is not None
        if (is_pem and is_log) or (not is_pem and is_log and log_streak >= 1):
            break
        if not is_pem and (same_q_key.match(text, j) or same_q_kv.match(text, j)):
            break
        line_s = j
        j, cnt, first_q, bare_dq = _scan_ml_line_quotes(text, line_s, lim, q, edq=edq)
        if bare_dq != -1:
            return bare_dq
        if cnt > 0 and _is_ml_closing_quote(
            text, line_s, j, cnt, first_q, edq=edq, is_log=is_log
        ):
            return first_q + 1
        if is_log:
            first_log_eol = last_eol if first_log_eol == -1 else first_log_eol
            log_streak, all_tok, last_eol = log_streak + 1, False, j
            continue
        log_streak = 0
        seg = text[line_s:j].strip()
        if not seg:
            if not is_pem and first_blank_eol == -1:
                first_blank_eol = last_eol
        elif not is_pem and (
            " " in seg or "\t" in seg or seg[0] in "{[" or _ML_UNQUOTED_KV_RE.match(seg)
        ):
            all_tok = False
        last_eol = j
    last_eol = _rewind_unclosed_ml(last_eol, first_log_eol, -1 if is_pem else first_blank_eol)
    return last_eol if (last_eol > nl_pos and (is_pem or all_tok)) else -1


def scan_wrapped_val(text: str, start: int) -> tuple[int, str, str, str]:
    """Scan single-line backtick or Unicode-quoted/bracketed KV value."""
    op = text[start]
    cl = _WRAP_VAL_CLOSE[op]
    lim = min(len(text), start + 4096)
    nl = text.find("\n", start + 1, lim)
    cr = text.find("\r", start + 1, lim)
    if nl != -1 and nl < lim:
        lim = nl
    if cr != -1 and cr < lim:
        lim = cr
    j = text.find(cl, start + 1, lim)
    if j != -1:
        return j + 1, text[start + 1 : j], op, cl
    return lim, text[start + 1 : lim], op, ""


def scan_quoted_val(text: str, start: int) -> tuple[int, str, str, str]:
    """Scan single- or double-quoted KV/header values with multiline & backslash recovery."""
    q, i, n, bs, cand = text[start], start + 1, len(text), 0, -1
    while i < n and text[i] not in ("\r", "\n"):
        ch = text[i]
        if ch == "\\":
            bs, i = bs + 1, i + 1
            continue
        if ch == q:
            if bs % 2 == 0:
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
        ml_end = _scan_ml_val_end(text, start, i, q, edq=False)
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

_WRAPPED_URL_CLOSE: dict[str, str] = {
    "[": "]", "{": "}", "(": ")", '"': '"', "'": "'", "`": "`", "|": "|", "«": "»",
    "「": "」", "『": "』", "【": "】", "（": "）", "“": "”", "\u201e": "\u201c", "‘": "’",
}
_WRAP_NEXT_DELIMS = ",;:=]})\"'`|»」』】）”\u201c’"
_PAREN_UI_RE = re.compile(r"[A-Za-z0-9._~%!$&'*+:-]+")
_STRICT_HOST_RE = re.compile(
    r"(?:localhost(?::\d{1,5})?|\[[0-9A-Fa-f:.]{2,45}(?:%[A-Za-z0-9_~.-]+)?\](?::\d{1,5})?"
    r"|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?::\d{1,5})?|(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?)",
    re.IGNORECASE,
)
_AFTER_AT_EMAIL_RE = re.compile(r"(?:[A-Za-z0-9-]++\.)++[A-Za-z]{2,}+(?![A-Za-z0-9.:/'?#])")
_BARE_CSV_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]++\.)++[A-Za-z]{2,}+(?![A-Za-z0-9.:/'?#])"
)


def _skip_obf_markers(text: str, pos: int, url_end: int) -> int:
    while pos < url_end and text[pos] == "\x01":
        pos += 1
    return pos


def _is_wrap_delim_at(text: str, pos: int, url_end: int) -> bool:
    if pos >= url_end:
        return False
    return text[pos] in _WRAP_NEXT_DELIMS or text.startswith('\\"', pos)


def _is_paren_userinfo_csv(text: str, url_start: int, close_i: int, url_end: int) -> bool:
    scheme_end = text.find("://", url_start, close_i)
    before = text[(scheme_end + 3 if scheme_end != -1 else url_start) : close_i].replace("\x01", "")
    if not before or any(c in before for c in "/@[") or before.lower().startswith("localhost"):
        return False
    at_pos = text.find("@", close_i + 2, min(url_end, close_i + 130))
    if at_pos == -1 or _PAREN_UI_RE.fullmatch(text, close_i + 2, at_pos) is None:
        return False
    if _STRICT_HOST_RE.fullmatch(before) is not None and (
        _AFTER_AT_EMAIL_RE.match(text, at_pos + 1) is not None or ":" in before
    ):
        return False
    outer_lp, rbal = 0, 0
    for k in range(url_start - 2, max(-1, url_start - 4096), -1):
        c = text[k]
        if c == "\n":
            break
        if c == ")":
            rbal += 1
        elif c == "(":
            rbal, outer_lp = (rbal - 1, outer_lp) if rbal > 0 else (0, outer_lp + 1)
    unmatched_rp, bal = 0, 0
    for j in range(close_i + 2, min(url_end, at_pos + 256)):
        if text[j] == "(":
            bal += 1
        elif text[j] == ")":
            bal, unmatched_rp = (bal - 1, unmatched_rp) if bal > 0 else (0, unmatched_rp + 1)
    return unmatched_rp > outer_lp


def _find_bare_csv_url_split(text: str, url_start: int, url_end: int) -> int:
    scheme_end = text.find("://", url_start, url_end)
    if scheme_end == -1:
        return -1
    host_start = scheme_end + 3
    for j in range(host_start, min(url_end, host_start + 260)):
        ch = text[j]
        if ch in "/?#":
            return -1
        if ch == "@":
            host_start = j + 1
            continue
        if ch not in ",;|":
            continue
        trim_j = j
        while trim_j > host_start and text[trim_j - 1] in "\x01»」』】）”\u201c’`":
            trim_j -= 1
        host_clean = text[host_start:trim_j].replace("\x01", "")
        if _STRICT_HOST_RE.fullmatch(host_clean) is None:
            continue
        aft = _skip_obf_markers(text, j + 1, url_end)
        if aft >= url_end:
            return -1
        aft_clean = text[aft : min(url_end, aft + 256)].replace("\x01", "")
        if (
            _BARE_CSV_EMAIL_RE.match(aft_clean) is not None
            or _KNOWN_SCHEME_PREFIX_RE.match(aft_clean) is not None
            or aft_clean.startswith("mailto:")
        ):
            return trim_j
        return -1
    return -1


def _build_url_span_ctx(
    text: str, url_start: int, url_end: int, want_close: str
) -> tuple[int, int, int, int, int, int, bool]:
    scheme_end = text.find("://", url_start, url_end)
    auth_s = scheme_end + 3 if scheme_end != -1 else url_start
    fs = text.find("/", auth_s, url_end)
    fq = text.find("?", auth_s, url_end)
    fh = text.find("#", auth_s, url_end)
    last_at_any = text.rfind("@", auth_s, url_end)
    last_close = text.rfind(want_close, url_start, url_end)
    has_next_cell = (
        last_at_any > auth_s
        or text.find("://", auth_s, url_end) != -1
        or text.find("mailto:", auth_s, url_end) != -1
    )
    return (
        auth_s,
        url_end if fs == -1 else fs,
        url_end if fq == -1 else fq,
        url_end if fh == -1 else fh,
        last_at_any,
        last_close,
        has_next_cell,
    )


def _is_sq_close_split(
    text: str, close_i: int, nxt_i: int, url_start: int, url_end: int,
    ctx: tuple[int, int, int, int, int, int, bool], last_at_before: int,
) -> bool:
    nxt = text[nxt_i]
    if nxt in "}]\"'`|»」』】）”\u201c’":
        return True
    if nxt == ")":
        return url_start >= 2 and text[url_start - 2] == "("
    if nxt not in ",;:=":
        return False
    auth_s, first_slash, _, _, last_at_any, _, _ = ctx
    host_s = last_at_before + 1 if last_at_before >= auth_s else auth_s
    if close_i < first_slash:
        if close_i - host_s > 255:
            return False
        if _STRICT_HOST_RE.fullmatch(text[host_s:close_i].replace("\x01", "")) is None:
            return False
    if last_at_any <= nxt_i:
        return True
    aft = _skip_obf_markers(text, nxt_i + 1, url_end)
    if aft >= url_end:
        return True
    aft_clean = text[aft : min(url_end, aft + 256)].replace("\x01", "")
    at_rel = aft_clean.find("@")
    if at_rel == -1:
        return True
    before_at = aft_clean[:at_rel]
    if any(c in before_at for c in "'\"{[="):
        return True
    if "," in before_at and _BARE_CSV_EMAIL_RE.match(aft_clean[before_at.rfind(",") + 1 :]):
        return True
    return _starts_next_cell_token(aft_clean)


def _find_edq_url_close(text: str, url_start: int, url_end: int) -> int:
    bs = 0
    for i in range(url_start, url_end):
        ch = text[i]
        if ch == "\\":
            bs += 1
            continue
        if ch == '"' and bs % 4 == 1:
            nxt_i = _skip_obf_markers(text, i + 1, url_end)
            if nxt_i >= url_end or _is_wrap_delim_at(text, nxt_i, url_end):
                return i - 1
        bs = 0
    return _find_bare_csv_url_split(text, url_start, url_end)


def _starts_next_cell_token(aft_clean: str) -> bool:
    return (
        _BARE_CSV_EMAIL_RE.match(aft_clean) is not None
        or _KNOWN_SCHEME_PREFIX_RE.match(aft_clean) is not None
        or aft_clean.startswith("mailto:")
    )


def _skip_outer_url_sep(text: str, pos: int, url_end: int) -> int:
    aft = _skip_obf_markers(text, pos, url_end)
    while aft < url_end:
        if text.startswith('\\"', aft):
            aft = _skip_obf_markers(text, aft + 2, url_end)
        elif text[aft] in "\"')]}":
            aft = _skip_obf_markers(text, aft + 1, url_end)
        else:
            break
    if aft < url_end and text[aft] in ",;:|":
        aft = _skip_obf_markers(text, aft + 1, url_end)
    return aft


def _should_split_wrap_qf(
    text: str, close_i: int, url_end: int, want_open: str, first_qf: int, first_h: int,
    last_close: int, has_next_cell: bool,
) -> bool:
    if has_next_cell:
        aft = _skip_outer_url_sep(text, close_i + 1, url_end)
        if (
            aft < url_end
            and text[aft].isalnum()
            and _starts_next_cell_token(text[aft : min(url_end, aft + 256)].replace("\x01", ""))
        ):
            return True
    if close_i < last_close or close_i < first_qf or want_open in ("|", "`"):
        return False
    if close_i + 2 == url_end and text[close_i + 1] in ".,;!?":
        return True
    nxt_i = _skip_obf_markers(text, close_i + 1, url_end)
    if _is_wrap_delim_at(text, nxt_i, url_end):
        return True
    rem = text[close_i + 1 : url_end]
    if any(c in rem for c in "&=#?") or want_open not in "「『【（":
        return False
    return not (close_i >= first_h and any(c in rem for c in "_0123456789/"))


def _should_split_wrap_url(
    text: str, close_i: int, url_end: int, want_open: str, want_close: str,
    ctx: tuple[int, int, int, int, int, int, bool], last_at_before: int,
) -> bool:
    if close_i + 1 >= url_end:
        return True
    auth_s, first_slash, first_q, first_h, last_at_any, last_close, has_next_cell = ctx
    first_qf = min(first_q, first_h)
    if close_i < first_slash and close_i < first_qf:
        if last_at_any <= close_i:
            return True
        host_s = last_at_before + 1 if last_at_before >= auth_s else auth_s
        if close_i - host_s > 255:
            return False
        if _STRICT_HOST_RE.fullmatch(text[host_s:close_i].replace("\x01", "")) is None:
            return False
        aft = _skip_outer_url_sep(text, close_i + 1, url_end)
        aft_clean = text[aft : min(url_end, aft + 256)].replace("\x01", "")
        if _starts_next_cell_token(aft_clean):
            return True
        at_rel = aft_clean.find("@")
        if at_rel != -1 and want_close in aft_clean[:at_rel]:
            return _starts_next_cell_token(aft_clean[aft_clean[:at_rel].rfind(want_close) + 1 :])
        return False
    if first_qf < url_end:
        return _should_split_wrap_qf(
            text, close_i, url_end, want_open, first_qf, first_h, last_close, has_next_cell
        )
    return True


def _find_sym_wrap_close(
    text: str, url_start: int, url_end: int, want_open: str,
    ctx: tuple[int, int, int, int, int, int, bool],
) -> int:
    bs, last_at = 0, -1
    if want_open in ("|", "`"):
        _, first_slash, first_q, first_h, _, last_close, has_next_cell = ctx
        first_qf = min(first_q, first_h)
        if not has_next_cell and first_qf < url_end and last_close >= first_slash:
            if last_close + 1 >= url_end:
                return last_close
            return _find_bare_csv_url_split(text, url_start, url_end)
    for i in range(url_start, url_end):
        ch = text[i]
        if ch == "\\":
            bs += 1
            continue
        if ch == "@":
            last_at, bs = i, 0
            continue
        if ch != want_open or bs % 2 != 0:
            bs = 0
            continue
        bs = 0
        if want_open in ("|", "`"):
            if _should_split_wrap_url(text, i, url_end, want_open, want_open, ctx, last_at):
                return i
            continue
        nxt_i = _skip_obf_markers(text, i + 1, url_end)
        if _is_wrap_delim_at(text, nxt_i, url_end) and (
            want_open != "'"
            or _is_sq_close_split(text, i, nxt_i, url_start, url_end, ctx, last_at)
        ):
            return i
    return _find_bare_csv_url_split(text, url_start, url_end)


def _find_wrapped_url_close(text: str, url_start: int, url_end: int) -> int:
    if url_start >= 2 and text[url_start - 2 : url_start] == '\\"':
        return _find_edq_url_close(text, url_start, url_end)
    want_open = text[url_start - 1] if url_start > 0 else ""
    want_close = _WRAPPED_URL_CLOSE.get(want_open)
    if want_close is None:
        return _find_bare_csv_url_split(text, url_start, url_end)
    ctx = _build_url_span_ctx(text, url_start, url_end, want_close)
    if want_open in ('"', "'", "`", "|"):
        return _find_sym_wrap_close(text, url_start, url_end, want_open, ctx)
    depth, is_uni, last_at = 0, not want_open.isascii(), -1
    for i in range(url_start, url_end):
        ch = text[i]
        if ch == "@":
            last_at = i
            continue
        if ch == want_open:
            depth += 1
            continue
        if ch != want_close:
            continue
        if depth > 0:
            depth -= 1
            continue
        if is_uni:
            if _should_split_wrap_url(text, i, url_end, want_open, want_close, ctx, last_at):
                return i
            continue
        nxt_i = _skip_obf_markers(text, i + 1, url_end)
        if _is_wrap_delim_at(text, nxt_i, url_end) and (
            want_open != "("
            or text[nxt_i] not in ",;:"
            or not _is_paren_userinfo_csv(text, url_start, i, url_end)
        ):
            return i
    return _find_bare_csv_url_split(text, url_start, url_end)


_KEY_ESC_MAP: dict[str, str] = {
    "a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
    "\\": "\\", "'": "'", '"': '"', "/": "/",
}
_KEY_ESC_RE = re.compile(
    r"\\(?:u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|x([0-9A-Fa-f]{2})|([0-7]{1,3})|([abfnrtv\\'\"/]))"
)
_QUOTED_KEY_SEP_RE = re.compile(r"[ \t\r\n]*([:=#])[ \t\r\n]*")
_KEY_OPEN_PREV: frozenset[str] = frozenset(" \t\r\n{[,(;=&|:<>\"'`«「『【（“„‘")


def _is_valid_key_open_quote(text: str, tok_start: int) -> bool:
    if tok_start <= 0:
        return True
    prev = text[tok_start - 1]
    if prev in _KEY_OPEN_PREV:
        return True
    if tok_start >= 2 and text[tok_start - 2] == "\\" and prev in "nrtfb":
        return True
    return tok_start >= 6 and text[tok_start - 6 : tok_start - 4] == "\\u"


def _is_raw_hdr_norm_key(norm_k: str) -> bool:
    return "authorization" in norm_k or "cookie" in norm_k


def _unesc_key_match(m: re.Match[str]) -> str:
    hx = m.group(1) or m.group(2) or m.group(3)
    if hx is not None:
        cp = int(hx, 16)
        return chr(cp) if (0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF)) else ""
    if m.group(4) is not None:
        return chr(int(m.group(4), 8) & 0xFF)
    return _KEY_ESC_MAP[m.group(5)]


def _decode_quoted_key(raw_body: str) -> str:
    dec = raw_body
    for _ in range(3):
        if "\\" not in dec:
            break
        nxt = _KEY_ESC_RE.sub(_unesc_key_match, dec)
        if nxt == dec:
            break
        dec = nxt
    return dec


def _find_unesc_quote(
    text: str, pos: int, limit: int, q: str, *, edq: bool, stop_nl: bool
) -> tuple[int, int]:
    if stop_nl:
        nl = text.find("\n", pos, limit)
        cr = text.find("\r", pos, limit)
        if nl != -1 and nl < limit:
            limit = nl
        if cr != -1 and cr < limit:
            limit = cr
    cur = pos
    while cur < limit:
        j = text.find(q, cur, limit)
        if j == -1:
            return -1, limit
        bs, k = 0, j - 1
        while k >= 0 and text[k] == "\\":
            bs, k = bs + 1, k - 1
        if (bs % 4 == 1) if edq else (bs % 2 == 0):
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


_NEXT_HDR_KV_LINE_RE = re.compile(r"\w[\w.-]{0,64}[ \t]*[:=]")


def _scrub_quoted_val_at(
    text: str, val_start: int, *, kq: str, crossed_nl: bool, quoted_only: bool,
    is_raw_hdr: bool, scan_val: Callable[..., tuple[int, str, str, str] | None],
    scan_raw_hdr: Callable[[str, int, str, list[Any]], tuple[int, str]] | None,
    safe_vals: frozenset[str], safe_hdr_vals: frozenset[str], close_cache: list[Any],
) -> tuple[int, str] | None:
    if (
        quoted_only and scan_raw_hdr is not None and is_raw_hdr and val_start < len(text)
        and not text.startswith('\\"', val_start)
        and text[val_start] not in ('"', "'", "{", "[", "(")
        and text[val_start] not in _WRAP_VAL_CLOSE
    ):
        if crossed_nl and _NEXT_HDR_KV_LINE_RE.match(text, val_start) is not None:
            return None
        end_pos, repl = scan_raw_hdr(text, val_start, kq, close_cache)
        return max(val_start, end_pos), repl
    scanned = scan_val(
        text, val_start, quoted_only, kq=kq, crossed_nl=crossed_nl, close_cache=close_cache,
    )
    if scanned is None:
        return None
    end_pos, inner, w_open, w_close = scanned
    low_in = inner.strip().lower()
    keep = (
        (w_open and inner == "")
        or low_in in safe_vals
        or (not w_open and low_in in safe_hdr_vals)
    )
    return end_pos, (text[val_start:end_pos] if keep else f"{w_open}[REDACTED]{w_close}")


def _next_after_non_key(text: str, q2: int, *, edq: bool) -> int:
    q2_tok = q2 - 1 if edq else q2
    return q2 if _is_valid_key_open_quote(text, q2_tok) else q2 + 1


def _scrub_quoted_key_pass(
    text: str, q: str, *, edq: bool, quoted_only: bool,
    scan_val: Callable[..., tuple[int, str, str, str] | None],
    scan_raw_hdr: Callable[[str, int, str, list[Any]], tuple[int, str]] | None,
    norm_key: Callable[[str], str], is_secret: Callable[[str], bool],
    is_mac: Callable[[str], bool], is_sn: Callable[[str], bool],
    safe_vals: frozenset[str], safe_hdr_vals: frozenset[str],
) -> str:
    n, i, emitted, kq = len(text), 0, 0, ('\\"' if edq else q)
    out: list[str] = []
    close_cache: list[Any] = [None, None]
    while i < n:
        q1, _ = _find_unesc_quote(text, i, n, q, edq=edq, stop_nl=False)
        if q1 == -1:
            break
        if not _is_valid_key_open_quote(text, q1 - 1 if edq else q1):
            i = q1 + 1
            continue
        q2, stop = _find_unesc_quote(text, q1 + 1, min(n, q1 + 1028), q, edq=edq, stop_nl=True)
        if q2 == -1:
            i = (stop + 1) if (stop < n and text[stop] in ("\r", "\n")) else max(q1 + 1, stop)
            continue
        sm = _QUOTED_KEY_SEP_RE.match(text, q2 + 1)
        raw_body = text[q1 + 1 : (q2 - 1 if edq else q2)] if sm is not None else ""
        dec = _decode_quoted_key(raw_body) if raw_body else ""
        if sm is None or not dec or not _key_matches_policy(
            dec, sm.group(1), is_secret=is_secret, is_mac=is_mac, is_sn=is_sn
        ):
            i = _next_after_non_key(text, q2, edq=edq)
            continue
        val_start = sm.end()
        res = _scrub_quoted_val_at(
            text, val_start, kq=kq, crossed_nl="\n" in text[q2 + 1 : val_start],
            quoted_only=quoted_only, is_raw_hdr=_is_raw_hdr_norm_key(norm_key(dec)),
            scan_val=scan_val, scan_raw_hdr=scan_raw_hdr,
            safe_vals=safe_vals, safe_hdr_vals=safe_hdr_vals, close_cache=close_cache,
        )
        if res is None:
            i = val_start
            continue
        out.extend((text[emitted:val_start], res[1]))
        i = emitted = res[0]
    if not out:
        return text
    out.append(text[emitted:])
    return "".join(out)


def scrub_quoted_keys(
    text: str, *, quoted_only: bool,
    scan_val: Callable[..., tuple[int, str, str, str] | None],
    scan_raw_hdr: Callable[[str, int, str, list[Any]], tuple[int, str]] | None,
    norm_key: Callable[[str], str], is_secret: Callable[[str], bool],
    is_mac: Callable[[str], bool], is_sn: Callable[[str], bool],
    safe_vals: frozenset[str], safe_hdr_vals: frozenset[str],
) -> str:
    """Strictly O(N) forward quoted-key scrubber for \\\"...\\\", \"...\", and '...' keys."""
    if not (":" in text or "=" in text or "#" in text):
        return text
    cleaned = text
    for q, edq, present in (
        ('"', True, '\\"' in cleaned),
        ('"', False, '"' in cleaned),
        ("'", False, "'" in cleaned),
    ):
        if present:
            cleaned = _scrub_quoted_key_pass(
                cleaned, q, edq=edq, quoted_only=quoted_only, scan_val=scan_val,
                scan_raw_hdr=scan_raw_hdr, norm_key=norm_key, is_secret=is_secret,
                is_mac=is_mac, is_sn=is_sn, safe_vals=safe_vals, safe_hdr_vals=safe_hdr_vals,
            )
    return cleaned


_SEP_SCAN_RE = re.compile(r"[:=#]\s*")
_KEY_END_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-/"
)


def search_prefix_near_sep(
    text: str, prefix_re: re.Pattern[str], cursor: int
) -> re.Match[str] | None:
    """Find next prefix_re match covering the current [:=#] separator in strict O(N) time."""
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
        if key_end <= floor or not (
            text[key_end - 1] in _KEY_END_CHARS or text[key_end - 1].isalnum()
        ):
            pos = floor = sm.end()
            continue
        win_lo = max(floor, key_end - 192)
        if key_end - win_lo < 2:
            pos = floor = sm.end()
            continue
        m = prefix_re.search(text, win_lo, min(n, sm.end() + 16))
        if m is not None and m.start() <= sm.start() < m.end() <= sm.end():
            return m
        pos = floor = sm.end()
    return None


_CLI_ARG_START_RE = re.compile(
    r"\s+(?:--?[A-Za-z0-9?]|/[A-Za-z0-9?]|[A-Za-z][A-Za-z0-9+.-]*://|[A-Za-z]:[\\/]|\\\\)"
)
_UNQUOTED_EXE_RE = re.compile(r"^(.*?\.(?:exe|sys|dll|com|bat|cmd))(?=$|\s)", re.IGNORECASE)


def _extract_unquoted_exe(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    arg_m = _CLI_ARG_START_RE.search(stripped)
    head = stripped[: arg_m.start()].strip() if arg_m is not None else stripped
    if not head:
        return ""
    ext_m = _UNQUOTED_EXE_RE.match(head)
    if ext_m is not None:
        return ext_m.group(1).strip()
    sep_idx = max(head.rfind("\\"), head.rfind("/"))
    if sep_idx < 0:
        return head.split(None, 1)[0]
    tail = head[sep_idx + 1 :].strip()
    return (head[: sep_idx + 1] + (tail.split(None, 1)[0] if tail else "")).strip()


def _normalize_service_exe_prefix(exe: str) -> str:
    lower, env = exe.lower(), os.environ.get
    sr = env("SYSTEMROOT", "").strip() or env("WINDIR", "").strip() or r"C:\Windows"
    sys_root, win_dir = sr.rstrip("\\/"), (env("WINDIR", "").strip() or sr).rstrip("\\/")
    if lower.startswith(("\\\\?\\unc\\", "\\??\\unc\\")):
        return "\\\\" + exe[8:]
    if lower.startswith(("\\\\?\\", "\\??\\")):
        return exe[4:]
    for pref, base in (
        (("\\systemroot\\", "\\systemroot/"), sys_root),
        (("%systemroot%\\", "%systemroot%/"), sys_root),
        (("%windir%\\", "%windir%/"), win_dir),
    ):
        if lower.startswith(pref):
            return f"{base}\\" + exe[len(pref[0]) :]
    return f"{sys_root}\\" + exe if lower.startswith(("system32\\", "system32/")) else exe


def extract_service_executable(image_path: str) -> str:
    """Extract only the service executable path, stripping CLI args and normalizing NT prefixes."""
    raw = image_path.strip()
    if not raw:
        return ""
    if raw.startswith('"'):
        end_q = raw.find('"', 1)
        if end_q == 1:
            return ""
        exe = raw[1:end_q].strip() if end_q > 1 else _extract_unquoted_exe(raw[1:])
    else:
        exe = _extract_unquoted_exe(raw)
    return _normalize_service_exe_prefix(exe) if exe else ""


__all__ = [
    "_ACTIVE_ENV_SKIP",
    "_AMBIGUOUS_ENGLISH_WORDS",
    "_STRICT_HOST_RE",
    "_WRAP_VAL_CLOSE",
    "_find_wrapped_url_close",
    "extract_service_executable",
    "scan_edq_val",
    "scan_quoted_val",
    "scan_wrapped_val",
    "scrub_quoted_keys",
    "search_prefix_near_sep",
]
