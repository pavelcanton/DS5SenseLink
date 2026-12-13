"""Pure-stdlib leaf quoted/multiline value scanners, URL boundary splitters & env token sets."""

from __future__ import annotations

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
    ("'", True): re.compile(r"[ \t]*\\'(?:[^'\r\n\\]++|\\\\[^\r\n]|\\(?!'))++\\'[ \t]*[:=]"),
    ("'", False): re.compile(r"[ \t]*'(?:[^'\r\n\\]++|\\[^\r\n])++'[ \t]*[:=]"),
}
_ML_SAME_Q_KV_RES: dict[tuple[str, bool], re.Pattern[str]] = {
    ('"', True): re.compile(r'[ \t]*\w[\w.-]{0,64}[ \t]*[:=][ \t]*\\"'),
    ('"', False): re.compile(r'[ \t]*\w[\w.-]{0,64}[ \t]*[:=][ \t]*"'),
    ("'", True): re.compile(r"[ \t]*\w[\w.-]{0,64}[ \t]*[:=][ \t]*\\'"),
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


def scan_edq_val(text: str, start: int, q: str = '"') -> tuple[int, str, str, str]:
    """Scan escaped-quoted (\\\" or \\') values with triple-quote, PEM & mod-4 parity."""
    tok = f"\\{q}"
    if text.startswith(tok * 3, start):
        return _scan_triple_quoted_val(text, start, tok * 3)
    i, n, bs, cand = start + 2, len(text), 0, -1
    while i < n and text[i] not in "\r\n":
        if text[i] == "\\":
            bs, i = bs + 1, i + 1
            continue
        if text[i] == q:
            if bs % 2 == 0 and not (q == "'" and i + 1 < n and text[i + 1].isalnum()):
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
        ml_end := _scan_ml_val_end(text, start, i, q, edq=True)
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
    while j < lim and text[j] not in ("\r", "\n"):
        ch = text[j]
        if ch == "\\":
            bs, j = bs + 1, j + 1
            continue
        if (
            edq and ch == q and bs % 2 == 0 and bare_dq == -1
            and not (q == "'" and j + 1 < lim and text[j + 1].isalnum())
        ):
            bare_dq = j
            break
        if ch == q and ((bs % 4 == 1) if edq else (bs % 2 == 0)):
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
        if not is_pem and (same_q_key.match(text, j) or same_q_kv.match(text, j)):
            break
        line_s = j
        j, cnt, first_q, bare_dq = _scan_ml_line_quotes(
            text, line_s, lim, q, edq=edq, is_pem=is_pem
        )
        if bare_dq != -1:
            return bare_dq
        if (
            cnt > 0 and not (is_log and log_streak >= 1)
            and _is_ml_closing_quote(text, line_s, j, cnt, first_q, edq=edq, is_log=is_log)
        ):
            return first_q + 1
        if is_log:
            first_log_eol = last_eol if first_log_eol == -1 else first_log_eol
            log_streak, all_tok, last_eol = log_streak + 1, False, j
            continue
        log_streak, seg = 0, text[line_s:j].strip()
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


def _scan_unclosed_block_end(text: str, body_s: int, lim: int) -> int:
    pos, last_eol, seen_body, is_pem = body_s, body_s, False, False
    while pos < lim:
        nl, cr = text.find("\n", pos, lim), text.find("\r", pos, lim)
        eol = min(lim, nl if nl != -1 else lim, cr if cr != -1 else lim)
        if pos > body_s and _ML_LOG_ONLY_RE.match(text, pos) is not None:
            return last_eol
        seg = text[pos:eol].strip()
        if not seg and seen_body and not is_pem:
            return last_eol
        if seg:
            seen_body, is_pem = True, is_pem or seg.startswith("-----BEGIN ")
        last_eol = eol
        if eol >= lim:
            break
        pos = eol + (2 if text.startswith("\r\n", eol) else 1)
    return last_eol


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
        allow_ml = run >= 3 or text[body_s : body_s + 24].lstrip().startswith("-----BEGIN ")
        lim = min(n, body_s + (8192 if allow_ml else 4096))
        if not allow_ml:
            nl, cr = text.find("\n", body_s, lim), text.find("\r", body_s, lim)
            lim = min(lim, nl if nl != -1 else lim, cr if cr != -1 else lim)
        j = text.find(tok, body_s, lim)
        if j != -1:
            return j + run, text[body_s:j], tok, tok
        empty_after = (
            body_s >= n or text[body_s] in "\r\n|,;)]}"
            or (text[body_s] in " \t" and _EMPTY_BT_AFTER_RE.match(text, body_s) is not None)
        )
        if run == 2 and empty_after:
            return body_s, "", "`", "`"
        if run >= 3 and empty_after and not any(c in text[body_s:lim] for c in "\r\n"):
            return body_s, "", tok, ""
        end = _scan_unclosed_block_end(text, body_s, lim) if allow_ml else lim
        return end, text[body_s:end], tok, ""
    cl, lim = _WRAP_VAL_CLOSE[op], min(n, start + 4096)
    nl, cr = text.find("\n", start + 1, lim), text.find("\r", start + 1, lim)
    lim = min(lim, nl if nl != -1 else lim, cr if cr != -1 else lim)
    j = text.find(cl, start + 1, lim)
    return (j + 1, text[start + 1 : j], op, cl) if j != -1 else (lim, text[start + 1 : lim], op, "")


def _scan_triple_quoted_val(text: str, start: int, tok: str) -> tuple[int, str, str, str]:
    tlen = len(tok)
    body_s, lim = start + tlen, min(len(text), start + tlen + 8192)
    pos = body_s
    while pos < lim and (j := text.find(tok, pos, lim)) != -1:
        bs, k = 0, j - 1
        while k >= body_s and text[k] == "\\":
            bs, k = bs + 1, k - 1
        if bs % 2 == 0:
            return j + tlen, text[body_s:j], tok, tok
        pos = j + 1
    end = _scan_unclosed_block_end(text, body_s, lim)
    return end, text[body_s:end], tok, ""


def scan_quoted_val(text: str, start: int) -> tuple[int, str, str, str]:
    """Scan single-, double-, or triple-quoted KV/header values with multiline recovery."""
    q = text[start]
    if text.startswith(q * 3, start):
        return _scan_triple_quoted_val(text, start, q * 3)
    i, n, bs, cand = start + 1, len(text), 0, -1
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


_TRAIL_WRAP_PUNCT: frozenset[str] = frozenset(".,;!?:)]}\"'|»」』】）”\u201c’\x01")
_OPEN_CELL_WRAP: frozenset[str] = frozenset("\"'`«「『【（“„‘([")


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
        if aft < url_end and text[aft] in _OPEN_CELL_WRAP:
            aft = _skip_obf_markers(text, aft + 1, url_end)
    return aft


def _is_trailing_wrap_punct(text: str, pos: int, url_end: int) -> bool:
    if pos >= url_end or (pos + 1 == url_end and text[pos] == "?"):
        return True
    return all(ch in _TRAIL_WRAP_PUNCT for ch in text[pos:url_end])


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
    if close_i < last_close or close_i < first_qf:
        return False
    if _is_trailing_wrap_punct(text, close_i + 1, url_end):
        return True
    if want_open in ("|", "`"):
        return False
    rem = text[close_i + 1 : url_end]
    if any(c in rem for c in "&=#?"):
        return False
    nxt_i = _skip_obf_markers(text, close_i + 1, url_end)
    if _is_wrap_delim_at(text, nxt_i, url_end):
        return True
    if want_open not in "「『【（":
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


_SAFE_MD_WORDS = (
    r"ok|all|pass|passed|fail|failed|warn|warning|error|info|debug|done|yes|no|true|false"
    r"|ready|healthy|unhealthy|active|inactive|idle|online|offline|open|closed|pending"
    r"|skipped|blocked|timeout|not-found|good|bad|up|down|get|post|put|patch|delete|head"
    r"|работает|готово|ошибка|успешно|норма|активен|отключен|подключен|пройдено|ок"
)
_SAFE_MD_CELL_RE = re.compile(
    rf"^(?:(?:{_SAFE_MD_WORDS})|[1-5][0-9]{{2}}"
    r"|[0-9]+(?:\.[0-9]+)?(?:ms|us|ns|s|%|px|kb|mb|gb|hz)"
    r"|(?:status|state|level|result|http|latency|mode|env|ver|version)"
    rf"=(?:{_SAFE_MD_WORDS}|[1-5][0-9]{{2}}|[0-9]+(?:\.[0-9]+)?(?:ms|s|%))"
    r"|v[0-9]+(?:\.[0-9]+){1,2}|https?://\S+)$",
    re.IGNORECASE,
)


def _md_pipe_split(text: str, first_qf: int, last_close: int, url_end: int) -> int:
    if url_end < len(text) and text[url_end] in " \t" and last_close >= first_qf:
        nl = text.find("\n", url_end)
        np = text.find("|", url_end, nl if nl != -1 else len(text))
        words = text[last_close + 1 : np].split() if np != -1 else []
        if 1 <= len(words) <= 4 and all(_SAFE_MD_CELL_RE.match(w) for w in words):
            return last_close
    if text.count("|", first_qf + 1, last_close) > 16:
        return -1
    pos = first_qf + 1
    while (p := text.find("|", pos, last_close)) != -1:
        cells = text[p + 1 : last_close].split("|")
        if cells and all((c := cell.strip()) and _SAFE_MD_CELL_RE.match(c) for cell in cells):
            return p
        pos = p + 1
    return -1


def _fast_pipe_bt_qf_close(
    text: str, url_start: int, url_end: int, want_open: str,
    ctx: tuple[int, int, int, int, int, int, bool],
) -> int:
    _, first_slash, first_q, first_h, _, last_close, has_next_cell = ctx
    first_qf = min(first_q, first_h)
    if has_next_cell or first_qf >= url_end or last_close < first_slash:
        return -2
    if want_open == "|" and (p1 := _md_pipe_split(text, first_qf, last_close, url_end)) != -1:
        return p1
    if _is_trailing_wrap_punct(text, last_close + 1, url_end):
        return last_close
    return _find_bare_csv_url_split(text, url_start, url_end)


def _find_sym_wrap_close(
    text: str, url_start: int, url_end: int, want_open: str,
    ctx: tuple[int, int, int, int, int, int, bool],
) -> int:
    if want_open in ("|", "`"):
        fast = _fast_pipe_bt_qf_close(text, url_start, url_end, want_open, ctx)
        if fast != -2:
            return fast
    auth_s, first_slash, _, _, last_at_any, _, _ = ctx
    pos, prev_at_scan, last_at = url_start, auth_s, -1
    while pos < url_end:
        i = text.find(want_open, pos, url_end)
        if i == -1:
            break
        bs, k = 0, i - 1
        while k >= url_start and text[k] == "\\":
            bs, k = bs + 1, k - 1
        if bs % 2 != 0:
            pos = i + 1
            continue
        if last_at_any >= prev_at_scan:
            at_p = text.rfind("@", prev_at_scan, i)
            if at_p != -1:
                last_at = at_p
            prev_at_scan = i
        host_s = last_at + 1 if last_at >= auth_s else auth_s
        if want_open in ("'", "|", "`") and i < first_slash and i - host_s > 255:
            next_at = text.find("@", i + 1, first_slash) if last_at_any > i else -1
            pos = next_at + 1 if next_at != -1 else first_slash
            continue
        if want_open in ("|", "`"):
            if _should_split_wrap_url(text, i, url_end, want_open, want_open, ctx, last_at):
                return i
            pos = i + 1
            continue
        nxt_i = _skip_obf_markers(text, i + 1, url_end)
        if _is_wrap_delim_at(text, nxt_i, url_end) and (
            want_open != "'"
            or _is_sq_close_split(text, i, nxt_i, url_start, url_end, ctx, last_at)
        ):
            return i
        pos = i + 1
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


def _decode_quoted_key(raw_body: str) -> str:
    dec = raw_body
    for _ in range(3):
        if "\\" not in dec or (nxt := _KEY_ESC_RE.sub(_unesc_key_match, dec)) == dec:
            break
        dec = nxt
    return dec


def _find_unesc_quote(
    text: str, pos: int, limit: int, q: str, *, edq: bool, stop_nl: bool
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
            return None
        end_pos, repl = scan_raw_hdr(text, val_start, key_pos, kq, close_cache)
        return max(val_start, end_pos), repl
    scanned = scan_val(
        text, val_start, quoted_only, kq=kq, crossed_nl=crossed_nl, close_cache=close_cache,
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


def _next_sep_jump(text: str, pos: int, n: int, seps: list[int]) -> int:
    best = n
    for idx, ch in ((0, ":"), (1, "="), (2, "#")):
        p = seps[idx]
        if p != -1 and p < pos:
            p = text.find(ch, pos)
            seps[idx] = p
        if p != -1 and p < best:
            best = p
    if best == n:
        return n
    if best == seps[3]:
        return max(pos, seps[4])
    b = best
    while b > pos and text[b - 1] in " \t\u00a0\r\n*":
        b -= 1
    seps[3], seps[4] = best, b - 1030
    return max(pos, seps[4])


def _match_qkey_sep(text: str, q2: int, n: int) -> re.Match[str] | None:
    if q2 + 1 >= n or text[q2 + 1] not in ":=#* \t\u00a0\r\n":
        return None
    return _QUOTED_KEY_SEP_RE.match(text, q2 + 1)


def _scrub_quoted_key_pass(
    text: str, q: str, *, edq: bool, quoted_only: bool,
    scan_val: Callable[..., tuple[int, str, str, str] | None],
    scan_raw_hdr: Callable[[str, int, int, str, list[Any]], tuple[int, str]] | None,
    norm_key: Callable[[str], str], is_secret: Callable[[str], bool],
    is_mac: Callable[[str], bool], is_sn: Callable[[str], bool],
    safe_vals: frozenset[str], safe_hdr_vals: frozenset[str],
) -> str:
    n, i, emitted, kq = len(text), 0, 0, (f"\\{q}" if edq else q)
    close_cache: list[Any] = [None, None, None]
    out: list[str] = []
    seps = [-2, -2, -2, -1, -1]
    while (i := _next_sep_jump(text, i, n, seps)) < n:
        q1, _ = _find_unesc_quote(text, i, n, q, edq=edq, stop_nl=False)
        if q1 == -1:
            break
        if not _is_valid_key_open_quote(text, q1 - 1 if edq else q1, q):
            i = q1 + 1
            continue
        q2, stop = _find_unesc_quote(text, q1 + 1, min(n, q1 + 1028), q, edq=edq, stop_nl=True)
        if q2 == -1:
            i = (stop + 1) if (stop < n and text[stop] in ("\r", "\n")) else max(q1 + 1, stop)
            continue
        sm = _match_qkey_sep(text, q2, n)
        raw_body = text[q1 + 1 : (q2 - 1 if edq else q2)] if sm is not None else ""
        dec = _decode_quoted_key(raw_body) if raw_body else ""
        if sm is None or not dec or not _key_matches_policy(
            dec, sm.group(1), is_secret=is_secret, is_mac=is_mac, is_sn=is_sn
        ):
            i = _next_after_non_key(text, q2, q, edq=edq)
            continue
        nk = norm_key(dec)
        val_start, is_hdr = sm.end(), ("authorization" in nk or "cookie" in nk)
        res = _scrub_quoted_val_at(
            text, val_start, key_pos=q1 - 1 if edq else q1, kq=kq,
            crossed_nl="\n" in text[q2 + 1 : val_start], quoted_only=quoted_only,
            is_raw_hdr=is_hdr, scan_val=scan_val, scan_raw_hdr=scan_raw_hdr,
            safe_vals=safe_vals, safe_hdr_vals=safe_hdr_vals, close_cache=close_cache,
        )
        if res is None:
            i = val_start
            continue
        out.extend((text[emitted:val_start], res[1]))
        i = emitted = res[0]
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


_SEP_SCAN_RE = re.compile(r"[:=#](?:\*{1,3}[ \t\u00a0]*(?:\r?\n[ \t]*)?|\s*)")
_KEY_END_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-/*"
)


def search_prefix_near_sep(
    text: str, prefix_re: re.Pattern[str], cursor: int
) -> re.Match[str] | None:
    """Find next prefix_re match covering the current [:=#] separator in strict O(N) time."""
    n = len(text)
    if n - cursor <= 512:
        return prefix_re.search(text, cursor)
    pos, floor = cursor, cursor
    while pos < n and (sm := _SEP_SCAN_RE.search(text, pos)) is not None:
        key_end = sm.start()
        while key_end > floor and text[key_end - 1].isspace():
            key_end -= 1
        win_lo = max(floor, key_end - 192)
        if key_end - win_lo >= 2 and (
            text[key_end - 1] in _KEY_END_CHARS or text[key_end - 1].isalnum()
        ):
            m = prefix_re.search(text, win_lo, min(n, sm.end() + 16))
            if m is not None and m.start() <= sm.start() < m.end() <= sm.end():
                return m
        pos = floor = sm.end()
    return None


__all__ = [
    "_ACTIVE_ENV_SKIP", "_AMBIGUOUS_ENGLISH_WORDS", "_STRICT_HOST_RE", "_WRAP_VAL_CLOSE",
    "_find_wrapped_url_close", "match_py_str_prefix", "scan_edq_val", "scan_quoted_val",
    "scan_wrapped_val", "scrub_quoted_keys", "search_prefix_near_sep",
]
