"""Pure-stdlib leaf quoted/multiline value scanners, URL boundary splitters & env token sets."""

from __future__ import annotations

import re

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
_ML_STOP_LINE_RE = re.compile(
    r"^[ \t]*(?:\d{4}-\d{2}-\d{2}|\d{2}:\d{2}:\d{2}"
    r"|(?:INFO|WARN(?:ING)?|ERROR|DEBUG|CRITICAL|TRACE)(?=[\s:\[\]|-])"
    r'|[A-Za-z_][A-Za-z0-9_.-]{0,40}[ \t]*[=:]|"[A-Za-z0-9_.-]{1,40}"[ \t]*:)'
)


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
    use_cand = cand != -1 and bool(_EDQ_CLOSERS_EOL_RE.match(text, cand))
    end_pos = cand if use_cand else i
    inner_end = max(start + 2, end_pos - 2) if use_cand else end_pos
    return end_pos, text[start + 2 : inner_end], '\\"', '\\"'


def _scan_ml_quote_end(text: str, start: int, nl_pos: int, q: str) -> int:
    lim, j, last_eol = min(len(text), start + 8192), nl_pos, nl_pos
    while j < lim:
        j += 2 if text.startswith("\r\n", j) else 1
        if j >= lim or _ML_STOP_LINE_RE.match(text, j) is not None:
            break
        bs = 0
        while j < lim and text[j] not in ("\r", "\n"):
            ch = text[j]
            if ch == "\\":
                bs += 1
            elif ch == q and bs % 2 == 0:
                return j + 1
            else:
                bs = 0
            j += 1
        last_eol = j
    if not text[start + 1 : nl_pos].strip() and last_eol > nl_pos:
        return last_eol
    return -1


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
        ml_end = _scan_ml_quote_end(text, start, i, q)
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

_WRAPPED_URL_CLOSE: dict[str, str] = {"[": "]", "{": "}", "(": ")", '"': '"', "'": "'"}
_WRAP_NEXT_DELIMS = ",;:=]})\"'»」』】”）”’"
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


def _is_paren_userinfo_csv(text: str, url_start: int, close_i: int, url_end: int) -> bool:
    scheme_end = text.find("://", url_start, close_i)
    before = text[(scheme_end + 3 if scheme_end != -1 else url_start) : close_i]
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
        if ch not in ",;":
            continue
        if _STRICT_HOST_RE.fullmatch(text, host_start, j) is None or j + 1 >= url_end:
            return -1
        if (
            _BARE_CSV_EMAIL_RE.match(text, j + 1) is not None
            or _KNOWN_SCHEME_PREFIX_RE.match(text, j + 1) is not None
            or text.startswith("mailto:", j + 1)
        ):
            return j
        return -1
    return -1


def _is_sq_close_split(text: str, url_start: int, close_i: int, url_end: int) -> bool:
    nxt = text[close_i + 1]
    if nxt in "}]\"'»」』】”）”’":
        return True
    if nxt == ")":
        return url_start >= 2 and text[url_start - 2] == "("
    if nxt not in ",;:=":
        return False
    scheme_end = text.find("://", url_start, close_i)
    host_s = scheme_end + 3 if scheme_end != -1 else url_start
    at_in = text.rfind("@", host_s, close_i)
    if at_in != -1:
        host_s = at_in + 1
    if "/" not in text[host_s:close_i] and _STRICT_HOST_RE.fullmatch(text, host_s, close_i) is None:
        return False
    if close_i + 2 >= url_end:
        return True
    return (
        _BARE_CSV_EMAIL_RE.match(text, close_i + 2) is not None
        or _KNOWN_SCHEME_PREFIX_RE.match(text, close_i + 2) is not None
        or text.startswith("mailto:", close_i + 2)
        or text.find("@", close_i + 2, url_end) == -1
    )


def _find_wrapped_url_close(text: str, url_start: int, url_end: int) -> int:
    if url_start >= 2 and text[url_start - 2 : url_start] == '\\"':
        bs = 0
        for i in range(url_start, url_end):
            ch = text[i]
            if ch == "\\":
                bs += 1
                continue
            if ch == '"' and bs % 4 == 1 and (i + 1 >= url_end or text[i + 1] in _WRAP_NEXT_DELIMS):
                return i - 1
            bs = 0
        return _find_bare_csv_url_split(text, url_start, url_end)
    want_open = text[url_start - 1] if url_start > 0 else ""
    want_close = _WRAPPED_URL_CLOSE.get(want_open)
    if want_close is None:
        return _find_bare_csv_url_split(text, url_start, url_end)
    if want_open in ('"', "'"):
        bs = 0
        for i in range(url_start, url_end):
            ch = text[i]
            if ch == "\\":
                bs += 1
                continue
            ok_end = ch == want_open and bs % 2 == 0 and i + 1 < url_end
            if ok_end and text[i + 1] in _WRAP_NEXT_DELIMS and (
                want_open == '"' or _is_sq_close_split(text, url_start, i, url_end)
            ):
                return i
            bs = 0
        return _find_bare_csv_url_split(text, url_start, url_end)
    depth = 0
    for i in range(url_start, url_end):
        ch = text[i]
        if ch == want_open:
            depth += 1
            continue
        if ch != want_close:
            continue
        if depth > 0:
            depth -= 1
            continue
        if i + 1 < url_end and text[i + 1] in _WRAP_NEXT_DELIMS and (
            want_open != "("
            or text[i + 1] not in ",;:"
            or not _is_paren_userinfo_csv(text, url_start, i, url_end)
        ):
            return i
    return _find_bare_csv_url_split(text, url_start, url_end)


__all__ = [
    "_ACTIVE_ENV_SKIP",
    "_AMBIGUOUS_ENGLISH_WORDS",
    "_find_wrapped_url_close",
    "scan_edq_val",
    "scan_quoted_val",
]
