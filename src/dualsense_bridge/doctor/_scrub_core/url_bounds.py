"""Pure-stdlib O(N) wrapped URL boundary splitter and strict host matcher."""

from __future__ import annotations

import re

_KNOWN_SCHEME_PREFIX_RE = re.compile(
    r"(?:https?|ftp|sftp|ws|wss|file|ssh|ldaps?|smtp|imap|pop3|redis|postgres(?:ql)?"
    r"|mysql|mongodb|amqps?|socks5?|smb|rdp)://",
    re.IGNORECASE,
)
_WRAPPED_URL_CLOSE: dict[str, str] = {
    "[": "]", "{": "}", "(": ")", '"': '"', "'": "'", "`": "`", "|": "|", "«": "»",
    "「": "」", "『": "』", "【": "】", "（": "）", "“": "”", "\u201e": "\u201c", "‘": "’",
}
_WRAP_NEXT_DELIMS = ",;:=]})\"'`|»」』】）”\u201c’"
_PAREN_UI_RE = re.compile(r"[A-Za-z0-9._~%!$&'*+:-]+")
STRICT_HOST_RE = re.compile(
    r"(?:localhost(?::\d{1,5})?|\[[0-9A-Fa-f:.]{2,45}(?:%(?:[\w~.-]|%[0-9A-Fa-f]{2})+)?\](?::\d{1,5})?"
    r"|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?::\d{1,5})?|(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?)",
    re.IGNORECASE,
)
_AFTER_AT_EMAIL_RE = re.compile(r"(?:[A-Za-z0-9-]++\.)++[A-Za-z]{2,}+(?![A-Za-z0-9.:/'?#])")
_BARE_CSV_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]++\.)++[A-Za-z]{2,}+(?![A-Za-z0-9.:/'?#])"
)
_TRAIL_WRAP_PUNCT: frozenset[str] = frozenset(".,;!?:)]}\"'|»」』】）”\u201c’\x01")
_OPEN_CELL_WRAP: frozenset[str] = frozenset("\"'`«「『【（“„‘([")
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
    if STRICT_HOST_RE.fullmatch(before) is not None and (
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
        if STRICT_HOST_RE.fullmatch(host_clean) is None:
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


def _starts_next_cell_token(aft_clean: str) -> bool:
    return (
        _BARE_CSV_EMAIL_RE.match(aft_clean) is not None
        or _KNOWN_SCHEME_PREFIX_RE.match(aft_clean) is not None
        or aft_clean.startswith("mailto:")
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
        if STRICT_HOST_RE.fullmatch(text[host_s:close_i].replace("\x01", "")) is None:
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
            if (
                nxt_i >= url_end
                or _is_wrap_delim_at(text, nxt_i, url_end)
                or (text[nxt_i] == ">" and is_quoted_html_attr_ctx(text, url_start))
            ):
                return i - 1
        bs = 0
    return _find_bare_csv_url_split(text, url_start, url_end)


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
        if STRICT_HOST_RE.fullmatch(text[host_s:close_i].replace("\x01", "")) is None:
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
        if nxt_i < url_end and text[nxt_i] == ">" and is_quoted_html_attr_ctx(text, url_start):
            return i
        if _is_wrap_delim_at(text, nxt_i, url_end) and (
            want_open != "'"
            or _is_sq_close_split(text, i, nxt_i, url_start, url_end, ctx, last_at)
        ):
            return i
        pos = i + 1
    return _find_bare_csv_url_split(text, url_start, url_end)


def _find_bracket_wrap_close(
    text: str, url_start: int, url_end: int, want_open: str, want_close: str,
    ctx: tuple[int, int, int, int, int, int, bool],
) -> int:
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
            want_open != "(" or text[nxt_i] not in ",;:"
            or not _is_paren_userinfo_csv(text, url_start, i, url_end)
        ):
            return i
    return _find_bare_csv_url_split(text, url_start, url_end)


def find_wrapped_url_close(text: str, url_start: int, url_end: int) -> int:
    """Locate the closing delimiter of a wrapped/CSV/HTML/Markdown-table URL in O(N)."""
    htm_s = find_html_url_boundary(text, url_start, url_end)
    if htm_s != -1:
        url_end = htm_s
    if url_start >= 2 and text[url_start - 2 : url_start] == '\\"':
        res = _find_edq_url_close(text, url_start, url_end)
        return res if res != -1 else htm_s
    want_open = text[url_start - 1] if url_start > 0 else ""
    want_close = _WRAPPED_URL_CLOSE.get(want_open)
    if want_close is None:
        res = _find_bare_csv_url_split(text, url_start, url_end)
        return res if res != -1 else htm_s
    ctx = _build_url_span_ctx(text, url_start, url_end, want_close)
    res = (
        _find_sym_wrap_close(text, url_start, url_end, want_open, ctx)
        if want_open in ('"', "'", "`", "|")
        else _find_bracket_wrap_close(text, url_start, url_end, want_open, want_close, ctx)
    )
    return res if res != -1 else htm_s


_HTML_ATTR_OPEN_RE = re.compile(
    r"<[A-Za-z][A-Za-z0-9:_-]{0,31}"
    r"(?:[ \t]+[A-Za-z_][A-Za-z0-9:._-]{0,31}+"
    r"(?:=(?:\"[^\r\n\"]*\"|'[^\r\n']*'|[^\s<>\"']+)|(?!=)))*+"
    r"[ \t]+[A-Za-z][A-Za-z0-9:_-]{0,31}=$"
)


_RFC3986_SCHEME_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-"
)


def is_angle_url_ctx(text: str, pos: int) -> bool:
    """True only when pos immediately follows '<' or a same-line HTML open-tag attribute."""
    if pos <= 0:
        return False
    if text[pos - 1] == "<":
        return True
    if text[pos - 1] != "=":
        return False
    lo = max(0, pos - 4096)
    if (nl := text.rfind("\n", lo, pos)) != -1:
        lo = nl + 1
    if text.rfind("<", lo, pos) == -1:
        return False
    in_q: str | None = None
    for i in range(pos - 1, lo - 1, -1):
        ch = text[i]
        if in_q is not None:
            if ch == in_q:
                in_q = None
            continue
        if ch in ('"', "'"):
            in_q = ch
        elif ch == ">":
            return False
        elif ch == "<":
            return _HTML_ATTR_OPEN_RE.fullmatch(text, i, pos) is not None
    return False


def is_quoted_html_attr_ctx(text: str, pos: int) -> bool:
    """True when pos sits right after the opening quote of an HTML tag attribute."""
    if (
        pos >= 2
        and text[pos - 1] in ('"', "'")
        and text[pos - 2] == "="
        and is_angle_url_ctx(text, pos - 1)
    ):
        return True
    return (
        pos >= 3
        and text[pos - 2 : pos] == '\\"'
        and text[pos - 3] == "="
        and is_angle_url_ctx(text, pos - 2)
    )


_HTML_TAG_TOKEN_RE = re.compile(r"</?[A-Za-z][A-Za-z0-9_-]{0,63}/?>")
_HTML_TAGS_RUN_RE = re.compile(r"(?:</?[A-Za-z][A-Za-z0-9_-]{0,63}/?>)+")


def _tag_delta(tok: str) -> int:
    if tok.endswith("/>"):
        return 0
    return -1 if tok.startswith("</") else 1


def _build_tag_depth_table(s: str, end: int) -> tuple[list[int], list[int], list[int]]:
    starts: list[int] = []
    d_after: list[int] = []
    depth = 0
    for tm in _HTML_TAG_TOKEN_RE.finditer(s, 0, end):
        depth = max(0, depth + _tag_delta(tm.group(0)))
        starts.append(tm.start())
        d_after.append(depth)
    if not starts:
        return starts, d_after, []
    suf_min = [0] * len(d_after)
    cur = d_after[-1]
    for k in range(len(d_after) - 1, -1, -1):
        if d_after[k] < cur:
            cur = d_after[k]
        suf_min[k] = cur
    return starts, d_after, suf_min


def find_html_url_host_at(
    rest: str, *, require_slash: bool = False, stop_at_lt: bool = False
) -> tuple[int, int] | None:
    """O(N) finder for the real '@host[/...]' boundary outside unclosed HTML tags."""
    if "@" not in rest:
        return None
    scan_end = len(rest) if require_slash else rest.rfind("@")
    starts, d_after, suf_min = _build_tag_depth_table(rest, scan_end)
    n_t, ti, pos = len(starts), 0, rest.find("@")
    while pos != -1:
        while ti < n_t and starts[ti] < pos:
            ti += 1
        cur_d = d_after[ti - 1] if ti > 0 else 0
        if not (cur_d > 0 and ti < n_t and suf_min[ti] < cur_d):
            sl = rest.find("/", pos + 1)
            lt_i = rest.find("<", pos + 1) if stop_at_lt else -1
            end_i = sl if lt_i == -1 else (lt_i if sl == -1 else min(sl, lt_i))
            if not require_slash or sl != -1:
                hp = rest[pos + 1 : (len(rest) if end_i == -1 else end_i)]
                if "<" not in hp and ">" not in hp and "@" not in hp and (
                    not require_slash or STRICT_HOST_RE.fullmatch(hp) is not None
                ):
                    return pos, end_i
        pos = rest.find("@", pos + 1)
    return None


def _precompute_url_host_end(s: str) -> tuple[bool, int, int]:
    """O(N) precompute: (bare_host_ok, first_at, cred_host_end) for O(1) boundary checks."""
    first_at = s.find("@")
    auth_end = len(s)
    for sep_c in "/?#<":
        if (idx := s.find(sep_c, 0, auth_end)) != -1:
            auth_end = idx
    bare_ok = (
        auth_end > 0
        and (first_at == -1 or first_at >= auth_end)
        and STRICT_HOST_RE.fullmatch(s[:auth_end]) is not None
    )
    cred_host_end = -1
    if not bare_ok and first_at != -1 and (
        hit := find_html_url_host_at(s, stop_at_lt=True)
    ) is not None:
        at_i, sl_i = hit
        he = len(s) if sl_i == -1 else sl_i
        for sep_c in "?#<":
            if (idx := s.find(sep_c, at_i + 1, he)) != -1:
                he = idx
        if he > at_i + 1 and STRICT_HOST_RE.fullmatch(s[at_i + 1 : he]) is not None:
            cred_host_end = he
    return bare_ok, first_at, cred_host_end


def _host_done_before(lt: int, bare_ok: bool, first_at: int, cred_host_end: int) -> bool:
    if cred_host_end != -1 and cred_host_end <= lt:
        return True
    return bare_ok and (first_at == -1 or first_at >= lt)


def find_html_url_boundary(text: str, url_start: int, url_end: int) -> int:
    """O(N) splitter at HTML tag runs separating a complete URL from another URL/email/path."""
    if text.find("<", url_start, url_end) == -1:
        return -1
    scheme_end = text.find("://", url_start, url_end)
    if scheme_end == -1:
        return -1
    body_s = scheme_end + 3
    first_tm = _HTML_TAGS_RUN_RE.search(text, body_s, url_end)
    if first_tm is None:
        return -1
    win0 = text[first_tm.end() : min(url_end, first_tm.end() + 260)].replace("\x01", "")
    if _KNOWN_SCHEME_PREFIX_RE.match(win0) or win0.startswith("mailto:"):
        return first_tm.start()
    ns = text.find("://", body_s, url_end)
    seg_end = min(url_end, ns + 3) if ns != -1 else url_end
    raw = text[body_s:seg_end]
    raw_c = raw.replace("\x01", "") if "\x01" in raw else raw
    bare_ok, first_at, cred_he = _precompute_url_host_end(raw_c)
    depth = 0
    for tm in _HTML_TAGS_RUN_RE.finditer(raw):
        lt, after_tags = tm.start(), tm.end()
        win = raw[after_tags : after_tags + 260].replace("\x01", "")
        if _KNOWN_SCHEME_PREFIX_RE.match(win) or win.startswith("mailto:"):
            return body_s + lt
        lt_c = lt if raw_c is raw else lt - raw.count("\x01", 0, lt)
        if _BARE_CSV_EMAIL_RE.match(win) is not None and _host_done_before(
            lt_c, bare_ok, first_at, cred_he
        ):
            return body_s + lt
        if (
            depth == 0 and tm.group(0).startswith("</")
            and (not win or win[0] in "/?#")
            and _host_done_before(lt_c, bare_ok, first_at, cred_he)
        ):
            return body_s + lt
        for sub in _HTML_TAG_TOKEN_RE.finditer(tm.group(0)):
            depth = max(0, depth + _tag_delta(sub.group(0)))
    return -1


def angle_url_gt_cut(text: str, val_start: int, raw: str) -> int | None:
    """Return index of closing '>' in raw when val_start sits inside an HTML/angle URL."""
    if ">" not in raw or (gt := raw.find(">")) <= 0 or "<" in raw[:gt]:
        return None
    scan_lo = max(0, val_start - 4096)
    tok_lo = max(
        scan_lo,
        text.rfind(" ", scan_lo, val_start) + 1,
        text.rfind("\t", scan_lo, val_start) + 1,
        text.rfind("\n", scan_lo, val_start) + 1,
        text.rfind("\r", scan_lo, val_start) + 1,
    )
    if (url_s := text.rfind("://", tok_lo, val_start)) == -1:
        return None
    while url_s > tok_lo and text[url_s - 1] in _RFC3986_SCHEME_CHARS:
        url_s -= 1
    return gt if is_angle_url_ctx(text, url_s) else None


def _scrub_complete_url_chunk(scheme: str, seg: str) -> str:
    if "@" not in seg:
        return f"{scheme}{seg}"
    if "<" in seg:
        full_seg = f"{scheme}{seg}"
        b = find_html_url_boundary(full_seg, 0, len(full_seg))
        if b > len(scheme):
            cut = b - len(scheme)
            return f"{_scrub_complete_url_chunk(scheme, seg[:cut])}{seg[cut:]}"
    if "<" not in seg:
        auth, sep, tail = seg.partition("/")
        if "@" in auth:
            return f"{scheme}<redacted>@{auth.rsplit('@', 1)[1]}{sep}{tail}"
        return f"{scheme}{seg}"
    if (hit := find_html_url_host_at(seg)) is not None:
        return f"{scheme}<redacted>@{seg[hit[0] + 1 :]}"
    return f"{scheme}<redacted>@{seg.rsplit('@', 1)[1]}"


def _email_after_tag(body: str, after_tags: int, last_at: int, after_at: str) -> bool:
    if after_tags > last_at:
        tail = body[after_tags:]
        return len(tail) <= 128 and _BARE_CSV_EMAIL_RE.match(f"{tail}@{after_at}") is not None
    return _BARE_CSV_EMAIL_RE.match(body, after_tags) is not None


def _scrub_single_html_cred_chunk(scheme: str, body: str, after_at: str) -> str | None:
    if "<" not in body:
        auth, sep, tail = body.partition("/")
        if sep and "@" not in auth:
            return f"{scheme}{body}@"
        if sep and "@" in auth:
            return f"{scheme}<redacted>@{auth.rsplit('@', 1)[1]}{sep}{tail}@"
        return None
    bare_ok, first_at, cred_he = _precompute_url_host_end(body)
    last_at, n_b, depth = body.rfind("@"), len(body), 0
    for tm in _HTML_TAGS_RUN_RE.finditer(body):
        lt, after_tags = tm.start(), tm.end()
        if _host_done_before(lt, bare_ok, first_at, cred_he):
            is_close_sep = (
                depth == 0 and tm.group(0).startswith("</")
                and after_tags < n_b and body[after_tags] in "/?#"
            )
            if is_close_sep or _email_after_tag(body, after_tags, last_at, after_at):
                return f"{_scrub_complete_url_chunk(scheme, body[:lt])}{body[lt:]}@"
        for sub in _HTML_TAG_TOKEN_RE.finditer(tm.group(0)):
            depth = max(0, depth + _tag_delta(sub.group(0)))
    if "@" in body and "/" in body and (hit := find_html_url_host_at(body, require_slash=True)):
        return f"{scheme}<redacted>@{body[hit[0] + 1 :]}@"
    return None


def split_html_url_creds(scheme: str, body: str, full: str, after_at: str = "") -> str | None:
    """O(N) HTML-tag URL multi-chain scrubber, boundary splitter & '/@mention' resolver."""
    if "<" not in body:
        return None
    splits: list[tuple[int, int, str]] = []
    for tm in _HTML_TAGS_RUN_RE.finditer(body):
        if (sm := _KNOWN_SCHEME_PREFIX_RE.match(body, tm.end())) is not None:
            splits.append((tm.start(), sm.end(), sm.group(0)))
    if not splits:
        return _scrub_single_html_cred_chunk(scheme, body, after_at)
    parts: list[str] = []
    cur_scheme, cur_start = scheme, 0
    for tag_s, next_body_s, next_scheme in splits:
        parts.append(_scrub_complete_url_chunk(cur_scheme, body[cur_start:tag_s]))
        parts.append(body[tag_s : next_body_s - len(next_scheme)])
        cur_scheme, cur_start = next_scheme, next_body_s
    last_body = body[cur_start:]
    last_res = _scrub_single_html_cred_chunk(cur_scheme, last_body, after_at)
    parts.append(last_res if last_res is not None else f"{cur_scheme}<redacted>@")
    return "".join(parts)


__all__ = [
    "STRICT_HOST_RE", "angle_url_gt_cut", "find_html_url_boundary", "find_html_url_host_at",
    "find_wrapped_url_close", "is_angle_url_ctx", "is_quoted_html_attr_ctx",
    "split_html_url_creds",
]
