"""O(N) ANSI/ZWSP/control obfuscation normalizer with O(1) glue-boundary recovery."""

from __future__ import annotations

import ipaddress
import re

_IPV6_BODY = r"(?:[0-9A-Fa-f]{0,4}:){2,8}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4})"
_ANSI_ESC_PAT = (
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b\r\n]*(?:\x07|\x1b\\)?|[@-Z\\-_])"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x9d[^\x9c\x07\r\n]*(?:\x9c|\x07)?"
)
_ANSI_ESC_RE = re.compile(_ANSI_ESC_PAT)
_ZW_BIDI_PAT = r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]"
_ZW_BIDI_RE = re.compile(_ZW_BIDI_PAT + "+")
_ESCAPE_OR_ZW_RE = re.compile(rf"(?:{_ANSI_ESC_PAT}|{_ZW_BIDI_PAT})+")
_CTRL_SPACE_RE = re.compile(
    r"(?:[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]|\r(?!\n))+"
)
_OBF_STRIP_RE = re.compile(
    rf"(?:{_ANSI_ESC_PAT}|{_ZW_BIDI_PAT}"
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]|\r(?!\n))+"
)
_LINE_BREAK_CTRL_RE = re.compile(r"[\x85\u2028\u2029]")
_ASCII_WS_RE = re.compile(r"[ \t\r\n]")
_USERINFO_STOP_RE = re.compile(r"[ \t\r\n/?#]")
_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")
_KNOWN_URL_SCHEMES: frozenset[str] = frozenset(
    {
        "http", "https", "ftp", "sftp", "ws", "wss", "file", "ssh", "ldap", "ldaps",
        "smtp", "imap", "pop3", "redis", "postgres", "postgresql", "mysql", "mongodb",
        "amqp", "amqps", "socks", "socks5", "smb", "rdp",
    }
)
_KNOWN_SCHEME_PREFIX_RE = re.compile(
    r"^(?:https?|ftp|sftp|ws|wss|file|ssh|ldaps?|smtp|imap|pop3|redis|postgres(?:ql)?"
    r"|mysql|mongodb|amqps?|socks5?|smb|rdp)://",
    re.IGNORECASE,
)
_SYS_WIN_ROOT = r"(?:Device|SystemRoot|Users|Windows|ProgramData|Program Files(?: \(x86\))?)"
_CUT_PATH_START_RE = re.compile(
    rf"^'?(?:[A-Za-z]:(?:\\\\|[\\/]|[^\\/\r\n\s\"',;:|<>?*]+(?:\\\\|[\\/]))"
    r"|/(?:Users|home|mnt/[a-z])/"
    r"|~[\\/]"
    rf"|\\\\\\\\(?:[?.]\\\\|{_SYS_WIN_ROOT}\\\\|[^\\\r\n\s\"',;:|<>?*]+\\\\)"
    rf"|\\\\(?:[?.]\\|{_SYS_WIN_ROOT}\\|\?\?\\|[^\\\r\n\s\"',;:|<>?*]+\\)"
    rf"|\\(?:{_SYS_WIN_ROOT}|\?\?)\\"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%[\\/])",
    re.IGNORECASE,
)
_CUT_UNC_SLASH_RE = re.compile(r"^//([^/\r\n\s\"',;:|<>?*]+)/")
_KV_KEY_WORD = (
    r"(?:(?>(?:(?:[A-Za-z0-9_.-]{1,32}/)?[A-Za-z0-9_.-]{0,32}?"
    r"(?:serial|api[ \t\u00a0_-]?key|token|password|passwd|secret"
    r"|private[ \t\u00a0_-]?key|privatekey|cookie|credential"
    r"|(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z])(?=[A-Z])))(?:s/n|s_n|sn|pwd)(?![A-Za-z]))"
    r"[A-Za-z0-9_.-]{0,32}+))|serial(?:[\s_-]?(?:no|num|number))?|s/n|sn)"
)
_PROSE_COLON_START_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}:[ \t]")
_MAC_KV_WORD = (
    r"(?>(?:[A-Za-z0-9_-]{0,48}?(?:(?<![Hh])|(?<=[tcswTCSW][Hh]))(?<!tar)(?<!su)"
    r"mac(?!_?[Oo][Ss][0-9]{0,3}(?![A-Za-z0-9]))"
    r"(?:s(?![A-Za-z])|[ \t\u00a0_-]?addr(?:ess(?:es)?|s)?)?(?:[0-9]{1,3})?"
    r"(?:[_-][A-Za-z0-9_-]{1,48}+|(?-i:[A-Z][A-Za-z0-9_-]{0,48}+))?))"
)
_ANY_KV_KEY = rf"(?:{_KV_KEY_WORD}|{_MAC_KV_WORD})"
_ANY_Q_KV_KEY = (
    r"(?>(?:[A-Za-z0-9_./ \t\u00a0-]{0,48}?(?:serial|api[ \t\u00a0_-]?key|token|password|passwd"
    r"|secret|private[ \t\u00a0_-]?key|privatekey|cookie|credential"
    r"|(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z])(?=[A-Z])))(?:s/n|s_n|sn|pwd)(?![A-Za-z])"
    r"|(?:(?<![Hh])|(?<=[tcswTCSW][Hh]))(?<!tar)(?<!su)"
    r"mac(?!_?[Oo][Ss][0-9]{0,3}(?![A-Za-z0-9]))"
    r"(?:s(?![A-Za-z])|[ \t\u00a0_-]?addr(?:ess(?:es)?|s)?)?(?:[0-9]{1,3})?)"
    r"[A-Za-z0-9_./ \t\u00a0-]{0,48}+)|sn)"
)
_CUT_SECRET_START_RE = re.compile(
    rf"^(?:[{{(\[]?(?:Bearer[ \t\u00a0]"
    rf"|(?:[\"']|\\\")?(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)(?:[\"']|\\\")?\s*[:=]"
    rf"|(?:[\"']|\\\"){_ANY_Q_KV_KEY}(?:[\"']|\\\")\s*[:=#]"
    rf"|{_ANY_KV_KEY}\s*[:=#])"
    r"|(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}|sk-[A-Za-z0-9_-]{6,}"
    r"|(?:BTH(?:ENUM|HFENUM|LE(?:DEVICE)?|MODEM)?|USB|HID)[\\#]"
    r"|(?:https?|ftp|sftp|ws|wss|file|ssh|ldaps?|smtp|imap|pop3|redis|postgres(?:ql)?"
    r"|mysql|mongodb|amqps?|socks5?|smb|rdp)://)",
    re.IGNORECASE,
)
_CUT_URL_HEADER_BREAK_RE = re.compile(
    rf"[{{(\[]?(?:Bearer[ \t\u00a0]"
    rf"|(?:[\"']|\\\")?(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)"
    r"(?:[\"']|\\\")?[ \t\u00a0]*[:=][ \t\u00a0]?"
    rf"|(?:(?:[\"']|\\\"){_ANY_Q_KV_KEY}(?:[\"']|\\\")|{_ANY_KV_KEY})[ \t\u00a0]*[:=#]"
    r"(?:[ \t\u00a0]|[\"']|\\\"|[{(\[]))",
    re.IGNORECASE,
)
_ACTIVE_KV_TIGHT_RE = re.compile(
    rf"""^(?:\\?"|')?{_KV_KEY_WORD}(?:\\?"|')?[ \t\u00a0]*[:=#][ \t\u00a0]*[^"',;)\s&}}]+$""",
    re.IGNORECASE,
)
_ACTIVE_KV_BEFORE_VAL_RE = re.compile(
    rf"""(?:^|[\s,;&({{\[|"'?</])(?:\\?"|')?{_KV_KEY_WORD}"""
    r"""(?:\\?"|')?[ \t\u00a0]*[:=#][ \t\u00a0]+$""",
    re.IGNORECASE,
)
_CUT_KV_COLON_END_RE = re.compile(
    rf"""(?:^|[\s,;&({{\[|"'?</])(?:\\?"|')?{_KV_KEY_WORD}"""
    r"""(?:\\?"|')?[ \t\u00a0]*[:=#][ \t\u00a0]*$""",
    re.IGNORECASE,
)
_CUT_BEARER_END_RE = re.compile(r"(?<![A-Za-z0-9_])Bearer$", re.IGNORECASE)
_CUT_ANY_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]{0,20})://")
_CUT_SCHEME_TAIL_RE = re.compile(r"^[A-Za-z0-9+.-]{0,20}://")
_CUT_IPV4_START_RE = re.compile(r"^(((\d{1,3})\.)(?:\d{1,3}\.){2}\d{1,3})(?![0-9.])")
_CUT_MAC_START_RE = re.compile(
    r"^(?:(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f.])"
    r"|(?:[0-9A-Fa-f]{2}([:-])){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f]))"
)
_CUT_IPV6_START_RE = re.compile(rf"^({_IPV6_BODY})")
_CUT_IPV4_END_RE = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}(\d{1,3}))(?::(\d{1,5}))?$")
_CUT_MAC_END_RE = re.compile(
    r"(?:(?<![0-9A-Fa-f.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}"
    r"|(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}([:-])){5}[0-9A-Fa-f]{2})$"
)
_CUT_IPV6_END_RE = re.compile(rf"(?<![0-9A-Fa-f:])({_IPV6_BODY})$")
_CUT_EMAIL_END_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.([A-Za-z]{2,})$")
_CUT_GH_TOK_END_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}$")
_URL_SCHEME_START_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{0,20}://")
_RIGHT_WORD_RE = re.compile(r"^[A-Za-z0-9_]{1,24}")


def _hex_run_len(text: str, pos: int, step: int, min_left: int = 0) -> int:
    cnt, n = 0, len(text)
    while min_left <= pos < n and text[pos] in _HEX_CHARS and cnt < 5:
        cnt += 1
        pos += step
    return cnt


def _is_valid_ipv6_str(cand: str) -> bool:
    try:
        ipaddress.IPv6Address(cand)
        return True
    except ValueError:
        return False


def _right_unc_slash_glued(
    s: str, c: int, prev_ch: str, right: str, min_left: int = 0
) -> bool:
    m = _CUT_UNC_SLASH_RE.match(right)
    if m is None:
        return False
    if prev_ch != ":":
        return True
    if "@" in m.group(1):
        return False
    j = c - 2
    while j >= min_left and (s[j].isalnum() or s[j] in ("+", ".", "-")) and (c - j) <= 24:
        j -= 1
    return s[j + 1 : c - 1].lower() not in _KNOWN_URL_SCHEMES


def _right_ipv4_glued(s: str, c: int, right: str, min_left: int = 0) -> bool:
    m = _CUT_IPV4_START_RE.match(right)
    if m is None:
        return False
    try:
        ipaddress.IPv4Address(m.group(1))
    except ValueError:
        return False
    j = c - 1
    while j >= min_left and s[j].isdigit() and (c - j) <= 4:
        j -= 1
    left_digs = s[j + 1 : c]
    before = s[j] if j >= min_left else ""
    return (
        not left_digs
        or before.isalpha()
        or before in ("_", ".")
        or int(left_digs + m.group(3)) > 255
    )


def _right_scheme_glued(
    s: str, c: int, prev_ch: str, right: str, min_left: int = 0
) -> bool:
    sm = _CUT_ANY_SCHEME_RE.match(right)
    if sm is None or not (prev_ch.isalnum() or prev_ch in ("+", ".", "-")):
        return False
    j = c - 1
    while j >= min_left and (s[j].isalnum() or s[j] in ("+", ".", "-")) and (c - j) <= 24:
        j -= 1
    first_ch = s[j + 1] if j + 1 < c else ""
    return (c - 1 - j) + len(sm.group(1)) > 21 or not first_ch.isalpha()


def _right_ipv6_glued(
    s: str, c: int, prev_ch: str, right: str, min_left: int = 0
) -> bool:
    v6m = _CUT_IPV6_START_RE.match(right)
    if v6m is None or not _is_valid_ipv6_str(v6m.group(1)):
        return False
    if prev_ch == ":":
        return c - min_left < 2 or (s[c - 2] not in _HEX_CHARS and s[c - 2] != ":")
    l_hex, r_hex = _hex_run_len(s, c - 1, -1, min_left), _hex_run_len(s, c, 1)
    return l_hex == 0 or l_hex + r_hex > 4


def _cut_needs_right_space(
    s: str,
    c: int,
    prev_ch: str,
    active_lows: tuple[str, ...],
    *,
    cut_set: frozenset[int] = frozenset(),
    min_left: int = 0,
) -> bool:
    if not (prev_ch.isalnum() or prev_ch in ("_", "-", ".", ":", "~")):
        return False
    right = s[c : c + 64]
    if (c + 6) in cut_set and right[:6].lower() == "bearer":
        return True
    if not right.isalnum():
        if _CUT_PATH_START_RE.match(right) or _CUT_SECRET_START_RE.match(right):
            return True
        if _right_unc_slash_glued(s, c, prev_ch, right, min_left) or _right_ipv4_glued(
            s, c, right, min_left
        ):
            return True
        if prev_ch not in (":", "-") and _CUT_MAC_START_RE.match(right):
            return True
        if _right_scheme_glued(s, c, prev_ch, right, min_left) or _right_ipv6_glued(
            s, c, prev_ch, right, min_left
        ):
            return True
    return bool(active_lows and any(right.lower().startswith(tok) for tok in active_lows))


def _left_ipv4_glued(s: str, c: int, left: str, next_ch: str) -> bool:
    v4m = _CUT_IPV4_END_RE.search(left)
    if v4m is None:
        return False
    try:
        ipaddress.IPv4Address(v4m.group(1))
    except ValueError:
        return False
    port = v4m.group(3)
    if port is not None:
        if next_ch.isalpha() or next_ch == "_":
            return True
        if next_ch.isdigit():
            k = c
            while k < len(s) and s[k].isdigit() and (k - c) < 6:
                k += 1
            after = s[k] if k < len(s) else ""
            return int(port + s[c:k]) > 65535 or after.isalpha() or after == "_"
        return False
    if next_ch == ".":
        return c + 1 < len(s) and s[c + 1].isdigit()
    if next_ch.isdigit():
        k = c
        while k < len(s) and s[k].isdigit() and (k - c) < 4:
            k += 1
        after = s[k] if k < len(s) else ""
        return int(v4m.group(2) + s[c:k]) > 255 or after.isalpha() or after == "_"
    return next_ch.isalpha() or next_ch == "_"


def _left_ipv6_glued(
    s: str, c: int, left: str, next_ch: str, min_left: int = 0
) -> bool:
    if ":" not in left:
        return False
    v6m = _CUT_IPV6_END_RE.search(left)
    if v6m is None or not _is_valid_ipv6_str(v6m.group(1)):
        return False
    if next_ch == ":":
        if left.endswith(":"):
            return False
        after_hex = _hex_run_len(s, c + 1, 1)
        nxt_after = s[c + 1] if c + 1 < len(s) else ""
        return (not nxt_after) or (nxt_after not in _HEX_CHARS) or after_hex > 4
    if next_ch == ".":
        return c + 1 < len(s) and s[c + 1] in _HEX_CHARS
    if not next_ch.isalnum():
        return False
    l_hex, r_hex = _hex_run_len(s, c - 1, -1, min_left), _hex_run_len(s, c, 1)
    return next_ch not in _HEX_CHARS or l_hex + r_hex > 4


def _left_email_glued(s: str, c: int, left: str, next_ch: str) -> bool:
    if not (next_ch.isalnum() and "@" in left):
        return False
    em = _CUT_EMAIL_END_RE.search(left)
    if em is None:
        return False
    wm = _RIGHT_WORD_RE.match(s[c : c + 24])
    w = wm.group(0) if wm is not None else ""
    return any(ch.isdigit() for ch in w) or (len(em.group(1)) >= 3 and len(w) >= 2)


def _cut_needs_left_space(
    s: str, c: int, next_ch: str, active_lows: tuple[str, ...], *, min_left: int = 0
) -> bool:
    left = s[max(min_left, c - 64) : c]
    if next_ch not in " \t\r\n,;)\"'}" and _CUT_BEARER_END_RE.search(left):
        return True
    if not (next_ch.isalnum() or next_ch in ("_", ".", "-", ":")):
        return False
    if not left.isalnum():
        if _left_ipv4_glued(s, c, left, next_ch):
            return True
        if _CUT_MAC_END_RE.search(left) and (
            next_ch.isalnum() or (next_ch == "." and c + 1 < len(s) and s[c + 1] in _HEX_CHARS)
        ):
            return True
        if _left_ipv6_glued(s, c, left, next_ch, min_left):
            return True
        if next_ch == "-" and _CUT_GH_TOK_END_RE.search(left):
            return True
        if _left_email_glued(s, c, left, next_ch):
            return True
    return bool(
        next_ch.isalnum() and active_lows and any(left.lower().endswith(t) for t in active_lows)
    )


_WS_ANY_RE = re.compile(r"[ \t\u00a0]")
_URL_STOP_RE = re.compile(r"[\s<>]")


def _quote_has_url_stop(text: str, start: int, mode: str, limit: int) -> bool:
    i, bs, mod, step = (start + 2, 0, 4, 1) if mode == "edq" else (start + 1, 0, 2, 0)
    q = '"' if mode == "edq" else mode
    while i < limit and text[i] != "\r":
        ch = text[i]
        if ch.isspace() or ch in "<>":
            return True
        if ch == "\\":
            bs += 1
        elif ch == q and bs % mod == step:
            return False
        else:
            bs = 0
        i += 1
    return False


def _container_has_url_stop(text: str, start: int, mode: str, limit: int) -> bool:
    close_ch = "}" if mode == "{" else ("]" if mode == "[" else ")")
    depth, in_q, bs = 1, "", 0
    for i in range(start + 1, limit):
        ch = text[i]
        if ch == "\r":
            return False
        if ch.isspace() or ch in "<>":
            return True
        if in_q:
            in_q = "" if (ch == in_q and bs % 2 == 0) else in_q
            bs = bs + 1 if ch == "\\" else 0
            continue
        if ch in ('"', "'"):
            in_q = ch
        elif ch in (mode, close_ch):
            depth += 1 if ch == mode else -1
            if depth == 0:
                return False
    return False


def _delim_val_has_url_stop(text: str, start: int, *, mode: str) -> bool:
    """O(1)-early-exit check: returns True as soon as whitespace or < / > appears inside value."""
    eol = text.find("\n", start)
    limit = len(text) if eol == -1 else eol
    if mode in ("edq", '"', "'"):
        return _quote_has_url_stop(text, start, mode, limit)
    return _container_has_url_stop(text, start, mode, limit)


def _hdr_eq_val_has_space(text: str, m: re.Match[str], matched: str) -> bool:
    vpos = m.end()
    if matched.endswith('\\"'):
        return _delim_val_has_url_stop(text, vpos - 2, mode="edq")
    if matched[-1] in ('"', "'", "{", "[", "("):
        return _delim_val_has_url_stop(text, vpos - 1, mode=matched[-1])
    if text.startswith('\\"', vpos):
        return _delim_val_has_url_stop(text, vpos, mode="edq")
    if vpos < len(text) and text[vpos] in ('"', "'", "{", "[", "("):
        return _delim_val_has_url_stop(text, vpos, mode=text[vpos])
    eol = text.find("\n", vpos)
    line = text[vpos : (min(eol, vpos + 4096) if eol != -1 else vpos + 4096)]
    low = matched.lower()
    if "cookie" in low:
        return ";" in line
    if "authorization" in low:
        ws_m = _WS_ANY_RE.search(line)
        if ws_m is None:
            return False
        after = line[ws_m.end() :].lstrip(" \t\u00a0")
        return bool(after) and not after.upper().startswith("HTTP/")
    return False


def _is_url_hdr_break(
    text: str, pos: int, prev_ch: str, *, no_stop_until: list[int] | None = None
) -> bool:
    m = _CUT_URL_HEADER_BREAK_RE.match(text, pos)
    if m is None:
        return False
    if prev_ch not in ("?", "&", "=", "#"):
        return True
    matched = m.group(0)
    if (
        ":" in matched
        or matched[0] in ("{", "(", "[", '"', "'", "\\")
        or any(ch in matched for ch in (" ", "\t", "\u00a0"))
    ):
        return True
    if no_stop_until is not None and pos < no_stop_until[0]:
        return False
    res = _hdr_eq_val_has_space(text, m, matched)
    if not res and no_stop_until is not None:
        eol = text.find("\n", pos)
        end = len(text) if eol == -1 else eol
        if _URL_STOP_RE.search(text, pos, end) is None:
            no_stop_until[0] = end
    return res


def _is_url_break_header(tok: str, seg_with_ws: str, prev_ch: str) -> bool:
    if not tok:
        return True
    if seg_with_ws.isalnum():
        return False
    if _URL_SCHEME_START_RE.match(tok) or tok.startswith(("/Users/", "/home/", "/mnt/")):
        return True
    if _is_url_hdr_break(seg_with_ws, 0, prev_ch):
        return True
    if prev_ch in ("?", "&", "=", "#"):
        return False
    return _CUT_SECRET_START_RE.match(seg_with_ws) is not None


def _head_has_url_sig(head: str, flow_sig: bool) -> bool:
    if any(ch in head for ch in "@#&"):
        return True
    return ("?" in head[:-1]) or (head.endswith("?") and flow_sig)


def _compute_break_lookahead(
    segs: list[str], kinds: list[int], *, url_mode: bool
) -> tuple[list[bool], list[bool], list[bool], list[bool]]:
    m = len(kinds)
    has_at, has_sig, not_hdr, not_prose = [False] * m, [False] * m, [False] * m, [False] * m
    next_at, next_sig, next_tok = False, False, ""
    prev_chars = [""] * m
    last_ch = ""
    for i in range(m):
        if segs[i]:
            last_ch = segs[i][-1]
        prev_chars[i] = last_ch
    for i in range(m - 1, -1, -1):
        seg = segs[i + 1]
        ws_m = _ASCII_WS_RE.search(seg)
        head = seg if ws_m is None else seg[: ws_m.start()]
        ui_m = _USERINFO_STOP_RE.search(seg)
        ui_head = seg if ui_m is None else seg[: ui_m.start()]
        flow_at, flow_sig = ui_m is None, ws_m is None
        cur_tok = (head[:64] + next_tok)[:64] if flow_sig else head[:64]
        seg_ws = seg[:4096] if ws_m is not None else cur_tok
        is_hdr = _is_url_break_header(cur_tok, seg_ws, prev_chars[i])
        not_hdr[i] = not is_hdr
        not_prose[i] = bool(head) and _PROSE_COLON_START_RE.match(seg[:40]) is None
        if is_hdr:
            cur_at, cur_sig = False, False
        else:
            cur_at = ("@" in ui_head) or (flow_at and next_at)
            local_sig = _head_has_url_sig(head, flow_sig)
            starts_cont = bool(cur_tok) and (
                cur_tok[0] in ("?", "#", "&", "=") or (cur_tok[0] == "/" and kinds[i] == 1)
            )
            cur_sig = local_sig or (flow_sig and next_sig) or starts_cont
        has_at[i], has_sig[i] = cur_at, cur_sig
        next_at, next_sig = cur_at, cur_sig
        next_tok = "" if (kinds[i] != 0) else cur_tok
    return has_at, has_sig, not_hdr, not_prose


def _extract_rel_url_state(text: str) -> tuple[bool, bool]:
    q_pos = text.find("?")
    limit = len(text) if q_pos == -1 else q_pos
    for idx in range(limit):
        if text[idx] == "/" and (idx == 0 or text[idx - 1] in "'\"([=:\x01"):
            return True, q_pos != -1
    if q_pos != -1 and (q_pos == 0 or text[q_pos - 1] in "'\"([=:\x01"):
        return True, True
    return False, False


def _update_url_state(
    seg: str, in_url: bool, in_userinfo: bool, in_rel_tok: bool, in_qf: bool, tail3: str
) -> tuple[bool, bool, bool, bool, str]:
    ws_m = _ASCII_WS_RE.search(seg)
    if ws_m is not None:
        idx = max(seg.rfind(" "), seg.rfind("\t"), seg.rfind("\r"), seg.rfind("\n"))
        after = seg[idx + 1 :]
        if "://" in after:
            post = after.rsplit("://", 1)[1]
            qf = "?" in post or "#" in post
            return True, not any(c in post for c in "/?#@"), False, qf, after[-3:]
        rel_tok, rel_qf = _extract_rel_url_state(after)
        return False, False, rel_tok, rel_qf, after[-3:]
    joined = tail3 + seg
    s_idx = joined.rfind("://")
    if s_idx != -1:
        post = joined[s_idx + 3 :]
        qf = "?" in post or "#" in post
        return True, not any(c in post for c in "/?#@"), False, qf, joined[-3:]
    if not in_url and not in_rel_tok:
        rel_tok, rel_qf = _extract_rel_url_state(joined)
        if rel_tok:
            return False, False, True, rel_qf, joined[-3:]
    if in_url:
        if in_userinfo and any(c in seg for c in "/?#@"):
            in_userinfo = False
        if "?" in seg or "#" in seg:
            in_qf = True
    elif in_rel_tok and "?" in seg:
        in_qf = True
    return in_url, in_userinfo, in_rel_tok, in_qf, joined[-3:]


def _tokenize_obf(text: str) -> tuple[list[str], list[int]]:
    segs: list[str] = []
    kinds: list[int] = []
    cursor = 0
    for m in _OBF_STRIP_RE.finditer(text):
        segs.append(text[cursor : m.start()])
        span = m.group(0)
        if _LINE_BREAK_CTRL_RE.search(span) is not None:
            kinds.append(2)
        elif "\x0b" in span or "\x0c" in span or "\r" in span:
            kinds.append(1)
        else:
            kinds.append(0)
        cursor = m.end()
    segs.append(text[cursor:])
    return segs, kinds


def _collapse_obf_with_cuts(text: str, *, url_mode: bool = False) -> tuple[str, list[int]]:
    segs, kinds = _tokenize_obf(text)
    if not any(kinds):
        cuts: list[int] = []
        col_len = 0
        for i in range(len(kinds)):
            col_len += len(segs[i])
            if col_len > 0 and (not cuts or cuts[-1] != col_len):
                cuts.append(col_len)
        return "".join(segs), cuts
    has_at, has_sig, not_hdr, not_prose = _compute_break_lookahead(segs, kinds, url_mode=url_mode)
    chunks: list[str] = []
    cuts, col_len = [], 0
    in_url, in_userinfo, in_rel_tok, in_qf, tail3, last_ch = False, False, False, False, "", ""
    for i, k in enumerate(kinds):
        seg = segs[i]
        if seg:
            chunks.append(seg)
            col_len += len(seg)
            last_ch = seg[-1]
            in_url, in_userinfo, in_rel_tok, in_qf, tail3 = _update_url_state(
                seg, in_url, in_userinfo, in_rel_tok, in_qf, tail3
            )
        url_cont = (
            ((in_url or in_rel_tok) and has_sig[i])
            or (in_qf and last_ch in ("?", "&", "#", "=") and not_hdr[i])
            or (in_qf and k == 1 and not_hdr[i] and not_prose[i])
        )
        if k == 0 or (in_userinfo and has_at[i]) or (url_mode and url_cont):
            if col_len > 0 and (not cuts or cuts[-1] != col_len):
                cuts.append(col_len)
        else:
            chunks.append(" ")
            col_len += 1
            in_url, in_userinfo, in_rel_tok, in_qf = False, False, False, False
            tail3, last_ch = "", " "
    if segs[-1]:
        chunks.append(segs[-1])
    return "".join(chunks), cuts


def _tok_is_bearer_prefix(s: str, tok_start: int, min_left: int = 0) -> bool:
    if tok_start <= min_left or s[tok_start - 1] not in (" ", "\t", "\u00a0"):
        return False
    j = tok_start - 1
    while j >= min_left and s[j] in (" ", "\t", "\u00a0"):
        j -= 1
    if j < min_left + 5:
        return False
    return _CUT_BEARER_END_RE.search(s[max(min_left, j - 6) : j + 1]) is not None


def _tok_is_spaced_kv_prefix(s: str, tok_start: int, min_left: int = 0) -> bool:
    if tok_start <= min_left or s[tok_start - 1] not in (" ", "\t", "\u00a0"):
        return False
    if tok_start < len(s) and s[tok_start] in ('"', "'"):
        return False
    return (
        _ACTIVE_KV_BEFORE_VAL_RE.search(s[max(min_left, tok_start - 64) : tok_start]) is not None
    )


def _compute_cut_userinfo_at_ahead(s: str, cuts: list[int]) -> list[bool]:
    res = [False] * len(cuts)
    scan = len(s) - 1
    seen_at = False
    for idx in range(len(cuts) - 1, -1, -1):
        c = cuts[idx]
        while scan >= c:
            ch = s[scan]
            if ch in (" ", "\t", "\r", "\n", "/", "?", "#"):
                seen_at = False
            elif ch == "@":
                seen_at = True
            scan -= 1
        res[idx] = seen_at
    return res


def _is_kv_seg_start(s: str, seg_start: int, c: int, min_left: int = 0) -> bool:
    head = s[seg_start : min(c, seg_start + 96)]
    if not head.isalnum() and _ACTIVE_KV_TIGHT_RE.match(head) is not None:
        return True
    if seg_start > min_left and s[seg_start - 1] in (" ", "\t", "\u00a0"):
        j = seg_start - 2
        lim = max(min_left, seg_start - 16)
        while j >= lim and (s[j].isalnum() or s[j] in ("_", "-")):
            j -= 1
        wide = s[j + 1 : min(c, j + 97)]
        return not wide.isalnum() and _ACTIVE_KV_TIGHT_RE.match(wide) is not None
    return False


def _should_split_cut(
    s: str,
    c: int,
    *,
    in_userinfo_prot: bool,
    in_secret_tok: bool,
    active_lows: tuple[str, ...],
    cut_set: frozenset[int],
    min_left: int = 0,
) -> bool:
    prev_ch, next_ch = s[c - 1], s[c]
    if prev_ch in (" ", "\t", "\r", "\n") or next_ch in (" ", "\t", "\r", "\n"):
        return False
    right = s[c : c + 64]
    if in_userinfo_prot:
        return bool(
            _CUT_ANY_SCHEME_RE.match(right)
            or _CUT_URL_HEADER_BREAK_RE.match(right)
            or _CUT_PATH_START_RE.match(right)
            or _right_unc_slash_glued(s, c, prev_ch, right, min_left)
        )
    if in_secret_tok:
        return bool(
            _CUT_ANY_SCHEME_RE.match(right)
            or _CUT_SECRET_START_RE.match(right)
            or _CUT_PATH_START_RE.match(right)
            or _right_unc_slash_glued(s, c, prev_ch, right, min_left)
        )
    return _cut_needs_right_space(
        s, c, prev_ch, active_lows, cut_set=cut_set, min_left=min_left
    ) or _cut_needs_left_space(s, c, next_ch, active_lows, min_left=min_left)


def _advance_tok_scan(
    s: str, scan_i: int, target: int, state: tuple[int, int, bool, bool, bool, bool], min_left: int
) -> tuple[int, int, bool, bool, bool, bool]:
    tok_start, seg_start, has_scheme, in_ui, bearer_ok, spaced_kv = state
    n_s = len(s)
    while scan_i < target:
        ch = s[scan_i]
        if ch in (" ", "\t", "\r", "\n", "\u00a0"):
            tok_start = scan_i + 1
            seg_start = tok_start
            has_scheme, in_ui = False, False
            bearer_ok = _tok_is_bearer_prefix(s, tok_start, min_left)
            spaced_kv = _tok_is_spaced_kv_prefix(s, tok_start, min_left)
            scan_i += 1
            continue
        if (
            ch in "(,;{[&|?<"
            or (ch in ('"', "'") and (scan_i + 1 >= n_s or s[scan_i + 1] not in ":=#"))
            or (
                ch == "/"
                and not (
                    scan_i > 0
                    and s[scan_i - 1] in ("s", "S")
                    and scan_i + 1 < n_s
                    and s[scan_i + 1] in ("n", "N")
                )
            )
        ):
            seg_start = scan_i + 1
        if ch == "/" and scan_i >= tok_start + 2 and s[scan_i - 2 : scan_i + 1] == "://":
            has_scheme, in_ui = True, True
        elif in_ui and ch in "/?#@":
            in_ui = False
        if ch in ",;)\"'}":
            bearer_ok = False
            spaced_kv = False
        scan_i += 1
    return tok_start, seg_start, has_scheme, in_ui, bearer_ok, spaced_kv


def _is_inside_scheme_delim(s: str, c: int) -> bool:
    if "://" in s[max(0, c - 2) : min(len(s), c + 3)]:
        return True
    prev = s[c - 1]
    if not (prev.isalnum() or prev in ("+", ".", "-")):
        return False
    return _CUT_SCHEME_TAIL_RE.match(s[c : c + 24]) is not None


def prepare_url_obf_text(text: str) -> str:
    """Normalize URL vertical breaks; split external breakouts; preserve inner cuts as \\x01."""
    if (text.isascii() and text.isprintable()) or _OBF_STRIP_RE.search(text) is None:
        return text
    collapsed, cuts = _collapse_obf_with_cuts(text, url_mode=True)
    if not cuts:
        return collapsed
    out: list[str] = []
    pos, scan_i, n_col, tok_start, has_scheme, no_stop = 0, 0, len(collapsed), 0, False, [0]
    for c in cuts:
        if c <= pos or c >= n_col:
            continue
        while scan_i < c:
            if collapsed[scan_i] in (" ", "\t", "\r", "\n"):
                tok_start, has_scheme = scan_i + 1, False
            elif (
                collapsed[scan_i] == "/"
                and scan_i >= tok_start + 2
                and collapsed[scan_i - 2 : scan_i + 1] == "://"
            ):
                has_scheme = True
            scan_i += 1
        prev_ch, next_ch = collapsed[c - 1], collapsed[c]
        if prev_ch in (" ", "\t", "\r", "\n") or next_ch in (" ", "\t", "\r", "\n"):
            continue
        right = collapsed[c : c + 64]
        is_breakout = not right.isalnum() and bool(
            _KNOWN_SCHEME_PREFIX_RE.match(right)
            or (has_scheme and _CUT_ANY_SCHEME_RE.match(right))
            or _right_scheme_glued(collapsed, c, prev_ch, right, pos)
            or _is_url_hdr_break(collapsed, c, prev_ch, no_stop_until=no_stop)
            or _CUT_PATH_START_RE.match(right)
            or _right_unc_slash_glued(collapsed, c, prev_ch, right, pos)
        )
        if is_breakout:
            out.append(collapsed[pos:c])
            out.append(" ")
            pos, tok_start, has_scheme = c, c, False
        elif has_scheme or right.isalnum() or not _is_inside_scheme_delim(collapsed, c):
            out.append(collapsed[pos:c])
            out.append("\x01")
            pos = c
    if not out:
        return collapsed
    out.append(collapsed[pos:])
    return "".join(out)


def strip_ansi_and_ctrl(
    text: str, *, active_lows: tuple[str, ...] = (), url_mode: bool = False
) -> str:
    """O(N) collapse-first obfuscation normalizer with O(1) per-cut glue-boundary recovery."""
    if (text.isascii() and text.isprintable()) or _OBF_STRIP_RE.search(text) is None:
        return text
    collapsed, cuts = _collapse_obf_with_cuts(text, url_mode=url_mode)
    if not cuts:
        return collapsed
    has_any_url = "://" in collapsed
    ui_at = _compute_cut_userinfo_at_ahead(collapsed, cuts) if has_any_url else []
    cut_set = frozenset(cuts)
    out: list[str] = []
    pos, scan_i, n_col = 0, 0, len(collapsed)
    state: tuple[int, int, bool, bool, bool, bool] = (0, 0, False, False, False, False)
    for idx, c in enumerate(cuts):
        if c <= pos or c >= n_col:
            continue
        state = _advance_tok_scan(collapsed, scan_i, c, state, pos)
        scan_i = c
        tok_start, seg_start, has_scheme, in_ui, bearer_ok, spaced_kv = state
        in_ui_prot = has_scheme and in_ui and ui_at[idx]
        in_sec = bearer_ok or spaced_kv or (
            not in_ui and _is_kv_seg_start(collapsed, seg_start, c, pos)
        )
        if _should_split_cut(
            collapsed,
            c,
            in_userinfo_prot=in_ui_prot,
            in_secret_tok=in_sec,
            active_lows=active_lows,
            cut_set=cut_set,
            min_left=pos,
        ):
            left_win = collapsed[max(pos, c - 64) : c]
            was_bearer = _CUT_BEARER_END_RE.search(left_win) is not None
            was_kv = (
                collapsed[c] not in ('"', "'")
                and _CUT_KV_COLON_END_RE.search(left_win) is not None
            )
            out.append(collapsed[pos:c])
            out.append(" ")
            pos = c
            state = (c, c, False, False, was_bearer, was_kv)
    if not out:
        return collapsed
    out.append(collapsed[pos:])
    return "".join(out)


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


def scan_quoted_val(text: str, start: int) -> tuple[int, str, str, str]:
    """Scan single- or double-quoted KV/header values with trailing-backslash recovery."""
    q = text[start]
    i, n, bs, cand = start + 1, len(text), 0, -1
    while i < n and text[i] not in ("\r", "\n"):
        ch = text[i]
        if ch == "\\":
            bs += 1
            i += 1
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
        bs = 0
        i += 1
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
    "put", "add", "end", "top", "key", "off", "out", "err", "info", "warn", "error",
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

_WRAPPED_URL_CLOSE: dict[str, str] = {"[": "]", "{": "}", "(": ")", '"': '"'}
_PAREN_UI_RE = re.compile(r"[A-Za-z0-9._~%!$&'*+:-]+")


def _is_paren_userinfo_csv(text: str, url_start: int, close_i: int, url_end: int) -> bool:
    scheme_end = text.find("://", url_start, close_i)
    before = text[(scheme_end + 3 if scheme_end != -1 else url_start) : close_i]
    if not before or any(c in before for c in "/@[") or before.lower().startswith("localhost"):
        return False
    at_pos = text.find("@", close_i + 2, min(url_end, close_i + 130))
    if at_pos == -1 or _PAREN_UI_RE.fullmatch(text, close_i + 2, at_pos) is None:
        return False
    outer_lp, rbal = 0, 0
    for k in range(url_start - 2, max(-1, url_start - 130), -1):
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


def _find_wrapped_url_close(text: str, url_start: int, url_end: int) -> int:
    if url_start <= 0 or (want_close := _WRAPPED_URL_CLOSE.get(text[url_start - 1])) is None:
        return -1
    want_open = text[url_start - 1]
    if want_open == '"':
        bs = 0
        for i in range(url_start, url_end):
            ch = text[i]
            if ch == "\\":
                bs += 1
                continue
            if ch == '"' and bs % 2 == 0 and i + 1 < url_end and text[i + 1] in ",;":
                return i
            bs = 0
        return -1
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
        if i + 1 < url_end and text[i + 1] in ",;" and (
            want_open != "(" or not _is_paren_userinfo_csv(text, url_start, i, url_end)
        ):
            return i
    return -1


__all__ = [
    "_ACTIVE_ENV_SKIP", "_AMBIGUOUS_ENGLISH_WORDS", "_find_wrapped_url_close",
    "prepare_url_obf_text", "scan_edq_val", "scan_quoted_val", "strip_ansi_and_ctrl",
]
