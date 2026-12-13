"""O(N) ANSI/ZWSP/control obfuscation normalizer with O(1) glue-boundary recovery."""

from __future__ import annotations

import ipaddress
import json
import re

_IPV6_BODY = r"(?:[0-9A-Fa-f]{0,4}:){2,8}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4})"
_ANSI_ESC_PAT = (
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b\r\n]*(?:\x07|\x1b\\)?|[@-Z\\-_])"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x9d[^\x9c\x07\r\n]*(?:\x9c|\x07)?"
)
_ANSI_ESC_RE = re.compile(_ANSI_ESC_PAT)
_ZW_BIDI_PAT = r"[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]"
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
_KNOWN_URL_SCHEMES: frozenset[str] = frozenset({
    "http", "https", "ftp", "sftp", "ws", "wss", "file", "ssh", "ldap", "ldaps", "smtp", "imap",
    "pop3", "redis", "postgres", "postgresql", "mysql", "mongodb", "amqp", "amqps", "socks",
    "socks5", "smb", "rdp",
})
_KNOWN_SCHEME_PREFIX_RE = re.compile(
    r"^(?:https?|ftp|sftp|ws|wss|file|ssh|ldaps?|smtp|imap|pop3|redis|postgres(?:ql)?"
    r"|mysql|mongodb|amqps?|socks5?|smb|rdp)://",
    re.IGNORECASE,
)
_SYS_WIN_ROOT = r"(?:Device|SystemRoot|Users|Windows|ProgramData|Program Files(?: \(x86\))?)"
_CUT_PATH_START_RE = re.compile(
    rf"^'?(?:[A-Za-z]:(?:\\\\|[\\/]|[^\\/\r\n\s\"',;:|<>?*]+(?:\\\\|[\\/]))"
    r"|/(?:Device|Users|home|mnt/[a-z])/"
    r"|(?:(?<!:)//[?.]|/\?\?)/"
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
    r"|private[ \t\u00a0_-]?key|privatekey|authorization|cookie|credential"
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
_Q_KEY_ATOM = r"(?:[^\r\n\"'\\]|\\[^\r\n])"
_ANY_Q_KV_KEY = (
    rf"(?:{_Q_KEY_ATOM}{{0,48}}?(?:serial|api[ \t\u00a0_-]?key|token|password|passwd"
    r"|secret|private[ \t\u00a0_-]?key|privatekey|authorization|cookie|credential"
    r"|(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z])(?=[A-Z])))(?:s/n|s_n|sn|pwd)(?![A-Za-z])"
    r"|(?:(?<![Hh])|(?<=[tcswTCSW][Hh]))(?<!tar)(?<!su)"
    r"mac(?!_?[Oo][Ss][0-9]{0,3}(?![A-Za-z0-9]))"
    r"(?:s(?![A-Za-z])|[ \t\u00a0_-]?addr(?:ess(?:es)?|s)?)?(?:[0-9]{1,3})?)"
    rf"{_Q_KEY_ATOM}{{0,48}}"
    rf"|{_Q_KEY_ATOM}{{0,48}}\\[uxU0-7]{_Q_KEY_ATOM}{{0,48}}|sn)"
)
_OBF_KEY_Q_OPEN = r"(?:(?:[bBrRuUfF]{1,2})?(?:\\[\"']|[\"']))"
_OBF_KEY_Q_CLOSE = r"(?:\\[\"']|[\"'])"
_CUT_SECRET_START_RE = re.compile(
    rf"^(?:[{{(\[]?(?:Bearer[ \t\u00a0]"
    rf"|{_OBF_KEY_Q_OPEN}?(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie){_OBF_KEY_Q_CLOSE}?\s*[:=]"
    rf"|{_OBF_KEY_Q_OPEN}{_ANY_Q_KV_KEY}{_OBF_KEY_Q_CLOSE}\s*[:=#]"
    rf"|{_ANY_KV_KEY}\s*[:=#])"
    r"|(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}|sk-[A-Za-z0-9_-]{6,}"
    r"|(?:BTH(?:ENUM|HFENUM|LE(?:DEVICE)?|MODEM)?|USB|HID)[\\#]"
    r"|(?:https?|ftp|sftp|ws|wss|file|ssh|ldaps?|smtp|imap|pop3|redis|postgres(?:ql)?"
    r"|mysql|mongodb|amqps?|socks5?|smb|rdp)://)",
    re.IGNORECASE,
)
_CUT_URL_HEADER_BREAK_RE = re.compile(
    rf"[{{(\[]?(?:Bearer[ \t\u00a0]"
    rf"|{_OBF_KEY_Q_OPEN}?(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)"
    rf"{_OBF_KEY_Q_CLOSE}?[ \t\u00a0]*[:=][ \t\u00a0]?"
    rf"|(?:{_OBF_KEY_Q_OPEN}{_ANY_Q_KV_KEY}{_OBF_KEY_Q_CLOSE}|{_ANY_KV_KEY})[ \t\u00a0]*[:=#]"
    rf"(?:[ \t\u00a0]|{_OBF_KEY_Q_OPEN}|[{{(\[]))",
    re.IGNORECASE,
)
_ACTIVE_KV_TIGHT_RE = re.compile(
    rf"""^{_OBF_KEY_Q_OPEN}?{_KV_KEY_WORD}{_OBF_KEY_Q_CLOSE}?"""
    r"""[ \t\u00a0]*[:=#][ \t\u00a0]*[^"',;)\s&}]+$""",
    re.IGNORECASE,
)
_ACTIVE_KV_BEFORE_VAL_RE = re.compile(
    rf"""(?:^|[\s,;&({{\[|"'?</]){_OBF_KEY_Q_OPEN}?{_KV_KEY_WORD}"""
    rf"""{_OBF_KEY_Q_CLOSE}?[ \t\u00a0]*[:=#][ \t\u00a0]+$""",
    re.IGNORECASE,
)
_CUT_KV_COLON_END_RE = re.compile(
    rf"""(?:^|[\s,;&({{\[|"'?</]){_OBF_KEY_Q_OPEN}?{_KV_KEY_WORD}"""
    rf"""{_OBF_KEY_Q_CLOSE}?[ \t\u00a0]*[:=#][ \t\u00a0]*$""",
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


def _right_unc_slash_glued(s: str, c: int, prev_ch: str, right: str, min_left: int = 0) -> bool:
    if (m := _CUT_UNC_SLASH_RE.match(right)) is None:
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
    if (m := _CUT_IPV4_START_RE.match(right)) is None:
        return False
    try:
        ipaddress.IPv4Address(m.group(1))
    except ValueError:
        return False
    j = c - 1
    while j >= min_left and s[j].isdigit() and (c - j) <= 4:
        j -= 1
    left_digs, before = s[j + 1 : c], (s[j] if j >= min_left else "")
    return (
        not left_digs or before.isalpha() or before in ("_", ".")
        or int(left_digs + m.group(3)) > 255
    )


def _right_scheme_glued(s: str, c: int, prev_ch: str, right: str, min_left: int = 0) -> bool:
    sm = _CUT_ANY_SCHEME_RE.match(right)
    if sm is None or not (prev_ch.isalnum() or prev_ch in ("+", ".", "-")):
        return False
    j = c - 1
    while j >= min_left and (s[j].isalnum() or s[j] in ("+", ".", "-")) and (c - j) <= 24:
        j -= 1
    first_ch = s[j + 1] if j + 1 < c else ""
    return (c - 1 - j) + len(sm.group(1)) > 21 or not first_ch.isalpha()


def _right_ipv6_glued(s: str, c: int, prev_ch: str, right: str, min_left: int = 0) -> bool:
    v6m = _CUT_IPV6_START_RE.match(right)
    if v6m is None or not _is_valid_ipv6_str(v6m.group(1)):
        return False
    if prev_ch == ":":
        return c - min_left < 2 or (s[c - 2] not in _HEX_CHARS and s[c - 2] != ":")
    l_hex, r_hex = _hex_run_len(s, c - 1, -1, min_left), _hex_run_len(s, c, 1)
    return l_hex == 0 or l_hex + r_hex > 4


def _cut_needs_right_space(
    s: str, c: int, prev_ch: str, active_lows: tuple[str, ...],
    *, cut_set: frozenset[int] = frozenset(), min_left: int = 0,
) -> bool:
    if not (prev_ch.isalnum() or prev_ch in ("_", "-", ".", ":", "~")):
        return False
    right = s[c : c + 64]
    if (c + 6) in cut_set and right[:6].lower() == "bearer":
        return True
    if not right.isalnum() and (
        _CUT_PATH_START_RE.match(right) or _CUT_SECRET_START_RE.match(right)
        or _right_unc_slash_glued(s, c, prev_ch, right, min_left)
        or _right_ipv4_glued(s, c, right, min_left)
        or (prev_ch not in (":", "-") and _CUT_MAC_START_RE.match(right))
        or _right_scheme_glued(s, c, prev_ch, right, min_left)
        or _right_ipv6_glued(s, c, prev_ch, right, min_left)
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
    if not (next_ch.isalnum() and "@" in left) or (em := _CUT_EMAIL_END_RE.search(left)) is None:
        return False
    w = wm.group(0) if (wm := _RIGHT_WORD_RE.match(s[c : c + 24])) is not None else ""
    return any(ch.isdigit() for ch in w) or (len(em.group(1)) >= 3 and len(w) >= 2)


def _cut_needs_left_space(
    s: str, c: int, next_ch: str, active_lows: tuple[str, ...], *, min_left: int = 0
) -> bool:
    left = s[max(min_left, c - 64) : c]
    if next_ch not in " \t\r\n,;)\"'}" and _CUT_BEARER_END_RE.search(left):
        return True
    if not (next_ch.isalnum() or next_ch in ("_", ".", "-", ":")):
        return False
    if not left.isalnum() and (
        _left_ipv4_glued(s, c, left, next_ch)
        or (
            _CUT_MAC_END_RE.search(left)
            and (next_ch.isalnum() or (next_ch == "." and s[c + 1 : c + 2] in _HEX_CHARS))
        )
        or _left_ipv6_glued(s, c, left, next_ch, min_left)
        or (next_ch == "-" and _CUT_GH_TOK_END_RE.search(left))
        or _left_email_glued(s, c, left, next_ch)
    ):
        return True
    return bool(
        next_ch.isalnum() and active_lows and any(left.lower().endswith(t) for t in active_lows)
    )


_WS_ANY_RE = re.compile(r"[ \t\u00a0]")
_URL_STOP_RE = re.compile(r"[\s<>]")


def _quote_has_url_stop(text: str, start: int, mode: str, limit: int) -> bool:
    if mode in ("edq", "esq"):
        i, bs, mod, step, q = start + 2, 0, 4, 1, ('"' if mode == "edq" else "'")
    else:
        i, bs, mod, step, q = start + 1, 0, 2, 0, mode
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
    if mode in ("edq", "esq", '"', "'"):
        return _quote_has_url_stop(text, start, mode, limit)
    return _container_has_url_stop(text, start, mode, limit)


def _hdr_eq_val_has_space(text: str, m: re.Match[str], matched: str) -> bool:
    vpos = m.end()
    if matched.endswith(('\\"', "\\'")):
        mode = "edq" if matched[-1] == '"' else "esq"
        return _delim_val_has_url_stop(text, vpos - 2, mode=mode)
    if matched[-1] in ('"', "'", "{", "[", "("):
        return _delim_val_has_url_stop(text, vpos - 1, mode=matched[-1])
    if text.startswith(('\\"', "\\'"), vpos):
        return _delim_val_has_url_stop(text, vpos, mode=("edq" if text[vpos + 1] == '"' else "esq"))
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
    if (m := _CUT_URL_HEADER_BREAK_RE.match(text, pos)) is None:
        return False
    if prev_ch not in ("?", "&", "=", "#"):
        return True
    matched = m.group(0)
    if (
        ":" in matched or matched[0] in "{([\"'\\"
        or any(ch in matched for ch in (" ", "\t", "\u00a0"))
    ):
        return True
    if no_stop_until is not None and pos < no_stop_until[0]:
        return False
    res = _hdr_eq_val_has_space(text, m, matched)
    if not res and no_stop_until is not None:
        end = len(text) if (eol := text.find("\n", pos)) == -1 else eol
        if _URL_STOP_RE.search(text, pos, end) is None:
            no_stop_until[0] = end
    return res


def _is_url_break_header(tok: str, seg_with_ws: str, prev_ch: str) -> bool:
    if not tok:
        return True
    if seg_with_ws.isalnum():
        return False
    if (
        _URL_SCHEME_START_RE.match(tok)
        or tok.startswith(("/Device/", "/Users/", "/home/", "/mnt/", "/??/", "//?/", "//./"))
        or _is_url_hdr_break(seg_with_ws, 0, prev_ch)
    ):
        return True
    return prev_ch not in "?&=#" and _CUT_SECRET_START_RE.match(seg_with_ws) is not None


def _head_has_url_sig(head: str, flow_sig: bool) -> bool:
    return any(c in head for c in "@#&") or ("?" in head[:-1]) or (head.endswith("?") and flow_sig)


def _compute_break_lookahead(
    segs: list[str], kinds: list[int], *, url_mode: bool
) -> tuple[list[bool], list[bool], list[bool], list[bool]]:
    m = len(kinds)
    has_at, has_sig, not_hdr, not_prose = [False] * m, [False] * m, [False] * m, [False] * m
    next_at, next_sig, next_tok, prev_chars, last_ch = False, False, "", [""] * m, ""
    for i in range(m):
        last_ch = segs[i][-1] if segs[i] else last_ch
        prev_chars[i] = last_ch
    for i in range(m - 1, -1, -1):
        seg = segs[i + 1]
        ws_m, ui_m = _ASCII_WS_RE.search(seg), _USERINFO_STOP_RE.search(seg)
        head = seg if ws_m is None else seg[: ws_m.start()]
        ui_head = seg if ui_m is None else seg[: ui_m.start()]
        flow_at, flow_sig = ui_m is None, ws_m is None
        cur_tok = (head[:64] + next_tok)[:64] if flow_sig else head[:64]
        is_hdr = _is_url_break_header(
            cur_tok, (seg[:4096] if ws_m is not None else cur_tok), prev_chars[i]
        )
        not_hdr[i] = not is_hdr
        not_prose[i] = bool(head) and _PROSE_COLON_START_RE.match(seg[:40]) is None
        if is_hdr:
            cur_at, cur_sig = False, False
        else:
            cur_at = ("@" in ui_head) or (flow_at and next_at)
            starts_cont = bool(cur_tok) and (
                cur_tok[0] in "?#&=" or (cur_tok[0] == "/" and kinds[i] == 1)
            )
            cur_sig = _head_has_url_sig(head, flow_sig) or (flow_sig and next_sig) or starts_cont
        has_at[i], has_sig[i], next_at, next_sig = cur_at, cur_sig, cur_at, cur_sig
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
    segs, kinds, cursor = [], [], 0
    for m in _OBF_STRIP_RE.finditer(text):
        segs.append(text[cursor : m.start()])
        span = m.group(0)
        k = 2 if _LINE_BREAK_CTRL_RE.search(span) else int(any(c in span for c in "\x0b\x0c\r"))
        kinds.append(k)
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
    in_url = in_userinfo = in_rel_tok = in_qf = False
    tail3 = last_ch = ""
    for i, k in enumerate(kinds):
        if (seg := segs[i]):
            chunks.append(seg)
            col_len, last_ch = col_len + len(seg), seg[-1]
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
            col_len, in_url, in_userinfo, in_rel_tok, in_qf, tail3, last_ch = (
                col_len + 1, False, False, False, False, "", " "
            )
    if segs[-1]:
        chunks.append(segs[-1])
    return "".join(chunks), cuts


def _tok_is_bearer_prefix(s: str, tok_start: int, min_left: int = 0) -> bool:
    if tok_start <= min_left or s[tok_start - 1] not in (" ", "\t", "\u00a0"):
        return False
    j = tok_start - 1
    while j >= min_left and s[j] in (" ", "\t", "\u00a0"):
        j -= 1
    return j >= min_left + 5 and bool(_CUT_BEARER_END_RE.search(s[max(min_left, j - 6) : j + 1]))


def _tok_is_spaced_kv_prefix(s: str, tok_start: int, min_left: int = 0) -> bool:
    if (
        tok_start <= min_left or s[tok_start - 1] not in (" ", "\t", "\u00a0")
        or (tok_start < len(s) and s[tok_start] in ('"', "'"))
    ):
        return False
    return _ACTIVE_KV_BEFORE_VAL_RE.search(s[max(min_left, tok_start - 64) : tok_start]) is not None


def _compute_cut_userinfo_at_ahead(s: str, cuts: list[int]) -> list[bool]:
    res, scan, seen_at = [False] * len(cuts), len(s) - 1, False
    for idx in range(len(cuts) - 1, -1, -1):
        c = cuts[idx]
        while scan >= c:
            if (ch := s[scan]) in (" ", "\t", "\r", "\n", "/", "?", "#"):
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
        j, lim = seg_start - 2, max(min_left, seg_start - 16)
        while j >= lim and (s[j].isalnum() or s[j] in ("_", "-")):
            j -= 1
        wide = s[j + 1 : min(c, j + 97)]
        return not wide.isalnum() and _ACTIVE_KV_TIGHT_RE.match(wide) is not None
    return False


def _should_split_cut(
    s: str, c: int, *, in_userinfo_prot: bool, in_secret_tok: bool,
    active_lows: tuple[str, ...], cut_set: frozenset[int], min_left: int = 0,
) -> bool:
    prev_ch, next_ch = s[c - 1], s[c]
    if prev_ch in (" ", "\t", "\r", "\n") or next_ch in (" ", "\t", "\r", "\n"):
        return False
    right = s[c : c + 64]
    if in_userinfo_prot:
        return bool(
            _CUT_ANY_SCHEME_RE.match(right) or _CUT_URL_HEADER_BREAK_RE.match(right)
            or _CUT_PATH_START_RE.match(right)
            or _right_unc_slash_glued(s, c, prev_ch, right, min_left)
        )
    if in_secret_tok:
        return bool(
            _CUT_ANY_SCHEME_RE.match(right) or _CUT_SECRET_START_RE.match(right)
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
        if ch in " \t\r\n\u00a0":
            tok_start = seg_start = scan_i + 1
            has_scheme = in_ui = False
            bearer_ok = _tok_is_bearer_prefix(s, tok_start, min_left)
            spaced_kv = _tok_is_spaced_kv_prefix(s, tok_start, min_left)
            scan_i += 1
            continue
        is_sn_slash = (
            ch == "/" and scan_i > 0 and s[scan_i - 1] in "sS"
            and s[scan_i + 1 : scan_i + 2] in "nN"
        )
        if (
            ch in "(,;{[&|?<" or (ch == "/" and not is_sn_slash)
            or (ch in "\"'" and (scan_i + 1 >= n_s or s[scan_i + 1] not in ":=#"))
        ):
            seg_start = scan_i + 1
        if ch == "/" and scan_i >= tok_start + 2 and s[scan_i - 2 : scan_i + 1] == "://":
            has_scheme = in_ui = True
        elif in_ui and ch in "/?#@":
            in_ui = False
        if ch in ",;)\"'}":
            bearer_ok = spaced_kv = False
        scan_i += 1
    return tok_start, seg_start, has_scheme, in_ui, bearer_ok, spaced_kv


def _is_inside_scheme_delim(s: str, c: int) -> bool:
    if "://" in s[max(0, c - 2) : min(len(s), c + 3)]:
        return True
    p = s[c - 1]
    return (p.isalnum() or p in "+.-") and _CUT_SCHEME_TAIL_RE.match(s[c : c + 24]) is not None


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
            if collapsed[scan_i] in " \t\r\n":
                tok_start, has_scheme = scan_i + 1, False
            elif (
                collapsed[scan_i] == "/" and scan_i >= tok_start + 2
                and collapsed[scan_i - 2 : scan_i + 1] == "://"
            ):
                has_scheme = True
            scan_i += 1
        prev_ch, next_ch = collapsed[c - 1], collapsed[c]
        if prev_ch in " \t\r\n" or next_ch in " \t\r\n":
            continue
        right = collapsed[c : c + 64]
        is_breakout = not right.isalnum() and bool(
            _KNOWN_SCHEME_PREFIX_RE.match(right) or (has_scheme and _CUT_ANY_SCHEME_RE.match(right))
            or _right_scheme_glued(collapsed, c, prev_ch, right, pos)
            or _is_url_hdr_break(collapsed, c, prev_ch, no_stop_until=no_stop)
            or _CUT_PATH_START_RE.match(right)
            or _right_unc_slash_glued(collapsed, c, prev_ch, right, pos)
        )
        if is_breakout:
            out.extend((collapsed[pos:c], " "))
            pos, tok_start, has_scheme = c, c, False
        elif has_scheme or right.isalnum() or not _is_inside_scheme_delim(collapsed, c):
            out.extend((collapsed[pos:c], "\x01"))
            pos = c
    return collapsed if not out else "".join((*out, collapsed[pos:]))


def strip_ansi_and_ctrl(
    text: str, *, active_lows: tuple[str, ...] = (), url_mode: bool = False
) -> str:
    """O(N) collapse-first obfuscation normalizer with O(1) per-cut glue-boundary recovery."""
    if (text.isascii() and text.isprintable()) or _OBF_STRIP_RE.search(text) is None:
        return text
    collapsed, cuts = _collapse_obf_with_cuts(text, url_mode=url_mode)
    if not cuts:
        return collapsed
    ui_at = _compute_cut_userinfo_at_ahead(collapsed, cuts) if "://" in collapsed else []
    cut_set, pos, scan_i, n_col = frozenset(cuts), 0, 0, len(collapsed)
    out: list[str] = []
    state: tuple[int, int, bool, bool, bool, bool] = (0, 0, False, False, False, False)
    for idx, c in enumerate(cuts):
        if c <= pos or c >= n_col:
            continue
        state = _advance_tok_scan(collapsed, scan_i, c, state, pos)
        scan_i, (_, seg_start, has_scheme, in_ui, bearer_ok, spaced_kv) = c, state
        in_sec = bearer_ok or spaced_kv or (
            not in_ui and _is_kv_seg_start(collapsed, seg_start, c, pos)
        )
        if _should_split_cut(
            collapsed, c, in_userinfo_prot=(has_scheme and in_ui and ui_at[idx]),
            in_secret_tok=in_sec, active_lows=active_lows, cut_set=cut_set, min_left=pos,
        ):
            left_win = collapsed[max(pos, c - 64) : c]
            was_b = _CUT_BEARER_END_RE.search(left_win) is not None
            was_kv = collapsed[c] not in "\"'" and _CUT_KV_COLON_END_RE.search(left_win) is not None
            out.extend((collapsed[pos:c], " "))
            pos, state = c, (c, c, False, False, was_b, was_kv)
    return collapsed if not out else "".join((*out, collapsed[pos:]))


_DIAG_ERR_CORE = (
    r"(?:invalid|expired|rejected|mismatch(?:ed)?|bad|revoked|missing|required|failed|denied"
    r"|unauthorized|forbidden|timeout|error(?:_detail)?|not[\s_-]+found"
    r"|истёк|истек|неверный|отозван|ошибка|просрочен)"
)
_DIAG_ERR_MOD = r"(?:format|token|key|password|secret|signature|value|auth|header|not|found)"
_DIAG_ERR_PHRASE_RE = re.compile(
    rf"^(?:{_DIAG_ERR_CORE}|{_DIAG_ERR_MOD}[\s_-]+{_DIAG_ERR_CORE}"
    rf"|{_DIAG_ERR_CORE}[\s_-]+{_DIAG_ERR_MOD})$", re.IGNORECASE,
)
_DIAG_ERR_OBJ_KEYS = frozenset({"reason", "error", "message", "detail", "status", "code"})
_DIAG_RHS_Q_RE = re.compile(
    r"""^(?:[bBrRuUfF]{1,2})?(?P<q>\\["']|["'])([^"'\r\n]{1,64})(?P=q)"""
    r"""(?=[ \t]*(?:[,;)\]}]|$|[\r\n]))"""
)
_DIAG_RHS_UQ_RE = re.compile(r"^([^\r\n,;)\]}]{1,64})")
_QHDR_NEXT_MEMBER_RE = re.compile(
    r"""^[ \t]*,[ \t\r\n]*(?:\\?["'])[^"'\r\n]{1,64}(?:\\?["'])[ \t]*:"""
)
_QHDR_OPEN, _QHDR_CLOSE = {"{": 0, "[": 1, "(": 2}, {"}": 0, "]": 1, ")": 2}


def _is_diag_err_obj(raw: str) -> bool:
    if len(raw) > 512 or not raw.startswith("{"):
        return False
    if (end_b := len(raw) if raw.endswith("}") else (raw.find("}") + 1)) <= 2:
        return False
    try:
        obj = json.loads(raw[:end_b])
    except ValueError:
        return False
    return isinstance(obj, dict) and 1 <= len(obj) <= 3 and all(
        isinstance(k, str) and k.lower() in _DIAG_ERR_OBJ_KEYS and (
            (isinstance(v, int) and not isinstance(v, bool) and 400 <= v <= 599)
            or (isinstance(v, str) and _DIAG_ERR_PHRASE_RE.match(v.strip()) is not None)
        )
        for k, v in obj.items()
    )


def is_chained_rhs_value(text: str, rhs_start: int) -> bool:
    win = text[rhs_start : rhs_start + 512].lstrip(" \t\u00a0\r\n")
    if not win or _is_diag_err_obj(win):
        return False
    if (qm := _DIAG_RHS_Q_RE.match(win)) is not None:
        return _DIAG_ERR_PHRASE_RE.match(qm.group(2).strip()) is None
    if (um := _DIAG_RHS_UQ_RE.match(win)) is not None:
        return _DIAG_ERR_PHRASE_RE.match(um.group(1).strip()) is None
    return True


def _advance_qhdr_quote(
    text: str, i: int, end_pos: int, kq: str, no_close: dict[tuple[str, bool], bool]
) -> int:
    q, bs, k = text[i], 0, i - 1
    while k >= 0 and text[k] == "\\":
        bs, k = bs + 1, k - 1
    if (bs % 2 == 1 and (bs % 4 != 1 or kq != f"\\{q}")) or no_close.get(key := (q, bs % 4 == 1)):
        return i + 1
    esc_open, pos = key[1], i + 1
    while pos < end_pos and (j := text.find(q, pos, end_pos)) != -1:
        bs_j, m = 0, j - 1
        while m >= i and text[m] == "\\":
            bs_j, m = bs_j + 1, m - 1
        if (bs_j % 4 == 1) if esc_open else (bs_j % 2 == 0):
            return j + 1
        pos = j + 1
    no_close[key] = True
    return i + 1


def scan_balanced_qhdr_end(text: str, ws_end: int, end_pos: int, kq: str = '"') -> int:
    """Scan quoted-key raw header end in O(N), skipping quoted strings & tracking {}/[]/()."""
    d, i = [0, 0, 0], ws_end
    no_close: dict[tuple[str, bool], bool] = {}
    while i < end_pos:
        if (ch := text[i]) in "\"'":
            i = _advance_qhdr_quote(text, i, end_pos, kq, no_close)
            continue
        if (oi := _QHDR_OPEN.get(ch)) is not None:
            d[oi] += 1
        if (ci := _QHDR_CLOSE.get(ch)) is not None:
            if d[ci] == 0 and ci < 2:
                return i
            d[ci] = max(0, d[ci] - 1)
        if ch == "," and not any(d) and _QHDR_NEXT_MEMBER_RE.match(text[i : i + 128]):
            return i
        i += 1
    return end_pos


_PY_STR_PREFS_1, _PY_STR_PREFS_2 = frozenset("bBrRuUfF"), frozenset({"rb", "br", "rf", "fr"})
_QUOTE_NO_OPEN_PREV, _WIN_PATH_CLOSE_NEXT = frozenset(")]}`"), frozenset(" \t,;)[]}")


def is_quote_opener(text: str, i: int) -> bool:
    if i == 0:
        return True
    if (prev := text[i - 1]) in _QUOTE_NO_OPEN_PREV:
        return False
    if not prev.isalnum() or (prev in _PY_STR_PREFS_1 and (i == 1 or not text[i - 2].isalnum())):
        return True
    p2 = i >= 2 and text[i - 2 : i].lower() in _PY_STR_PREFS_2
    return p2 and (i == 2 or not text[i - 3].isalnum())


def find_line_quote_close(text: str, start: int, lim: int, q: str) -> int:
    s = text[start + 1 : start + 5]
    win_bs_ok = q == '"' and (
        (len(s) >= 4 and s[0].isalpha() and s[1:3] == ":\\" and s[3] != "\\")
        or (len(s) >= 3 and s[:2] == "\\\\" and s[2] != "\\")
    )
    bs = 0
    for j in range(start + 1, lim):
        if text[j] == "\\":
            bs += 1
            continue
        ok_win = win_bs_ok and bs == 1 and (j + 1 >= lim or text[j + 1] in _WIN_PATH_CLOSE_NEXT)
        if text[j] == q and (bs % 2 == 0 or ok_win):
            return j
        bs = 0
    return -1


def find_line_edq_close(text: str, start: int, lim: int, q: str = '"') -> int:
    bs = 0
    for j in range(start + 1, lim):
        if text[j] == "\\":
            bs += 1
            continue
        if text[j] == q and (bs % 4 == 1 or (bs == 0 and q == '"')):
            return -1 if bs == 0 else j
        bs = 0
    return -1


def _parse_ipv6_with_trim(addr_text: str, raw: str) -> tuple[ipaddress.IPv6Address | None, str]:
    try:
        return ipaddress.IPv6Address(addr_text), ""
    except ValueError:
        if raw.endswith(":") and not raw.endswith("::") and addr_text.endswith(":"):
            try:
                return ipaddress.IPv6Address(addr_text[:-1]), ":"
            except ValueError:
                return None, ""
        return None, ""


def _is_unicast_ipv6_lead(g0: str) -> bool:
    lo = g0.lower()
    return len(lo) == 4 and (
        lo[0] in "23" or lo[:2] in ("fc", "fd") or lo[:3] in ("fe8", "fe9", "fea", "feb")
    )


def _peel_ipv6_esc(raw: str, addr_text: str, text: str, start: int) -> tuple[str, str, str]:
    if raw.startswith(":") and not raw.startswith("::"):
        return ":", raw[1:], addr_text[1:]
    bs, k = 0, start - 1
    while k >= 0 and text[k] == "\\":
        bs, k = bs + 1, k - 1
    if bs % 2 == 0:
        return "", raw, addr_text
    if raw[:4] in ("f:::", "b:::"):
        return raw[:2], raw[2:], addr_text[2:]
    if raw[:3] in ("f::", "b::"):
        return raw[0], raw[1:], addr_text[1:]
    if raw[:2] in ("f:", "b:") and _parse_ipv6_with_trim(addr_text[2:], raw[2:])[0] is not None:
        return raw[:2], raw[2:], addr_text[2:]
    if (
        raw[:1] in ("f", "b") and len(raw) > 1 and raw[1] != ":"
        and _parse_ipv6_with_trim(addr_text[1:], raw[1:])[0] is not None
    ):
        return raw[0], raw[1:], addr_text[1:]
    return "", raw, addr_text


def scrub_ipv6_candidate(raw: str, addr_text: str, text: str, start: int) -> str:
    """Validate and scrub IPv6 candidate, handling \\f/\\b escapes, ports, hex labels & chains."""
    pref, raw, addr_text = _peel_ipv6_esc(raw, addr_text, text, start)
    addr, suffix = _parse_ipv6_with_trim(addr_text, raw)
    if addr is None and not pref and ":" in addr_text and not addr_text.startswith(":"):
        trail = ":" if (addr_text.endswith(":") and not addr_text.endswith("::")) else ""
        base_a = addr_text[:-1] if trail else addr_text
        rcol = base_a.rfind(":")
        port_s = base_a[rcol + 1 :] if rcol != -1 else ""
        if (
            port_s.isdigit() and len(port_s) >= 2 and 1 <= int(port_s) <= 65535
            and _is_unicast_ipv6_lead(base_a.partition(":")[0])
        ):
            fa, _ = _parse_ipv6_with_trim(base_a[:rcol], base_a[:rcol])
            if fa is not None:
                addr, suffix = fa, f":{port_s}{trail}"
        if addr is None:
            col = addr_text.find(":")
            addr, suffix = _parse_ipv6_with_trim(addr_text[col + 1 :], raw[col + 1 :])
            if addr is not None:
                pref, raw = raw[: col + 1], raw[col + 1 :]
    if addr is None or addr.is_loopback or addr.is_unspecified or (
        addr.ipv4_mapped is not None and addr.ipv4_mapped.is_loopback
    ):
        return pref + raw
    return f"{pref}<ip>{suffix}"


ANSI_ESC_RE = _ANSI_ESC_RE
CTRL_SPACE_RE = _CTRL_SPACE_RE
ESCAPE_OR_ZW_RE = _ESCAPE_OR_ZW_RE
IPV6_BODY = _IPV6_BODY
OBF_STRIP_RE = _OBF_STRIP_RE

__all__ = [
    "ANSI_ESC_RE", "CTRL_SPACE_RE", "ESCAPE_OR_ZW_RE", "IPV6_BODY", "OBF_STRIP_RE",
    "find_line_edq_close", "find_line_quote_close", "is_chained_rhs_value",
    "is_quote_opener", "prepare_url_obf_text", "scan_balanced_qhdr_end",
    "scrub_ipv6_candidate", "strip_ansi_and_ctrl",
]
