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
_CTRL_SPACE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]+")
_OBF_STRIP_RE = re.compile(
    rf"(?:{_ANSI_ESC_PAT}|{_ZW_BIDI_PAT}|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff])+"
)
_LINE_BREAK_CTRL_RE = re.compile(r"[\x85\u2028\u2029]")
_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")
_CUT_PATH_START_RE = re.compile(
    r"^(?:[A-Za-z]:(?:\\\\|[\\/]|[^\\/\r\n\s\"',;:|<>?*]+(?:\\\\|[\\/]))"
    r"|/(?:Users|home|mnt/[a-z])/"
    r"|~[\\/]"
    r"|\\\\(?:[?.]\\|Device\\|SystemRoot\\|Users\\|[^\\\r\n\s\"',;:|<>?*]+\\)"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%[\\/])",
    re.IGNORECASE,
)
_CUT_SECRET_START_RE = re.compile(
    r"^(?:Bearer[ \t]"
    r"|(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)\s*[:=]"
    r"|(?:serial(?:[\s_-]?(?:no|num|number))?|s/n|sn|api[_-]?key|apikey|token"
    r"|password|passwd|secret|private[_-]?key|privatekey|credential"
    r"|mac(?:[\s_-]?address)?)\s*[:=#]"
    r"|(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}|sk-[A-Za-z0-9_-]{6,}"
    r"|(?:BTH(?:ENUM|HFENUM|LE(?:DEVICE)?|MODEM)?|USB|HID)[\\#]"
    r"|(?:https?|ftp|sftp|ws|wss|file|ssh|ldaps?|smtp|imap|pop3|redis|postgres(?:ql)?"
    r"|mysql|mongodb|amqps?|socks5?|smb|rdp)://)",
    re.IGNORECASE,
)
_CUT_ANY_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]{0,20})://")
_CUT_IPV4_START_RE = re.compile(r"^(((\d{1,3})\.)(?:\d{1,3}\.){2}\d{1,3})(?![0-9.])")
_CUT_MAC_START_RE = re.compile(
    r"^(?:(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f.])"
    r"|(?:[0-9A-Fa-f]{2}([:-])){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f]))"
)
_CUT_IPV6_START_RE = re.compile(rf"^({_IPV6_BODY})")
_CUT_IPV4_END_RE = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}(\d{1,3}))$")
_CUT_MAC_END_RE = re.compile(
    r"(?:(?<![0-9A-Fa-f.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}"
    r"|(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}([:-])){5}[0-9A-Fa-f]{2})$"
)
_CUT_IPV6_END_RE = re.compile(rf"(?<![0-9A-Fa-f:])({_IPV6_BODY})$")
_CUT_EMAIL_END_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.([A-Za-z]{2,})$")
_CUT_GH_TOK_END_RE = re.compile(r"(?<![A-Za-z0-9_-])(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}$")
_URL_SCHEME_START_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{0,20}://")
_RIGHT_WORD_RE = re.compile(r"^[A-Za-z0-9_]{1,24}")
_URL_CONT_BREAK_RE = re.compile(r"[\x0b\x0c\x85\u2028\u2029]")


def _vt_inside_url_userinfo(text: str, start: int, end: int) -> bool:
    before = _OBF_STRIP_RE.sub("", text[max(0, start - 128) : start])
    s_idx = before.rfind("://")
    if s_idx == -1 or any(ch in before[s_idx:] for ch in (" ", "\t", "\r", "\n")):
        return False
    for ch in text[end : end + 128]:
        if ch == "@":
            return True
        if ch in (" ", "\t", "\r", "\n", "/", "?", "#"):
            return False
    return False


def _is_url_mode_continuation(text: str, end: int) -> bool:
    raw = text[end : end + 128]
    br = _URL_CONT_BREAK_RE.search(raw)
    if br is not None:
        raw = raw[: br.start()]
    clean = _OBF_STRIP_RE.sub("", raw)
    tok = clean.split(None, 1)[0] if clean and not clean[0].isspace() else ""
    if not tok or _URL_SCHEME_START_RE.match(tok) or _CUT_SECRET_START_RE.match(clean):
        return False
    if tok.startswith(("/Users/", "/home/", "/mnt/")):
        return False
    return tok[0] in ("?", "#", "&", "=", "/") or any(ch in tok for ch in ("@", "?", "#", "&", "="))


def _hex_run_len(text: str, pos: int, step: int) -> int:
    cnt, n = 0, len(text)
    while 0 <= pos < n and text[pos] in _HEX_CHARS and cnt < 5:
        cnt += 1
        pos += step
    return cnt


def _is_valid_ipv6_str(cand: str) -> bool:
    try:
        ipaddress.IPv6Address(cand)
        return True
    except ValueError:
        return False


def _right_ipv4_glued(s: str, c: int, right: str) -> bool:
    m = _CUT_IPV4_START_RE.match(right)
    if m is None:
        return False
    try:
        ipaddress.IPv4Address(m.group(1))
    except ValueError:
        return False
    j = c - 1
    while j >= 0 and s[j].isdigit() and (c - j) <= 4:
        j -= 1
    left_digs = s[j + 1 : c]
    before = s[j] if j >= 0 else ""
    return (
        not left_digs
        or before.isalpha()
        or before in ("_", ".")
        or int(left_digs + m.group(3)) > 255
    )


def _right_scheme_glued(s: str, c: int, prev_ch: str, right: str) -> bool:
    sm = _CUT_ANY_SCHEME_RE.match(right)
    if sm is None or not (prev_ch.isalnum() or prev_ch in ("+", ".", "-")):
        return False
    j = c - 1
    while j >= 0 and (s[j].isalnum() or s[j] in ("+", ".", "-")) and (c - j) <= 24:
        j -= 1
    first_ch = s[j + 1] if j + 1 < c else ""
    return (c - 1 - j) + len(sm.group(1)) > 21 or not first_ch.isalpha()


def _right_ipv6_glued(s: str, c: int, prev_ch: str, right: str) -> bool:
    v6m = _CUT_IPV6_START_RE.match(right)
    if v6m is None or not _is_valid_ipv6_str(v6m.group(1)):
        return False
    if prev_ch == ":":
        return c < 2 or (s[c - 2] not in _HEX_CHARS and s[c - 2] != ":")
    l_hex, r_hex = _hex_run_len(s, c - 1, -1), _hex_run_len(s, c, 1)
    return l_hex == 0 or l_hex + r_hex > 4


def _cut_needs_right_space(
    s: str, c: int, prev_ch: str, active_lows: tuple[str, ...]
) -> bool:
    if not (prev_ch.isalnum() or prev_ch in ("_", "-", ".", ":", "~")):
        return False
    right = s[c : c + 64]
    if _CUT_PATH_START_RE.match(right) or _CUT_SECRET_START_RE.match(right):
        return True
    if _right_ipv4_glued(s, c, right):
        return True
    if prev_ch not in (":", "-") and _CUT_MAC_START_RE.match(right):
        return True
    if _right_scheme_glued(s, c, prev_ch, right) or _right_ipv6_glued(s, c, prev_ch, right):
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
    if next_ch == ".":
        return c + 1 < len(s) and s[c + 1].isdigit()
    if next_ch.isdigit():
        k = c
        while k < len(s) and s[k].isdigit() and (k - c) < 4:
            k += 1
        after = s[k] if k < len(s) else ""
        return int(v4m.group(2) + s[c:k]) > 255 or after.isalpha() or after == "_"
    return next_ch.isalpha() or next_ch == "_"


def _left_ipv6_glued(s: str, c: int, left: str, next_ch: str) -> bool:
    if ":" not in left:
        return False
    v6m = _CUT_IPV6_END_RE.search(left)
    if v6m is None or not _is_valid_ipv6_str(v6m.group(1)):
        return False
    if next_ch == ".":
        return c + 1 < len(s) and s[c + 1] in _HEX_CHARS
    if not next_ch.isalnum():
        return False
    l_hex, r_hex = _hex_run_len(s, c - 1, -1), _hex_run_len(s, c, 1)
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
    s: str, c: int, next_ch: str, active_lows: tuple[str, ...]
) -> bool:
    if not (next_ch.isalnum() or next_ch in ("_", ".", "-")):
        return False
    left = s[max(0, c - 64) : c]
    if _left_ipv4_glued(s, c, left, next_ch):
        return True
    if _CUT_MAC_END_RE.search(left) and (
        next_ch.isalnum() or (next_ch == "." and c + 1 < len(s) and s[c + 1] in _HEX_CHARS)
    ):
        return True
    if _left_ipv6_glued(s, c, left, next_ch):
        return True
    if next_ch == "-" and _CUT_GH_TOK_END_RE.search(left):
        return True
    if _left_email_glued(s, c, left, next_ch):
        return True
    return bool(
        next_ch.isalnum() and active_lows and any(left.lower().endswith(t) for t in active_lows)
    )


def _advance_url_tracking(seg: str, in_url: bool) -> bool:
    if any(ws in seg for ws in (" ", "\t", "\r", "\n")):
        return "://" in seg.rsplit(None, 1)[-1]
    return in_url or ("://" in seg)


def _should_emit_break_space(
    text: str, m: re.Match[str], *, url_mode: bool, in_url: bool
) -> bool:
    span = m.group(0)
    is_line_br = _LINE_BREAK_CTRL_RE.search(span) is not None
    has_vt = "\x0b" in span or "\x0c" in span
    if url_mode and (is_line_br or has_vt):
        return not (in_url and _is_url_mode_continuation(text, m.end()))
    if is_line_br:
        return True
    if has_vt:
        return not _vt_inside_url_userinfo(text, m.start(), m.end())
    return False


def _collapse_obf_with_cuts(text: str, *, url_mode: bool = False) -> tuple[str, list[int]]:
    chunks: list[str] = []
    cuts: list[int] = []
    cursor, col_len, in_url = 0, 0, False
    for m in _OBF_STRIP_RE.finditer(text):
        seg = text[cursor : m.start()]
        if seg:
            chunks.append(seg)
            col_len += len(seg)
            if url_mode:
                in_url = _advance_url_tracking(seg, in_url)
        if _should_emit_break_space(text, m, url_mode=url_mode, in_url=in_url):
            chunks.append(" ")
            col_len += 1
            in_url = False
        elif col_len > 0 and (not cuts or cuts[-1] != col_len):
            cuts.append(col_len)
        cursor = m.end()
    if cursor < len(text):
        chunks.append(text[cursor:])
    return "".join(chunks), cuts


def strip_ansi_and_ctrl(
    text: str, *, active_lows: tuple[str, ...] = (), url_mode: bool = False
) -> str:
    """O(N) collapse-first obfuscation normalizer with O(1) per-cut glue-boundary recovery."""
    if (text.isascii() and text.isprintable()) or _OBF_STRIP_RE.search(text) is None:
        return text
    collapsed, cuts = _collapse_obf_with_cuts(text, url_mode=url_mode)
    if not cuts:
        return collapsed
    out: list[str] = []
    pos, n_col = 0, len(collapsed)
    for c in cuts:
        if c <= pos or c >= n_col:
            continue
        prev_ch, next_ch = collapsed[c - 1], collapsed[c]
        if prev_ch in (" ", "\t", "\r", "\n") or next_ch in (" ", "\t", "\r", "\n"):
            continue
        if _cut_needs_right_space(collapsed, c, prev_ch, active_lows) or _cut_needs_left_space(
            collapsed, c, next_ch, active_lows
        ):
            out.append(collapsed[pos:c])
            out.append(" ")
            pos = c
    if not out:
        return collapsed
    out.append(collapsed[pos:])
    return "".join(out)


__all__ = ["strip_ansi_and_ctrl"]
