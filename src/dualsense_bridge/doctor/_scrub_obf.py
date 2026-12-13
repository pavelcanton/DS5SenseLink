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
_CUT_PATH_START_RE = re.compile(
    r"^(?:[A-Za-z]:(?:\\\\|[\\/]|[^\\/\r\n\s\"',;:|<>?*]+(?:\\\\|[\\/]))"
    r"|/(?:Users|home|mnt/[a-z])/"
    r"|~[\\/]"
    r"|\\\\(?:[?.]\\|Device\\|SystemRoot\\|Users\\|[^\\\r\n\s\"',;:|<>?*]+\\)"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%[\\/])",
    re.IGNORECASE,
)
_CUT_UNC_SLASH_RE = re.compile(r"^//([^/\r\n\s\"',;:|<>?*]+)/")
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
_CUT_URL_BREAKOUT_RE = re.compile(
    r"^(?:Bearer[ \t]|(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)\s*[:=]"
    r"|[A-Za-z]:\\|\\\\(?:[?.]\\|Device\\|SystemRoot\\|Users\\|[^\\\r\n\s\"',;:|<>?*]+\\)"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%\\)",
    re.IGNORECASE,
)
_ACTIVE_KV_PREFIX_RE = re.compile(
    r"""^(?:[A-Za-z0-9_-]*(?:serial|api[_-]?key|token|password|passwd|secret"""
    r"""|private[_-]?key|privatekey|cookie|credential)[A-Za-z0-9_-]*"""
    r"""|serial(?:[\s_-]?(?:no|num|number))?|s/n|sn)[ \t]*[:=#][ \t]*[^"'\\,;)\s&}]+$""",
    re.IGNORECASE,
)
_CUT_BEARER_END_RE = re.compile(r"(?<![A-Za-z0-9_])Bearer$", re.IGNORECASE)
_CUT_ANY_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]{0,20})://")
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


def _right_unc_slash_glued(s: str, c: int, prev_ch: str, right: str) -> bool:
    m = _CUT_UNC_SLASH_RE.match(right)
    if m is None:
        return False
    if prev_ch != ":":
        return True
    if "@" in m.group(1):
        return False
    j = c - 2
    while j >= 0 and (s[j].isalnum() or s[j] in ("+", ".", "-")) and (c - j) <= 24:
        j -= 1
    return s[j + 1 : c - 1].lower() not in _KNOWN_URL_SCHEMES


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
    if _right_unc_slash_glued(s, c, prev_ch, right) or _right_ipv4_glued(s, c, right):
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
    if _CUT_BEARER_END_RE.search(left):
        return True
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


def _is_url_break_header(tok: str, seg_with_ws: str) -> bool:
    if not tok:
        return True
    if _URL_SCHEME_START_RE.match(tok) or _CUT_SECRET_START_RE.match(seg_with_ws):
        return True
    return tok.startswith(("/Users/", "/home/", "/mnt/"))


def _compute_break_lookahead(
    segs: list[str], kinds: list[int], *, url_mode: bool
) -> tuple[list[bool], list[bool]]:
    m = len(kinds)
    has_at = [False] * m
    has_sig = [False] * m
    next_at, next_sig = False, False
    next_tok = ""
    for i in range(m - 1, -1, -1):
        seg = segs[i + 1]
        ws_m = _ASCII_WS_RE.search(seg)
        head = seg if ws_m is None else seg[: ws_m.start()]
        ui_m = _USERINFO_STOP_RE.search(seg)
        ui_head = seg if ui_m is None else seg[: ui_m.start()]
        flow_at = (ui_m is None) and (url_mode or i + 1 >= m or kinds[i + 1] != 2)
        flow_sig = ws_m is None
        cur_tok = (head[:64] + next_tok)[:64] if flow_sig else head[:64]
        seg_with_ws = seg[:64] if ws_m is not None else cur_tok
        if _is_url_break_header(cur_tok, seg_with_ws):
            cur_at, cur_sig = False, False
        else:
            cur_at = ("@" in ui_head) or (flow_at and next_at)
            local_sig = any(ch in head for ch in "@?#&")
            cur_sig = (
                local_sig
                or (flow_sig and next_sig)
                or (bool(cur_tok) and cur_tok[0] in ("?", "#", "&", "=", "/"))
            )
        has_at[i], has_sig[i] = cur_at, cur_sig
        next_at, next_sig = cur_at, cur_sig
        next_tok = "" if (kinds[i] != 0) else cur_tok
    return has_at, has_sig


def _update_url_state(
    seg: str, in_url: bool, in_userinfo: bool, tail3: str
) -> tuple[bool, bool, str]:
    ws_m = _ASCII_WS_RE.search(seg)
    if ws_m is not None:
        idx = max(seg.rfind(" "), seg.rfind("\t"), seg.rfind("\r"), seg.rfind("\n"))
        after = seg[idx + 1 :]
        if "://" in after:
            post = after.split("://", 1)[1]
            return True, not any(c in post for c in "/?#@"), after[-3:]
        return False, False, after[-3:]
    if not in_url:
        joined = tail3 + seg
        s_idx = joined.find("://")
        if s_idx != -1:
            post = joined[s_idx + 3 :]
            return True, not any(c in post for c in "/?#@"), joined[-3:]
        return False, False, joined[-3:]
    if in_userinfo and any(c in seg for c in "/?#@"):
        in_userinfo = False
    return True, in_userinfo, (tail3 + seg)[-3:]


def _tokenize_obf(text: str) -> tuple[list[str], list[int]]:
    segs: list[str] = []
    kinds: list[int] = []
    cursor = 0
    for m in _OBF_STRIP_RE.finditer(text):
        segs.append(text[cursor : m.start()])
        span = m.group(0)
        if _LINE_BREAK_CTRL_RE.search(span) is not None:
            kinds.append(2)
        elif "\x0b" in span or "\x0c" in span:
            kinds.append(1)
        else:
            kinds.append(0)
        cursor = m.end()
    segs.append(text[cursor:])
    return segs, kinds


def _collapse_obf_with_cuts(text: str, *, url_mode: bool = False) -> tuple[str, list[int]]:
    segs, kinds = _tokenize_obf(text)
    has_at, has_sig = _compute_break_lookahead(segs, kinds, url_mode=url_mode)
    chunks: list[str] = []
    cuts: list[int] = []
    col_len, in_url, in_userinfo, tail3 = 0, False, False, ""
    for i, k in enumerate(kinds):
        seg = segs[i]
        if seg:
            chunks.append(seg)
            col_len += len(seg)
            in_url, in_userinfo, tail3 = _update_url_state(seg, in_url, in_userinfo, tail3)
        keep = k == 0 or (
            (in_userinfo and has_at[i] and (url_mode or k == 1))
            or (url_mode and in_url and has_sig[i])
        )
        if keep:
            if col_len > 0 and (not cuts or cuts[-1] != col_len):
                cuts.append(col_len)
        else:
            chunks.append(" ")
            col_len += 1
            in_url, in_userinfo, tail3 = False, False, ""
    if segs[-1]:
        chunks.append(segs[-1])
    return "".join(chunks), cuts


def _tok_is_bearer_prefix(s: str, tok_start: int) -> bool:
    if tok_start == 0 or s[tok_start - 1] not in (" ", "\t"):
        return False
    j = tok_start - 1
    while j >= 0 and s[j] in (" ", "\t"):
        j -= 1
    return j >= 5 and _CUT_BEARER_END_RE.search(s[max(0, j - 6) : j + 1]) is not None


def _compute_cut_url_tail_sec(s: str, cuts: list[int]) -> list[bool]:
    res = [False] * len(cuts)
    n = len(s)
    scan = n - 1
    seen_sec = False
    for idx in range(len(cuts) - 1, -1, -1):
        c = cuts[idx]
        while scan >= c:
            ch = s[scan]
            if ch in (" ", "\t", "\r", "\n"):
                seen_sec = False
            elif ch in ("@", "?", "#"):
                seen_sec = True
            scan -= 1
        res[idx] = seen_sec
    return res


def _is_kv_token_start(s: str, tok_start: int, c: int) -> bool:
    end = min(c, tok_start + 96)
    return _ACTIVE_KV_PREFIX_RE.match(s[tok_start:end]) is not None


def _should_split_cut(
    s: str, c: int, *,
    in_url_protected: bool, in_secret_tok: bool, active_lows: tuple[str, ...],
) -> bool:
    prev_ch, next_ch = s[c - 1], s[c]
    if prev_ch in (" ", "\t", "\r", "\n") or next_ch in (" ", "\t", "\r", "\n"):
        return False
    right = s[c : c + 64]
    if in_url_protected:
        return bool(_CUT_ANY_SCHEME_RE.match(right) or _CUT_URL_BREAKOUT_RE.match(right))
    if in_secret_tok:
        return bool(_CUT_ANY_SCHEME_RE.match(right) or _CUT_SECRET_START_RE.match(right))
    return _cut_needs_right_space(s, c, prev_ch, active_lows) or _cut_needs_left_space(
        s, c, next_ch, active_lows
    )


def _advance_tok_scan(
    s: str, scan_i: int, target: int, state: tuple[int, bool, bool, bool, bool]
) -> tuple[int, bool, bool, bool, bool]:
    tok_start, has_scheme, has_qf, bearer_ok, kv_broken = state
    while scan_i < target:
        ch = s[scan_i]
        if ch in (" ", "\t", "\r", "\n"):
            tok_start = scan_i + 1
            has_scheme, has_qf, kv_broken = False, False, False
            bearer_ok = _tok_is_bearer_prefix(s, tok_start)
            scan_i += 1
            continue
        if not has_scheme and ch == "/" and scan_i >= tok_start + 2:
            has_scheme = s[scan_i - 2 : scan_i + 1] == "://"
        elif has_scheme and ch in ("?", "#"):
            has_qf = True
        if ch in ",;)\"'&}":
            kv_broken = True
            bearer_ok = bearer_ok and (ch == "&")
        scan_i += 1
    return tok_start, has_scheme, has_qf, bearer_ok, kv_broken


def strip_ansi_and_ctrl(
    text: str, *, active_lows: tuple[str, ...] = (), url_mode: bool = False
) -> str:
    """O(N) collapse-first obfuscation normalizer with O(1) per-cut glue-boundary recovery."""
    if (text.isascii() and text.isprintable()) or _OBF_STRIP_RE.search(text) is None:
        return text
    collapsed, cuts = _collapse_obf_with_cuts(text, url_mode=url_mode)
    if not cuts:
        return collapsed
    tail_sec = _compute_cut_url_tail_sec(collapsed, cuts)
    out: list[str] = []
    pos, scan_i, n_col = 0, 0, len(collapsed)
    state: tuple[int, bool, bool, bool, bool] = (0, False, False, False, False)
    for idx, c in enumerate(cuts):
        if c <= pos or c >= n_col:
            continue
        state = _advance_tok_scan(collapsed, scan_i, c, state)
        scan_i = c
        tok_start, has_scheme, has_qf, bearer_ok, kv_broken = state
        in_url_prot = has_scheme and (has_qf or tail_sec[idx])
        in_sec = bearer_ok or (
            not has_scheme and not kv_broken and _is_kv_token_start(collapsed, tok_start, c)
        )
        if _should_split_cut(
            collapsed,
            c,
            in_url_protected=in_url_prot,
            in_secret_tok=in_sec,
            active_lows=active_lows,
        ):
            out.append(collapsed[pos:c])
            out.append(" ")
            pos = c
            state = (c, False, False, False, False)
    if not out:
        return collapsed
    out.append(collapsed[pos:])
    return "".join(out)


__all__ = ["strip_ansi_and_ctrl"]
