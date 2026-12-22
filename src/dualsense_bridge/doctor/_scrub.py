"""Pure-stdlib PII, local path, MAC address, and service executable scrubbing helpers."""

from __future__ import annotations

import collections
import contextlib
import getpass
import ipaddress
import math
import os
import pathlib
import re
import socket
from collections.abc import Callable, Mapping
from typing import Any

from . import _scrub_json as _sj
from ._scrub_core import ipv6 as _ipv6
from ._scrub_core import obf as _obf
from ._scrub_core import paths as _paths
from ._scrub_core import url_bounds as _ub
from ._scrub_core import values as _sv
from ._scrub_core import yaml_scan as _ys
from ._win32_toolhelp import extract_service_executable

_ANSI_ESC_RE, _IPV6_BODY, _JSON_ESC_LB = _obf.ANSI_ESC_RE, _ipv6.IPV6_BODY, _paths.JSON_ESC_LB
_is_json_text_secret_key, _is_mac_key = _sj._is_json_text_secret_key, _sj._is_mac_key
_is_sensitive_key, _policy_key_and_leaf = _sj._is_sensitive_key, _sj._policy_key_and_leaf

_MAC_RE = re.compile(
    r"^([0-9A-Fa-f]{2})([:-])([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})(?:\2[0-9A-Fa-f]{2}){3}$"
)
_MAC_CORE = (
    r"(?:(?<![Hh])|(?<=[tcswTCSW][Hh]))(?<!tar)(?<!su)mac"
    r"(?:s(?![A-Za-z])|[ \t\u00a0_-]?addr(?:ess(?:es)?|s)?)?(?:[0-9]{1,3})?"
    r"(?:[_-][\w-]++|(?-i:[A-Z][\w-]*+))?"
)
_MAC_Q_KEY = (
    rf"(?>(?:[\w./ \t\u00a0-]{{0,48}}?{_MAC_CORE}"
    r"(?:[ \t\u00a0_./-][\w./ \t\u00a0-]{0,48}+)?))"
)
_MAC_UQ_KEY = (
    rf"(?:(?<![\w-])(?!(?<=\\)(?:[nrtfb]|u[0-9A-Fa-f]{{4}}))|{_JSON_ESC_LB})"
    rf"(?>(?:[\w-]{{0,48}}?{_MAC_CORE}))"
)
_MAC_VAL_ATOM = (
    r"(?:(?:0[xX])?(?:[0-9A-Fa-f]{2}(?:[:-]|[ \t\u00a0])){5}[0-9A-Fa-f]{2}"
    r"|(?:0[xX])?(?:[0-9A-Fa-f]{4}[.-]){2}[0-9A-Fa-f]{4}"
    r"|0[xX][0-9A-Fa-f]{7,12}|[0-9A-Fa-f]{12}"
    r"|[1-9][0-9]{8,14}(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)(?:[A-Za-z0-9_-]++)?"
)
_MAC_Q_LIST = rf"{_MAC_VAL_ATOM}(?:[ \t\u00a0,;|/]++{_MAC_VAL_ATOM})*+"
_MAC_Q_ITEM = (
    rf"""(?:\\"[ \t\u00a0]*{_MAC_Q_LIST}[ \t\u00a0]*\\" """.strip()
    + rf"""|\\'[ \t\u00a0]*{_MAC_Q_LIST}[ \t\u00a0]*\\'"""
    + rf"""|"[ \t\u00a0]*{_MAC_Q_LIST}[ \t\u00a0]*" """.strip()
    + rf"""|'[ \t\u00a0]*{_MAC_Q_LIST}[ \t\u00a0]*'|`[ \t\u00a0]*{_MAC_Q_LIST}[ \t\u00a0]*`)"""
)
_MAC_ANY_ITEM = rf"(?:{_MAC_Q_ITEM}|{_MAC_VAL_ATOM})"
_MAC_CHAIN_SEP = r"(?:[ \t\u00a0]*[,;|/][ \t\u00a0]*|[ \t\u00a0]+)"
_COMPACT_MAC_RE = re.compile(
    rf"""(?P<pref>(?:(?P<kq>\\?["'])(?P<mqk>{_MAC_Q_KEY})(?P=kq)\s*[:=#]\s*"""
    rf"""|(?P<muk>{_MAC_UQ_KEY})(?:\*{{1,3}})?(?!["']|\\")[ \t\u00a0]*[:=#]"""
    r"""(?:\*{1,3}(?!\*)[ \t\u00a0]*(?:\r?\n[ \t]+)?|[ \t\u00a0]*(?:\r?\n[ \t]+)?)))"""
    rf"""(?:(?P<vq>\\["']|["'`])[ \t\u00a0]*{_MAC_Q_LIST}(?P<endq>[ \t\u00a0]*(?P=vq)"""
    rf"""(?:{_MAC_CHAIN_SEP}{_MAC_ANY_ITEM})*+|(?=[ \t\u00a0]*(?:$|[\r\n])))"""
    rf"""|{_MAC_VAL_ATOM}(?:{_MAC_CHAIN_SEP}{_MAC_ANY_ITEM})*+)""",
    re.IGNORECASE,
)
_MAC_CONTAINER_PREFIX_RE = re.compile(
    rf"""(?P<muk>{_MAC_UQ_KEY})(?:\*{{1,3}})?(?!["']|\\")[ \t\u00a0]*[:=#]"""
    r"""(?:\*{1,3}(?!\*)[ \t\u00a0]*|[ \t\u00a0]*)"""
    r"""(?=(?:\\["']|["'`«「『【（“„‘]|(?:[bBrRuUfF]{1,2})\\?["']|[{(\[])"""
    r"""|[#\r\n]|[|>](?:[+-][1-9]?|[1-9][+-]?)?[ \t]*(?:#|\r?\n))""",
    re.IGNORECASE,
)
_INLINE_MAC_RE = re.compile(
    rf"(?:(?<![0-9A-Fa-f\\])|{_JSON_ESC_LB})"
    r"([0-9A-Fa-f]{2})([:-])([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})"
    r"(?:\2[0-9A-Fa-f]{2}){3}(?![0-9A-Fa-f])"
)
_DOT_MAC_RE = re.compile(
    rf"(?:(?<![0-9A-Fa-f.\\])|{_JSON_ESC_LB})"
    r"(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f]|\.[0-9A-Fa-f])"
)
_URL_CRED_UNIT = (
    r"""(?:\\"|"(?![ \t]*(?:[:,;=}\])][ \t]*(?:["'}\]\\]|[\s]|$)|[:=]|[\s]|$))"""
    r"""|[}\]](?![ \t]*(?:["'}\]\\](?:[\s,}\]]|$)|[\s]|$)))"""
)
_URL_HTML_TAG = r"</?[A-Za-z][A-Za-z0-9_-]{0,63}/?>"
_URL_CREDS_RE = re.compile(
    r"""([a-zA-Z][a-zA-Z0-9+.-]{0,20}://)"""
    rf"""((?:{_URL_CRED_UNIT}|[^\s/?#"\}}\]\\<]|<(?!/|[A-Za-z])|\\(?!"))+"""
    rf"""(?:{_URL_HTML_TAG}(?:{_URL_CRED_UNIT}|[^\s?#"\}}\]\\]|\\(?!"))*)?"""
    rf"""|{_URL_HTML_TAG}(?:{_URL_CRED_UNIT}|[^\s?#"\}}\]\\]|\\(?!"))*)@"""
)
_EDQ_JSON_SEP_RE = re.compile(r'(?<!\\)(?:\\\\\\\\)*\\"(?=[ \t]*,[ \t]*\\")')
_JSON_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$")
_HDR_KEY_CORE = r"(?:[\w.-]{0,32}?(?:authorization|cookie)[\w.-]{0,32}+)"
_RAW_HEADER_PREFIX_RE = re.compile(
    rf"""(?:(?P<kq>\\?["'])[ \t\u00a0]*{_HDR_KEY_CORE}[ \t\u00a0]*(?P=kq)"""
    r"""\s*[:=](?!\s*(?:["'`«「『【（“„‘]|\\["']))[ \t\u00a0]*"""
    rf"""|(?:(?<![\w-])|{_JSON_ESC_LB}){_HDR_KEY_CORE}(?:\*{{1,3}})?"""
    r"""(?!["']|\\")[ \t\u00a0]*(?::(?:\*{1,3}(?!\*)[ \t\u00a0]*|[ \t\u00a0]*)|=[ \t\u00a0]*))""",
    re.IGNORECASE,
)
_BEARER_CONTAINER_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})Bearer[ \t\u00a0]+"
    r"(?=(?:\\[\"']|[\"'`«「『【（“„‘]|(?:[bBrRuUfF]{1,2})\\?[\"'])|[{\[(])",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})Bearer[ \t\u00a0]+"
    r"(?!(?:[rR][bBfF]|[bBfF][rR]|[bBrRuUfF])\\?[\"']|\\?[\"'])"
    r"(?:[^\s,;)\"'}}\\]|\\[\"'](?![\s,;)\]}]|$)|\\(?![\"'])|'(?=[A-Za-z0-9_]))++",
    re.IGNORECASE,
)
_KNOWN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}|sk-[A-Za-z0-9_-]{6,})"
    r"(?![A-Za-z0-9_-])"
)
_KNOWN_TOKEN_ESC_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9_-])|{_JSON_ESC_LB})"
    r"(?:(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}|sk-[A-Za-z0-9_-]{6,})"
    r"(?![A-Za-z0-9_-])"
)
_KV_WORDS_CORE = (
    r"(?:serial|api[ \t\u00a0_-]?key|token|password|passwd|secret"
    r"|private[ \t\u00a0_-]?key|privatekey|authorization|cookie|credential)"
)
_KV_SHORT_CORE = (
    rf"(?:(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z])(?=[A-Z]))|{_JSON_ESC_LB})"
    r"(?:s/n|s_n|sn|pwd)(?![A-Za-z]))"
)
_KV_SN_CORE = (
    rf"(?:serial(?:[\s_-]?(?:no|num|number))?"
    rf"|(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z])(?=[A-Z]))|{_JSON_ESC_LB})(?:s/n|s_n|sn)(?![A-Za-z]))"
)
_KV_UQ_SN_PAT = (
    rf"(?>(?:(?:[\w.-]{{1,32}}/)?[\w.-]{{0,32}}?{_KV_SN_CORE}[\w.-]{{0,32}}+))"
)
_KV_KEY_PAT = (
    rf"(?>(?:[\w.-]{{0,32}}?(?:{_KV_WORDS_CORE}|{_KV_SHORT_CORE})[\w.-]{{0,32}}+))"
)
_MD_COLON_SEP = r":(?:=[ \t\u00a0]*|\*{1,3}(?!\*)[ \t\u00a0]*|[ \t\u00a0]*)"
_KV_PREFIX_RE = re.compile(
    rf"""(?:(?<![\w-])|{_JSON_ESC_LB})(?:{_KV_UQ_SN_PAT}(?:\*{{1,3}})?(?!["']|\\")"""
    rf"""[ \t\u00a0]*(?:{_MD_COLON_SEP}|(?:#[ \t\u00a0]*[:=]|==|[=#])[ \t\u00a0]*)|{_KV_KEY_PAT}"""
    rf"""(?:\*{{1,3}})?(?!["']|\\")[ \t\u00a0]*(?:{_MD_COLON_SEP}|==?[ \t\u00a0]*))""",
    re.IGNORECASE,
)
_KV_SAFE_PLACEHOLDERS: frozenset[str] = frozenset(
    {"n/a", "none", "<redacted>", "[redacted]", "redacted"}
)
_JSON_SAFE_HEADER_VALS: frozenset[str] = _KV_SAFE_PLACEHOLDERS | {"null", "true", "false"}
_BTH_HWID_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})BTH(?:ENUM|HFENUM|LE(?:DEVICE)?|MODEM)?"
    r"(?:\\\\|[\\#])(?:[^\s,;)\"'\\]|\\(?!\"))+",
    re.IGNORECASE,
)
_BT_HID_HWID_RE = re.compile(
    rf"(?:\{{\d{{1,6}}\}}\.)?(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})HID(?:\\\\|[\\#])"
    r"(?:\{[0-9A-Fa-f-]{36}\}|BTH[^\s\\/#,;)\"']*|VID&[0-9A-Fa-f]{4,8}_PID&[0-9A-Fa-f]{4})"
    r"(?:[^\s,;)\"'\\]|\\(?!\"))*",
    re.IGNORECASE,
)
_USB_HWID_RE = re.compile(
    rf"(?:\{{\d{{1,6}}\}}\.)?(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})(USB|HID)(?P<sep>\\\\|[\\#])"
    r"(VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}(?:&[A-Za-z0-9_]{1,16}){0,8})"
    r"(?:\\\\|[\\#])(?:[^\s,;)\"'\\]|\\(?!\"))+",
    re.IGNORECASE,
)
_WASAPI_ENDPOINT_RE = re.compile(
    r"\{[0-9.]+\}\.\{[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}",
    re.IGNORECASE,
)
_IPV6_ZONE_CHAR = r"(?:[\w~-]|%[0-9A-Fa-f]{2})"
_IPV6_ZONE = rf"(?:%{_IPV6_ZONE_CHAR}++(?:\.{_IPV6_ZONE_CHAR}++)*+)?"
_IPV6_BZ = r"(?:%[^\]\[\r\n/?#@]{1,64})?"
_IPV6_BRACKET_RE = re.compile(rf"\[({_IPV6_BODY}{_IPV6_BZ})\](?::\d{{1,5}}(?![0-9]))?")
_IPV6_QUICK_RE = re.compile(r"::|:[0-9A-Fa-f]{1,4}:")
_IPV6_P5 = r"(?:[0-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5])"
_IPV6_EG = rf"(?::{_IPV6_P5})?(?![A-Za-z0-9_]|::|:[0-9A-Fa-f]{{1,4}}(?![A-Za-z0-9_])|\.[0-9A-Fa-f])"
_IPV6_CANDIDATE_FAST_RE = re.compile(
    rf"(?<![A-Za-z0-9_])({_IPV6_BODY}"
    rf"(?:%{_IPV6_ZONE_CHAR}++(?:\.{_IPV6_ZONE_CHAR}++)*+(?![\w~-])|{_IPV6_EG}))"
)
_IPV6_CANDIDATE_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})({_IPV6_BODY}"
    rf"(?:%{_IPV6_ZONE_CHAR}++(?:\.{_IPV6_ZONE_CHAR}++)*+(?![\w~-])|{_IPV6_EG}))"
)
_JSON_ESC_MARKERS: tuple[str, ...] = ("\\n", "\\r", "\\t", "\\f", "\\b", "\\u")


def _has_json_esc(text: str) -> bool:
    return "\\" in text and any(tok in text for tok in _JSON_ESC_MARKERS)
_PRIVATE_IPV4_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9_.])|{_JSON_ESC_LB})"
    r"((?:\d{1,3}\.){3}\d{1,3})(:(\d{1,5})(?![0-9]))?(?![A-Za-z0-9]|\.\d)"
)

_HOST_ENV_VARS, _USER_ENV_VARS = ("COMPUTERNAME", "HOSTNAME", "USERDOMAIN"), ("USERNAME", "USER")
_MAX_SCRUB_DEPTH, _MAX_SCRUB_NODES = 32, 4096
_IDENTITY_CACHE: tuple[Any, _sv.IdentitySnapshot] | None = None
_HOME_PATTERNS_CACHE: tuple[Any, tuple[re.Pattern[str], ...]] | None = None
_HOME_ENV_VARS: tuple[str, ...] = ("USERPROFILE", "HOME", "HOMEDRIVE", "HOMEPATH")


_HEX_DIGITS: frozenset[str] = frozenset("0123456789abcdefABCDEF")


def _preceded_by_odd_bs(text: str, pos: int) -> bool:
    bs, k = 0, pos - 1
    while k >= 0 and text[k] == "\\":
        bs, k = bs + 1, k - 1
    return bs % 2 == 1


def _scrub_ipv6_repl(match: re.Match[str]) -> str:
    return _ipv6.scrub_ipv6_candidate(
        match.group(0), match.group(1).split("%", 1)[0], match.string, match.start()
    )


def _scrub_private_ipv4_repl(match: re.Match[str]) -> str:
    try:
        addr = ipaddress.IPv4Address(match.group(1))
    except ValueError:
        return match.group(0)
    if (
        addr.is_loopback or addr.is_unspecified or addr.packed[0] == 0
        or (addr.packed[0] == 1 and match.group(2) is None)
    ):
        return match.group(0)
    return "<ip>"


def _read_home_raw() -> str:
    try:
        return str(pathlib.Path.home()).rstrip("\\/")
    except (OSError, RuntimeError):
        return ""


def _get_home_patterns(home_raw: str | None = None) -> tuple[re.Pattern[str], ...]:
    global _HOME_PATTERNS_CACHE
    h = _read_home_raw() if home_raw is None else home_raw
    if len(h) < 4:
        return ()
    if _HOME_PATTERNS_CACHE is not None and _HOME_PATTERNS_CACHE[0] == h:
        return _HOME_PATTERNS_CACHE[1]
    suf = rf"(?:{_paths.PATH_SEP}{_paths.DIR_SEGMENT}*{_paths.FINAL_SEGMENT})?"
    pats = tuple(
        re.compile(re.escape(v) + suf, re.I)
        for v in dict.fromkeys((h, h.replace("\\", "/"), h.replace("\\", "\\\\")))
    )
    _HOME_PATTERNS_CACHE = (h, pats)
    return pats


def _scrub_home_dir(text: str) -> str:
    scope = _sv.get_scrub_scope()
    home_raw = (
        scope.home_raw if (scope is not None and scope.home_raw is not None) else _read_home_raw()
    )
    if scope is not None and scope.home_raw is None:
        scope.home_raw = home_raw
    if len(home_raw) < 4:
        return text
    low, h_lo = text.lower(), home_raw.lower()
    if (
        h_lo not in low
        and h_lo.replace("\\", "/") not in low
        and h_lo.replace("\\", "\\\\") not in low
    ):
        return text
    for pattern in _get_home_patterns(home_raw):
        text = pattern.sub("<path>", text)
    return text


def _split_url_creds_at(match: re.Match[str], before: str, tail: str) -> str | None:
    tail_s = f"{tail}@"
    if "://" in tail:
        tail_s = _URL_CREDS_RE.sub(_scrub_url_creds_repl, tail_s)
    if "@" in before:
        if _ub.STRICT_HOST_RE.fullmatch(h := before.rsplit("@", 1)[1]) is not None:
            return f"{match.group(1)}<redacted>@{h}{tail_s}"
    elif _ub.STRICT_HOST_RE.fullmatch(before) is not None:
        return f"{match.group(1)}{before}{tail_s}"
    return None


def _scrub_url_creds_repl(match: re.Match[str]) -> str:
    p, body, s = match.start(), match.group(2), match.string
    if '\\"' in body and (em := _EDQ_JSON_SEP_RE.search(body)) is not None and (
        res := _split_url_creds_at(match, body[: em.start()], body[em.start() :])
    ) is not None:
        return res
    if ">" in body and _ub.is_angle_url_ctx(s, p):
        gt = body.find(">")
        if (res := _split_url_creds_at(match, body[:gt], body[gt:])) is not None:
            return res
    if (
        hres := _ub.split_html_url_creds(
            match.group(1), body, match.group(0), s[match.end() : match.end() + 260]
        )
    ) is not None:
        return hres
    scan_end, lim = match.end(), min(len(s), match.end() + 128)
    while scan_end < lim and not s[scan_end].isspace():
        scan_end += 1
    if match.start(2) < (split_at := _ub.find_wrapped_url_close(s, p, scan_end)) < match.end(2):
        rel = split_at - match.start(2)
        if (res := _split_url_creds_at(match, body[:rel], body[rel:])) is not None:
            return res
    return f"{match.group(1)}<redacted>@"


def _scrub_prefix_values(
    text: str, prefix_re: re.Pattern[str], *, quoted_only: bool = False,
    key_filter: Callable[[str], bool] | None = None, use_sep_scan: bool = True,
    hint_re: re.Pattern[str] | None = None,
) -> str:
    out: list[str] = []
    cursor, n, close_cache = 0, len(text), [None, None, None, None, None]
    while cursor < n:
        m = (
            _sv.search_prefix_near_sep(
                text, prefix_re, cursor, hint_re=hint_re, skip_redacted=True
            )
            if use_sep_scan else prefix_re.search(text, cursor)
        )
        if m is None:
            out.append(text[cursor:])
            break
        val_start = m.end()
        if key_filter is not None:
            k_txt = m.group("muk") or ""
            if not key_filter(k_txt):
                out.append(text[cursor:val_start])
                cursor = val_start
                continue
        def_kq: str | None = (
            '\\"' if text.startswith('\\"', m.start())
            else (text[m.start()] if text[m.start()] in ('"', "'") else None)
        )
        kq = m.group("kq") if "kq" in prefix_re.groupindex else def_kq
        scanned = _sj.scan_prefix_value(
            text, val_start, quoted_only, kq=kq,
            crossed_nl="\n" in text[m.start() : val_start],
            close_cache=close_cache, key_pos=m.start(),
        )
        out.append(text[cursor:val_start])
        if scanned is None:
            cursor = val_start
            continue
        end_pos, inner, w_open, w_close = scanned
        low_in = inner.strip().lower()
        if (w_open and inner == "") or low_in in _KV_SAFE_PLACEHOLDERS or (
            not w_open and low_in in _JSON_SAFE_HEADER_VALS
        ):
            out.append(text[val_start:end_pos])
        else:
            out.append(f"{w_open}[REDACTED]{w_close}")
        cursor = end_pos
    return "".join(out)


_STRUCT_OPEN_CHARS: frozenset[str] = frozenset(":,[({=")
_STRUCT_CLOSE_CHARS: frozenset[str] = frozenset(",}])\r\n")


def _structured_open_delim(text: str, pos: int) -> str | None:
    j = pos - 1
    while j >= 0 and text[j] in (" ", "\t"):
        j -= 1
    if j < 0 or text[j] in ("\r", "\n"):
        return "\n"
    return text[j] if text[j] in _STRUCT_OPEN_CHARS else None


_KV_AFTER_Q_RE = re.compile(r"\w[\w.-]{0,64}[ \t]*[:=]")


def _is_structured_quote_close(text: str, pos: int) -> bool:
    n, j = len(text), pos + 1
    while j < n and text[j] in (" ", "\t"):
        j += 1
    return j >= n or text[j] in _STRUCT_CLOSE_CHARS or (
        j > pos + 1 and _KV_AFTER_Q_RE.match(text, j) is not None
    )


def _is_win_path_quote_body(text: str, open_pos: int) -> bool:
    head = text[open_pos + 1 : open_pos + 5]
    return head.startswith("\\\\") or (len(head) >= 3 and head[0].isalpha() and head[1:3] == ":\\")


def _advance_quote_state(
    text: str, start: int, end: int, state: tuple[str | None, str, int]
) -> tuple[str | None, str, int]:
    in_q, open_delim, q_pos = state
    i, bs = start, 0
    while i < end:
        ch = text[i]
        if ch in ("\r", "\n"):
            in_q, open_delim, q_pos, bs = None, "", -1, 0
            i += 1
            continue
        if ch == "\\":
            bs += 1
            i += 1
            continue
        if in_q is not None:
            can_close_bs = (
                (open_delim == "=" or (q_pos >= 0 and _is_win_path_quote_body(text, q_pos)))
                and (i + 1 >= end or text[i + 1] in (" ", "\t", ",", ";", ")", "]", "}"))
            )
            if ch == in_q and (bs % 2 == 0 or can_close_bs):
                in_q, open_delim, q_pos = None, "", -1
        elif ch in ('"', "'"):
            delim = _structured_open_delim(text, i)
            if delim is not None:
                in_q, open_delim, q_pos = ch, delim, i
        bs = 0
        i += 1
    return in_q, open_delim, q_pos


def _scan_raw_header_end(text: str, start: int, in_q: str | None) -> int:
    i, n = start, len(text)
    while i < n and text[i] not in ("\r", "\n"):
        if in_q is not None and text[i] == "\\":
            i = min(n, i + 2)
            continue
        if in_q is not None and text[i] == in_q:
            if _is_structured_quote_close(text, i):
                break
            in_q = None
        i += 1
    return i


_QHDR_TAIL_PAT = (
    r"""[ \t]*(?:[})\]]|\r?\n|$|,[ \t\r\n]*(?:\\?["'])[^"'\r\n]{1,64}(?:\\?["'])[ \t]*:)"""
)
_JSON_PRIMITIVE_RE = re.compile(
    rf"""^(?:null|none|true|false|n/a|<redacted>|\[redacted\]|redacted)(?={_QHDR_TAIL_PAT})""",
    re.IGNORECASE,
)
_QHDR_AFTER_RE, _NEXT_HDR_LINE_RE = re.compile(_QHDR_TAIL_PAT), re.compile(r"\w[\w.-]{0,64}:[ \t]")


def _skip_qhdr_ws(text: str, val_start: int, close_cache: list[Any]) -> int:
    n, ws_end = len(text), val_start
    while ws_end < n and text[ws_end] in " \t":
        ws_end += 1
    if ws_end < n and text[ws_end] in "\r\n#" and (
        lead := _ys.skip_yaml_lead_lines(text, ws_end, close_cache=close_cache)
    ) is not None:
        return lead[1]
    while ws_end < n and text[ws_end] in " \t\r\n":
        ws_end += 1
    return ws_end


def _scrub_commented_qhdr(
    text: str, val_start: int, in_q: str | None, kq: str, key_pos: int
) -> tuple[int, str]:
    if key_pos >= 0 and "\n" in text[key_pos:val_start]:
        return val_start, ""
    ws_end, n = val_start, len(text)
    while ws_end < n and text[ws_end] in " \t":
        ws_end += 1
    if ws_end >= n or text[ws_end] in "\r\n":
        return val_start, ""
    if text[ws_end] in "|>" and (bm := _ys.YAML_BLOCK_SCALAR_RE.match(text, ws_end)) is not None:
        return bm.end(), text[val_start : bm.end()]
    raw_end = _scan_raw_header_end(text, ws_end, in_q)
    end_pos = _obf.scan_balanced_qhdr_end(text, ws_end, raw_end, kq)
    if not (raw_val := text[ws_end:end_pos].strip()):
        return end_pos, text[val_start:end_pos]
    is_num = kq in ('"', '\\"') and _JSON_NUM_RE.match(raw_val)
    return end_pos, text[val_start:ws_end] + (f"{kq}[REDACTED]{kq}" if is_num else "[REDACTED]")


def _scrub_quoted_key_raw_header(
    text: str, val_start: int, in_q: str | None, kq: str,
    *, close_cache: list[Any], key_pos: int = -1,
) -> tuple[int, str]:
    if _ys.is_commented_line(text, key_pos):
        return _scrub_commented_qhdr(text, val_start, in_q, kq, key_pos)
    ws_end = _skip_qhdr_ws(text, val_start, close_cache)
    if ws_end >= len(text):
        return val_start, ""
    if (pm := _JSON_PRIMITIVE_RE.match(text[ws_end : ws_end + 128])) is not None:
        return ws_end + pm.end(), text[val_start : ws_end + pm.end()]
    if text[ws_end] in "|>" and (
        bm := _ys.YAML_BLOCK_SCALAR_RE.match(text, ws_end)
    ) is not None:
        blk = _ys.scan_yaml_block(
            text, ws_end, p_ind=_ys.parent_indent(text, key_pos, val_start), close_cache=close_cache
        )
        return (
            (blk[0], text[val_start:ws_end] + blk[2] + "[REDACTED]")
            if blk is not None else (bm.end(), text[val_start : bm.end()])
        )
    if _ys.is_yaml_dash_item(text, ws_end):
        ls = text.rfind("\n", 0, ws_end) + 1
        if ls > 0 and not text[ls:ws_end].strip() and (
            lst := _ys.scan_yaml_list(text, ws_end, ws_end, ws_end - ls, close_cache=close_cache)
        ) is not None:
            return lst[0], text[val_start:ws_end] + lst[2] + "[REDACTED]"
    if text[ws_end] in "{[(":
        eq = kq[1] if kq in ('\\"', "\\'") else ""
        c_end, closed = _sj.scan_balanced_container(text, ws_end, esc_q=eq, close_cache=close_cache)
        if closed and _QHDR_AFTER_RE.match(text, c_end) is not None:
            uq = kq in ("'", "\\'") or text[ws_end] in "{["
            return c_end, text[val_start:ws_end] + (f"{kq}[REDACTED]{kq}" if uq else "[REDACTED]")
    has_nl = "\n" in text[(key_pos if key_pos >= 0 else val_start) : ws_end]
    if has_nl and (
        _ys.YAML_CHILD_KV_RE.match(text, ws_end) is not None
        or _NEXT_HDR_LINE_RE.match(text, ws_end) is not None
    ):
        p_ind = _ys.parent_indent(text, key_pos, val_start)
        ym = _ys.scan_yaml_indented_map(text, val_start, ws_end, p_ind, close_cache=close_cache)
        return (ym[0], ym[2] + "[REDACTED]") if ym is not None else (val_start, "")
    raw_end = _scan_raw_header_end(text, ws_end, in_q)
    end_pos = _obf.scan_balanced_qhdr_end(text, ws_end, raw_end, kq)
    if not (raw_val := text[ws_end:end_pos].strip()):
        return end_pos, text[val_start:end_pos]
    is_num = kq in ('"', '\\"') and _JSON_NUM_RE.match(raw_val)
    return end_pos, text[val_start:ws_end] + (f"{kq}[REDACTED]{kq}" if is_num else "[REDACTED]")


def _scrub_next_line_raw_header(
    text: str, start: int, in_q: str | None, close_cache: list[Any], *, key_pos: int = -1
) -> tuple[int, str]:
    if _ys.is_commented_line(text, key_pos) or (
        lead := _ys.skip_yaml_lead_lines(text, start, close_cache=close_cache)
    ) is None:
        return start, ""
    indent_s, nl_i = lead
    if text[nl_i] in "{[(":
        ep, _ = _sj.scan_balanced_container(text, nl_i, close_cache=close_cache)
        return _scan_raw_header_end(text, ep, in_q), text[start:nl_i] + "[REDACTED]"
    if _ys.is_yaml_dash_item(text, nl_i):
        lst = _ys.scan_yaml_list(text, start, nl_i, nl_i - indent_s, close_cache=close_cache)
        return (lst[0], lst[2] + "[REDACTED]") if lst is not None else (start, "")
    p_ind = _ys.parent_indent(text, key_pos, start)
    if nl_i - indent_s <= p_ind or _sv.ML_LOG_ONLY_RE.match(text, nl_i):
        return start, ""
    if _ys.YAML_CHILD_KV_RE.match(text, nl_i) is not None or _NEXT_HDR_LINE_RE.match(text, nl_i):
        ym = _ys.scan_yaml_indented_map(text, start, nl_i, p_ind, close_cache=close_cache)
        return (ym[0], ym[2] + "[REDACTED]") if ym is not None else (start, "")
    ep, repl = _scrub_unquoted_raw_header(text, nl_i, in_q, close_cache, key_pos=key_pos)
    return ep, text[start:nl_i] + repl


def _scrub_unquoted_raw_header(
    text: str, start: int, in_q: str | None, close_cache: list[Any], *, key_pos: int = -1
) -> tuple[int, str]:
    n = len(text)
    plen = _sv.match_py_str_prefix(text, start) if start < n else 0
    if start < n and (
        plen > 0 or text.startswith(('\\"', "\\'"), start)
        or text[start] in ('"', "'") or text[start] in _sv.WRAP_VAL_CLOSE
    ):
        q_pos = start + plen
        if text.startswith(('\\"', "\\'"), q_pos):
            q_end, inner, w_open, w_close = _sv.scan_edq_val(
                text, q_pos, text[q_pos + 1], close_cache=close_cache
            )
        elif plen > 0 or text[start] in ('"', "'"):
            q_end, inner, w_open, w_close = _sv.scan_quoted_val(
                text, q_pos, close_cache=close_cache
            )
        else:
            q_end, inner, w_open, w_close = _sv.scan_wrapped_val(text, start)
        end_pos = _scan_raw_header_end(text, q_end, in_q)
        if end_pos == q_end and (
            not (lo := inner.strip().lower()) or lo in _KV_SAFE_PLACEHOLDERS
        ):
            return end_pos, text[start:end_pos]
        if end_pos == q_end and w_open in _sv.WRAP_VAL_CLOSE:
            return end_pos, f"{w_open}[REDACTED]{w_close}"
        return end_pos, "[REDACTED]"
    if start < n and text[start] in ("{", "[", "("):
        end_pos, _ = _sj.scan_balanced_container(text, start, close_cache=close_cache)
        return _scan_raw_header_end(text, end_pos, in_q), "[REDACTED]"
    if start < n and text[start] in "|>" and (
        bm := _ys.YAML_BLOCK_SCALAR_RE.match(text, start)
    ) is not None:
        if _ys.is_commented_line(text, key_pos):
            return bm.end(), text[start : bm.end()]
        blk = _ys.scan_yaml_block(
            text, start, p_ind=_ys.parent_indent(text, key_pos, start), close_cache=close_cache
        )
        if blk is not None:
            return blk[0], blk[2] + "[REDACTED]"
        return bm.end(), text[start : bm.end()]
    if start < n and text[start] in "\r\n#":
        return _scrub_next_line_raw_header(text, start, in_q, close_cache, key_pos=key_pos)
    end_pos = _scan_raw_header_end(text, start, in_q)
    raw_val = text[start:end_pos]
    keep = (not raw_val.strip()) or (raw_val.strip().lower() in _KV_SAFE_PLACEHOLDERS)
    return end_pos, raw_val if keep else "[REDACTED]"


def _scrub_raw_http_headers(text: str) -> str:
    out: list[str] = []
    cursor, n, close_cache = 0, len(text), [None, None, None, None, None]
    q_state: tuple[str | None, str, int] = (None, "", -1)
    while cursor < n:
        if (m := _RAW_HEADER_PREFIX_RE.search(text, cursor)) is None:
            out.append(text[cursor:])
            break
        q_state = _advance_quote_state(text, cursor, m.start(), q_state)
        out.append(text[cursor : m.end()])
        kq, st0, kp, me = m.group("kq"), q_state[0], m.start(), m.end()
        end_pos, repl = (
            _scrub_quoted_key_raw_header(text, me, st0, kq, close_cache=close_cache, key_pos=kp)
            if kq is not None
            else _scrub_unquoted_raw_header(text, me, st0, close_cache, key_pos=kp)
        )
        out.append(repl)
        cursor = end_pos
    return "".join(out)


def _load_identity_snapshot() -> _sv.IdentitySnapshot:
    global _IDENTITY_CACHE
    host_vals = tuple(os.environ.get(v, "") for v in _HOST_ENV_VARS)
    user_vals = tuple(os.environ.get(v, "") for v in _USER_ENV_VARS)
    home_vals = tuple(os.environ.get(v, "") for v in _HOME_ENV_VARS)
    cache_key = (
        host_vals, user_vals, home_vals, pathlib.Path.home, getpass.getuser, socket.gethostname
    )
    if _IDENTITY_CACHE is not None and _IDENTITY_CACHE[0] == cache_key:
        return _IDENTITY_CACHE[1]
    raw_items = [(val, "<host>") for val in host_vals]
    with contextlib.suppress(OSError):
        raw_items.append((socket.gethostname(), "<host>"))
    raw_items.extend((val, "<user>") for val in user_vals)
    with contextlib.suppress(OSError, KeyError, ImportError):
        raw_items.append((getpass.getuser(), "<user>"))
    with contextlib.suppress(OSError, RuntimeError):
        raw_items.append((pathlib.Path.home().name, "<user>"))
    snap = _sv.build_identity_snapshot(raw_items)
    _IDENTITY_CACHE = (cache_key, snap)
    return snap


def _resolve_identity_snapshot() -> _sv.IdentitySnapshot:
    if (scope := _sv.get_scrub_scope()) is None:
        return _load_identity_snapshot()
    if scope.identity is None:
        scope.identity = _load_identity_snapshot()
    return scope.identity


def _gather_local_identity_tokens() -> list[tuple[str, str]]:
    return _resolve_identity_snapshot()[0]


def _scrub_active_env_tokens(text: str) -> str:
    if len(text) < 3:
        return text
    cleaned, low = text, text.lower()
    for vlow, pat, repl in _resolve_identity_snapshot()[2]:
        if vlow in low:
            cleaned = pat.sub(repl, cleaned)
            low = cleaned.lower()
    return cleaned


def _scrub_usb_hwid_repl(m: re.Match[str]) -> str:
    sep = "\\\\" if m.group("sep") == "\\\\" else "\\"
    return f"{m.group(1)}{sep}{m.group(3)}{sep}<redacted>"


def _scrub_hwids(c: str) -> str:
    if "\\" not in c and "#" not in c:
        return c
    lo = c.lower()
    c = _BTH_HWID_RE.sub("<device-id>", c) if "bth" in lo else c
    c = _BT_HID_HWID_RE.sub("<device-id>", c) if ("hid\\" in lo or "hid#" in lo) else c
    return _USB_HWID_RE.sub(_scrub_usb_hwid_repl, c) if (
        "vid_" in lo and "pid_" in lo and ("usb" in lo or "hid" in lo)
    ) else c


def _scrub_ipv6(c: str) -> str:
    if ":" not in c or _IPV6_QUICK_RE.search(c) is None:
        return c
    if "[" in c:
        c = _IPV6_BRACKET_RE.sub(_scrub_ipv6_repl, c)
    pat = _IPV6_CANDIDATE_RE if _has_json_esc(c) else _IPV6_CANDIDATE_FAST_RE
    return _ipv6.scrub_ipv6_text(c, pat, _scrub_ipv6_repl)


def scrub_hw_net_and_env_pii(text: str) -> str:
    """Fast linear O(N) scrubber for HWIDs, WASAPI GUIDs, IPs, %ENV%/tilde & host/user tokens."""
    c = _paths.scrub_tilde_paths(text) if "~" in text else text
    c = (
        _paths.ENV_PII_RE.sub("<path>", _paths.scrub_env_paths(c))
        if "%" in c else c
    )
    c = _WASAPI_ENDPOINT_RE.sub("<endpoint-id>", c) if "{" in c else c
    c = _scrub_ipv6(_scrub_hwids(c))
    return _scrub_active_env_tokens(
        _PRIVATE_IPV4_RE.sub(_scrub_private_ipv4_repl, c) if "." in c else c
    )


_EMAIL_PII_RE = re.compile(
    r"(?i)(?<![\w.%+-])"
    r"[\w.%+-]++@[\w.-]+\.(?:xn--[A-Za-z0-9-]{2,}|[^\W\d_]{2,})(?![\w])"
)
_EMAIL_PII_ESC_RE = re.compile(
    rf"(?i)(?:(?<![\w.%+-])|{_JSON_ESC_LB})"
    r"[\w.%+-]++@[\w.-]+\.(?:xn--[A-Za-z0-9-]{2,}|[^\W\d_]{2,})(?![\w])"
)


def _scrub_email_repl(match: re.Match[str]) -> str:
    tok, s, pos = match.group(0), match.string, match.start()
    if tok and tok[0] in "nrtfb" and len(tok) > 1 and tok[1] != "@" and _preceded_by_odd_bs(s, pos):
        ls = s.rfind("\n", 0, pos) + 1
        if s.count('"', ls, pos) % 2 == 1:
            return f"{tok[0]}<email>"
    return "<email>"
_MASKED_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:\*\*:\*\*:\*\*$")
_HAS_KV_KEY_HINT_RE = re.compile(r"serial|key|token|pass|pwd|secret|auth|cookie|cred|s[/_]?n", re.I)
_HAS_MAC_HINT_RE = re.compile(r"mac", re.I)


def _strip_ansi_and_ctrl(text: str, *, url_mode: bool = False) -> str:
    """O(N) collapse-first obfuscation normalizer with O(1) per-cut glue-boundary recovery."""
    return _obf.strip_ansi_and_ctrl(
        text, active_lows=_resolve_identity_snapshot()[1], url_mode=url_mode
    )


def _make_quoted_raw_hdr_scanner() -> Callable[[str, int, int, str, list[Any]], tuple[int, str]]:
    state: list[Any] = [None, 0, (None, "", -1)]

    def _scan(
        text: str, val_start: int, key_pos: int, kq: str, close_cache: list[Any]
    ) -> tuple[int, str]:
        if state[0] is not text or key_pos < state[1]:
            state[0], state[1], state[2] = text, 0, (None, "", -1)
        state[2] = _advance_quote_state(text, state[1], key_pos, state[2])
        state[1] = key_pos
        return _scrub_quoted_key_raw_header(
            text, val_start, state[2][0], kq, close_cache=close_cache, key_pos=key_pos
        )

    return _scan


def _scrub_quoted_secret_keys(cleaned: str, *, quoted_only: bool) -> str:
    if not ('"' in cleaned or "'" in cleaned):
        return cleaned
    return _sv.scrub_quoted_keys(
        cleaned, quoted_only=quoted_only, scan_val=_sj.scan_prefix_value,
        scan_raw_hdr=_make_quoted_raw_hdr_scanner() if quoted_only else None,
        norm_key=_sj._normalize_policy_key, is_secret=_is_json_text_secret_key,
        is_mac=_is_mac_key, is_sn=_sj._is_sn_key,
        safe_vals=_KV_SAFE_PLACEHOLDERS | {"<mac>"}, safe_hdr_vals=_JSON_SAFE_HEADER_VALS,
    )


def _scrub_paths_and_hw(c: str) -> str:
    if ":" in c or "=" in c or "#" in c:
        c = _scrub_quoted_secret_keys(c, quoted_only=True)
    c = _URL_CREDS_RE.sub(_scrub_url_creds_repl, c) if ("://" in c and "@" in c) else c
    if ":" in c or "=" in c or "#" in c:
        low_c = c.lower()
        c = _scrub_raw_http_headers(c) if ("authorization" in low_c or "cookie" in low_c) else c
        if _HAS_KV_KEY_HINT_RE.search(c) is not None:
            c = _scrub_prefix_values(
                c, _KV_PREFIX_RE, quoted_only=True, hint_re=_HAS_KV_KEY_HINT_RE
            )
    c = _scrub_hwids(_WASAPI_ENDPOINT_RE.sub("<endpoint-id>", c) if "{" in c else c)
    if '"' in c:
        c = _paths.ESCAPED_QUOTED_PATH_DQ_RE.sub('\\"<path>\\"', c) if '\\"' in c else c
        c = _paths.QUOTED_PATH_DQ_RE.sub('"<path>"', c)
    c = _paths.QUOTED_PATH_SQ_RE.sub("'<path>'", c) if "'" in c else c
    c = _paths.PATH_PII_RE.sub("<path>", c) if ("\\" in c or "/" in c) else c
    c = _paths.ENV_PII_RE.sub("<path>", c) if "%" in c else c
    c = _scrub_home_dir(c) if ("\\" in c or "/" in c) else c
    if "@" not in c:
        return c
    return (_EMAIL_PII_ESC_RE if _has_json_esc(c) else _EMAIL_PII_RE).sub(_scrub_email_repl, c)


def _scrub_compact_mac_repl(match: re.Match[str]) -> str:
    if not _is_mac_key(match.group("mqk") or match.group("muk") or ""):
        return match.group(0)
    kq, pref = match.group("kq"), match.group("pref")
    if kq:
        vq = match.group("vq")
        if vq:
            close_q = vq if match.group("endq") else ""
            return f"{pref}{vq}<mac>{close_q}"
        wrap = kq if kq in ('"', '\\"') else ""
        return f"{pref}{wrap}<mac>{wrap}"
    return f"{pref}<mac>" if "*" in pref else "<mac>"


def _scrub_secrets_and_net(c: str) -> str:
    if (" " in c or "\t" in c or "\u00a0" in c) and "bearer" in c.lower():
        if any(ch in c for ch in "{[(\"'`«「『【（“„‘"):
            c = _scrub_prefix_values(c, _BEARER_CONTAINER_RE, quoted_only=True, use_sep_scan=False)
        c = _BEARER_RE.sub("Bearer [REDACTED]", c)
    if "_" in c or "-" in c:
        c = (_KNOWN_TOKEN_ESC_RE if _has_json_esc(c) else _KNOWN_TOKEN_RE).sub("[REDACTED]", c)
    if ":" in c or "=" in c or "#" in c:
        if "mac" in c.lower():
            c = _COMPACT_MAC_RE.sub(_scrub_compact_mac_repl, c)
            c = _scrub_prefix_values(
                c, _MAC_CONTAINER_PREFIX_RE, key_filter=_is_mac_key, hint_re=_HAS_MAC_HINT_RE
            )
        c = _scrub_quoted_secret_keys(c, quoted_only=False)
        if _HAS_KV_KEY_HINT_RE.search(c) is not None:
            c = _scrub_prefix_values(
                c, _KV_PREFIX_RE, quoted_only=False, hint_re=_HAS_KV_KEY_HINT_RE
            )
    c = _scrub_ipv6(c)
    if ":" in c or "-" in c:
        c = _INLINE_MAC_RE.sub("<mac>", c)
        if ":<mac>" in c or "<mac>:" in c:
            c = _scrub_ipv6(c)
    if "." in c:
        c = _DOT_MAC_RE.sub("<mac>", c)
        c = _scrub_ipv6(c) if (":<mac>" in c or "<mac>:" in c) else c
        c = _PRIVATE_IPV4_RE.sub(_scrub_private_ipv4_repl, c)
    return _scrub_active_env_tokens(c)


def _scrub_pii_text_plain(text: str) -> str:
    return _scrub_secrets_and_net(_scrub_paths_and_hw(_strip_ansi_and_ctrl(text)))


def _scrub_pii_text(text: str) -> str:
    """Scrub paths, env vars, MACs, emails, ANSI/ctrl escapes, secrets, HW IDs, and IPs."""
    scope_tok = _sv.enter_scrub_scope()
    try:
        norm = _strip_ansi_and_ctrl(text)
        if _sj.may_be_top_level_json(norm) and (
            s := _sj.scrub_json_text(
                norm, scrub_leaf=_scrub_pii_text_plain, norm_fn=_strip_ansi_and_ctrl,
                is_secret_key=_is_json_text_secret_key, is_mac_key=_is_mac_key,
                mask_mac=mask_mac_address,
            )
        ) is not None:
            return s
        masked, pairs = _sj.mask_embedded_json_spans(norm)
        with _sj.masked_json_context(pairs):
            plain = _scrub_secrets_and_net(_scrub_paths_and_hw(masked))
        return plain if not pairs else _sj.restore_masked_json_spans(
            plain, pairs, scrub_leaf=_scrub_pii_text_plain, norm_fn=_strip_ansi_and_ctrl,
            is_secret_key=_is_json_text_secret_key, is_mac_key=_is_mac_key,
            mask_mac=mask_mac_address,
        )
    finally:
        _sv.exit_scrub_scope(scope_tok)


def mask_mac_address(mac: str) -> str:
    """Mask a hardware MAC address to its OUI prefix (`AA:BB:CC:**:**:**`)."""
    s = mac.strip()
    if not s or s in ("<redacted>", "[REDACTED]"):
        return s
    if _MASKED_MAC_RE.match(s):
        return s.upper()
    if (m := _MAC_RE.match(s)) is not None:
        return f"{m.group(1).upper()}:{m.group(3).upper()}:{m.group(4).upper()}:**:**:**"
    return "[REDACTED]"


def _key_to_str(key: object) -> str:
    return bytes(key).decode("utf-8", errors="replace") if isinstance(
        key, (bytes, bytearray, memoryview)
    ) else str(key)


def _scrub_scalar_text(
    text: str, *, key: str | None, str_cache: dict[str, str] | None = None
) -> str:
    if _is_mac_key(key):
        return mask_mac_address(text)
    if str_cache is None:
        return _scrub_pii_text(text)
    if (cached := str_cache.get(text)) is None:
        cached = str_cache[text] = _scrub_pii_text(text)
    return cached


def _is_secret_object(value: Any) -> bool:
    return callable(getattr(value, "get_secret_value", None)) or any(
        "secret" in cls.__name__.lower() for cls in type(value).__mro__
    )


def _scrub_container(
    value: Any, *, key: str | None, depth: int, seen: frozenset[int],
    budget: list[int], str_cache: dict[str, str],
) -> Any:
    if (obj_id := id(value)) in seen or budget[0] <= 0:
        return "[REDACTED]"
    budget[0] -= 1
    next_seen = seen | {obj_id}
    if isinstance(value, Mapping):
        out, parent_mac = {}, _is_mac_key(key)
        for k, v in value.items():
            if budget[0] <= 0:
                out["[TRUNCATED]"] = "[REDACTED]"
                return out
            if _is_secret_object(k):
                budget[0] -= 1
                out["[REDACTED]"] = "[REDACTED]"
                continue
            raw_k = _key_to_str(k)
            clean_k = _scrub_scalar_text(raw_k, key=None, str_cache=str_cache)
            if v is not None and (_is_sensitive_key(raw_k) or _is_sensitive_key(clean_k)):
                budget[0] -= 1
                out[clean_k] = "<redacted>" if v == "<redacted>" else "[REDACTED]"
            else:
                child_k = raw_k if _is_mac_key(raw_k) else (
                    key if (parent_mac and not _is_mac_key(clean_k)) else clean_k
                )
                out[clean_k] = _scrub_diag_value(
                    v, key=child_k, _depth=depth + 1, _seen=next_seen,
                    _budget=budget, _str_cache=str_cache,
                )
        return out
    res: list[Any] = []
    for item in value:
        if budget[0] <= 0:
            res.append("[REDACTED]")
            break
        res.append(_scrub_diag_value(
            item, key=key, _depth=depth + 1, _seen=next_seen, _budget=budget, _str_cache=str_cache
        ))
    return sorted(res, key=str) if isinstance(value, (set, frozenset)) else res


def _scrub_diag_value(
    value: Any, *, key: str | None = None, _depth: int = 0,
    _seen: frozenset[int] = frozenset(), _budget: list[int] | None = None,
    _str_cache: dict[str, str] | None = None,
) -> Any:
    """Recursively scrub PII/paths, PathLike/bytes, MACs, sensitive keys, and SecretStr."""
    scope_tok = _sv.enter_scrub_scope() if _depth == 0 else None
    try:
        budget, str_cache = (
            [_MAX_SCRUB_NODES] if _budget is None else _budget,
            {} if _str_cache is None else _str_cache,
        )
        if _depth >= _MAX_SCRUB_DEPTH or budget[0] <= 0 or _is_secret_object(value):
            return "[REDACTED]"
        if value is not None and _is_sensitive_key(key):
            return "<redacted>" if value == "<redacted>" else "[REDACTED]"
        if isinstance(value, (Mapping, list, tuple, set, frozenset, collections.deque)):
            return _scrub_container(
                value, key=key, depth=_depth, seen=_seen, budget=budget, str_cache=str_cache
            )
        budget[0] -= 1
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return "[REDACTED]" if _is_mac_key(key) else (
                value if (isinstance(value, int) or math.isfinite(value)) else None
            )
        if isinstance(value, str):
            return _scrub_scalar_text(value, key=key, str_cache=str_cache)
        rp = os.fspath(value) if isinstance(value, os.PathLike) else None
        txt = _key_to_str(rp) if rp is not None else _key_to_str(value)
        return _scrub_scalar_text(txt, key=key, str_cache=str_cache)
    finally:
        _sv.exit_scrub_scope(scope_tok)


_extract_service_executable, scrub_diag_value, scrub_pii_text = (
    extract_service_executable, _scrub_diag_value, _scrub_pii_text,
)

__all__ = [
    "_ANSI_ESC_RE", "_extract_service_executable", "_is_json_text_secret_key", "_is_mac_key",
    "_is_sensitive_key", "_policy_key_and_leaf", "_scrub_diag_value", "_scrub_pii_text",
    "extract_service_executable", "mask_mac_address", "scrub_diag_value", "scrub_pii_text",
]
