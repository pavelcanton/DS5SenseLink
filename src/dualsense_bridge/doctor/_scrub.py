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

from ._scrub_json import (
    _is_json_text_secret_key,
    _is_mac_key,
    _is_sensitive_key,
    _policy_key_and_leaf,
    mask_embedded_json_spans,
    may_be_top_level_json,
    restore_masked_json_spans,
    scan_balanced_container,
    scan_prefix_value,
    scrub_json_text,
    search_prefix_near_sep,
)
from ._scrub_obf import (
    _ACTIVE_ENV_SKIP,
    _AMBIGUOUS_ENGLISH_WORDS,
    _ANSI_ESC_RE,
    _IPV6_BODY,
    _find_wrapped_url_close,
    strip_ansi_and_ctrl,
)

_WIN_SYS_ROOTS = r"(?:Device|SystemRoot|Users|Windows|ProgramData|Program Files(?: \(x86\))?)"
_QUOTED_PATH_PREFIX = (
    r"(?:\\\\\\\\\\\\\\\\[^\\\r\n\"'\s]+\\\\\\\\"
    r"|\\\\\\\\[?.]\\\\(?:UNC\\\\[^\\\r\n\"'\s]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\"'\s]+\\\\)?"
    r"|\\\\\?\?\\\\(?:UNC\\\\[^\\\r\n\"'\s]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\"'\s]+\\\\)?"
    rf"|\\\\{_WIN_SYS_ROOTS}\\\\|\\\\\\\\[^\\\r\n\"'\s]+\\\\"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n\"'\s]+\\|Volume\{[0-9A-Fa-f-]+\}\\|[A-Za-z]:[\\/])?"
    rf"|\\\\[^\\\r\n\"'\s]+\\|(?:\\/|/\\)[^\\/\r\n\"'\s]+[\\/]|\\(?:{_WIN_SYS_ROOTS}|\?\?)\\"
    r"|[A-Za-z]:(?:\\\\|[\\/]|[^\\/\r\n\"'\s]+(?:\\\\|[\\/]))"
    r"|file://|//[^/\r\n\"'\s]+/|/(?:Users|home)/|/mnt/[a-z]/|~[\\/]"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%(?:\\\\|[\\/]))"
)
_ESCAPED_QUOTED_PATH_DQ_RE = re.compile(
    r'(?<!\\)\\"(?:' + _QUOTED_PATH_PREFIX
    + r'(?>\\\\\\\\|\\\\\\"|\\\\(?!\\")|\\[^\\"\r\n]|[^"\\\r\n])*+'
    + r'|%[A-Za-z_][A-Za-z0-9_()]*%)\\"',
    re.IGNORECASE,
)
_QUOTED_PATH_DQ_RE = re.compile(
    r'(?<!\\)"(?:' + _QUOTED_PATH_PREFIX
    + r'(?:\\"(?![\s,;.)\]}]|$)|\\[^"\r\n]|\\(?=")|[^\\\r\n"])++|%[A-Za-z_][A-Za-z0-9_()]*%)"',
    re.IGNORECASE,
)
_QUOTED_PATH_SQ_RE = re.compile(
    r"'(?:" + _QUOTED_PATH_PREFIX
    + r"(?:[^\r\n']|'(?=[A-Za-z0-9\\]))+|%[A-Za-z_][A-Za-z0-9_()]*%)'",
    re.IGNORECASE,
)
_NEXT_PATH_OR_FLAG = (
    r"(?:[A-Za-z]:(?:\\\\|[\\/])|\\\\|(?:\\/|/\\)[^\\/\r\n\s]+[\\/]"
    rf"|\\\\{_WIN_SYS_ROOTS}\\\\|\\(?:{_WIN_SYS_ROOTS}|\?\?)\\"
    r"|file://|//[^/\r\n\s]+/|/(?:Users|home)/|/mnt/[a-z]/|~[\\/]|%[A-Za-z_]|--?[A-Za-z])"
)
_PROSE_STOPWORDS = (
    r"(?:and|or|in|on|at|to|for|from|with|by|is|was|are|not|of|the|as|if|when"
    r"|не|и|в|на|с|по|из|к|от|для|при|как|что|или|но|а|у|о|до|за|без|под|над"
    r"|был|была|было|были|найден|найдена|найдено|удалён|удален|открыт|закрыт)\b"
)
_PATH_STOP = r"\s\\/\r\n\"',;:|<>?*()`«»「」『』【】（）“”„‘’—–"
_ATOM_CHAR = rf"(?:[^{_PATH_STOP}.]|\.(?!\s|$)|'(?=[A-Za-z0-9])|,(?=[^{_PATH_STOP}]))"
_BALANCED_PAREN = rf"\([^{_PATH_STOP}]+\)"
_SEG_UNIT = rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})+"
_PATH_SEP = r"(?:\\\\|[\\/])"
_DIR_SEGMENT = rf"(?:{_SEG_UNIT}(?:,?[ \t]+(?!{_NEXT_PATH_OR_FLAG}){_SEG_UNIT})*{_PATH_SEP})"
_NO_EXT_WORD = (
    rf"(?!{_NEXT_PATH_OR_FLAG})(?:[^{_PATH_STOP}.]|'(?=[A-Za-z0-9])|{_BALANCED_PAREN})+"
)
_EXT_WORD = (
    rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})*\.[A-Za-z0-9]{{1,10}}"
    r"(?=$|[\s\"',;:|<>?*().,;`«»「」『』【】（）“”„‘’])"
)
_EXT_PATTERN = rf"(?:{_NO_EXT_WORD}[ \t]+){{0,5}}{_EXT_WORD}"
_STOPWORD_NOT_TITLE = rf"(?:{_PROSE_STOPWORDS})(?![ \t]+(?!{_NEXT_PATH_OR_FLAG})(?-i:[A-Z]))"
_TAIL_WORD = rf"(?!{_STOPWORD_NOT_TITLE})(?!{_NEXT_PATH_OR_FLAG}){_SEG_UNIT}"
_FINAL_SEGMENT = rf"(?:{_EXT_PATTERN}|{_SEG_UNIT}(?:[ \t]+{_TAIL_WORD}){{0,4}})?"
_JSON_ESC_LB = (
    r"(?:(?<=\\[nrtfb])|(?<=\\u000[0-9A-Fa-f])|(?<=\\u001[0-9A-Fa-f])"
    r"|(?<=\\u0020)|(?<=\\u0085)|(?<=\\u00[Aa]0)|(?<=\\u202[89]))"
)
_PATH_PII_RE = re.compile(
    r"(?:\\\\\\\\[?.]\\\\(?:UNC\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\s\"',;:|<>?*]+\\\\)?"
    r"|\\\\\?\?\\\\(?:UNC\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\s\"',;:|<>?*]+\\\\)?"
    rf"|(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})\\\\{_WIN_SYS_ROOTS}\\\\"
    rf"|(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})\\\\\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|Volume\{[0-9A-Fa-f-]+\}\\|[A-Za-z]:[\\/])?"
    rf"|(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})\\\\[^\\\r\n\s\"',;:|<>?*]+\\"
    r"|(?:\\/|/\\)[^\\/\r\n\s\"',;:|<>?*]+[\\/]"
    r"|\\\?\?\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|Volume\{[0-9A-Fa-f-]+\}\\|[A-Za-z]:[\\/])?"
    rf"|\\{_WIN_SYS_ROOTS}\\|file://(?:/?[A-Za-z]:(?:\\\\|[\\/])|[^/\r\n\s\"',;:|<>?*]+/|/)"
    rf"|(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})[A-Za-z]:"
    r"(?:\\\\|[\\/]|[^\\/\r\n\s\"',;:|<>?*]+(?:\\\\|[\\/]))"
    rf"|(?<!:)//[^/\r\n\s\"',;:|<>?*]+/|(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})/(?:Users|home)/"
    rf"|(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})/mnt/[a-z]/"
    rf"|(?:(?<![A-Za-z0-9_~])|{_JSON_ESC_LB})~(?:\\\\|[\\/])"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%(?:\\\\|[\\/]))" + _DIR_SEGMENT + r"*" + _FINAL_SEGMENT,
    re.IGNORECASE,
)
_ENV_VAR_PAT = (
    r"USERPROFILE|USERNAME|HOMEPATH|HOMEDRIVE|APPDATA|LOCALAPPDATA|TEMP|TMP|HOME|COMPUTERNAME"
    r"|USERDOMAIN|USERDNSDOMAIN|LOGONSERVER|ONEDRIVE|ONEDRIVECONSUMER|ONEDRIVECOMMERCIAL"
    r"|PUBLIC|PROGRAMDATA|SYSTEMROOT|WINDIR"
)
_ENV_PII_RE = re.compile(rf"%(?:{_ENV_VAR_PAT})%", re.IGNORECASE)

_MAC_RE = re.compile(
    r"^([0-9A-Fa-f]{2})([:-])([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})(?:\2[0-9A-Fa-f]{2}){3}$"
)
_MAC_CORE = (
    r"(?:(?<![Hh])|(?<=[tcswTCSW][Hh]))(?<!tar)(?<!su)mac"
    r"(?:s(?![A-Za-z])|[ \t\u00a0_-]?addr(?:ess(?:es)?|s)?)?(?:[0-9]{1,3})?"
    r"(?:[_-][A-Za-z0-9_-]++|(?-i:[A-Z][A-Za-z0-9_-]*+))?"
)
_MAC_Q_KEY = (
    rf"(?>(?:[A-Za-z0-9_./ \t\u00a0-]{{0,48}}?{_MAC_CORE}"
    r"(?:[ \t\u00a0_./-][A-Za-z0-9_./ \t\u00a0-]{0,48}+)?))"
)
_MAC_UQ_KEY = (
    rf"(?:(?<![A-Za-z0-9_-])(?!(?<=\\)(?:[nrtfb]|u[0-9A-Fa-f]{{4}}))|{_JSON_ESC_LB})"
    rf"(?>(?:[A-Za-z0-9_-]{{0,48}}?{_MAC_CORE}))"
)
_MAC_VAL_ATOM = (
    r"(?:(?:[0-9A-Fa-f]{2}(?:[:-]|[ \t\u00a0])){5}[0-9A-Fa-f]{2}"
    r"|(?:[0-9A-Fa-f]{4}[.-]){2}[0-9A-Fa-f]{4}"
    r"|0[xX][0-9A-Fa-f]{7,12}"
    r"|[0-9A-Fa-f]{12}"
    r"|[1-9][0-9]{8,14}(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)"
)
_COMPACT_MAC_RE = re.compile(
    rf"""(?P<pref>(?:(?P<kq>\\?"|')(?P<mqk>{_MAC_Q_KEY})(?P=kq)\s*[:=#]\s*"""
    rf"""|(?P<muk>{_MAC_UQ_KEY})(?!["']|\\")[ \t\u00a0]*[:=#][ \t\u00a0]*))"""
    rf"""(?:(?P<vq>\\"|["'])[ \t\u00a0]*{_MAC_VAL_ATOM}(?:[ \t\u00a0,;|]++{_MAC_VAL_ATOM})*+"""
    r"""(?P<endq>[ \t\u00a0]*(?P=vq))?"""
    rf"""|{_MAC_VAL_ATOM}(?:[ \t]*[,;|][ \t]*{_MAC_VAL_ATOM})*+)(?![0-9A-Fa-f])""",
    re.IGNORECASE,
)
_MAC_CONTAINER_PREFIX_RE = re.compile(
    rf"""(?:(?P<kq>\\?"|')(?P<mqk>{_MAC_Q_KEY})(?P=kq)\s*[:=#]\s*"""
    rf"""|(?P<muk>{_MAC_UQ_KEY})(?!["']|\\")[ \t\u00a0]*[:=#][ \t\u00a0]*)"""
    r"""(?=(?:\\"|["'])|(?:\r?\n[ \t]*)?[{(\[])""",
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
_URL_CREDS_RE = re.compile(
    r"""([a-zA-Z][a-zA-Z0-9+.-]{0,20}://)"""
    r"""((?:\\"|"(?![ \t]*(?:[,}\]][ \t]*(?:["'}\]\\]|[\s]|$)|[\s]|$))"""
    r"""|[}\]](?![ \t]*(?:["'}\]\\](?:[\s,}\]]|$)|[\s]|$))|[^\s/?#">}\]\\]|\\(?!"))+)@"""
)
_EDQ_JSON_SEP_RE = re.compile(r'(?<!\\)(?:\\\\\\\\)*\\"(?=[ \t]*,[ \t]*\\")')
_SQ_WRAP_STOP_RE = re.compile(r"""'(?=[,\s)\]}])""")
_HOST_ONLY_OR_PORT_RE = re.compile(
    r"^(?:localhost"
    r"|\[[0-9A-Fa-f:.]{2,45}(?:%[A-Za-z0-9_~.-]+)?\](?::\d{1,5})?"
    r"|[A-Za-z0-9-]+:\d{1,5}"
    r"|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?::\d{1,5})?)$",
    re.IGNORECASE,
)
_CSV_EMAIL_LOCAL_RE = re.compile(r"^'(?:,[ \t]*|[ \t]+)[A-Za-z0-9._%+-]+$")
_AFTER_AT_EMAIL_RE = re.compile(r"^(?:[A-Za-z0-9-]++\.)++[A-Za-z]{2,}+(?![A-Za-z0-9.:/'?#])")
_JSON_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$")
_QUOTED_HEADER_PREFIX_RE = re.compile(
    r"""(?P<kq>\\?"|')(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)(?P=kq)\s*[:=]\s*""",
    re.IGNORECASE,
)
_RAW_HEADER_PREFIX_RE = re.compile(
    rf"""(?:(?P<kq>\\?"|')(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)(?P=kq)"""
    rf"""\s*[:=](?!\s*(?:["']|\\"))[ \t\u00a0]*"""
    rf"""|(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)"""
    r"""(?!["']|\\")[ \t\u00a0]*[:=][ \t\u00a0]*)""",
    re.IGNORECASE,
)
_BEARER_CONTAINER_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})Bearer[ \t\u00a0]+(?=(?:\\\"|[\"'])|[{{[(])",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9_])|{_JSON_ESC_LB})Bearer[ \t\u00a0]+(?:[^\s,;)\"'}}\\]|\\(?!\"))++",
    re.IGNORECASE,
)
_KNOWN_TOKEN_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9_\\-])|{_JSON_ESC_LB})"
    r"(?:(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}|sk-[A-Za-z0-9_-]{6,})"
    r"(?![A-Za-z0-9_-])"
)
_KV_WORDS_CORE = (
    r"(?:serial|api[ \t\u00a0_-]?key|token|password|passwd|secret"
    r"|private[ \t\u00a0_-]?key|privatekey|cookie|credential)"
)
_KV_SHORT_CORE = (
    rf"(?:(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z])(?=[A-Z]))|{_JSON_ESC_LB})"
    r"(?:s/n|s_n|sn|pwd)(?![A-Za-z]))"
)
_KV_SN_CORE = (
    rf"(?:serial(?:[\s_-]?(?:no|num|number))?"
    rf"|(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z])(?=[A-Z]))|{_JSON_ESC_LB})(?:s/n|s_n|sn)(?![A-Za-z]))"
)
_KV_Q_KEY_PAT = (
    rf"(?>(?:[A-Za-z0-9_./ \t\u00a0-]{{0,48}}?(?:{_KV_WORDS_CORE}|{_KV_SHORT_CORE})"
    r"[A-Za-z0-9_./ \t\u00a0-]{0,48}+))"
)
_KV_SN_Q_PAT = (
    rf"(?>(?:[A-Za-z0-9_./ \t\u00a0-]{{0,48}}?{_KV_SN_CORE}[A-Za-z0-9_./ \t\u00a0-]{{0,48}}+))"
)
_KV_UQ_SN_PAT = (
    rf"(?>(?:(?:[A-Za-z0-9_.-]{{1,32}}/)?[A-Za-z0-9_.-]{{0,32}}?{_KV_SN_CORE}[A-Za-z0-9_.-]{{0,32}}+))"
)
_KV_KEY_PAT = (
    rf"(?>(?:[A-Za-z0-9_.-]{{0,32}}?(?:{_KV_WORDS_CORE}|{_KV_SHORT_CORE})[A-Za-z0-9_.-]{{0,32}}+))"
)
_KV_PREFIX_RE = re.compile(
    rf"""(?:(?P<kq>\\?"|')(?:{_KV_SN_Q_PAT}(?P=kq)\s*[:=#]\s*|{_KV_Q_KEY_PAT}(?P=kq)\s*[:=]\s*)"""
    rf"""|(?:(?<![A-Za-z0-9_-])|{_JSON_ESC_LB})(?:{_KV_UQ_SN_PAT}(?!["']|\\")"""
    rf"""[ \t\u00a0]*[:=#][ \t\u00a0]*|{_KV_KEY_PAT}(?!["']|\\")[ \t\u00a0]*[:=][ \t\u00a0]*))""",
    re.IGNORECASE,
)
_KV_SAFE_PLACEHOLDERS: frozenset[str] = frozenset(
    {"n/a", "none", "<redacted>", "[redacted]", "redacted"}
)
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
_IPV6_ZONE_CHAR = r"(?:[A-Za-z0-9_~-]|%[0-9A-Fa-f]{2})"
_IPV6_ZONE = rf"(?:%{_IPV6_ZONE_CHAR}++(?:\.{_IPV6_ZONE_CHAR}++)*+)?"
_IPV6_BRACKET_RE = re.compile(rf"\[({_IPV6_BODY}{_IPV6_ZONE})\](?::\d{{1,5}}(?![0-9]))?")
_IPV6_CANDIDATE_RE = re.compile(
    rf"(?:(?<![0-9A-Fa-f:\\])|{_JSON_ESC_LB})({_IPV6_BODY}"
    rf"(?:%{_IPV6_ZONE_CHAR}++(?:\.{_IPV6_ZONE_CHAR}++)*+"
    r"(?![A-Za-z0-9_~-])|(?![0-9A-Fa-f:]|\.[0-9A-Fa-f])))"
)
_PRIVATE_IPV4_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9_.])|{_JSON_ESC_LB})"
    r"((?:\d{1,3}\.){3}\d{1,3})(:(\d{1,5})(?![0-9]))?(?![A-Za-z0-9]|\.\d)"
)
_CLI_ARG_START_RE = re.compile(
    r"\s+(?:--?[A-Za-z0-9?]|/[A-Za-z0-9?]|[A-Za-z][A-Za-z0-9+.-]*://|[A-Za-z]:[\\/]|\\\\)"
)
_UNQUOTED_EXE_RE = re.compile(r"^(.*?\.(?:exe|sys|dll|com|bat|cmd))(?=$|\s)", re.IGNORECASE)

_HOST_ENV_VARS: tuple[str, ...] = ("COMPUTERNAME", "HOSTNAME", "USERDOMAIN")
_USER_ENV_VARS: tuple[str, ...] = ("USERNAME", "USER")
_MAX_SCRUB_DEPTH, _MAX_SCRUB_NODES = 32, 4096
_IDENTITY_CACHE: tuple[Any, list[tuple[str, str]]] | None = None
_HOME_PATTERNS_CACHE: tuple[Any, tuple[re.Pattern[str], ...]] | None = None
_HOME_ENV_VARS: tuple[str, ...] = ("USERPROFILE", "HOME", "HOMEDRIVE", "HOMEPATH")


def _scrub_ipv6_repl(match: re.Match[str]) -> str:
    raw, suffix, addr_text = match.group(0), "", match.group(1).split("%", 1)[0]
    try:
        addr = ipaddress.IPv6Address(addr_text)
    except ValueError:
        if not (raw.endswith(":") and not raw.endswith("::") and addr_text.endswith(":")):
            return raw
        try:
            addr, suffix = ipaddress.IPv6Address(addr_text[:-1]), ":"
        except ValueError:
            return raw
    if addr.is_loopback or addr.is_unspecified or (
        addr.ipv4_mapped is not None and addr.ipv4_mapped.is_loopback
    ):
        return raw
    return f"<ip>{suffix}"


def _scrub_private_ipv4_repl(match: re.Match[str]) -> str:
    try:
        addr = ipaddress.IPv4Address(match.group(1))
    except ValueError:
        return match.group(0)
    if addr.is_loopback or addr.is_unspecified:
        return match.group(0)
    has_port = match.group(2) is not None
    first_octet = addr.packed[0]
    if first_octet == 0 or (first_octet == 1 and not has_port):
        return match.group(0)
    return "<ip>"


def _get_home_patterns() -> tuple[re.Pattern[str], ...]:
    global _HOME_PATTERNS_CACHE
    try:
        home_raw = str(pathlib.Path.home()).rstrip("\\/")
    except (OSError, RuntimeError):
        return ()
    if len(home_raw) < 4:
        return ()
    if _HOME_PATTERNS_CACHE is not None and _HOME_PATTERNS_CACHE[0] == home_raw:
        return _HOME_PATTERNS_CACHE[1]
    h = home_raw
    variants = dict.fromkeys((h, h.replace("\\", "/"), h.replace("\\", "\\\\")))
    pats = tuple(
        re.compile(re.escape(v) + rf"(?:{_PATH_SEP}{_DIR_SEGMENT}*{_FINAL_SEGMENT})?", re.I)
        for v in variants
    )
    _HOME_PATTERNS_CACHE = (home_raw, pats)
    return pats


def _scrub_home_dir(text: str) -> str:
    cleaned = text
    for pattern in _get_home_patterns():
        cleaned = pattern.sub("<path>", cleaned)
    return cleaned


def _split_url_creds_at(match: re.Match[str], before: str, tail: str) -> str | None:
    if "@" in before:
        host_cand = before.rsplit("@", 1)[1]
        if _HOST_ONLY_OR_PORT_RE.match(host_cand) is not None:
            return f"{match.group(1)}<redacted>@{host_cand}{tail}@"
    elif _HOST_ONLY_OR_PORT_RE.match(before) is not None:
        return match.group(0)
    return None


def _scrub_url_creds_repl(match: re.Match[str]) -> str:
    p, body, s = match.start(), match.group(2), match.string
    if '\\"' in body and (em := _EDQ_JSON_SEP_RE.search(body)) is not None:
        res = _split_url_creds_at(match, body[: em.start()], body[em.start() :])
        if res is not None:
            return res
    if p > 0 and s[p - 1] in '[{("' and any(c in body for c in ']})"'):
        scan_end = match.end()
        lim = min(len(s), scan_end + 128)
        while scan_end < lim and not s[scan_end].isspace():
            scan_end += 1
        split_at = _find_wrapped_url_close(s, p, scan_end)
        if match.start(2) < split_at < match.end(2):
            rel = split_at - match.start(2)
            res = _split_url_creds_at(match, body[:rel], body[rel:])
            if res is not None:
                return res
    if p > 0 and s[p - 1] == "'" and (sm := _SQ_WRAP_STOP_RE.search(body)) is not None:
        before, tail = body[: sm.start()], body[sm.start() :]
        after_at = s[match.end() : match.end() + 128]
        if _CSV_EMAIL_LOCAL_RE.match(tail) and _AFTER_AT_EMAIL_RE.match(after_at):
            res = _split_url_creds_at(match, before, tail)
            if res is not None:
                return res
    return f"{match.group(1)}<redacted>@"


def _scrub_prefix_values(
    text: str, prefix_re: re.Pattern[str], *, quoted_only: bool = False,
    key_filter: Callable[[str], bool] | None = None, use_sep_scan: bool = True,
) -> str:
    out: list[str] = []
    cursor, n, close_cache = 0, len(text), [None, None]
    while cursor < n:
        m = search_prefix_near_sep(text, prefix_re, cursor) if use_sep_scan else prefix_re.search(
            text, cursor
        )
        if m is None:
            out.append(text[cursor:])
            break
        val_start = m.end()
        if key_filter is not None and not key_filter(m.group("mqk") or m.group("muk") or ""):
            out.append(text[cursor:val_start])
            cursor = val_start
            continue
        kq = m.group("kq") if "kq" in prefix_re.groupindex else None
        scanned = scan_prefix_value(
            text, val_start, quoted_only, kq=kq,
            crossed_nl="\n" in text[m.start() : val_start], close_cache=close_cache,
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


def _is_structured_quote_close(text: str, pos: int) -> bool:
    n = len(text)
    j = pos + 1
    while j < n and text[j] in (" ", "\t"):
        j += 1
    return j >= n or text[j] in _STRUCT_CLOSE_CHARS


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


_JSON_SAFE_HEADER_VALS: frozenset[str] = frozenset(
    {"null", "none", "true", "false", "n/a", "<redacted>", "[redacted]", "redacted"}
)


_JSON_NEXT_MEMBER_RE = re.compile(
    r"""^[ \t]*,[ \t\r\n]*(?:\\?"|')[^"'\r\n]{1,64}(?:\\?"|')[ \t]*:"""
)
_JSON_PRIMITIVE_RE = re.compile(
    r"""^(?:null|none|true|false|n/a|<redacted>|\[redacted\]|redacted)(?=$|[ \t]*[,}\]\r\n])""",
    re.IGNORECASE,
)


_NEXT_HDR_LINE_RE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}:[ \t]")


def _scrub_quoted_key_raw_header(
    text: str, val_start: int, in_q: str | None, kq: str, *, close_cache: list[Any]
) -> tuple[int, str]:
    n, ws_end = len(text), val_start
    while ws_end < n and text[ws_end] in (" ", "\t", "\r", "\n"):
        ws_end += 1
    if ws_end >= n:
        return val_start, ""
    if text[ws_end] in ("{", "[", "("):
        end_pos, closed = scan_balanced_container(
            text, ws_end, escaped_dq=(kq == '\\"'), close_cache=close_cache
        )
        use_q = closed and (kq == "'" or text[ws_end] in ("{", "["))
        return end_pos, text[val_start:ws_end] + (f"{kq}[REDACTED]{kq}" if use_q else "[REDACTED]")
    pm = _JSON_PRIMITIVE_RE.match(text[ws_end : ws_end + 32])
    if pm is not None:
        end_pos = ws_end + pm.end()
        return end_pos, text[val_start:end_pos]
    if "\n" in text[val_start:ws_end] and _NEXT_HDR_LINE_RE.match(text, ws_end) is not None:
        return val_start, ""
    end_pos = _scan_raw_header_end(text, ws_end, in_q)
    i = ws_end
    while i < end_pos:
        ch = text[i]
        if ch in ("}", "]") or (ch == "," and _JSON_NEXT_MEMBER_RE.match(text[i : i + 128])):
            end_pos = i
            break
        i += 1
    raw_val = text[ws_end:end_pos].strip()
    if not raw_val:
        return end_pos, text[val_start:end_pos]
    is_num = kq in ('"', '\\"') and _JSON_NUM_RE.match(raw_val)
    return end_pos, text[val_start:ws_end] + (f"{kq}[REDACTED]{kq}" if is_num else "[REDACTED]")


def _scrub_unquoted_raw_header(
    text: str, start: int, in_q: str | None, close_cache: list[Any]
) -> tuple[int, str]:
    n = len(text)
    if start < n and text[start] in ("{", "[", "("):
        end_pos, _ = scan_balanced_container(text, start, escaped_dq=False, close_cache=close_cache)
        return _scan_raw_header_end(text, end_pos, in_q), "[REDACTED]"
    if start < n and text[start] in ("\r", "\n"):
        nl_i = start + (2 if text.startswith("\r\n", start) else 1)
        while nl_i < n and text[nl_i] in (" ", "\t"):
            nl_i += 1
        if nl_i < n and text[nl_i] in ("{", "[", "("):
            end_pos, _ = scan_balanced_container(
                text, nl_i, escaped_dq=False, close_cache=close_cache
            )
            return _scan_raw_header_end(text, end_pos, in_q), text[start:nl_i] + "[REDACTED]"
    end_pos = _scan_raw_header_end(text, start, in_q)
    raw_val = text[start:end_pos]
    stripped = raw_val.strip()
    keep = (not stripped) or (stripped.lower() in _KV_SAFE_PLACEHOLDERS)
    return end_pos, raw_val if keep else "[REDACTED]"


def _scrub_raw_http_headers(text: str) -> str:
    out: list[str] = []
    cursor, n = 0, len(text)
    close_cache: list[Any] = [None, None]
    q_state: tuple[str | None, str, int] = (None, "", -1)
    while cursor < n:
        m = _RAW_HEADER_PREFIX_RE.search(text, cursor)
        if m is None:
            out.append(text[cursor:])
            break
        q_state = _advance_quote_state(text, cursor, m.start(), q_state)
        out.append(text[cursor : m.end()])
        kq = m.group("kq")
        if kq is not None:
            end_pos, repl = _scrub_quoted_key_raw_header(
                text, m.end(), q_state[0], kq, close_cache=close_cache
            )
        else:
            end_pos, repl = _scrub_unquoted_raw_header(text, m.end(), q_state[0], close_cache)
        out.append(repl)
        cursor = end_pos
    return "".join(out)


def _make_ambiguous_repl(placeholder: str) -> Callable[[re.Match[str]], str]:
    return lambda m: m.group(0) if m.group(0).islower() else placeholder


def _gather_local_identity_tokens() -> list[tuple[str, str]]:
    global _IDENTITY_CACHE
    env_key = tuple(
        os.environ.get(v, "") for v in (*_HOST_ENV_VARS, *_USER_ENV_VARS, *_HOME_ENV_VARS)
    )
    cache_key = (env_key, pathlib.Path.home, getpass.getuser, socket.gethostname)
    if _IDENTITY_CACHE is not None and _IDENTITY_CACHE[0] == cache_key:
        return _IDENTITY_CACHE[1]
    raw_items = [(os.environ.get(v, ""), "<host>") for v in _HOST_ENV_VARS]
    with contextlib.suppress(OSError):
        raw_items.append((socket.gethostname(), "<host>"))
    raw_items.extend((os.environ.get(v, ""), "<user>") for v in _USER_ENV_VARS)
    with contextlib.suppress(OSError, KeyError, ImportError):
        raw_items.append((getpass.getuser(), "<user>"))
    with contextlib.suppress(OSError, RuntimeError):
        raw_items.append((pathlib.Path.home().name, "<user>"))
    dedup: dict[str, tuple[str, str]] = {}
    for raw, placeholder in raw_items:
        val = raw.strip()
        lower = val.lower()
        if len(val) >= 3 and lower not in _ACTIVE_ENV_SKIP and lower not in dedup:
            dedup[lower] = (val, placeholder)
    result = sorted(dedup.values(), key=lambda item: len(item[0]), reverse=True)
    _IDENTITY_CACHE = (cache_key, result)
    return result


def _scrub_active_env_tokens(text: str) -> str:
    if len(text) < 3:
        return text
    cleaned, low = text, text.lower()
    for val, ph in _gather_local_identity_tokens():
        vlow = val.lower()
        if vlow not in low:
            continue
        lb, rb = (r"(?<![A-Za-z0-9_])", r"(?![A-Za-z0-9_])") if val.isascii() else (
            r"(?<!\w)", r"(?!\w)"
        )
        pattern = re.compile(lb + re.escape(val) + rb, re.IGNORECASE)
        repl: Any = _make_ambiguous_repl(ph) if vlow in _AMBIGUOUS_ENGLISH_WORDS else ph
        cleaned = pattern.sub(repl, cleaned)
        low = cleaned.lower()
    return cleaned


_TILDE_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_~])~[\\/](?:[^\s'\"<>|;,?*`«»「」『』【】（）“”„‘’\\]|\\(?!\"))*+"
)
_ENV_PATH_RE = re.compile(
    rf"%(?:{_ENV_VAR_PAT})%(?:\\\\|[\\/])" + _DIR_SEGMENT + r"*" + _FINAL_SEGMENT, re.IGNORECASE
)


def _scrub_usb_hwid_repl(m: re.Match[str]) -> str:
    sep = "\\\\" if m.group("sep") == "\\\\" else "\\"
    return f"{m.group(1)}{sep}{m.group(3)}{sep}<redacted>"


def _scrub_hwids(cleaned: str) -> str:
    if "\\" not in cleaned and "#" not in cleaned:
        return cleaned
    low = cleaned.lower()
    if "bth" in low:
        cleaned = _BTH_HWID_RE.sub("<device-id>", cleaned)
    if "hid\\" in low or "hid#" in low:
        cleaned = _BT_HID_HWID_RE.sub("<device-id>", cleaned)
    if "vid_" in low and "pid_" in low and ("usb" in low or "hid" in low):
        cleaned = _USB_HWID_RE.sub(_scrub_usb_hwid_repl, cleaned)
    return cleaned


def scrub_hw_net_and_env_pii(text: str) -> str:
    """Fast linear O(N) scrubber for HWIDs, WASAPI GUIDs, IPs, %ENV%/tilde & host/user tokens."""
    cleaned = _TILDE_PATH_RE.sub("<path>", text) if "~" in text else text
    if "%" in cleaned:
        cleaned = _ENV_PII_RE.sub("<path>", _ENV_PATH_RE.sub("<path>", cleaned))
    if "{" in cleaned:
        cleaned = _WASAPI_ENDPOINT_RE.sub("<endpoint-id>", cleaned)
    cleaned = _scrub_hwids(cleaned)
    if ":" in cleaned:
        if "[" in cleaned:
            cleaned = _IPV6_BRACKET_RE.sub(_scrub_ipv6_repl, cleaned)
        cleaned = _IPV6_CANDIDATE_RE.sub(_scrub_ipv6_repl, cleaned)
    return _scrub_active_env_tokens(
        _PRIVATE_IPV4_RE.sub(_scrub_private_ipv4_repl, cleaned) if "." in cleaned else cleaned
    )


_EMAIL_PII_RE = re.compile(
    rf"(?i)(?:(?<![A-Za-z0-9._%+\\-])|{_JSON_ESC_LB})"
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])"
)
_MASKED_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:\*\*:\*\*:\*\*$")


def _strip_ansi_and_ctrl(text: str, *, url_mode: bool = False) -> str:
    """O(N) collapse-first obfuscation normalizer with O(1) per-cut glue-boundary recovery."""
    active_lows = tuple(val.lower() for val, _ in _gather_local_identity_tokens())
    return strip_ansi_and_ctrl(text, active_lows=active_lows, url_mode=url_mode)


_HAS_KV_KEY_HINT_RE = re.compile(r"serial|key|token|pass|pwd|secret|cookie|cred|s[/_]?n", re.I)
_JSON_U_KEY_ESC_RE = re.compile(r"\\{1,2}u00([2-7][0-9A-Fa-f])")
_QUOTED_U_KEY_RE = re.compile(
    r'(?P<q>\\?")([^"\r\n\\]*(?:\\{1,2}u00[2-7][0-9A-Fa-f][^"\r\n\\]*)+)(?P=q)(?=[ \t]*:)'
)


def _decode_ascii_u_key(m: re.Match[str]) -> str:
    def _dec(u: re.Match[str]) -> str:
        ch = chr(int(u.group(1), 16))
        return u.group(0) if ch in ('"', "\\") else ch

    q = m.group("q")
    return f"{q}{_JSON_U_KEY_ESC_RE.sub(_dec, m.group(2))}{q}"


def _scrub_paths_and_hw(cleaned: str) -> str:
    if "\\" in cleaned and "\\u00" in cleaned:
        cleaned = _QUOTED_U_KEY_RE.sub(_decode_ascii_u_key, cleaned)
    if "://" in cleaned and "@" in cleaned:
        cleaned = _URL_CREDS_RE.sub(_scrub_url_creds_repl, cleaned)
    if ":" in cleaned or "=" in cleaned or "#" in cleaned:
        low_c = cleaned.lower()
        if "authorization" in low_c or "cookie" in low_c:
            cleaned = _scrub_prefix_values(cleaned, _QUOTED_HEADER_PREFIX_RE, quoted_only=True)
            cleaned = _scrub_raw_http_headers(cleaned)
        if _HAS_KV_KEY_HINT_RE.search(cleaned) is not None:
            cleaned = _scrub_prefix_values(cleaned, _KV_PREFIX_RE, quoted_only=True)
    if "{" in cleaned:
        cleaned = _WASAPI_ENDPOINT_RE.sub("<endpoint-id>", cleaned)
    cleaned = _scrub_hwids(cleaned)
    if '"' in cleaned:
        if '\\"' in cleaned:
            cleaned = _ESCAPED_QUOTED_PATH_DQ_RE.sub('\\"<path>\\"', cleaned)
        cleaned = _QUOTED_PATH_DQ_RE.sub('"<path>"', cleaned)
    if "'" in cleaned:
        cleaned = _QUOTED_PATH_SQ_RE.sub("'<path>'", cleaned)
    if "\\" in cleaned or "/" in cleaned:
        cleaned = _PATH_PII_RE.sub("<path>", cleaned)
    if "%" in cleaned:
        cleaned = _ENV_PII_RE.sub("<path>", cleaned)
    if "\\" in cleaned or "/" in cleaned:
        cleaned = _scrub_home_dir(cleaned)
    if "@" in cleaned:
        cleaned = _EMAIL_PII_RE.sub("<email>", cleaned)
    return cleaned


def _scrub_compact_mac_repl(match: re.Match[str]) -> str:
    if not _is_mac_key(match.group("mqk") or match.group("muk") or ""):
        return match.group(0)
    kq = match.group("kq")
    if kq:
        vq = match.group("vq")
        if vq:
            close_q = vq if match.group("endq") else ""
            return f"{match.group('pref')}{vq}<mac>{close_q}"
        wrap = kq if kq in ('"', '\\"') else ""
        return f"{match.group('pref')}{wrap}<mac>{wrap}"
    return "<mac>"


def _scrub_secrets_and_net(cleaned: str) -> str:
    if (" " in cleaned or "\t" in cleaned or "\u00a0" in cleaned) and "bearer" in cleaned.lower():
        if any(ch in cleaned for ch in "{[(\"'"):
            cleaned = _scrub_prefix_values(
                cleaned, _BEARER_CONTAINER_RE, quoted_only=True, use_sep_scan=False
            )
        cleaned = _BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    if "_" in cleaned or "-" in cleaned:
        cleaned = _KNOWN_TOKEN_RE.sub("[REDACTED]", cleaned)
    if ":" in cleaned or "=" in cleaned or "#" in cleaned:
        if _HAS_KV_KEY_HINT_RE.search(cleaned) is not None:
            cleaned = _scrub_prefix_values(cleaned, _KV_PREFIX_RE, quoted_only=False)
        if "mac" in cleaned.lower():
            if any(ch in cleaned for ch in "{[(\"'"):
                cleaned = _scrub_prefix_values(
                    cleaned, _MAC_CONTAINER_PREFIX_RE, quoted_only=True, key_filter=_is_mac_key
                )
            cleaned = _COMPACT_MAC_RE.sub(_scrub_compact_mac_repl, cleaned)
    if ":" in cleaned:
        if "[" in cleaned:
            cleaned = _IPV6_BRACKET_RE.sub(_scrub_ipv6_repl, cleaned)
        cleaned = _IPV6_CANDIDATE_RE.sub(_scrub_ipv6_repl, cleaned)
    if ":" in cleaned or "-" in cleaned:
        cleaned = _INLINE_MAC_RE.sub("<mac>", cleaned)
    if "." in cleaned:
        cleaned = _DOT_MAC_RE.sub("<mac>", cleaned)
        cleaned = _PRIVATE_IPV4_RE.sub(_scrub_private_ipv4_repl, cleaned)
    return _scrub_active_env_tokens(cleaned)


def _scrub_pii_text_plain(text: str) -> str:
    return _scrub_secrets_and_net(_scrub_paths_and_hw(_strip_ansi_and_ctrl(text)))


def _scrub_pii_text(text: str) -> str:
    """Scrub paths, env vars, MACs, emails, ANSI/ctrl escapes, secrets, HW IDs, and IPs."""
    norm = _strip_ansi_and_ctrl(text)
    if may_be_top_level_json(norm):
        structured = scrub_json_text(
            norm, scrub_leaf=_scrub_pii_text_plain, norm_fn=_strip_ansi_and_ctrl,
            is_secret_key=_is_json_text_secret_key, is_mac_key=_is_mac_key,
            mask_mac=mask_mac_address,
        )
        if structured is not None:
            return structured
    masked, pairs = mask_embedded_json_spans(norm)
    plain = _scrub_secrets_and_net(_scrub_paths_and_hw(masked))
    if not pairs:
        return plain
    return restore_masked_json_spans(
        plain, pairs, scrub_leaf=_scrub_pii_text_plain, norm_fn=_strip_ansi_and_ctrl,
        is_secret_key=_is_json_text_secret_key, is_mac_key=_is_mac_key,
        mask_mac=mask_mac_address,
    )


def mask_mac_address(mac: str) -> str:
    """Mask a hardware MAC address to its OUI prefix (`AA:BB:CC:**:**:**`)."""
    stripped = mac.strip()
    if not stripped or stripped in ("<redacted>", "[REDACTED]"):
        return stripped
    if _MASKED_MAC_RE.match(stripped):
        return stripped.upper()
    match = _MAC_RE.match(stripped)
    if match:
        oui = f"{match.group(1).upper()}:{match.group(3).upper()}:{match.group(4).upper()}"
        return f"{oui}:**:**:**"
    return "[REDACTED]"


def _key_to_str(key: object) -> str:
    if isinstance(key, (bytes, bytearray, memoryview)):
        return bytes(key).decode("utf-8", errors="replace")
    return str(key)


def _scrub_scalar_text(
    text: str, *, key: str | None, str_cache: dict[str, str] | None = None
) -> str:
    if _is_mac_key(key):
        return mask_mac_address(text)
    if str_cache is not None:
        cached = str_cache.get(text)
        if cached is not None:
            return cached
        cleaned = _scrub_pii_text(text)
        str_cache[text] = cleaned
        return cleaned
    return _scrub_pii_text(text)


def _is_secret_object(value: Any) -> bool:
    return callable(getattr(value, "get_secret_value", None)) or any(
        "secret" in cls.__name__.lower() for cls in type(value).__mro__
    )


def _scrub_container(
    value: Any, *, key: str | None, depth: int, seen: frozenset[int],
    budget: list[int], str_cache: dict[str, str],
) -> Any:
    obj_id = id(value)
    if obj_id in seen or budget[0] <= 0:
        return "[REDACTED]"
    budget[0] -= 1
    next_seen = seen | {obj_id}
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        parent_mac = _is_mac_key(key)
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
    budget = [_MAX_SCRUB_NODES] if _budget is None else _budget
    str_cache = {} if _str_cache is None else _str_cache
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
    if isinstance(value, os.PathLike):
        rp = os.fspath(value)
        txt = rp.decode("utf-8", errors="replace") if isinstance(rp, bytes) else str(rp)
    else:
        txt = _key_to_str(value)
    return _scrub_scalar_text(txt, key=key, str_cache=str_cache)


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


def _extract_service_executable(image_path: str) -> str:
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


extract_service_executable, scrub_diag_value, scrub_pii_text = (
    _extract_service_executable, _scrub_diag_value, _scrub_pii_text,
)

__all__ = [
    "_ANSI_ESC_RE", "_extract_service_executable", "_is_json_text_secret_key", "_is_mac_key",
    "_is_sensitive_key", "_policy_key_and_leaf", "_scrub_diag_value", "_scrub_pii_text",
    "extract_service_executable", "mask_mac_address", "scrub_diag_value", "scrub_pii_text",
]
