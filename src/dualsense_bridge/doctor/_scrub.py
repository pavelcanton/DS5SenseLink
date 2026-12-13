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

_QUOTED_PATH_PREFIX = (
    r"(?:\\\\\\\\[?.]\\\\(?:UNC\\\\[^\\\r\n\"'\s]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\"'\s]+\\\\)?"
    r"|\\\\\?\?\\\\(?:UNC\\\\[^\\\r\n\"'\s]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\"'\s]+\\\\)?"
    r"|\\\\(?:Device|SystemRoot|Users)\\\\"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n\"'\s]+\\|Volume\{[0-9A-Fa-f-]+\}\\|[A-Za-z]:[\\/])?"
    r"|\\\\[^\\\r\n\"'\s]+\\|(?:\\/|/\\)[^\\/\r\n\"'\s]+[\\/]|\\(?:Device|SystemRoot|Users|\?\?)\\"
    r"|[A-Za-z]:(?:\\\\|[\\/]|[^\\/\r\n\"'\s]+(?:\\\\|[\\/]))"
    r"|file://|//[^/\r\n\"'\s]+/|/(?:Users|home)/|/mnt/[a-z]/|~[\\/]"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%(?:\\\\|[\\/]))"
)
_ESCAPED_QUOTED_PATH_DQ_RE = re.compile(
    r'(?<!\\)\\"(?:' + _QUOTED_PATH_PREFIX
    + r'(?:\\[^"\r\n]|[^"\\\r\n])*|%[A-Za-z_][A-Za-z0-9_()]*%)\\"',
    re.IGNORECASE,
)
_QUOTED_PATH_DQ_RE = re.compile(
    r'(?<!\\)"(?:' + _QUOTED_PATH_PREFIX + r'[^\r\n"]+|%[A-Za-z_][A-Za-z0-9_()]*%)"', re.IGNORECASE
)
_QUOTED_PATH_SQ_RE = re.compile(
    r"'(?:" + _QUOTED_PATH_PREFIX
    + r"(?:[^\r\n']|'(?=[A-Za-z0-9\\]))+|%[A-Za-z_][A-Za-z0-9_()]*%)'",
    re.IGNORECASE,
)
_NEXT_PATH_OR_FLAG = (
    r"(?:[A-Za-z]:(?:\\\\|[\\/])|\\\\|(?:\\/|/\\)[^\\/\r\n\s]+[\\/]"
    r"|\\\\(?:Device|SystemRoot|Users)\\\\|\\(?:Device|SystemRoot|Users|\?\?)\\"
    r"|file://|//[^/\r\n\s]+/|/(?:Users|home)/|/mnt/[a-z]/|~[\\/]|%[A-Za-z_]|--?[A-Za-z])"
)
_PROSE_STOPWORDS = r"(?:and|or|in|on|at|to|for|from|with|by|is|was|are|not|of|the|as|if|when)\b"
_ATOM_CHAR = r"(?:[^\s\\/\r\n\"',;:|<>?*()]|'(?=[A-Za-z0-9])|,(?=[^\s\\/\r\n\"',;:|<>?*()]))"
_BALANCED_PAREN = r"\([^\r\n\\/\"',;:|<>?*()]+\)"
_SEG_UNIT = rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})+"
_PATH_SEP = r"(?:\\\\|[\\/])"
_DIR_SEGMENT = rf"(?:{_SEG_UNIT}(?:,?[ \t]+(?!{_NEXT_PATH_OR_FLAG}){_SEG_UNIT})*{_PATH_SEP})"
_NO_EXT_WORD = (
    rf"(?!{_NEXT_PATH_OR_FLAG})(?:[^\s\\/\r\n\"',;:|<>?*().]|'(?=[A-Za-z0-9])|{_BALANCED_PAREN})+"
)
_EXT_WORD = rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})*\.[A-Za-z0-9]{{1,10}}(?=$|[\s\"',;:|<>?*().,;])"
_EXT_PATTERN = rf"(?:{_NO_EXT_WORD}[ \t]+){{0,5}}{_EXT_WORD}"
_STOPWORD_NOT_TITLE = rf"(?:{_PROSE_STOPWORDS})(?![ \t]+(?!{_NEXT_PATH_OR_FLAG})(?-i:[A-Z]))"
_TAIL_WORD = rf"(?!{_STOPWORD_NOT_TITLE})(?!{_NEXT_PATH_OR_FLAG}){_SEG_UNIT}"
_FINAL_SEGMENT = rf"(?:{_EXT_PATTERN}|{_SEG_UNIT}(?:[ \t]+{_TAIL_WORD}){{0,4}})?"
_PATH_PII_RE = re.compile(
    r"(?:\\\\\\\\[?.]\\\\(?:UNC\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\s\"',;:|<>?*]+\\\\)?"
    r"|\\\\\?\?\\\\(?:UNC\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\s\"',;:|<>?*]+\\\\)?"
    r"|\\\\(?:Device|SystemRoot|Users)\\\\|\\\\\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|Volume\{[0-9A-Fa-f-]+\}\\|[A-Za-z]:[\\/])?"
    r"|\\\\[^\\\r\n\s\"',;:|<>?*]+\\|(?:\\/|/\\)[^\\/\r\n\s\"',;:|<>?*]+[\\/]"
    r"|\\\?\?\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|Volume\{[0-9A-Fa-f-]+\}\\|[A-Za-z]:[\\/])?"
    r"|\\(?:Device|SystemRoot|Users)\\|file://(?:/?[A-Za-z]:(?:\\\\|[\\/])|[^/\r\n\s\"',;:|<>?*]+/|/)"
    r"|(?<![A-Za-z0-9_])[A-Za-z]:(?:\\\\|[\\/]|[^\\/\r\n\s\"',;:|<>?*]+(?:\\\\|[\\/]))"
    r"|(?<!:)//[^/\r\n\s\"',;:|<>?*]+/|(?<![A-Za-z0-9_])/(?:Users|home)/"
    r"|(?<![A-Za-z0-9_])/mnt/[a-z]/|(?<![A-Za-z0-9_~])~(?:\\\\|[\\/])"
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
_COMPACT_MAC_RE = re.compile(
    r"""(?<![A-Za-z0-9_])(?:[A-Za-z0-9_-]+[_-])?mac(?:[\s_-]?address)?["']?\s*[:=#]\s*"""
    r"""['"]?(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12})['"]?(?![0-9A-Fa-f])""",
    re.IGNORECASE,
)
_INLINE_MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{2})([:-])([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})"
    r"(?:\2[0-9A-Fa-f]{2}){3}(?![0-9A-Fa-f])"
)
_DOT_MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f]|\.[0-9A-Fa-f])"
)
_URL_CREDS_RE = re.compile(
    r"""(?<![A-Za-z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]{0,20}://)"""
    r"""((?:[^\s/?#"'>}\]]|'(?=[A-Za-z0-9_!$&()*+.:;=%-]))+)@"""
)
_QUOTED_HEADER_PREFIX_RE = re.compile(
    r"""(?P<kq>\\?"|')(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)(?P=kq)\s*[:=]\s*""",
    re.IGNORECASE,
)
_RAW_HEADER_PREFIX_RE = re.compile(
    r"""(?:(?P<kq>\\?"|')(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)(?P=kq)\s*[:=]\s*(?!["']|\\")"""
    r"""|\b(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)(?!["']|\\")\s*[:=]\s*)""",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"\bBearer[ \t]+[^\s,;)\"'\}]+", re.IGNORECASE)
_KNOWN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}|sk-[A-Za-z0-9_-]{6,})"
    r"(?![A-Za-z0-9_-])"
)
_KV_KEY_PAT = (
    r"[A-Za-z0-9_-]*(?:serial|api[_-]?key|token|password|passwd|secret"
    r"|private[_-]?key|privatekey|cookie|credential)[A-Za-z0-9_-]*"
)
_KV_PREFIX_RE = re.compile(
    rf"""(?:(?P<kq>\\?"|')(?:(?:serial(?:[\s_-]?(?:no|num|number))?|s/n|sn)(?P=kq)\s*[:=#]\s*"""
    rf"""|{_KV_KEY_PAT}(?P=kq)\s*[:=]\s*)"""
    rf"""|(?<![A-Za-z0-9_-])(?:(?:serial(?:[\s_-]?(?:no|num|number))?|s/n|sn)(?!["']|\\")\s*[:=#]\s*"""
    rf"""|{_KV_KEY_PAT}(?!["']|\\")\s*[:=]\s*))""",
    re.IGNORECASE,
)
_UQ_VAL_RE = re.compile(r"""[^\s,;)"'&}]+""")
_NEXT_JSON_KEY_RE = re.compile(r"""^[ \t]*,[ \t]*"[^"\r\n]{1,64}"[ \t]*:""")
_KV_AFTER_ESC_RE = re.compile(
    r"""^(?:[ \t]*[,;&)}\]]|[ \t]+[A-Za-z0-9_-]{1,64}[ \t]*[:=#])"""
)
_ONLY_CLOSERS_EOL_RE = re.compile(r"""^[ \t]*[}\])]*[ \t]*(?:$|[\r\n])""")
_EDQ_NEXT_JSON_RE = re.compile(r"""^[ \t]*(?:,[ \t]*\\"(?![\\])|[}\]][ \t]*")""")
_EDQ_CLOSERS_EOL_RE = re.compile(r"""^[ \t]*[}\])]*[ \t]*"?[ \t]*(?:$|[\r\n])""")
_KV_SAFE_PLACEHOLDERS: frozenset[str] = frozenset(
    {"n/a", "none", "<redacted>", "[redacted]", "redacted"}
)
_BTH_HWID_RE = re.compile(
    r"\bBTH(?:ENUM|HFENUM|LE(?:DEVICE)?|MODEM)?(?:\\\\|[\\#])[^\s,;)\"']+",
    re.IGNORECASE,
)
_BT_HID_HWID_RE = re.compile(
    r"(?:\{\d{1,6}\}\.)?\bHID(?:\\\\|[\\#])"
    r"(?:\{[0-9A-Fa-f-]{36}\}|BTH[^\s\\/#,;)\"']*|VID&[0-9A-Fa-f]{4,8}_PID&[0-9A-Fa-f]{4})"
    r"[^\s,;)\"']*",
    re.IGNORECASE,
)
_USB_HWID_RE = re.compile(
    r"(?:\{\d{1,6}\}\.)?\b(USB|HID)(?:\\\\|[\\#])"
    r"(VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}(?:&[A-Za-z0-9_]{1,16}){0,8})"
    r"(?:\\\\|[\\#])[^\s,;)\"']+",
    re.IGNORECASE,
)
_WASAPI_ENDPOINT_RE = re.compile(
    r"\{[0-9.]+\}\.\{[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}",
    re.IGNORECASE,
)
_IPV6_BODY = r"(?:[0-9A-Fa-f]{0,4}:){2,8}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4})"
_IPV6_ZONE = r"(?:%[A-Za-z0-9_~-]+(?:\.[A-Za-z0-9_~-]+)*)?"
_IPV6_BRACKET_RE = re.compile(rf"\[({_IPV6_BODY}{_IPV6_ZONE})\](?::\d{{1,5}}(?![0-9]))?")
_IPV6_CANDIDATE_RE = re.compile(
    rf"(?<![0-9A-Fa-f:])({_IPV6_BODY}{_IPV6_ZONE})(?![0-9A-Fa-f:]|\.[0-9A-Fa-f])"
)
_PRIVATE_IPV4_RE = re.compile(
    r"(?<![A-Za-z0-9_.])((?:\d{1,3}\.){3}\d{1,3})(:(\d{1,5})(?![0-9]))?(?![A-Za-z0-9]|\.\d)"
)
_CLI_ARG_START_RE = re.compile(
    r"\s+(?:--?[A-Za-z0-9?]|/[A-Za-z0-9?]|[A-Za-z][A-Za-z0-9+.-]*://|[A-Za-z]:[\\/]|\\\\)"
)
_UNQUOTED_EXE_RE = re.compile(r"^(.*?\.(?:exe|sys|dll|com|bat|cmd))(?=$|\s)", re.IGNORECASE)

_HOST_ENV_VARS: tuple[str, ...] = ("COMPUTERNAME", "HOSTNAME", "USERDOMAIN")
_USER_ENV_VARS: tuple[str, ...] = ("USERNAME", "USER")
_ACTIVE_ENV_SKIP: frozenset[str] = frozenset({
    "user", "port", "host", "root", "test", "admin", "local", "system", "windows", "localhost",
    "workgroup", "default", "mock", "audio", "game", "home", "sony", "bridge", "dualsense", "dev",
    "app", "win", "usb", "hid", "web", "api", "run", "log", "tmp", "bin", "src", "sys", "net",
    "tcp", "udp", "mac", "cpu", "gpu", "ram", "led", "mic", "pad", "ps5", "ds5", "dsx", "mod",
    "exe", "dll", "inf", "com", "org", "all", "any", "one", "two", "new", "old", "set", "get",
    "put", "add", "end", "top", "key", "off", "out", "err",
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
_MAC_KEYS: frozenset[str] = frozenset({"mac_address", "macaddress", "mac", "bt_mac", "device_mac"})
_SENSITIVE_EXACT_KEYS: frozenset[str] = frozenset({"user", "pass", "pwd", "sn", "s/n", "s_n"})
_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "serial", "token", "secret", "api_key", "apikey", "password", "passwd", "private_key",
    "privatekey", "authorization", "cookie", "credential", "username", "user_name", "hostname",
    "host_name", "endpoint_id", "endpointid", "instance_id", "instanceid",
)
_KEY_SEP_TRANS = str.maketrans({"-": "_", " ": "_", ".": "_"})
_MAX_SCRUB_DEPTH, _MAX_SCRUB_NODES = 32, 4096
_IDENTITY_CACHE: tuple[Any, list[tuple[str, str]]] | None = None
_HOME_PATTERNS_CACHE: tuple[Any, tuple[re.Pattern[str], ...]] | None = None
_HOME_ENV_VARS: tuple[str, ...] = ("USERPROFILE", "HOME", "HOMEDRIVE", "HOMEPATH")


def _scrub_ipv6_repl(match: re.Match[str]) -> str:
    raw = match.group(0)
    addr_text = match.group(1).split("%", 1)[0]
    try:
        addr = ipaddress.IPv6Address(addr_text)
    except ValueError:
        return raw
    if addr.is_loopback or addr.is_unspecified:
        return raw
    if addr.ipv4_mapped is not None and addr.ipv4_mapped.is_loopback:
        return raw
    return "<ip>"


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
    variants = [home_raw]
    posix_home = home_raw.replace("\\", "/")
    if posix_home != home_raw:
        variants.append(posix_home)
    escaped_home = home_raw.replace("\\", "\\\\")
    if escaped_home != home_raw:
        variants.append(escaped_home)
    pats = tuple(
        re.compile(
            re.escape(variant) + rf"(?:{_PATH_SEP}{_DIR_SEGMENT}*{_FINAL_SEGMENT})?",
            re.IGNORECASE,
        )
        for variant in variants
    )
    _HOME_PATTERNS_CACHE = (home_raw, pats)
    return pats


def _scrub_home_dir(text: str) -> str:
    cleaned = text
    for pattern in _get_home_patterns():
        cleaned = pattern.sub("<path>", cleaned)
    return cleaned


_OPEN_QUOTE_STOP_CHARS: frozenset[str] = frozenset(" \t\r\n,;)}]")


def _is_opening_kv_quote(text: str, quote_pos: int, after_pos: int) -> bool:
    if after_pos >= len(text) or text[after_pos] in _OPEN_QUOTE_STOP_CHARS:
        return False
    j = quote_pos - 1
    while j >= 0 and text[j] in (" ", "\t"):
        j -= 1
    if j < 0 or text[j] not in (":", "=", "#"):
        return False
    return not (text[j] == "=" and j > 0 and text[j - 1] == "=")


def _scan_edq_val(text: str, start: int) -> tuple[int, str, str, str]:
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
                if cand != -1 and _is_opening_kv_quote(text, i - 1, i + 1):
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
    use_cand = cand != -1 and bool(_EDQ_CLOSERS_EOL_RE.match(text[cand:]))
    end_pos = cand if use_cand else i
    inner_end = max(start + 2, end_pos - 2) if use_cand else end_pos
    return end_pos, text[start + 2 : inner_end], '\\"', '\\"'


def _scan_quoted_val(text: str, start: int) -> tuple[int, str, str, str]:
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
                if cand != -1 and _is_opening_kv_quote(text, i, i + 1):
                    return cand, text[start + 1 : max(start + 1, cand - 1)], q, q
                return i + 1, text[start + 1 : i], q, q
            tail = text[i + 1 : i + 96]
            if q == '"' and _NEXT_JSON_KEY_RE.match(tail):
                return i + 1, text[start + 1 : i], q, q
            if cand == -1 and (_KV_AFTER_ESC_RE.match(tail) or _ONLY_CLOSERS_EOL_RE.match(tail)):
                cand = i + 1
        bs = 0
        i += 1
    use_cand = cand != -1 and bool(_ONLY_CLOSERS_EOL_RE.match(text[cand:]))
    end_pos = cand if use_cand else i
    inner_end = max(start + 1, end_pos - 1) if use_cand else end_pos
    return end_pos, text[start + 1 : inner_end], q, q


def _scan_prefix_value(
    text: str, val_start: int, quoted_only: bool
) -> tuple[int, str, str, str] | None:
    if text.startswith('\\"', val_start):
        return _scan_edq_val(text, val_start)
    if val_start < len(text) and text[val_start] in ('"', "'"):
        return _scan_quoted_val(text, val_start)
    if quoted_only:
        return None
    um = _UQ_VAL_RE.match(text, val_start)
    return (um.end(), um.group(0), "", "") if um is not None else None


def _scrub_prefix_values(
    text: str, prefix_re: re.Pattern[str], *, quoted_only: bool = False
) -> str:
    out: list[str] = []
    cursor, n = 0, len(text)
    while cursor < n:
        m = prefix_re.search(text, cursor)
        if m is None:
            out.append(text[cursor:])
            break
        val_start = m.end()
        scanned = _scan_prefix_value(text, val_start, quoted_only)
        out.append(text[cursor:val_start])
        if scanned is None:
            cursor = val_start
            continue
        end_pos, inner, w_open, w_close = scanned
        if (w_open and inner == "") or inner.strip().lower() in _KV_SAFE_PLACEHOLDERS:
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


def _advance_quote_state(
    text: str, start: int, end: int, state: tuple[str | None, str]
) -> tuple[str | None, str]:
    in_q, open_delim = state
    i, bs = start, 0
    while i < end:
        ch = text[i]
        if ch in ("\r", "\n"):
            in_q, open_delim, bs = None, "", 0
            i += 1
            continue
        if ch == "\\":
            bs += 1
            i += 1
            continue
        if in_q is not None:
            if ch == in_q and (
                bs % 2 == 0
                or (
                    open_delim == "="
                    and (i + 1 >= end or text[i + 1] in (" ", "\t", ",", ";", ")", "]", "}"))
                )
            ):
                in_q, open_delim = None, ""
        elif ch in ('"', "'"):
            delim = _structured_open_delim(text, i)
            if delim is not None:
                in_q, open_delim = ch, delim
        bs = 0
        i += 1
    return in_q, open_delim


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


def _scrub_raw_http_headers(text: str) -> str:
    out: list[str] = []
    cursor, n = 0, len(text)
    q_state: tuple[str | None, str] = (None, "")
    while cursor < n:
        m = _RAW_HEADER_PREFIX_RE.search(text, cursor)
        if m is None:
            out.append(text[cursor:])
            break
        q_state = _advance_quote_state(text, cursor, m.start(), q_state)
        end_pos = _scan_raw_header_end(text, m.end(), q_state[0])
        raw_val = text[m.end() : end_pos]
        out.append(text[cursor : m.end()])
        out.append(raw_val if raw_val.strip().lower() in _KV_SAFE_PLACEHOLDERS else "[REDACTED]")
        cursor = end_pos
    return "".join(out)


def _make_ambiguous_repl(placeholder: str) -> Callable[[re.Match[str]], str]:
    def _repl(match: re.Match[str]) -> str:
        tok = match.group(0)
        return tok if tok.islower() else placeholder

    return _repl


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
    for val, placeholder in _gather_local_identity_tokens():
        vlow = val.lower()
        if vlow not in low:
            continue
        lb, rb = (r"(?<![A-Za-z0-9_])", r"(?![A-Za-z0-9_])")
        if not val.isascii():
            lb, rb = (r"(?<!\w)", r"(?!\w)")
        pattern = re.compile(lb + re.escape(val) + rb, re.IGNORECASE)
        repl: Any = (
            _make_ambiguous_repl(placeholder)
            if vlow in _AMBIGUOUS_ENGLISH_WORDS
            else placeholder
        )
        cleaned = pattern.sub(repl, cleaned)
        low = cleaned.lower()
    return cleaned


_TILDE_PATH_RE = re.compile(r"(?<![A-Za-z0-9_~])~[\\/][^\s'\"<>|;,?*]*+")
_ENV_PATH_RE = re.compile(
    rf"%(?:{_ENV_VAR_PAT})%(?:\\\\|[\\/])" + _DIR_SEGMENT + r"*" + _FINAL_SEGMENT, re.IGNORECASE
)


def scrub_hw_net_and_env_pii(text: str) -> str:
    """Fast linear O(N) scrubber for HWIDs, WASAPI GUIDs, IPs, %ENV%/tilde & host/user tokens."""
    cleaned = text
    if "~" in cleaned:
        cleaned = _TILDE_PATH_RE.sub("<path>", cleaned)
    if "%" in cleaned:
        cleaned = _ENV_PATH_RE.sub("<path>", cleaned)
        cleaned = _ENV_PII_RE.sub("<path>", cleaned)
    if "{" in cleaned:
        cleaned = _WASAPI_ENDPOINT_RE.sub("<endpoint-id>", cleaned)
    if "\\" in cleaned or "#" in cleaned:
        cleaned = _BTH_HWID_RE.sub("<device-id>", cleaned)
        cleaned = _BT_HID_HWID_RE.sub("<device-id>", cleaned)
        cleaned = _USB_HWID_RE.sub(r"\1\\\2\\<redacted>", cleaned)
    if ":" in cleaned:
        if "[" in cleaned:
            cleaned = _IPV6_BRACKET_RE.sub(_scrub_ipv6_repl, cleaned)
        cleaned = _IPV6_CANDIDATE_RE.sub(_scrub_ipv6_repl, cleaned)
    if "." in cleaned:
        cleaned = _PRIVATE_IPV4_RE.sub(_scrub_private_ipv4_repl, cleaned)
    return _scrub_active_env_tokens(cleaned)


_EMAIL_PII_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])"
)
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
    r"|(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}"
    r"|sk-[A-Za-z0-9_-]{6,}"
    r"|(?:BTH(?:ENUM|HFENUM|LE(?:DEVICE)?|MODEM)?|USB|HID)[\\#]"
    r"|(?:https?|ftp|sftp|ws|wss|file)://)",
    re.IGNORECASE,
)
_CUT_IPV4_START_RE = re.compile(r"^((?:\d{1,3}\.){3}\d{1,3})(?![0-9.])")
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
_CUT_EMAIL_END_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def _vt_inside_url_userinfo(text: str, start: int, end: int) -> bool:
    before = text[max(0, start - 128) : start]
    s_idx = before.rfind("://")
    if s_idx == -1 or any(ch in before[s_idx:] for ch in (" ", "\t", "\r", "\n")):
        return False
    after = text[end : end + 128]
    for ch in after:
        if ch == "@":
            return True
        if ch in (" ", "\t", "\r", "\n", "/", "?", "#"):
            return False
    return False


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


def _cut_needs_right_space(
    s: str, c: int, prev_ch: str, active_lows: tuple[str, ...]
) -> bool:
    if not (prev_ch.isalnum() or prev_ch in ("_", "-")):
        return False
    right = s[c : c + 64]
    if _CUT_PATH_START_RE.match(right) or _CUT_SECRET_START_RE.match(right):
        return True
    if not prev_ch.isdigit() and _CUT_IPV4_START_RE.match(right):
        return True
    if prev_ch not in (".", ":", "-") and _CUT_MAC_START_RE.match(right):
        return True
    if prev_ch != ":":
        v6m = _CUT_IPV6_START_RE.match(right)
        if v6m is not None and _is_valid_ipv6_str(v6m.group(1)):
            l_hex = _hex_run_len(s, c - 1, -1)
            r_hex = _hex_run_len(s, c, 1)
            if l_hex == 0 or l_hex + r_hex > 4:
                return True
    if active_lows:
        right_low = right.lower()
        if any(right_low.startswith(tok) for tok in active_lows):
            return True
    return False


def _cut_needs_left_space(
    s: str, c: int, next_ch: str, active_lows: tuple[str, ...]
) -> bool:
    if not (next_ch.isalnum() or next_ch == "_"):
        return False
    left = s[max(0, c - 64) : c]
    v4m = _CUT_IPV4_END_RE.search(left)
    if v4m is not None:
        try:
            ipaddress.IPv4Address(v4m.group(1))
        except ValueError:
            pass
        else:
            if not (next_ch.isdigit() and int(v4m.group(2) + next_ch) <= 255):
                return True
    if _CUT_MAC_END_RE.search(left):
        return True
    if ":" in left:
        v6m = _CUT_IPV6_END_RE.search(left)
        if v6m is not None and _is_valid_ipv6_str(v6m.group(1)):
            l_hex = _hex_run_len(s, c - 1, -1)
            r_hex = _hex_run_len(s, c, 1)
            if next_ch not in _HEX_CHARS or l_hex + r_hex > 4:
                return True
    if next_ch.isdigit() and "@" in left and _CUT_EMAIL_END_RE.search(left):
        return True
    if active_lows:
        left_low = left.lower()
        if any(left_low.endswith(tok) for tok in active_lows):
            return True
    return False


def _collapse_obf_with_cuts(text: str) -> tuple[str, list[int]]:
    chunks: list[str] = []
    cuts: list[int] = []
    cursor, col_len = 0, 0
    for m in _OBF_STRIP_RE.finditer(text):
        seg = text[cursor : m.start()]
        if seg:
            chunks.append(seg)
            col_len += len(seg)
        span = m.group(0)
        is_line_br = _LINE_BREAK_CTRL_RE.search(span) is not None
        is_vt_ff = ("\x0b" in span or "\x0c" in span) and not _vt_inside_url_userinfo(
            text, m.start(), m.end()
        )
        if is_line_br or is_vt_ff:
            chunks.append(" ")
            col_len += 1
        elif col_len > 0 and (not cuts or cuts[-1] != col_len):
            cuts.append(col_len)
        cursor = m.end()
    if cursor < len(text):
        chunks.append(text[cursor:])
    return "".join(chunks), cuts


def _strip_ansi_and_ctrl(text: str) -> str:
    """O(N) collapse-first obfuscation normalizer with O(1) per-cut glue-boundary recovery."""
    if (text.isascii() and text.isprintable()) or _OBF_STRIP_RE.search(text) is None:
        return text
    collapsed, cuts = _collapse_obf_with_cuts(text)
    if not cuts:
        return collapsed
    active_lows = tuple(val.lower() for val, _ in _gather_local_identity_tokens())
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


def _scrub_paths_and_hw(cleaned: str) -> str:
    if "://" in cleaned and "@" in cleaned:
        cleaned = _URL_CREDS_RE.sub(r"\1<redacted>@", cleaned)
    if ":" in cleaned or "=" in cleaned or "#" in cleaned:
        cleaned = _scrub_prefix_values(cleaned, _QUOTED_HEADER_PREFIX_RE, quoted_only=True)
        cleaned = _scrub_raw_http_headers(cleaned)
        cleaned = _scrub_prefix_values(cleaned, _KV_PREFIX_RE, quoted_only=True)
    if "{" in cleaned:
        cleaned = _WASAPI_ENDPOINT_RE.sub("<endpoint-id>", cleaned)
    if '"' in cleaned:
        if '\\"' in cleaned:
            cleaned = _ESCAPED_QUOTED_PATH_DQ_RE.sub('\\"<path>\\"', cleaned)
        cleaned = _QUOTED_PATH_DQ_RE.sub('"<path>"', cleaned)
    if "'" in cleaned:
        cleaned = _QUOTED_PATH_SQ_RE.sub("'<path>'", cleaned)
    if any(ch in cleaned for ch in "\\/:~%"):
        cleaned = _PATH_PII_RE.sub("<path>", cleaned)
    if "%" in cleaned:
        cleaned = _ENV_PII_RE.sub("<path>", cleaned)
    if "\\" in cleaned or "/" in cleaned:
        cleaned = _scrub_home_dir(cleaned)
    if "@" in cleaned:
        cleaned = _EMAIL_PII_RE.sub("<email>", cleaned)
    if "\\" in cleaned or "#" in cleaned:
        cleaned = _BTH_HWID_RE.sub("<device-id>", cleaned)
        cleaned = _BT_HID_HWID_RE.sub("<device-id>", cleaned)
        cleaned = _USB_HWID_RE.sub(r"\1\\\2\\<redacted>", cleaned)
    return cleaned


def _scrub_secrets_and_net(cleaned: str) -> str:
    if " " in cleaned or "\t" in cleaned:
        cleaned = _BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    if "_" in cleaned or "-" in cleaned:
        cleaned = _KNOWN_TOKEN_RE.sub("[REDACTED]", cleaned)
    if ":" in cleaned or "=" in cleaned or "#" in cleaned:
        cleaned = _scrub_prefix_values(cleaned, _KV_PREFIX_RE, quoted_only=False)
        cleaned = _COMPACT_MAC_RE.sub("<mac>", cleaned)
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


def _scrub_pii_text(text: str) -> str:
    """Scrub paths, env vars, MACs, emails, ANSI/ctrl escapes, secrets, HW IDs, and IPs."""
    return _scrub_secrets_and_net(_scrub_paths_and_hw(_strip_ansi_and_ctrl(text)))


def mask_mac_address(mac: str) -> str:
    """Mask a hardware MAC address to its OUI prefix (`AA:BB:CC:**:**:**`)."""
    stripped = mac.strip()
    if not stripped:
        return stripped
    match = _MAC_RE.match(stripped)
    if match:
        oui = f"{match.group(1).upper()}:{match.group(3).upper()}:{match.group(4).upper()}"
        return f"{oui}:**:**:**"
    return "[REDACTED]"


def _normalize_policy_key(key: str) -> str:
    if not (key.isascii() and key.isprintable()):
        key = _CTRL_SPACE_RE.sub("", _ESCAPE_OR_ZW_RE.sub("", key))
    return key.strip().lower().translate(_KEY_SEP_TRANS)


def _is_sensitive_key(key: str | None) -> bool:
    if key is None:
        return False
    lower = _normalize_policy_key(key)
    return lower in _SENSITIVE_EXACT_KEYS or any(tok in lower for tok in _SENSITIVE_KEY_TOKENS)


def _scrub_scalar_text(
    text: str, *, key: str | None, str_cache: dict[str, str] | None = None
) -> str:
    if key is not None and _normalize_policy_key(key) in _MAC_KEYS:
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
        for k, v in value.items():
            if budget[0] <= 0:
                out["[TRUNCATED]"] = "[REDACTED]"
                return out
            if _is_secret_object(k):
                budget[0] -= 1
                out["[REDACTED]"] = "[REDACTED]"
                continue
            raw_k = str(k)
            clean_k = _scrub_scalar_text(raw_k, key=None, str_cache=str_cache)
            if v is not None and (_is_sensitive_key(raw_k) or _is_sensitive_key(clean_k)):
                budget[0] -= 1
                out[clean_k] = "[REDACTED]"
            else:
                out[clean_k] = _scrub_diag_value(
                    v, key=clean_k, _depth=depth + 1, _seen=next_seen,
                    _budget=budget, _str_cache=str_cache,
                )
        return out
    items = sorted(value, key=str) if isinstance(value, (set, frozenset)) else value
    res: list[Any] = []
    for item in items:
        if budget[0] <= 0:
            res.append("[REDACTED]")
            return res
        res.append(
            _scrub_diag_value(
                item, key=key, _depth=depth + 1, _seen=next_seen,
                _budget=budget, _str_cache=str_cache,
            )
        )
    return res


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
        return "[REDACTED]"
    if isinstance(value, (Mapping, list, tuple, set, frozenset, collections.deque)):
        return _scrub_container(
            value, key=key, depth=_depth, seen=_seen, budget=budget, str_cache=str_cache
        )
    budget[0] -= 1
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return _scrub_scalar_text(value, key=key, str_cache=str_cache)
    if isinstance(value, os.PathLike):
        raw_p = os.fspath(value)
        txt = raw_p.decode("utf-8", errors="replace") if isinstance(raw_p, bytes) else str(raw_p)
        return _scrub_scalar_text(txt, key=key, str_cache=str_cache)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return _scrub_scalar_text(
            bytes(value).decode("utf-8", errors="replace"), key=key, str_cache=str_cache
        )
    return _scrub_scalar_text(str(value), key=key, str_cache=str_cache)


def _extract_unquoted_exe(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    arg_match = _CLI_ARG_START_RE.search(stripped)
    head = stripped[: arg_match.start()].strip() if arg_match is not None else stripped
    if not head:
        return ""
    ext_match = _UNQUOTED_EXE_RE.match(head)
    if ext_match is not None:
        return ext_match.group(1).strip()
    sep_idx = max(head.rfind("\\"), head.rfind("/"))
    if sep_idx >= 0:
        tail = head[sep_idx + 1 :].strip()
        first_tok = tail.split(None, 1)[0] if tail else ""
        return (head[: sep_idx + 1] + first_tok).strip()
    return head.split(None, 1)[0]


def _normalize_service_exe_prefix(exe: str) -> str:
    lower = exe.lower()
    sys_root = (
        os.environ.get("SYSTEMROOT", "").strip()
        or os.environ.get("WINDIR", "").strip()
        or r"C:\Windows"
    ).rstrip("\\/")
    win_dir = (os.environ.get("WINDIR", "").strip() or sys_root).rstrip("\\/")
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
    if lower.startswith(("system32\\", "system32/")):
        return f"{sys_root}\\" + exe
    return exe


def _extract_service_executable(image_path: str) -> str:
    """Extract only the service executable path, stripping CLI args and normalizing NT prefixes."""
    raw = image_path.strip()
    if not raw:
        return ""
    if raw.startswith('"'):
        end_quote = raw.find('"', 1)
        if end_quote == 1:
            return ""
        exe = raw[1:end_quote].strip() if end_quote > 1 else _extract_unquoted_exe(raw[1:])
    else:
        exe = _extract_unquoted_exe(raw)
    return _normalize_service_exe_prefix(exe) if exe else ""


extract_service_executable = _extract_service_executable
scrub_diag_value = _scrub_diag_value
scrub_pii_text = _scrub_pii_text

__all__ = [
    "_extract_service_executable", "_scrub_diag_value", "_scrub_pii_text",
    "extract_service_executable", "mask_mac_address", "scrub_diag_value", "scrub_pii_text",
]
