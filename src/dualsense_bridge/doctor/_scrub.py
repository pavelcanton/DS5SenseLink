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
    r"(?:"
    r"\\\\\\\\[?.]\\\\(?:UNC\\\\[^\\\r\n\"'\s]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\"'\s]+\\\\)?"
    r"|\\\\\?\?\\\\(?:UNC\\\\[^\\\r\n\"'\s]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\"'\s]+\\\\)?"
    r"|\\\\(?:Device|SystemRoot|Users)\\\\"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n\"'\s]+\\|Volume\{[0-9A-Fa-f-]+\}\\|[A-Za-z]:[\\/])?"
    r"|\\\\[^\\\r\n\"'\s]+\\"
    r"|(?:\\/|/\\)[^\\/\r\n\"'\s]+[\\/]"
    r"|\\(?:Device|SystemRoot|Users|\?\?)\\"
    r"|[A-Za-z]:(?:\\\\|[\\/]|[^\\/\r\n\"'\s]+(?:\\\\|[\\/]))"
    r"|file://"
    r"|//[^/\r\n\"'\s]+/"
    r"|/(?:Users|home)/"
    r"|/mnt/[a-z]/"
    r"|~[\\/]"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%(?:\\\\|[\\/])"
    r")"
)
_ESCAPED_QUOTED_PATH_DQ_RE = re.compile(
    r'(?<!\\)\\"(?:'
    + _QUOTED_PATH_PREFIX
    + r'(?:\\[^"\r\n]|[^"\\\r\n])*|%[A-Za-z_][A-Za-z0-9_()]*%)\\"',
    re.IGNORECASE,
)
_QUOTED_PATH_DQ_RE = re.compile(
    r'(?<!\\)"(?:' + _QUOTED_PATH_PREFIX + r'[^\r\n"]+|%[A-Za-z_][A-Za-z0-9_()]*%)"',
    re.IGNORECASE,
)
_QUOTED_PATH_SQ_RE = re.compile(
    r"'(?:"
    + _QUOTED_PATH_PREFIX
    + r"(?:[^\r\n']|'(?=[A-Za-z0-9\\]))+|%[A-Za-z_][A-Za-z0-9_()]*%)'",
    re.IGNORECASE,
)

_NEXT_PATH_OR_FLAG = (
    r"(?:"
    r"[A-Za-z]:(?:\\\\|[\\/])"
    r"|\\\\"
    r"|(?:\\/|/\\)[^\\/\r\n\s]+[\\/]"
    r"|\\\\(?:Device|SystemRoot|Users)\\\\"
    r"|\\(?:Device|SystemRoot|Users|\?\?)\\"
    r"|file://"
    r"|//[^/\r\n\s]+/"
    r"|/(?:Users|home)/"
    r"|/mnt/[a-z]/"
    r"|~[\\/]"
    r"|%[A-Za-z_]"
    r"|--?[A-Za-z]"
    r")"
)
_PROSE_STOPWORDS = (
    r"(?:and|or|in|on|at|to|for|from|with|by|is|was|are|not|of|the|as|if|when)\b"
)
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
    r"(?:"
    r"\\\\\\\\[?.]\\\\(?:UNC\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\s\"',;:|<>?*]+\\\\)?"
    r"|\\\\\?\?\\\\(?:UNC\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\s\"',;:|<>?*]+\\\\)?"
    r"|\\\\(?:Device|SystemRoot|Users)\\\\"
    r"|\\\\\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|Volume\{[0-9A-Fa-f-]+\}\\|[A-Za-z]:[\\/])?"
    r"|\\\\[^\\\r\n\s\"',;:|<>?*]+\\"
    r"|(?:\\/|/\\)[^\\/\r\n\s\"',;:|<>?*]+[\\/]"
    r"|\\\?\?\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|Volume\{[0-9A-Fa-f-]+\}\\|[A-Za-z]:[\\/])?"
    r"|\\(?:Device|SystemRoot|Users)\\"
    r"|file://(?:/?[A-Za-z]:(?:\\\\|[\\/])|[^/\r\n\s\"',;:|<>?*]+/|/)"
    r"|(?<![A-Za-z0-9_])[A-Za-z]:(?:\\\\|[\\/]|[^\\/\r\n\s\"',;:|<>?*]+(?:\\\\|[\\/]))"
    r"|(?<!:)//[^/\r\n\s\"',;:|<>?*]+/"
    r"|(?<![A-Za-z0-9_])/(?:Users|home)/"
    r"|(?<![A-Za-z0-9_])/mnt/[a-z]/"
    r"|(?<![A-Za-z0-9_~])~(?:\\\\|[\\/])"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%(?:\\\\|[\\/])"
    r")"
    + _DIR_SEGMENT
    + r"*"
    + _FINAL_SEGMENT,
    re.IGNORECASE,
)

_ENV_PII_RE = re.compile(
    r"%(?:"
    r"USERPROFILE|USERNAME|HOMEPATH|HOMEDRIVE|APPDATA|LOCALAPPDATA|TEMP|TMP|HOME"
    r"|COMPUTERNAME|USERDOMAIN|USERDNSDOMAIN|LOGONSERVER|ONEDRIVE|ONEDRIVECONSUMER"
    r"|ONEDRIVECOMMERCIAL|PUBLIC|PROGRAMDATA|SYSTEMROOT|WINDIR"
    r")%",
    re.IGNORECASE,
)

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
    r"""((?:[^\s/?#"'>)}\]]|'(?=[A-Za-z0-9_!$&()*+.:;=%-]))+)@"""
)
_QUOTED_HEADER_PREFIX_RE = re.compile(
    r"""(?P<kq>\\?"|')(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)(?P=kq)\s*[:=]\s*""",
    re.IGNORECASE,
)
_RAW_HEADER_PREFIX_RE = re.compile(
    r"""\b(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)(?!["']|\\")\s*[:=]\s*""",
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
_NEXT_QUOTED_KV_RE = re.compile(
    r"""^(?:[ \t]+|[ \t]*[,;&)}\]][ \t({]*)[A-Za-z0-9_-]{1,64}[ \t]*[:=#][ \t]*["']"""
)
_TRAILING_ESC_EOL_RE = re.compile(
    r"""^[ \t]*(?:$|[\r\n}\]]|[ \t]+[A-Za-z0-9_-]{1,64}[ \t]*[:=#])"""
)
_EDQ_NEXT_JSON_RE = re.compile(r"""^[ \t]*(?:,[ \t]*\\"(?![\\])|[}\]][ \t]*")""")
_EDQ_EOL_RE = re.compile(r"""^[ \t]*(?:$|[\r\n,}\]])""")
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
_IPV6_BRACKET_RE = re.compile(
    rf"\[({_IPV6_BODY}{_IPV6_ZONE})\](?::\d{{1,5}}(?![0-9]))?"
)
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
_ACTIVE_ENV_SKIP: frozenset[str] = frozenset(
    {
        "user", "port", "host", "root", "test", "admin", "local", "system", "windows",
        "localhost", "workgroup", "default", "mock", "audio", "game", "home", "sony",
        "bridge", "dualsense", "dev", "app", "win", "usb", "hid", "web", "api", "run",
        "log", "tmp", "bin", "src", "sys", "net", "tcp", "udp", "mac", "cpu", "gpu",
        "ram", "led", "mic", "pad", "ps5", "ds5", "dsx", "mod", "exe", "dll", "inf",
        "com", "org", "all", "any", "one", "two", "new", "old", "set", "get", "put",
        "add", "end", "top", "key", "off", "out", "err",
    }
)
_AMBIGUOUS_ENGLISH_WORDS: frozenset[str] = frozenset(
    {
        "will", "may", "can", "mark", "bill", "pat", "art", "max", "grant", "grace",
        "hope", "joy", "rob", "ray", "don", "kit", "van", "wade", "ward", "chase",
        "clay", "dale", "dean", "drew", "ford", "gene", "gray", "grey", "jack", "jade",
        "june", "lane", "link", "long", "miles", "nick", "page", "reed", "rich", "rose",
        "ruby", "rush", "sage", "shaw", "west", "wood", "amber", "angel", "april",
        "august", "brook", "cliff", "dawn", "faith", "frank", "hazel", "holly", "iris",
        "ivory", "lance", "lily", "mason", "mercy", "olive", "pearl", "penny", "robin",
        "roman", "sandy", "stone", "storm", "sunny", "victor", "violet", "winter",
    }
)
_MAC_KEYS: frozenset[str] = frozenset({"mac_address", "mac", "bt_mac", "device_mac"})
_SENSITIVE_EXACT_KEYS: frozenset[str] = frozenset({"user", "pass", "pwd"})
_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "serial", "token", "secret", "api_key", "api-key", "apikey", "password", "passwd",
    "private_key", "private-key", "privatekey", "authorization", "cookie", "credential",
    "username", "user_name", "hostname", "host_name", "endpoint_id", "endpointid",
    "instance_id", "instanceid",
)
_MAX_SCRUB_DEPTH = 32
_MAX_SCRUB_NODES = 4096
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


def _scan_edq_val(text: str, start: int) -> tuple[int, str, str, str]:
    i, n, bs, fallback = start + 2, len(text), 0, -1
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
                return i + 1, text[start + 2 : i - 1], '\\"', '\\"'
            if bs % 4 == 3:
                tail = text[i + 1 : i + 96]
                if _EDQ_NEXT_JSON_RE.match(tail):
                    return i + 1, text[start + 2 : i - 1], '\\"', '\\"'
                if _EDQ_EOL_RE.match(tail):
                    fallback = i + 1
        bs = 0
        i += 1
    end_pos = fallback if fallback != -1 else i
    inner_end = max(start + 2, end_pos - 2) if fallback != -1 else end_pos
    return end_pos, text[start + 2 : inner_end], '\\"', '\\"'


def _scan_quoted_val(text: str, start: int) -> tuple[int, str, str, str]:
    q = text[start]
    i, n, bs, fallback = start + 1, len(text), 0, -1
    while i < n and text[i] not in ("\r", "\n"):
        ch = text[i]
        if ch == "\\":
            bs += 1
            i += 1
            continue
        if ch == q:
            if bs % 2 == 0:
                return i + 1, text[start + 1 : i], q, q
            tail = text[i + 1 : i + 96]
            nq = _NEXT_QUOTED_KV_RE.match(tail)
            if (q == '"' and _NEXT_JSON_KEY_RE.match(tail)) or (
                nq is not None and tail[nq.end() - 1] == q
            ):
                return i + 1, text[start + 1 : i], q, q
            if _TRAILING_ESC_EOL_RE.match(tail):
                fallback = i + 1
        bs = 0
        i += 1
    end_pos = fallback if fallback != -1 else i
    inner_end = max(start + 1, end_pos - 1) if fallback != -1 else end_pos
    return end_pos, text[start + 1 : inner_end], q, q


def _scrub_prefix_values(text: str, prefix_re: re.Pattern[str]) -> str:
    out: list[str] = []
    cursor, n = 0, len(text)
    while cursor < n:
        m = prefix_re.search(text, cursor)
        if m is None:
            out.append(text[cursor:])
            break
        val_start = m.end()
        if text.startswith('\\"', val_start):
            end_pos, inner, w_open, w_close = _scan_edq_val(text, val_start)
        elif val_start < n and text[val_start] in ('"', "'"):
            end_pos, inner, w_open, w_close = _scan_quoted_val(text, val_start)
        else:
            um = _UQ_VAL_RE.match(text, val_start)
            if um is None:
                out.append(text[cursor:val_start])
                cursor = val_start
                continue
            end_pos, inner, w_open, w_close = um.end(), um.group(0), "", ""
        out.append(text[cursor:val_start])
        if (w_open and inner == "") or inner.strip().lower() in _KV_SAFE_PLACEHOLDERS:
            out.append(text[val_start:end_pos])
        else:
            out.append(f"{w_open}[REDACTED]{w_close}")
        cursor = end_pos
    return "".join(out)


_STRUCT_OPEN_CHARS: frozenset[str] = frozenset(":,[({=")
_STRUCT_CLOSE_CHARS: frozenset[str] = frozenset(",}])\r\n")


def _is_structured_quote_open(text: str, pos: int) -> bool:
    j = pos - 1
    while j >= 0 and text[j] in (" ", "\t"):
        j -= 1
    return j < 0 or text[j] in ("\r", "\n") or text[j] in _STRUCT_OPEN_CHARS


def _is_structured_quote_close(text: str, pos: int) -> bool:
    n = len(text)
    j = pos + 1
    while j < n and text[j] in (" ", "\t"):
        j += 1
    return j >= n or text[j] in _STRUCT_CLOSE_CHARS


def _advance_quote_state(
    text: str, start: int, end: int, in_q: str | None
) -> str | None:
    i = start
    while i < end:
        ch = text[i]
        if ch in ("\r", "\n"):
            in_q = None
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if in_q is not None:
            if ch == in_q:
                in_q = None
        elif ch in ('"', "'") and _is_structured_quote_open(text, i):
            in_q = ch
        i += 1
    return in_q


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
    in_q: str | None = None
    while cursor < n:
        m = _RAW_HEADER_PREFIX_RE.search(text, cursor)
        if m is None:
            out.append(text[cursor:])
            break
        in_q = _advance_quote_state(text, cursor, m.start(), in_q)
        end_pos = _scan_raw_header_end(text, m.end(), in_q)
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
        os.environ.get(var, "") for var in (*_HOST_ENV_VARS, *_USER_ENV_VARS, *_HOME_ENV_VARS)
    )
    cache_key = (env_key, pathlib.Path.home, getpass.getuser, socket.gethostname)
    if _IDENTITY_CACHE is not None and _IDENTITY_CACHE[0] == cache_key:
        return _IDENTITY_CACHE[1]
    raw_items: list[tuple[str, str]] = [
        (os.environ.get(var, ""), "<host>") for var in _HOST_ENV_VARS
    ]
    with contextlib.suppress(OSError):
        raw_items.append((socket.gethostname(), "<host>"))
    raw_items.extend((os.environ.get(var, ""), "<user>") for var in _USER_ENV_VARS)
    with contextlib.suppress(OSError, KeyError, ImportError):
        raw_items.append((getpass.getuser(), "<user>"))
    with contextlib.suppress(OSError, RuntimeError):
        raw_items.append((pathlib.Path.home().name, "<user>"))

    dedup: dict[str, tuple[str, str]] = {}
    for raw, placeholder in raw_items:
        val = raw.strip()
        lower = val.lower()
        if len(val) < 3 or lower in _ACTIVE_ENV_SKIP:
            continue
        if lower not in dedup:
            dedup[lower] = (val, placeholder)
    result = sorted(dedup.values(), key=lambda item: len(item[0]), reverse=True)
    _IDENTITY_CACHE = (cache_key, result)
    return result


def _scrub_active_env_tokens(text: str) -> str:
    if len(text) < 3:
        return text
    cleaned, low = text, text.lower()
    for val, placeholder in _gather_local_identity_tokens():
        if val.lower() not in low:
            continue
        pattern = re.compile(
            r"(?<![A-Za-z0-9_])" + re.escape(val) + r"(?![A-Za-z0-9_])",
            re.IGNORECASE,
        )
        if val.lower() in _AMBIGUOUS_ENGLISH_WORDS:
            cleaned = pattern.sub(_make_ambiguous_repl(placeholder), cleaned)
        else:
            cleaned = pattern.sub(placeholder, cleaned)
        low = cleaned.lower()
    return cleaned


_TILDE_PATH_RE = re.compile(r"(?<![A-Za-z0-9_~])~[\\/][^\s'\"<>|;,?*]*+")
_ENV_PATH_RE = re.compile(
    r"%(?:USERPROFILE|USERNAME|HOMEPATH|HOMEDRIVE|APPDATA|LOCALAPPDATA|TEMP|TMP|HOME"
    r"|COMPUTERNAME|USERDOMAIN|USERDNSDOMAIN|LOGONSERVER|ONEDRIVE|ONEDRIVECONSUMER"
    r"|ONEDRIVECOMMERCIAL|PUBLIC|PROGRAMDATA|SYSTEMROOT|WINDIR)%(?:\\\\|[\\/])"
    + _DIR_SEGMENT
    + r"*"
    + _FINAL_SEGMENT,
    re.IGNORECASE,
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
_SPLIT_PATH_ROOTS: frozenset[str] = frozenset(
    {"users", "home", "mnt", "appdata", "programdata"}
)
_SPLIT_KW_NAMES: frozenset[str] = frozenset(
    {
        "bearer", "authorization", "proxy-authorization", "cookie", "set-cookie",
        "serial", "s/n", "sn", "apikey", "api_key", "api-key", "token",
        "password", "passwd", "secret", "private_key", "private-key", "privatekey",
        "credential", "username", "user_name", "hostname", "host_name",
        "endpoint_id", "endpointid", "instance_id", "instanceid", "mac",
    }
)
_TOKEN_PREFIXES: frozenset[str] = frozenset(
    {"ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_", "sk-"}
)
_LEFT_TOK_RE = re.compile(r"[A-Za-z0-9_/-]+$")
_RIGHT_TOK_RE = re.compile(r"^[A-Za-z0-9_-]+")
_BEARER_VAL_CTX_RE = re.compile(r"\bBearer[ \t]+[^\s,;)\"'\}]+$", re.IGNORECASE)
_KV_VAL_CTX_RE = re.compile(
    rf"(?:^|[^A-Za-z0-9_-])(?:serial(?:[\s_-]?(?:no|num|number))?|s/n|sn|{_KV_KEY_PAT})"
    r"(?:[\"'])?\s*[:=#]\s*[^\s,;)\"'&}]+$",
    re.IGNORECASE,
)
_NEXT_KV_START_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*[ \t]*[:=]")
_WS_ASCII_RE = re.compile(r"[ \t\r\n]")
_SPLIT_KNOWN_TOK_RE = re.compile(r"^(?:gh[pousr]_|github_pat_|sk-)[a-z0-9_-]+$")
_KNOWN_TOK_STARTS: tuple[str, ...] = (
    "ghp_", "gho_", "ghs_", "ghu_", "ghr_", "github_pat_", "sk-"
)


def _has_kw_token(tok: str) -> bool:
    return tok in _SPLIT_KW_NAMES or any(kw in tok for kw in _SPLIT_KW_NAMES if len(kw) >= 4)


def _is_inside_url_userinfo(before_tail: str, text: str, end: int) -> bool:
    s_idx = before_tail.rfind("://")
    if s_idx == -1 or _WS_ASCII_RE.search(before_tail[s_idx:]) is not None:
        return False
    lim = min(len(text), end + 4096)
    ws_m = _WS_ASCII_RE.search(text, end, lim)
    chunk = text[end : ws_m.start() if ws_m is not None else lim]
    after = _OBF_STRIP_RE.sub("", chunk)
    at_idx = after.find("@")
    if at_idx == -1:
        return False
    return not any(c in after[:at_idx] for c in ("/", "?", "#"))


def _is_split_keyword_boundary(before_tail: str, after_clean: str) -> bool:
    if after_clean.startswith((":\\", ":/")) and re.search(
        r"(?:^|[^A-Za-z0-9_])[A-Za-z]$", before_tail
    ):
        return True
    first_after = after_clean[:1]
    if first_after and first_after not in (" ", "\t", "\r", "\n", ",", ";", ")", '"', "'", "}"):
        if _BEARER_VAL_CTX_RE.search(before_tail) and not _NEXT_KV_START_RE.match(after_clean):
            return True
        if _KV_VAL_CTX_RE.search(before_tail) and not _NEXT_KV_START_RE.match(after_clean):
            return True
    lm = _LEFT_TOK_RE.search(before_tail)
    rm = _RIGHT_TOK_RE.match(after_clean)
    if lm is None or rm is None:
        return False
    left, right = lm.group(0).lower(), rm.group(0).lower()
    joined = left + right
    if (
        after_clean[rm.end() : rm.end() + 1] in ("/", "\\")
        and joined.lstrip("/\\") in _SPLIT_PATH_ROOTS
    ):
        return True
    if _SPLIT_KNOWN_TOK_RE.match(joined) and not right.startswith(_KNOWN_TOK_STARTS):
        return True
    if _has_kw_token(right) or not _has_kw_token(joined):
        return False
    if not _has_kw_token(left):
        return True
    tail = after_clean[rm.end() :].lstrip(" \t")
    return tail[:1] in (":", "=", "#", '"', "'")


def _replace_obf_span(before_tail: str, text: str, start: int, end: int) -> str:
    if start == 0 or end == len(text) or not before_tail:
        return ""
    prev_ch, next_ch = before_tail[-1], text[end]
    if prev_ch in (" ", "\t", "\r", "\n") or next_ch in (" ", "\t", "\r", "\n"):
        return ""
    if prev_ch in "\\/" or next_ch == "@":
        return ""
    after_clean = _OBF_STRIP_RE.sub("", text[end : end + 128])
    after_low = after_clean.lower()
    if next_ch in "\\/" and (
        prev_ch == ":" or not after_low.startswith(("\\\\", "//", "/users/", "/home/", "/mnt/"))
    ):
        return ""
    if prev_ch in ('"', "'") and re.match(
        r"^[A-Za-z0-9_/-]+" + re.escape(prev_ch) + r"\s*[:=#]", after_clean
    ):
        return ""
    if next_ch in ('"', "'") and after_clean[1:].lstrip(" \t").startswith((":", "=", "#")):
        return ""
    if _is_inside_url_userinfo(before_tail, text, end) or _is_split_keyword_boundary(
        before_tail, after_clean
    ):
        return ""
    return " "


def _strip_ansi_and_ctrl(text: str) -> str:
    """Incrementally normalize ANSI/C1/ZW/BiDi/control spans left-to-right."""
    if text.isascii() and text.isprintable():
        return text
    if _OBF_STRIP_RE.search(text) is None:
        return text
    parts: list[str] = []
    tail, cursor = "", 0
    for m in _OBF_STRIP_RE.finditer(text):
        seg = text[cursor : m.start()]
        if seg:
            parts.append(seg)
            tail = (tail + seg)[-4096:]
        rep = _replace_obf_span(tail, text, m.start(), m.end())
        if rep:
            parts.append(rep)
            tail = (tail + rep)[-4096:]
        cursor = m.end()
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


def _scrub_paths_and_hw(cleaned: str) -> str:
    if "://" in cleaned and "@" in cleaned:
        cleaned = _URL_CREDS_RE.sub(r"\1<redacted>@", cleaned)
    if ":" in cleaned or "=" in cleaned or "#" in cleaned:
        cleaned = _scrub_prefix_values(cleaned, _QUOTED_HEADER_PREFIX_RE)
        cleaned = _scrub_raw_http_headers(cleaned)
        cleaned = _scrub_prefix_values(cleaned, _KV_PREFIX_RE)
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
    if ":" in cleaned:
        if "[" in cleaned:
            cleaned = _IPV6_BRACKET_RE.sub(_scrub_ipv6_repl, cleaned)
        cleaned = _IPV6_CANDIDATE_RE.sub(_scrub_ipv6_repl, cleaned)
    if ":" in cleaned or "=" in cleaned or "#" in cleaned:
        cleaned = _COMPACT_MAC_RE.sub("<mac>", cleaned)
    if ":" in cleaned or "-" in cleaned:
        cleaned = _INLINE_MAC_RE.sub("<mac>", cleaned)
    if "." in cleaned:
        cleaned = _DOT_MAC_RE.sub("<mac>", cleaned)
    if " " in cleaned or "\t" in cleaned:
        cleaned = _BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    if "_" in cleaned or "-" in cleaned:
        cleaned = _KNOWN_TOKEN_RE.sub("[REDACTED]", cleaned)
    if "." in cleaned:
        cleaned = _PRIVATE_IPV4_RE.sub(_scrub_private_ipv4_repl, cleaned)
    return _scrub_active_env_tokens(cleaned)


def _scrub_pii_text(text: str) -> str:
    """Scrub paths, env vars, MACs, emails, ANSI/ctrl escapes, secrets, HW IDs, and IPs."""
    cleaned = _strip_ansi_and_ctrl(text)
    cleaned = _scrub_paths_and_hw(cleaned)
    return _scrub_secrets_and_net(cleaned)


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


def _is_sensitive_key(key: str | None) -> bool:
    if key is None:
        return False
    cleaned = _CTRL_SPACE_RE.sub("", _ESCAPE_OR_ZW_RE.sub("", key))
    lower = cleaned.strip().lower().replace("-", "_")
    return lower in _SENSITIVE_EXACT_KEYS or any(tok in lower for tok in _SENSITIVE_KEY_TOKENS)


def _scrub_scalar_text(
    text: str, *, key: str | None, str_cache: dict[str, str] | None = None
) -> str:
    if key is not None and key.lower() in _MAC_KEYS:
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
    value: Any,
    *,
    key: str | None = None,
    _depth: int = 0,
    _seen: frozenset[int] = frozenset(),
    _budget: list[int] | None = None,
    _str_cache: dict[str, str] | None = None,
) -> Any:
    """Recursively scrub PII/paths, PathLike/bytes, MACs, sensitive keys, and SecretStr."""
    budget = [_MAX_SCRUB_NODES] if _budget is None else _budget
    str_cache = {} if _str_cache is None else _str_cache
    if _depth >= _MAX_SCRUB_DEPTH or budget[0] <= 0 or _is_secret_object(value):
        return "[REDACTED]"
    if value is not None and _is_sensitive_key(key):
        return "[REDACTED]"
    if isinstance(value, float):
        budget[0] -= 1
        return value if math.isfinite(value) else None
    if isinstance(value, os.PathLike):
        budget[0] -= 1
        raw_path = os.fspath(value)
        text_path = (
            raw_path.decode("utf-8", errors="replace")
            if isinstance(raw_path, bytes)
            else str(raw_path)
        )
        return _scrub_scalar_text(text_path, key=key, str_cache=str_cache)
    if isinstance(value, (bytes, bytearray, memoryview)):
        budget[0] -= 1
        return _scrub_scalar_text(
            bytes(value).decode("utf-8", errors="replace"), key=key, str_cache=str_cache
        )
    if isinstance(value, str):
        budget[0] -= 1
        return _scrub_scalar_text(value, key=key, str_cache=str_cache)
    if isinstance(value, (Mapping, list, tuple, set, frozenset, collections.deque)):
        return _scrub_container(
            value, key=key, depth=_depth, seen=_seen, budget=budget, str_cache=str_cache
        )
    budget[0] -= 1
    return value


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
    if lower.startswith(("\\systemroot\\", "\\systemroot/")):
        return f"{sys_root}\\" + exe[len("\\systemroot\\") :]
    if lower.startswith(("%systemroot%\\", "%systemroot%/")):
        return f"{sys_root}\\" + exe[len("%systemroot%\\") :]
    if lower.startswith(("%windir%\\", "%windir%/")):
        return f"{win_dir}\\" + exe[len("%windir%\\") :]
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
    "_extract_service_executable",
    "_scrub_diag_value",
    "_scrub_pii_text",
    "extract_service_executable",
    "mask_mac_address",
    "scrub_diag_value",
    "scrub_pii_text",
]
