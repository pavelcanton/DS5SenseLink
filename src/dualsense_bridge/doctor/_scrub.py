"""Pure-stdlib PII, local path, MAC address, and service executable scrubbing helpers."""

from __future__ import annotations

import collections
import contextlib
import functools
import getpass
import ipaddress
import math
import os
import pathlib
import re
import socket
from collections.abc import Callable, Mapping
from typing import Any

from ._scrub_obf import _ANSI_ESC_RE as _ANSI_ESC_RE
from ._scrub_obf import _CTRL_SPACE_RE, _ESCAPE_OR_ZW_RE, _IPV6_BODY
from ._scrub_obf import scan_balanced_container as _scan_balanced_container
from ._scrub_obf import strip_ansi_and_ctrl as _strip_obf_text

_WIN_SYS_ROOTS = r"(?:Device|SystemRoot|Users|Windows|ProgramData|Program Files(?: \(x86\))?)"
_QUOTED_PATH_PREFIX = (
    r"(?:\\\\\\\\[?.]\\\\(?:UNC\\\\[^\\\r\n\"'\s]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\"'\s]+\\\\)?"
    r"|\\\\\?\?\\\\(?:UNC\\\\[^\\\r\n\"'\s]+\\\\|Volume\{[0-9A-Fa-f-]+\}\\\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])|[^\\\r\n\"'\s]+\\\\)?"
    rf"|\\\\{_WIN_SYS_ROOTS}\\\\"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n\"'\s]+\\|Volume\{[0-9A-Fa-f-]+\}\\|[A-Za-z]:[\\/])?"
    rf"|\\\\[^\\\r\n\"'\s]+\\|(?:\\/|/\\)[^\\/\r\n\"'\s]+[\\/]|\\(?:{_WIN_SYS_ROOTS}|\?\?)\\"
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
    rf"|\\\\{_WIN_SYS_ROOTS}\\\\|\\(?:{_WIN_SYS_ROOTS}|\?\?)\\"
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
    rf"|\\\\{_WIN_SYS_ROOTS}\\\\|\\\\\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|Volume\{[0-9A-Fa-f-]+\}\\|[A-Za-z]:[\\/])?"
    r"|\\\\[^\\\r\n\s\"',;:|<>?*]+\\|(?:\\/|/\\)[^\\/\r\n\s\"',;:|<>?*]+[\\/]"
    r"|\\\?\?\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|Volume\{[0-9A-Fa-f-]+\}\\|[A-Za-z]:[\\/])?"
    rf"|\\{_WIN_SYS_ROOTS}\\|file://(?:/?[A-Za-z]:(?:\\\\|[\\/])|[^/\r\n\s\"',;:|<>?*]+/|/)"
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
_MAC_KEY_PAT = (
    r"(?<![A-Za-z0-9_-])(?>(?:[A-Za-z0-9_-]*?(?<![Hh])(?<!tar)(?<!su)mac"
    r"(?:[\s_-]?addr(?:ess)?)?(?:[_-][A-Za-z0-9_-]++|[0-9]{1,3})?))"
)
_MAC_VAL_ATOM = r"(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12})"
_COMPACT_MAC_RE = re.compile(
    rf"""(?P<pref>(?P<kq>\\?"|'|){_MAC_KEY_PAT}(?P=kq)\s*[:=#]\s*)"""
    rf"""(?:(?P<vq>\\"|["'])[ \t]*{_MAC_VAL_ATOM}(?:[ \t,;|]++{_MAC_VAL_ATOM})*+"""
    r"""(?P<endq>[ \t]*(?P=vq))?"""
    rf"""|{_MAC_VAL_ATOM}(?:[ \t]*,[ \t]*{_MAC_VAL_ATOM})*+)(?![0-9A-Fa-f])""",
    re.IGNORECASE,
)
_MAC_CONTAINER_PREFIX_RE = re.compile(
    rf"""(?:(?P<kq>\\?"|'){_MAC_KEY_PAT}(?P=kq)\s*[:=#]\s*"""
    rf"""|{_MAC_KEY_PAT}(?!["']|\\")[ \t]*[:=#][ \t]*)(?=[{{(\[])""",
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
    r"""([a-zA-Z][a-zA-Z0-9+.-]{0,20}://)([^\s/?#">}\]]+)@"""
)
_SQ_WRAP_STOP_RE = re.compile(r"""'(?=[,\s)\]}])""")
_HOST_PORT_RE = re.compile(r"^(?:localhost|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+):\d{1,5}$", re.I)
_AFTER_AT_EMAIL_RE = re.compile(r"^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9:/'])")
_JSON_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$")
_NON_MAC_WORDS: frozenset[str] = frozenset({"tarmac", "sumac"})
_QUOTED_HEADER_PREFIX_RE = re.compile(
    r"""(?P<kq>\\?"|')(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)(?P=kq)\s*[:=]\s*""",
    re.IGNORECASE,
)
_RAW_HEADER_PREFIX_RE = re.compile(
    r"""(?:(?P<kq>\\?"|')(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)(?P=kq)"""
    r"""\s*[:=](?!\s*(?:["']|\\"))[ \t]*"""
    r"""|\b(?:(?:Proxy-)?Authorization|(?:Set-)?Cookie)(?!["']|\\")[ \t]*[:=][ \t]*)""",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"\bBearer[ \t\u00a0]+[^\s,;)\"'\}]+", re.IGNORECASE)
_KNOWN_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}|sk-[A-Za-z0-9_-]{6,})"
    r"(?![A-Za-z0-9_-])"
)
_KV_KEY_PAT = (
    r"(?>(?:[A-Za-z0-9_-]*?(?:serial|api[ \t_-]?key|token|password|passwd|secret"
    r"|private[ \t_-]?key|privatekey|cookie|credential)[A-Za-z0-9_-]*+))"
)
_KV_PREFIX_RE = re.compile(
    rf"""(?:(?P<kq>\\?"|')(?:(?:serial(?:[\s_-]?(?:no|num|number))?|s/n|sn)(?P=kq)\s*[:=#]\s*"""
    rf"""|{_KV_KEY_PAT}(?P=kq)\s*[:=]\s*)"""
    rf"""|(?<![A-Za-z0-9_-])(?:(?:serial(?:[\s_-]?(?:no|num|number))?|s/n|sn)"""
    rf"""(?!["']|\\")[ \t\u00a0]*[:=#][ \t\u00a0]*"""
    rf"""|{_KV_KEY_PAT}(?!["']|\\")[ \t\u00a0]*[:=][ \t\u00a0]*))""",
    re.IGNORECASE,
)
_UQ_VAL_RE = re.compile(r"""[^\s,;)"'&}]+""")
_NEXT_JSON_KEY_RE = re.compile(r"""^[ \t]*,[ \t]*"[^"\r\n]{1,64}"[ \t]*:""")
_KV_AFTER_ESC_RE = re.compile(
    r"""^(?:[ \t]*[,;&)}\]]|[ \t]+(?:(?:\\"|["'])[A-Za-z0-9_/-]{1,64}(?:\\"|["'])"""
    r"""|[A-Za-z0-9_-]{1,64})[ \t]*[:=#])"""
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
_IPV6_ZONE_CHAR = r"(?:[A-Za-z0-9_~-]|%[0-9A-Fa-f]{2})"
_IPV6_ZONE = rf"(?:%{_IPV6_ZONE_CHAR}++(?:\.{_IPV6_ZONE_CHAR}++)*+)?"
_IPV6_BRACKET_RE = re.compile(rf"\[({_IPV6_BODY}{_IPV6_ZONE})\](?::\d{{1,5}}(?![0-9]))?")
_IPV6_CANDIDATE_RE = re.compile(
    rf"(?<![0-9A-Fa-f:])({_IPV6_BODY}(?:%{_IPV6_ZONE_CHAR}++(?:\.{_IPV6_ZONE_CHAR}++)*+"
    r"(?![A-Za-z0-9_~-])|(?![0-9A-Fa-f:]|\.[0-9A-Fa-f])))"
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
_MAC_KEYS: frozenset[str] = frozenset({
    "mac_address", "macaddress", "mac", "bt_mac", "btmac", "device_mac", "devicemac",
})
_MAC_KEY_TOKENS: tuple[str, ...] = ("mac_addr", "macaddr", "_mac", "mac_", "btmac", "devicemac")
_SENSITIVE_EXACT_KEYS: frozenset[str] = frozenset({"user", "pass", "pwd", "sn", "s/n", "s_n"})
_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "serial", "token", "secret", "api_key", "apikey", "password", "passwd", "private_key",
    "privatekey", "authorization", "cookie", "credential", "username", "user_name", "hostname",
    "host_name", "endpoint_id", "endpointid", "instance_id", "instanceid", "install_dir",
    "installdir", "target_dir", "targetdir", "staged_path", "stagedpath", "backup_dir",
    "backupdir", "device_path", "devicepath", "hid_path", "hidpath",
)
_KEY_SEP_TRANS = str.maketrans({"-": "_", " ": "_", ".": "_", "\u00a0": "_"})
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


_OPEN_QUOTE_STOP_CHARS: frozenset[str] = frozenset(" \t\r\n,;)}]\"'.!?")
_QUOTED_NEXT_KEY_RE = re.compile(r"""^(?:\\"|["'])[A-Za-z0-9_/-]{1,64}(?:\\"|["'])[ \t]*[:=#]""")
_BEFORE_KV_ASSIGN_RE = re.compile(
    r"""(?:^|[\s,;&({\[])[A-Za-z0-9_/-]{1,64}(?:\\"|["'])?[ \t]*[:=#][ \t]*$"""
)


def _is_opening_kv_quote(text: str, quote_pos: int, after_pos: int, q_tok: str) -> bool:
    tail = text[quote_pos : quote_pos + 80]
    if _QUOTED_NEXT_KEY_RE.match(tail):
        return True
    if after_pos >= len(text) or text[after_pos] in _OPEN_QUOTE_STOP_CHARS:
        return False
    if not _BEFORE_KV_ASSIGN_RE.search(text[max(0, quote_pos - 72) : quote_pos]):
        return False
    eol = text.find("\n", after_pos)
    line_rest = text[after_pos:] if eol == -1 else text[after_pos:eol]
    return q_tok in line_rest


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
    use_cand = cand != -1 and bool(_ONLY_CLOSERS_EOL_RE.match(text[cand:]))
    end_pos = cand if use_cand else i
    inner_end = max(start + 1, end_pos - 1) if use_cand else end_pos
    return end_pos, text[start + 1 : inner_end], q, q


def _scrub_url_creds_repl(match: re.Match[str]) -> str:
    p, body = match.start(), match.group(2)
    if p > 0 and match.string[p - 1] == "'":
        sq_m = _SQ_WRAP_STOP_RE.search(body)
        if sq_m is not None:
            before, tail = body[: sq_m.start()], body[sq_m.start() :]
            if "@" in before:
                return f"{match.group(1)}<redacted>@{before.rsplit('@', 1)[1]}{tail}@"
            after_at = match.string[match.end() : match.end() + 128]
            if (
                tail[1:2] in (",", " ", "\t")
                and (":" not in before or _HOST_PORT_RE.match(before))
                and _AFTER_AT_EMAIL_RE.match(after_at) is not None
            ):
                return match.group(0)
    return f"{match.group(1)}<redacted>@"


def _scan_prefix_value(
    text: str, val_start: int, quoted_only: bool, *, kq: str | None = None, crossed_nl: bool = False
) -> tuple[int, str, str, str] | None:
    if text.startswith('\\"', val_start):
        return _scan_edq_val(text, val_start)
    if val_start < len(text) and text[val_start] in ('"', "'"):
        return _scan_quoted_val(text, val_start)
    if (
        val_start < len(text)
        and text[val_start] in ("{", "[", "(")
        and (kq is not None or not crossed_nl)
    ):
        end_pos, closed = _scan_balanced_container(text, val_start, escaped_dq=(kq == '\\"'))
        use_q = closed and (kq == "'" or (kq in ('"', '\\"') and text[val_start] in ("{", "[")))
        wrap = kq if (use_q and kq is not None) else ""
        return end_pos, text[val_start:end_pos], wrap, wrap
    if quoted_only:
        return None
    um = _UQ_VAL_RE.match(text, val_start)
    if um is None:
        return None
    raw = um.group(0)
    if crossed_nl and not _JSON_NUM_RE.match(raw):
        return None
    wrap = kq if (kq in ('"', '\\"') and _JSON_NUM_RE.match(raw)) else ""
    return um.end(), raw, wrap, wrap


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
        kq = m.group("kq") if "kq" in prefix_re.groupindex else None
        crossed_nl = "\n" in text[m.start() : val_start]
        scanned = _scan_prefix_value(text, val_start, quoted_only, kq=kq, crossed_nl=crossed_nl)
        out.append(text[cursor:val_start])
        if scanned is None:
            cursor = val_start
            continue
        end_pos, inner, w_open, w_close = scanned
        low_in = inner.strip().lower()
        safe_uq = (not w_open) and low_in in _JSON_SAFE_HEADER_VALS
        if (w_open and inner == "") or low_in in _KV_SAFE_PLACEHOLDERS or safe_uq:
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


def _scrub_quoted_key_raw_header(
    text: str, val_start: int, in_q: str | None, kq: str
) -> tuple[int, str]:
    n, ws_end = len(text), val_start
    while ws_end < n and text[ws_end] in (" ", "\t", "\r", "\n"):
        ws_end += 1
    if ws_end >= n:
        return val_start, ""
    if text[ws_end] in ("{", "[", "("):
        end_pos, closed = _scan_balanced_container(text, ws_end, escaped_dq=(kq == '\\"'))
        use_q = closed and (kq == "'" or text[ws_end] in ("{", "["))
        return end_pos, text[val_start:ws_end] + (f"{kq}[REDACTED]{kq}" if use_q else "[REDACTED]")
    pm = _JSON_PRIMITIVE_RE.match(text[ws_end : ws_end + 32])
    if pm is not None:
        end_pos = ws_end + pm.end()
        return end_pos, text[val_start:end_pos]
    if "\n" in text[val_start:ws_end] and text[ws_end] not in "-0123456789":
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


def _scrub_raw_http_headers(text: str) -> str:
    out: list[str] = []
    cursor, n = 0, len(text)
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
            end_pos, repl = _scrub_quoted_key_raw_header(text, m.end(), q_state[0], kq)
            out.append(repl)
        else:
            end_pos = _scan_raw_header_end(text, m.end(), q_state[0])
            raw_val = text[m.end() : end_pos]
            stripped = raw_val.strip()
            keep = (not stripped) or (stripped.lower() in _KV_SAFE_PLACEHOLDERS)
            out.append(raw_val if keep else "[REDACTED]")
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
    for val, placeholder in _gather_local_identity_tokens():
        vlow = val.lower()
        if vlow not in low:
            continue
        lb, rb = (
            (r"(?<![A-Za-z0-9_])", r"(?![A-Za-z0-9_])")
            if val.isascii()
            else (r"(?<!\w)", r"(?!\w)")
        )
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
_ACRONYM_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_MULTI_US_RE = re.compile(r"_+")
_KEY_CTRL_WS_RE = re.compile(r"[\t\r\n]+")
_SLASH_SPACE_RE = re.compile(r"\s*([/\\])\s*")
_MASKED_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:\*\*:\*\*:\*\*$")


def _strip_ansi_and_ctrl(text: str, *, url_mode: bool = False) -> str:
    """O(N) collapse-first obfuscation normalizer with O(1) per-cut glue-boundary recovery."""
    active_lows = tuple(val.lower() for val, _ in _gather_local_identity_tokens())
    return _strip_obf_text(text, active_lows=active_lows, url_mode=url_mode)


def _scrub_paths_and_hw(cleaned: str) -> str:
    if "://" in cleaned and "@" in cleaned:
        cleaned = _URL_CREDS_RE.sub(_scrub_url_creds_repl, cleaned)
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


def _scrub_compact_mac_repl(match: re.Match[str]) -> str:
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
    if " " in cleaned or "\t" in cleaned or "\u00a0" in cleaned:
        cleaned = _BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    if "_" in cleaned or "-" in cleaned:
        cleaned = _KNOWN_TOKEN_RE.sub("[REDACTED]", cleaned)
    if ":" in cleaned or "=" in cleaned or "#" in cleaned:
        cleaned = _scrub_prefix_values(cleaned, _KV_PREFIX_RE, quoted_only=False)
        if "mac" in cleaned.lower():
            if any(ch in cleaned for ch in "{[("):
                cleaned = _scrub_prefix_values(cleaned, _MAC_CONTAINER_PREFIX_RE, quoted_only=True)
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


def _scrub_pii_text(text: str) -> str:
    """Scrub paths, env vars, MACs, emails, ANSI/ctrl escapes, secrets, HW IDs, and IPs."""
    return _scrub_secrets_and_net(_scrub_paths_and_hw(_strip_ansi_and_ctrl(text)))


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


@functools.lru_cache(maxsize=512)
def _normalize_policy_key(key: str) -> str:
    if not (key.isascii() and key.isprintable()):
        key = _KEY_CTRL_WS_RE.sub("", _CTRL_SPACE_RE.sub("", _ESCAPE_OR_ZW_RE.sub("", key)))
    norm = _ACRONYM_RE.sub(r"\1_\2", key.strip())
    norm = _SLASH_SPACE_RE.sub(r"\1", _CAMEL_RE.sub(r"\1_\2", norm))
    return _MULTI_US_RE.sub("_", norm.lower().translate(_KEY_SEP_TRANS)).strip("_")


@functools.lru_cache(maxsize=512)
def _policy_key_and_leaf(key: str) -> tuple[str, str]:
    lower = _normalize_policy_key(key)
    unified = lower.replace("\\", "/").rstrip("/")
    if unified == "s/n" or unified.endswith("/s/n"):
        return lower, "s/n"
    return lower, unified.rsplit("/", 1)[-1].strip("_")


@functools.lru_cache(maxsize=512)
def _is_sensitive_key(key: str | None) -> bool:
    if key is None:
        return False
    lower, leaf = _policy_key_and_leaf(key)
    return (
        lower in _SENSITIVE_EXACT_KEYS
        or leaf in _SENSITIVE_EXACT_KEYS
        or any(tok in lower for tok in _SENSITIVE_KEY_TOKENS)
    )


_MAC_NUM_RE = re.compile(r"^(?:[a-z0-9_]*(?<!h)(?<!tar)(?<!su))?mac[0-9]{1,3}$")


def _key_to_str(key: object) -> str:
    if isinstance(key, (bytes, bytearray, memoryview)):
        return bytes(key).decode("utf-8", errors="replace")
    return str(key)


@functools.lru_cache(maxsize=512)
def _is_mac_key(key: str | None) -> bool:
    if key is None:
        return False
    lower, leaf = _policy_key_and_leaf(key)
    suf = (
        len(leaf) >= 5 and leaf.endswith("mac")
        and not leaf.endswith("hmac") and leaf not in _NON_MAC_WORDS
    )
    return (
        lower in _MAC_KEYS or leaf in _MAC_KEYS or suf
        or _MAC_NUM_RE.match(leaf) is not None
        or any(t in lower for t in _MAC_KEY_TOKENS)
    )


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
                out[clean_k] = "[REDACTED]"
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
        return "[REDACTED]"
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
    "_extract_service_executable", "_scrub_diag_value", "_scrub_pii_text",
    "extract_service_executable", "mask_mac_address", "scrub_diag_value", "scrub_pii_text",
]
