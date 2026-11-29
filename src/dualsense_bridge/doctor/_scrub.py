"""Pure-stdlib PII, local path, MAC address, and service executable scrubbing helpers."""

from __future__ import annotations

import ipaddress
import os
import pathlib
import re
from typing import Any

_QUOTED_PATH_PREFIX = (
    r"(?:"
    r"\\\\[?.]\\"
    r"|\\\\[^\\\r\n\"'\s]+\\"
    r"|\\(?:Device|SystemRoot|\?\?)\\"
    r"|[A-Za-z]:(?:\\\\|[\\/])"
    r"|file://"
    r"|//[^/\r\n\"'\s]+/"
    r"|/(?:Users|home)/"
    r"|/mnt/[a-z]/"
    r"|~[\\/]"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%(?:\\\\|[\\/])"
    r")"
)
_QUOTED_PATH_DQ_RE = re.compile(
    r'"(?:' + _QUOTED_PATH_PREFIX + r'[^\r\n"]+|%[A-Za-z_][A-Za-z0-9_()]*%)"',
    re.IGNORECASE,
)
_QUOTED_PATH_SQ_RE = re.compile(
    r"'(?:" + _QUOTED_PATH_PREFIX + r"[^\r\n']+|%[A-Za-z_][A-Za-z0-9_()]*%)'",
    re.IGNORECASE,
)

_NEXT_PATH_OR_FLAG = (
    r"(?:"
    r"[A-Za-z]:(?:\\\\|[\\/])"
    r"|\\\\"
    r"|\\(?:Device|SystemRoot|\?\?)\\"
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
_ATOM_CHAR = r"(?:[^\s\\/\r\n\"',;:|<>?*()]|'(?=[A-Za-z0-9]))"
_BALANCED_PAREN = r"\([^\r\n\\/\"',;:|<>?*()]+\)"
_SEG_UNIT = rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})+"
_PATH_SEP = r"(?:\\\\|[\\/])"
_DIR_SEGMENT = rf"(?:{_SEG_UNIT}(?:,?[ \t]+(?!{_NEXT_PATH_OR_FLAG}){_SEG_UNIT})*{_PATH_SEP})"
_NO_EXT_WORD = (
    rf"(?!{_NEXT_PATH_OR_FLAG})(?:[^\s\\/\r\n\"',;:|<>?*().]|'(?=[A-Za-z0-9])|{_BALANCED_PAREN})+"
)
_EXT_WORD = rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})*\.[A-Za-z0-9]{{1,10}}(?=$|[\s\"',;:|<>?*().,;])"
_EXT_PATTERN = rf"(?:{_NO_EXT_WORD}[ \t]+){{0,5}}{_EXT_WORD}"
_TAIL_WORD = rf"(?!{_PROSE_STOPWORDS})(?!{_NEXT_PATH_OR_FLAG}){_SEG_UNIT}"
_FINAL_SEGMENT = rf"(?:{_EXT_PATTERN}|{_SEG_UNIT}(?:[ \t]+{_TAIL_WORD}){{0,4}})?"

_PATH_PII_RE = re.compile(
    r"(?:"
    r"\\\\\\\\[^\\\r\n\s\"',;:|<>?*]+\\\\"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|[A-Za-z]:[\\/])?"
    r"|\\\\[^\\\r\n\s\"',;:|<>?*]+\\"
    r"|\\\?\?\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|[A-Za-z]:[\\/])?"
    r"|\\(?:Device|SystemRoot)\\"
    r"|file://(?:/?[A-Za-z]:(?:\\\\|[\\/])|[^/\r\n\s\"',;:|<>?*]+/|/)"
    r"|(?<![A-Za-z0-9_])[A-Za-z]:(?:\\\\|[\\/]|[^\\/\r\n\s\"',;:|<>?*]+(?:\\\\|\\))"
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
    r"(?<![A-Za-z0-9])mac(?:[\s_-]?address)?\s*[:=#]\s*"
    r"['\"]?(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12})['\"]?(?![0-9A-Fa-f])",
    re.IGNORECASE,
)
_INLINE_MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{2})([:-])([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})"
    r"(?:\2[0-9A-Fa-f]{2}){3}(?![0-9A-Fa-f])"
)
_DOT_MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f]|\.[0-9A-Fa-f])"
)
_BEARER_RE = re.compile(r"\bBearer[ \t]+[^\s,;)\"']+", re.IGNORECASE)
_KV_SECRET_RE = re.compile(r"\b(serial|api_key)\s*=\s*([^\s,;)\"']+)", re.IGNORECASE)
_IPV6_BODY = r"(?:[0-9A-Fa-f]{0,4}:){2,8}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4})"
_IPV6_ZONE = r"(?:%[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)?"
_IPV6_BRACKET_RE = re.compile(
    rf"\[({_IPV6_BODY}{_IPV6_ZONE})\](?::\d{{1,5}}(?![0-9]))?"
)
_IPV6_CANDIDATE_RE = re.compile(
    rf"(?<![0-9A-Fa-f:])({_IPV6_BODY}{_IPV6_ZONE})(?![0-9A-Fa-f:]|\.[0-9A-Fa-f])"
)
_PRIVATE_IPV4_RE = re.compile(
    r"(?<![0-9.])((?:10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}"
    r"|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2}))"
    r"(?::\d{1,5}(?![0-9]))?(?![0-9]|\.\d)"
)
_UNQUOTED_EXE_RE = re.compile(r"^(.*?\.(?:exe|sys|dll|com|bat|cmd))(?=$|\s)", re.IGNORECASE)

_ACTIVE_ENV_VARS: tuple[tuple[str, str], ...] = (
    ("COMPUTERNAME", "<host>"),
    ("USERDOMAIN", "<host>"),
    ("USERNAME", "<user>"),
)
_ACTIVE_ENV_SKIP: frozenset[str] = frozenset(
    {
        "user",
        "port",
        "host",
        "root",
        "test",
        "admin",
        "local",
        "system",
        "windows",
        "localhost",
        "workgroup",
        "default",
        "mock",
        "audio",
        "game",
        "home",
        "sony",
        "bridge",
        "dualsense",
    }
)
_MAC_KEYS: frozenset[str] = frozenset({"mac_address", "mac", "bt_mac", "device_mac"})
_SENSITIVE_KEY_TOKENS: tuple[str, ...] = ("serial", "token", "secret", "api_key", "password")
_MAX_SCRUB_DEPTH = 32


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
        ipaddress.IPv4Address(match.group(1))
    except ValueError:
        return match.group(0)
    return "<ip>"


def _scrub_home_dir(text: str) -> str:
    try:
        home_raw = str(pathlib.Path.home()).rstrip("\\/")
    except (OSError, RuntimeError):
        return text
    if len(home_raw) < 4:
        return text
    variants = [home_raw]
    posix_home = home_raw.replace("\\", "/")
    if posix_home != home_raw:
        variants.append(posix_home)
    escaped_home = home_raw.replace("\\", "\\\\")
    if escaped_home != home_raw:
        variants.append(escaped_home)
    cleaned = text
    for variant in variants:
        pattern = re.compile(
            re.escape(variant) + rf"(?:{_PATH_SEP}{_DIR_SEGMENT}*{_FINAL_SEGMENT})?",
            re.IGNORECASE,
        )
        cleaned = pattern.sub("<path>", cleaned)
    return cleaned


def _scrub_active_env_tokens(text: str) -> str:
    cleaned = text
    for var_name, placeholder in _ACTIVE_ENV_VARS:
        val = os.environ.get(var_name, "").strip()
        if len(val) < 4 or val.lower() in _ACTIVE_ENV_SKIP:
            continue
        pattern = re.compile(
            r"(?<![A-Za-z0-9_])" + re.escape(val) + r"(?![A-Za-z0-9_])",
            re.IGNORECASE,
        )
        cleaned = pattern.sub(placeholder, cleaned)
    return cleaned


def _scrub_pii_text(text: str) -> str:
    """Scrub Windows/UNC/NT/Unix/file:// paths, env vars, MACs, secrets, and private IPs."""
    cleaned = _QUOTED_PATH_DQ_RE.sub('"<path>"', text)
    cleaned = _QUOTED_PATH_SQ_RE.sub("'<path>'", cleaned)
    cleaned = _PATH_PII_RE.sub("<path>", cleaned)
    cleaned = _ENV_PII_RE.sub("<path>", cleaned)
    cleaned = _scrub_home_dir(cleaned)
    cleaned = _IPV6_BRACKET_RE.sub(_scrub_ipv6_repl, cleaned)
    cleaned = _IPV6_CANDIDATE_RE.sub(_scrub_ipv6_repl, cleaned)
    cleaned = _COMPACT_MAC_RE.sub("<mac>", cleaned)
    cleaned = _INLINE_MAC_RE.sub("<mac>", cleaned)
    cleaned = _DOT_MAC_RE.sub("<mac>", cleaned)
    cleaned = _BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    cleaned = _KV_SECRET_RE.sub(r"\1=[REDACTED]", cleaned)
    cleaned = _PRIVATE_IPV4_RE.sub(_scrub_private_ipv4_repl, cleaned)
    return _scrub_active_env_tokens(cleaned)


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
    lower = key.lower()
    return any(tok in lower for tok in _SENSITIVE_KEY_TOKENS)


def _scrub_scalar_text(text: str, *, key: str | None) -> str:
    if key is not None and key.lower() in _MAC_KEYS:
        return mask_mac_address(text)
    if _is_sensitive_key(key):
        return "[REDACTED]"
    return _scrub_pii_text(text)


def _scrub_container(
    value: Any, *, key: str | None, depth: int, seen: frozenset[int]
) -> Any:
    obj_id = id(value)
    if obj_id in seen:
        return "[REDACTED]"
    next_seen = seen | {obj_id}
    if isinstance(value, dict):
        return {
            _scrub_pii_text(str(k)): _scrub_diag_value(
                v, key=str(k), _depth=depth + 1, _seen=next_seen
            )
            for k, v in value.items()
        }
    items = sorted(value, key=str) if isinstance(value, (set, frozenset)) else value
    return [_scrub_diag_value(item, key=key, _depth=depth + 1, _seen=next_seen) for item in items]


def _scrub_diag_value(
    value: Any, *, key: str | None = None, _depth: int = 0, _seen: frozenset[int] = frozenset()
) -> Any:
    """Recursively scrub PII/paths, PathLike/bytes, MACs, sensitive keys, and SecretStr."""
    if _depth >= _MAX_SCRUB_DEPTH or callable(getattr(value, "get_secret_value", None)):
        return "[REDACTED]"
    if isinstance(value, os.PathLike):
        raw_path = os.fspath(value)
        text_path = (
            raw_path.decode("utf-8", errors="replace")
            if isinstance(raw_path, bytes)
            else str(raw_path)
        )
        return _scrub_scalar_text(text_path, key=key)
    if isinstance(value, (bytes, bytearray)):
        return _scrub_scalar_text(bytes(value).decode("utf-8", errors="replace"), key=key)
    if isinstance(value, str):
        return _scrub_scalar_text(value, key=key)
    if isinstance(value, (dict, list, tuple, set, frozenset)):
        return _scrub_container(value, key=key, depth=_depth, seen=_seen)
    if value is not None and _is_sensitive_key(key):
        return "[REDACTED]"
    return value


def _extract_unquoted_exe(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    ext_match = _UNQUOTED_EXE_RE.match(stripped)
    return ext_match.group(1).strip() if ext_match else stripped.split(None, 1)[0]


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


__all__ = [
    "_extract_service_executable",
    "_scrub_diag_value",
    "_scrub_pii_text",
    "mask_mac_address",
]
