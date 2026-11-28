"""Pure-stdlib PII, local path, MAC address, and service executable scrubbing helpers."""

from __future__ import annotations

import os
import pathlib
import re
from typing import Any

_QUOTED_PATH_RE = re.compile(
    r'(?P<q>["\'])(?:'
    r"\\\\[?.]\\[^\r\n\"']+"
    r"|\\\\[^\\\r\n\"'\s]+\\[^\r\n\"']+"
    r"|\\(?:Device|SystemRoot|\?\?)\\[^\r\n\"']+"
    r"|[A-Za-z]:[\\/][^\r\n\"']+"
    r"|/(?:Users|home)/[^\r\n\"']+"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%(?:[\\/][^\r\n\"']*)?"
    r")(?P=q)",
    re.IGNORECASE,
)

_NEXT_PATH_OR_FLAG = (
    r"(?:"
    r"[A-Za-z]:[\\/]"
    r"|\\\\"
    r"|\\(?:Device|SystemRoot|\?\?)\\"
    r"|/(?:Users|home)/"
    r"|%[A-Za-z_]"
    r"|--?"
    r")"
)
_PROSE_STOPWORDS = (
    r"(?:and|or|in|on|at|to|for|from|with|by|is|was|are|not|of|the|as|if|when)\b"
)
_ATOM_CHAR = r"[^\s\\/\r\n\"',;:|<>?*()]"
_BALANCED_PAREN = r"\([^\r\n\\/\"',;:|<>?*()]+\)"
_SEG_UNIT = rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})+"
_DIR_SEGMENT = rf"(?:{_SEG_UNIT}(?:[ \t]+(?!{_NEXT_PATH_OR_FLAG}){_SEG_UNIT})*[\\/])"
_NO_EXT_WORD = rf"(?!{_NEXT_PATH_OR_FLAG})(?:[^\s\\/\r\n\"',;:|<>?*().]|{_BALANCED_PAREN})+"
_EXT_WORD = rf"(?:{_ATOM_CHAR}|{_BALANCED_PAREN})*\.[A-Za-z0-9]{{1,10}}(?=$|[\s\"',;:|<>?*().,;])"
_EXT_PATTERN = rf"(?:{_NO_EXT_WORD}[ \t]+){{0,5}}{_EXT_WORD}"
_TAIL_WORD = rf"(?!{_PROSE_STOPWORDS})(?!{_NEXT_PATH_OR_FLAG}){_SEG_UNIT}"
_FINAL_SEGMENT = rf"(?:{_EXT_PATTERN}|{_SEG_UNIT}(?:[ \t]+{_TAIL_WORD}){{0,3}})?"

_PATH_PII_RE = re.compile(
    r"(?:"
    r"\\\\[?.]\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|[A-Za-z]:[\\/])?"
    r"|\\\\[^\\\r\n\s\"',;:|<>?*]+\\"
    r"|\\\?\?\\(?:UNC\\[^\\\r\n\s\"',;:|<>?*]+\\|[A-Za-z]:[\\/])?"
    r"|\\(?:Device|SystemRoot)\\"
    r"|(?<![A-Za-z0-9_])[A-Za-z]:(?:[\\/]|[^\\/\r\n\s\"',;:|<>?*]+\\)"
    r"|(?<!:)//[^/\r\n\s\"',;:|<>?*]+/"
    r"|(?<![A-Za-z0-9_])/(?:Users|home)/"
    r"|%[A-Za-z_][A-Za-z0-9_()]*%[\\/]"
    r")"
    + _DIR_SEGMENT
    + r"*"
    + _FINAL_SEGMENT,
    re.IGNORECASE,
)

_ENV_PII_RE = re.compile(
    r"%(?:"
    r"USERPROFILE|USERNAME|HOMEPATH|APPDATA|LOCALAPPDATA|TEMP|TMP|HOME"
    r"|COMPUTERNAME|USERDOMAIN|ONEDRIVE|ONEDRIVECONSUMER|ONEDRIVECOMMERCIAL"
    r"|PUBLIC|PROGRAMDATA|SYSTEMROOT|WINDIR"
    r")%",
    re.IGNORECASE,
)

_MAC_RE = re.compile(
    r"^([0-9A-Fa-f]{2})([:-])([0-9A-Fa-f]{2})\2([0-9A-Fa-f]{2})(?:\2[0-9A-Fa-f]{2}){3}$"
)
_UNQUOTED_EXE_RE = re.compile(r"^(.*?\.(?:exe|sys|dll|com|bat|cmd))(?=$|\s)", re.IGNORECASE)


def _quoted_path_repl(match: re.Match[str]) -> str:
    quote_char = match.group("q")
    return f"{quote_char}<path>{quote_char}"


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
    cleaned = text
    for variant in variants:
        pattern = re.compile(
            re.escape(variant) + r"(?:[\\/][^\s\"',;:|<>?*()]+)*",
            re.IGNORECASE,
        )
        cleaned = pattern.sub("<path>", cleaned)
    return cleaned


def _scrub_pii_text(text: str) -> str:
    """Scrub Windows/UNC/NT/Unix local paths (including spaces & parens), env vars, and home."""
    cleaned = _QUOTED_PATH_RE.sub(_quoted_path_repl, text)
    cleaned = _PATH_PII_RE.sub("<path>", cleaned)
    cleaned = _ENV_PII_RE.sub("<path>", cleaned)
    return _scrub_home_dir(cleaned)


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


def _scrub_diag_value(value: Any, *, key: str | None = None) -> Any:
    """Recursively scrub PII/paths, PathLike objects, MAC addresses, and SecretStr values."""
    if callable(getattr(value, "get_secret_value", None)):
        return "[REDACTED]"
    if isinstance(value, os.PathLike):
        raw_path = os.fspath(value)
        text_path = (
            raw_path.decode("utf-8", errors="replace")
            if isinstance(raw_path, bytes)
            else str(raw_path)
        )
        return _scrub_pii_text(text_path)
    if isinstance(value, str):
        if key is not None and key.lower() == "mac_address":
            return mask_mac_address(value)
        return _scrub_pii_text(value)
    if isinstance(value, dict):
        return {
            _scrub_pii_text(str(k)): _scrub_diag_value(v, key=str(k))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_scrub_diag_value(item) for item in value]
    return value


def _extract_unquoted_exe(text: str) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    ext_match = _UNQUOTED_EXE_RE.match(stripped)
    return ext_match.group(1).strip() if ext_match else stripped.split(None, 1)[0]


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

    if not exe:
        return ""
    lower = exe.lower()
    sys_root = os.environ.get("SYSTEMROOT", r"C:\Windows").rstrip("\\/")
    if lower.startswith("\\??\\unc\\"):
        return "\\\\" + exe[8:]
    if lower.startswith("\\??\\"):
        return exe[4:]
    if lower.startswith("\\systemroot\\"):
        return f"{sys_root}\\" + exe[len("\\systemroot\\") :]
    if lower.startswith("system32\\"):
        return f"{sys_root}\\" + exe
    return exe


__all__ = [
    "_extract_service_executable",
    "_scrub_diag_value",
    "_scrub_pii_text",
    "mask_mac_address",
]
