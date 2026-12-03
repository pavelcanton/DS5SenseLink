"""Internal filesystem, junction, atomic-write & text-scrubbing helpers (Layer 3)."""

from __future__ import annotations

import contextlib
import ctypes
import json
import math
import os
import pathlib
import re
import stat
import sys
import uuid
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import quote

MAX_MANIFEST_BYTES: int = 256 * 1024
_FILE_ATTRIBUTE_REPARSE_POINT: int = 0x0400
_IO_REPARSE_TAG_MOUNT_POINT: int = 0xA0000003
_REPARSE_TAG_NAME_SURROGATE_BIT: int = 0x20000000
_LOAD_LIBRARY_SEARCH_SYSTEM32: int = 0x00000800
_FILE_NAME_NORMALIZED: int = 0x0
_MAX_FINAL_PATH_CHARS: int = 32_768
_GET_FINAL_PATH_FN: Callable[..., int] | None = None

_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_WIN_PATH_RE = re.compile(
    r"(?:(?i:\\Device\\)[^\\\r\n'\",;:|<>?*\s]+"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n'\",;:|<>?*\s]+\\|[A-Za-z]:[\\/]|[^\\\r\n'\",;:|<>?*\s]+)"
    r"|\\\?\?\\(?:UNC\\[^\\\r\n'\",;:|<>?*\s]+\\|[A-Za-z]:[\\/]|[^\\\r\n'\",;:|<>?*\s]+)"
    r"|\\\\[^\\\r\n'\",;:|<>?*\s]+\\"
    r"|(?<![A-Za-z0-9:/])//[^/\r\n'\",;:|<>?*\s]+/"
    r"|[A-Za-z]:\\"
    r"|[A-Za-z]:/(?!/)"
    r"|(?<![A-Za-z])[A-Za-z]:[^\\\r\n'\",;:|<>?*\s/]+[\\/]"
    r"|(?<![A-Za-z0-9_\\])\\(?i:Users|Windows|Program Files(?: \(x86\))?|ProgramData)"
    r"(?:\\|(?=$|[\s'\"()\[\],;]))"
    r"|(?<![A-Za-z0-9_:/])/(?:Users|home)/)"
    r"(?:(?![A-Za-z]:[\\/]| (?:and )?(?:https?://|\\\\|//|(?i:\\Device\\)|\\\?\?\\))"
    r"(?:[^\r\n'\":|<>?*]|'(?=[A-Za-z0-9_])))*"
)
_URL_SECRET_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^\s'\"<>)\]]*)")
_BARE_QUERY_RE = re.compile(r"\?[A-Za-z0-9_.%~+-]+=[^\s'\"<>)\]]*")


def _lstat_reparse_state(path: pathlib.Path, *, check_symlink: bool) -> bool:
    """Single-lstat check for symlinks, junctions & name-surrogate reparse points (fail-closed)."""
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    if check_symlink and stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    if hasattr(st, "st_reparse_tag"):
        tag = st.st_reparse_tag
        if isinstance(tag, int) and tag != 0:
            return (
                tag == _IO_REPARSE_TAG_MOUNT_POINT
                or (tag & _REPARSE_TAG_NAME_SURROGATE_BIT) != 0
            )
        attrs = getattr(st, "st_file_attributes", 0)
        return isinstance(attrs, int) and (attrs & _FILE_ATTRIBUTE_REPARSE_POINT) != 0
    attrs = getattr(st, "st_file_attributes", 0)
    if isinstance(attrs, int) and (attrs & _FILE_ATTRIBUTE_REPARSE_POINT) != 0:
        return True
    checker = getattr(path, "is_junction", None)
    if callable(checker):
        try:
            return bool(checker())
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError:
            return True
    return False


def _is_junction_path(path: pathlib.Path) -> bool:
    """Return True if path is a Windows NTFS junction or name-surrogate reparse point."""
    return _lstat_reparse_state(path, check_symlink=False)


def _is_symlink_or_junction(path: pathlib.Path) -> bool:
    """Return True if path itself is a symlink or name-surrogate reparse point (fail-closed)."""
    return _lstat_reparse_state(path, check_symlink=True)


def _has_symlink_or_junction_ancestor(path: pathlib.Path) -> bool:
    """Return True if path or any ancestor component is a symlink/junction/reparse point."""
    if ".." in path.parts:
        raw = path if path.is_absolute() else pathlib.Path(os.getcwd()) / path
        raw_parts = raw.parts
        if not raw_parts:
            return False
        cursor = pathlib.Path(raw_parts[0])
        for part in raw_parts[1:]:
            cursor = cursor / part
            if part != ".." and _is_symlink_or_junction(cursor):
                return True
        return False
    target = path if path.is_absolute() else pathlib.Path(os.path.abspath(path))
    parts = target.parts
    if not parts:
        return False
    cursor = pathlib.Path(parts[0])
    for part in parts[1:]:
        cursor = cursor / part
        if _is_symlink_or_junction(cursor):
            return True
    return False


def _strip_win32_extended_prefix(raw: str) -> str:
    upper = raw.upper()
    if upper.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw[8:]
    if upper.startswith(("\\\\?\\", "\\\\.\\")):
        return raw[4:]
    return raw


def _get_win32_final_path_fn() -> Callable[..., int]:
    global _GET_FINAL_PATH_FN
    if _GET_FINAL_PATH_FN is None:
        win_dll = getattr(ctypes, "WinDLL", None)
        if win_dll is None:
            raise OSError("WinDLL unavailable on this platform")
        kernel32 = win_dll(
            "kernel32.dll",
            use_last_error=True,
            winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
        fn: Callable[..., int] = kernel32.GetFinalPathNameByHandleW
        fn.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]  # type: ignore[attr-defined]
        fn.restype = ctypes.c_uint32  # type: ignore[attr-defined]
        _GET_FINAL_PATH_FN = fn
    return _GET_FINAL_PATH_FN


def _verify_open_handle_path(fd: int, expected_path: pathlib.Path) -> None:
    """Verify an open file descriptor's OS canonical path matches expected_path (TOCTOU guard)."""
    if os.name != "nt" or sys.platform != "win32":
        return
    import msvcrt

    try:
        handle = msvcrt.get_osfhandle(fd)
        get_final_path = _get_win32_final_path_fn()
    except OSError as exc:
        raise ValueError(
            f"Unable to verify open file handle path: {scrub_windows_paths(str(expected_path))}"
        ) from exc

    buf = ctypes.create_unicode_buffer(512)
    needed = int(get_final_path(handle, buf, len(buf), _FILE_NAME_NORMALIZED))
    if needed == 0:
        raise ValueError(
            f"Unable to verify open file handle path: {scrub_windows_paths(str(expected_path))}"
        )
    if needed >= len(buf):
        if needed > _MAX_FINAL_PATH_CHARS:
            raise ValueError(
                "Open file handle canonical path exceeds safety bound: "
                f"{scrub_windows_paths(str(expected_path))}"
            )
        buf = ctypes.create_unicode_buffer(needed + 1)
        needed = int(get_final_path(handle, buf, len(buf), _FILE_NAME_NORMALIZED))
        if needed == 0 or needed >= len(buf):
            raise ValueError(
                "Unable to verify open file handle path: "
                f"{scrub_windows_paths(str(expected_path))}"
            )

    actual_norm = os.path.normcase(os.path.normpath(_strip_win32_extended_prefix(buf.value)))
    expected_abs = os.path.abspath(str(expected_path))
    expected_norm = os.path.normcase(
        os.path.normpath(_strip_win32_extended_prefix(expected_abs))
    )
    if actual_norm != expected_norm:
        raise ValueError(
            "Open file handle path mismatch (possible TOCTOU swap): "
            f"{scrub_windows_paths(str(expected_path))}"
        )


def _make_writable(path: pathlib.Path) -> None:
    """Clear read-only bit on an existing non-symlink file so Windows replace/unlink succeeds."""
    if _is_symlink_or_junction(path):
        return
    if path.exists():
        with contextlib.suppress(OSError):
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)


def atomic_write_bytes(dest: pathlib.Path, data: bytes) -> None:
    """Atomically write bytes via fsync'd exclusive temporary sibling file (BaseException-safe)."""
    if _is_symlink_or_junction(dest.parent) or _has_symlink_or_junction_ancestor(dest.parent):
        raise ValueError(
            f"Refusing atomic write into symlink or junction directory: "
            f"{scrub_windows_paths(str(dest.parent))}"
        )
    if _is_symlink_or_junction(dest):
        raise ValueError(
            f"Refusing atomic write to symlink or junction: {scrub_windows_paths(str(dest))}"
        )
    safe_stem = dest.stem[:64] or "file"
    tmp = dest.with_name(f".{safe_stem}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        with tmp.open("xb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if _is_symlink_or_junction(dest.parent) or _has_symlink_or_junction_ancestor(dest.parent):
            raise ValueError(
                f"Refusing atomic write into symlink or junction directory: "
                f"{scrub_windows_paths(str(dest.parent))}"
            )
        if _is_symlink_or_junction(dest):
            raise ValueError(
                f"Refusing atomic write to symlink or junction: {scrub_windows_paths(str(dest))}"
            )
        _make_writable(dest)
        os.replace(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def atomic_write_json(dest: pathlib.Path, payload: dict[str, object]) -> None:
    """Atomically write UTF-8 JSON via a unique per-PID/UUID temporary sibling file."""
    encoded = json.dumps(payload, indent=2).encode("utf-8")
    atomic_write_bytes(dest, encoded)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant blocked: {token}")


def _parse_finite_json_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite JSON float blocked: {token}")
    return val


def read_bounded_json_file(
    path: pathlib.Path,
    *,
    max_bytes: int = MAX_MANIFEST_BYTES,
    label: str = "JSON manifest",
) -> Any:
    """Safely read and parse a bounded, non-symlink UTF-8 JSON file (handle-verified)."""
    if _is_symlink_or_junction(path) or _has_symlink_or_junction_ancestor(path):
        raise ValueError(f"Refusing to read symlink/junction {label}")
    with path.open("rb") as fh:
        fd = fh.fileno()
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Expected regular file for {label}")
        if st.st_size > max_bytes:
            raise ValueError(f"Oversized {label}: exceeds {max_bytes} bytes")
        _verify_open_handle_path(fd, path)
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"Oversized {label}: exceeds {max_bytes} bytes")
    try:
        return json.loads(
            raw.decode("utf-8", errors="strict"),
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_json_float,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError(f"Corrupt {label}") from exc


def scrub_windows_paths(text: str, *, max_len: int = 280) -> str:
    """Scrub Windows drive/UNC/device paths and C0/DEL/C1/Unicode line-break chars."""
    if max_len <= 0:
        return ""
    scrubbed = _WIN_PATH_RE.sub("<path>", text)
    cleaned = _CTRL_CHARS_RE.sub(" ", scrubbed).strip()
    if len(cleaned) > max_len:
        if max_len <= 3:
            return cleaned[:max_len]
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _scrub_single_url_match(match: re.Match[str]) -> str:
    scheme_prefix = match.group(1)
    rest = match.group(2)
    rest = rest.split("#", 1)[0].split("?", 1)[0]
    authority, sep, path_part = rest.partition("/")
    if "@" in authority:
        authority = authority.rsplit("@", 1)[-1]
    return f"{scheme_prefix}{authority}{sep}{path_part}"


def scrub_url_secrets(
    text: str, *, extra_secrets: Sequence[str] = (), max_len: int = 280
) -> str:
    """Scrub URL userinfo, query/fragment tokens, explicit secrets & local Windows paths."""
    scrubbed = text
    for secret in extra_secrets:
        if not isinstance(secret, str):
            continue
        stripped = secret.strip()
        for candidate in (secret, stripped, quote(stripped, safe="") if stripped else ""):
            if candidate:
                scrubbed = scrubbed.replace(candidate, "<redacted>")
    scrubbed = _URL_SECRET_RE.sub(_scrub_single_url_match, scrubbed)
    scrubbed = _BARE_QUERY_RE.sub("", scrubbed)
    return scrub_windows_paths(scrubbed, max_len=max_len)
