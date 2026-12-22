"""Shared low-level FS, junction, atomic-write, staging & Zero-PII helpers (below M11/M12)."""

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
from urllib.parse import quote, quote_plus

import dualsense_bridge.doctor._scrub_core.obf as _obf
import dualsense_bridge.doctor._scrub_core.url_bounds as _ub
import dualsense_bridge.doctor._scrub_json as _sj
from dualsense_bridge.doctor._scrub import (
    _URL_CREDS_RE,
    _is_json_text_secret_key,
    _is_mac_key,
    _scrub_pii_text_plain,
    _scrub_url_creds_repl,
    _strip_ansi_and_ctrl,
    mask_mac_address,
    scrub_pii_text,
)
from dualsense_bridge.doctor._scrub_core.values import check_json_depth as _check_json_depth

MAX_MANIFEST_BYTES: int = 256 * 1024
_FILE_ATTRIBUTE_REPARSE_POINT: int = 0x0400
_IO_REPARSE_TAG_MOUNT_POINT: int = 0xA0000003
_REPARSE_TAG_NAME_SURROGATE_BIT: int = 0x20000000
_LOAD_LIBRARY_SEARCH_SYSTEM32: int = 0x00000800
_FILE_NAME_NORMALIZED: int = 0x0
_MAX_FINAL_PATH_CHARS: int = 32_768
_GET_FINAL_PATH_FN: Callable[..., int] | None = None
_GET_LONG_PATH_FN: Callable[..., int] | None = None

_UNICODE_LINE_BREAK_RE = re.compile(r"[\x85\u2028\u2029]+")
_CTRL_CHARS_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060\u2066-\u2069\ud800-\udfff\ufeff]+"
)
_WIN_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_\\])\\(?i:Users|Windows|Program Files(?: \(x86\))?|ProgramData)"
    r"(?=$|[\s'\"()\[\],;])"
    r"|(?:(?i:\\Device\\)[^\\\r\n'\",;:|<>?*\s]+"
    r"|\\\\[?.]\\(?:UNC\\[^\\\r\n'\",;:|<>?*\s]+\\|[A-Za-z]:[\\/]|[^\\\r\n'\",;:|<>?*\s]+)"
    r"|\\\?\?\\(?:UNC\\[^\\\r\n'\",;:|<>?*\s]+\\|[A-Za-z]:[\\/]|[^\\\r\n'\",;:|<>?*\s]+)"
    r"|(?<![A-Za-z0-9:/])//[?.]/(?:UNC/[^/\r\n'\",;:|<>?*\s]+/|Volume\{[0-9A-Fa-f-]+\}/"
    r"|[A-Za-z]:[\\/]|[^/\r\n'\",;:|<>?*\s]+)"
    r"|(?<![A-Za-z0-9:/])/\?\?/(?:UNC/[^/\r\n'\",;:|<>?*\s]+/|Volume\{[0-9A-Fa-f-]+\}/"
    r"|[A-Za-z]:[\\/]|[^/\r\n'\",;:|<>?*\s]+)"
    r"|\\\\[^\\\r\n'\",;:|<>?*\s]+\\"
    r"|(?<![A-Za-z0-9:/])//[^/\r\n'\",;:|<>?*\s]+/"
    r"|[A-Za-z]:\\"
    r"|[A-Za-z]:/(?!/)"
    r"|(?<![A-Za-z])[A-Za-z]:[^\\\r\n'\",;:|<>?*\s/]+[\\/]"
    r"|(?<![A-Za-z0-9_\\])\\(?i:Users|Windows|Program Files(?: \(x86\))?|ProgramData)\\"
    r"|(?<![A-Za-z0-9_:/])/(?:(?i:Device)|Users|home)/)"
    r"(?:(?![A-Za-z]:[\\/]| (?:and )?(?:https?://|\\\\|//|(?i:\\Device\\)|\\\?\?\\)"
    r"|(?:[ \t]+|,)(?:[\w.-]{1,48}(?:/[\w.-]{1,32})?[ \t]*:|(?:api|private)[ \t]+key[ \t]*[:=]"
    r"|serial[ \t]+(?:no|num|number)[ \t]*[:=#]|mac[ \t]+addr(?:ess(?:es)?|s)?[ \t]*[:=#]"
    r"|(?i:bearer)[ \t]+\S))"
    r"(?:[^\r\n'\":|<>?*`«»「」『』【】（）“”„‘’]"
    r"|['\u2019`](?=\w)|(?<=[sS])['\u2019](?=[ \t]+\w|[\\/])))*"
)
_URL_HOST_START_RE = re.compile(
    r"(?:\[[0-9A-Fa-f:.]+(?:%[^\s\"<>\[\]/\\?#]+)?\]|\[[0-9A-Za-z:.%_~\x01-]+\]|[^\s\"<>\[\]])"
)
_JSON_WS_ESC = r"(?:[nrtfb]|u00(?:[01][0-9A-Fa-f]|20|85|[Aa]0)|u202[89])"
_REL_JSON_LB = (
    r"(?:(?<=[\s'\"(\[,;=:\x01`|«「『【“„‘])|(?<=\\[nrtfb])|(?<=\\u000[0-9A-Fa-f])"
    r"|(?<=\\u001[0-9A-Fa-f])|(?<=\\u0020)|(?<=\\u0085)|(?<=\\u00[Aa]0)|(?<=\\u202[89]))"
)
_BQ_JSON_LB = (
    r"(?:(?<=[\s'\"(\[,;/=:\x01`|«「『【“„‘])|(?<=\\[nrtfb])|(?<=\\u000[0-9A-Fa-f])"
    r"|(?<=\\u001[0-9A-Fa-f])|(?<=\\u0020)|(?<=\\u0085)|(?<=\\u00[Aa]0)|(?<=\\u202[89]))"
)
_URL_OR_Q_CAND_RE = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]{0,20}://)"
    r"|^(?P<rel0>/[\w.~/%+:\x01-]+)\?(?=[\w.%~+\[\]\x01-])"
    rf"|{_REL_JSON_LB}(?P<rel>/[\w.~/%+:\x01-]+)\?(?=[\w.%~+\[\]\x01-])"
    r"|(?P<bq1>\?[\w.%~+\[\]\x01-]+=)"
    r"|^(?P<bq0>\?(?=[\w.%~+\[\]\x01-]))"
    rf"|{_BQ_JSON_LB}(?P<bq2>\?(?=[\w.%~+\[\]\x01-])(?!P<))"
)
_URL_TAG_TOK = r"<(?:redacted|path|email|mac|ipv6?|device-id|endpoint-id|host|user|num)>"
_ANGLE_URL_END_RE = re.compile(
    rf"(?>[^\s<>]++|{_URL_TAG_TOK}|</?[A-Za-z][A-Za-z0-9_-]{{0,63}}/?>|<)*+"
)
_BARE_URL_END_RE = re.compile(r"[^\s]*+")
_JSON_LEAF_URL_END_RE = _BARE_URL_END_RE
_TRAIL_HTML_TAG_RE = re.compile(
    r"(?:(?:</[A-Za-z][A-Za-z0-9_-]{0,63}>|<(?:br|hr)/?>)+[\]\)\.,;:!?\"'»」』】）”’]*)$",
    re.IGNORECASE,
)
_DQ_URL_END_RE = re.compile(
    rf'(?>[^\s"\\]++|\\(?!{_JSON_WS_ESC})[^\s\r\n]'
    r'|"(?![\s;:=>)\]]|[.,}](?=[\s,}\]"' + r"':]|$)|$))*+"
)
_SQ_URL_END_RE = re.compile(
    r"(?>[^\s'\\]++|\\[^\r\n]|'(?=[^\s,;!?)}}\]>.:'\"]))*+"
)
_EDQ_URL_END_RE = re.compile(
    rf'(?>[^\s"\\]++|\\\\\\\\|\\\\\\"|\\\\(?!\\"|(?:{_JSON_WS_ESC}))'
    rf'|\\(?!{_JSON_WS_ESC})[^\s\\"\r\n])*+'
)
_DOUBLE_JSON_OPEN_RE = re.compile(r'[ \t]*(?:\{[ \t]*\\"|\[[ \t]*(?:\\"|\{|\[))')
_SQ_JSON_OPEN_RE = re.compile(r"[ \t]*[\[{]")
_PCT_HEX_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_WIN_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "con", "prn", "aux", "nul", "conin$", "conout$", "clock$",
        *(f"com{i}" for i in range(10)), *(f"lpt{i}" for i in range(10)),
        "com\u00b9", "com\u00b2", "com\u00b3", "lpt\u00b9", "lpt\u00b2", "lpt\u00b3",
    }
)
_MISSING_MANIFEST: object = object()


def _reject_unsafe_win32_path(path: pathlib.Path, *, label: str = "file") -> None:
    """Fail closed before open() on NUL bytes, UNC/device prefixes, ADS, or DOS reserved names."""
    raw = str(path)
    if not raw or "\x00" in raw:
        raise ValueError(f"Unsafe path for {label}")
    norm_slash = raw.replace("\\", "/")
    if norm_slash.startswith(("//", "/??/")):
        raise ValueError(f"Refusing UNC or device path for {label}")
    has_drive = len(raw) >= 2 and raw[0].isascii() and raw[0].isalpha() and raw[1] == ":"
    if has_drive and (len(raw) == 2 or raw[2] not in ("\\", "/")):
        raise ValueError(f"Refusing drive-relative path for {label}")
    rest = raw[2:] if has_drive else raw
    if ":" in rest:
        raise ValueError(f"Refusing NTFS Alternate Data Stream path for {label}")
    for comp in (c for c in rest.replace("\\", "/").split("/") if c and c not in (".", "..")):
        if comp[-1] in (" ", "."):
            raise ValueError(f"Refusing trailing dot/space component in {label}")
        stem = comp.split(".", 1)[0].rstrip(" .").lower()
        if stem in _WIN_RESERVED_NAMES:
            raise ValueError(f"Refusing Windows reserved device name in {label}")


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


def _check_symlink_or_junction(path: pathlib.Path) -> bool:
    fs_mod = sys.modules.get("dualsense_bridge.mods._fs_safe")
    fn = getattr(fs_mod, "_is_symlink_or_junction", _is_symlink_or_junction)
    return bool(fn(path))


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
            if part != ".." and _check_symlink_or_junction(cursor):
                return True
        return False
    target = path if path.is_absolute() else pathlib.Path(os.path.abspath(path))
    parts = target.parts
    if not parts:
        return False
    cursor = pathlib.Path(parts[0])
    for part in parts[1:]:
        cursor = cursor / part
        if _check_symlink_or_junction(cursor):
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
    fs_mod = sys.modules.get("dualsense_bridge.mods._fs_safe")
    if fs_mod is not None and getattr(fs_mod, "_GET_FINAL_PATH_FN", None) is None:
        _GET_FINAL_PATH_FN = None
    if _GET_FINAL_PATH_FN is None:
        win_dll = getattr(ctypes, "WinDLL", None)
        if win_dll is None:
            raise OSError("WinDLL unavailable on this platform")
        kernel32: Any = win_dll(
            "kernel32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32
        )
        fn: Any = kernel32.GetFinalPathNameByHandleW
        fn.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
        fn.restype = ctypes.c_uint32
        _GET_FINAL_PATH_FN = fn
        if fs_mod is not None:
            fs_mod.__dict__["_GET_FINAL_PATH_FN"] = fn
    return _GET_FINAL_PATH_FN


def _get_win32_long_path_fn() -> Callable[..., int]:
    global _GET_LONG_PATH_FN
    if _GET_LONG_PATH_FN is None:
        win_dll = getattr(ctypes, "WinDLL", None)
        if win_dll is None:
            raise OSError("WinDLL unavailable on this platform")
        kernel32: Any = win_dll(
            "kernel32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32
        )
        fn: Any = kernel32.GetLongPathNameW
        fn.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        fn.restype = ctypes.c_uint32
        _GET_LONG_PATH_FN = fn
    return _GET_LONG_PATH_FN


def _to_win32_long_path(path_str: str) -> str:
    try:
        get_long = _get_win32_long_path_fn()
    except OSError:
        return path_str
    buf = ctypes.create_unicode_buffer(max(512, len(path_str) + 256))
    needed = int(get_long(path_str, buf, len(buf)))
    if 0 < needed < len(buf):
        return buf.value
    if len(buf) <= needed <= _MAX_FINAL_PATH_CHARS:
        buf = ctypes.create_unicode_buffer(needed + 1)
        needed = int(get_long(path_str, buf, len(buf)))
        if 0 < needed < len(buf):
            return buf.value
    return path_str


def _verify_open_handle_path(fd: int, expected_path: pathlib.Path) -> None:
    """Verify an open file descriptor's OS canonical path matches expected_path (TOCTOU guard)."""
    if os.name != "nt" or sys.platform != "win32":
        return
    import msvcrt

    try:
        handle = msvcrt.get_osfhandle(fd)
        fs_mod = sys.modules.get("dualsense_bridge.mods._fs_safe")
        getter = getattr(fs_mod, "_get_win32_final_path_fn", _get_win32_final_path_fn)
        get_final_path = getter()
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
    expected_abs = _to_win32_long_path(os.path.abspath(str(expected_path)))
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
    if _check_symlink_or_junction(path):
        return
    if path.exists():
        with contextlib.suppress(OSError):
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)


_REPLACE_RETRY_DELAYS: tuple[float, ...] = (0.01, 0.02, 0.04, 0.06, 0.08, 0.10)
_RETRYABLE_WINERRORS: frozenset[int] = frozenset({5, 32})


def _replace_with_retry(src: pathlib.Path, dst: pathlib.Path) -> None:
    import time

    for delay in _REPLACE_RETRY_DELAYS:
        try:
            os.replace(src, dst)
            return
        except OSError as exc:
            winerr = getattr(exc, "winerror", None)
            if not (isinstance(exc, PermissionError) or winerr in _RETRYABLE_WINERRORS):
                raise
            time.sleep(delay)
    os.replace(src, dst)


def atomic_write_bytes(dest: pathlib.Path, data: bytes) -> None:
    """Atomically write bytes via fsync'd exclusive temporary sibling file (BaseException-safe)."""
    _reject_unsafe_win32_path(dest, label="atomic write destination")
    if _check_symlink_or_junction(dest.parent) or _has_symlink_or_junction_ancestor(dest.parent):
        raise ValueError(
            f"Refusing atomic write into symlink or junction directory: "
            f"{scrub_windows_paths(str(dest.parent))}"
        )
    if _check_symlink_or_junction(dest):
        raise ValueError(
            f"Refusing atomic write to symlink or junction: {scrub_windows_paths(str(dest))}"
        )
    safe_stem = dest.stem[:64] or "file"
    tmp = dest.with_name(f".{safe_stem}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        with tmp.open("xb") as fh:
            _verify_open_handle_path(fh.fileno(), tmp)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if (
            _check_symlink_or_junction(dest.parent)
            or _has_symlink_or_junction_ancestor(dest.parent)
        ):
            raise ValueError(
                f"Refusing atomic write into symlink or junction directory: "
                f"{scrub_windows_paths(str(dest.parent))}"
            )
        if _check_symlink_or_junction(dest):
            raise ValueError(
                f"Refusing atomic write to symlink or junction: {scrub_windows_paths(str(dest))}"
            )
        _make_writable(dest)
        _replace_with_retry(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            if (
                not _check_symlink_or_junction(tmp)
                and not _has_symlink_or_junction_ancestor(tmp)
            ):
                tmp.unlink()
        raise


def atomic_write_json(dest: pathlib.Path, payload: dict[str, object]) -> None:
    """Atomically write UTF-8 JSON via a unique per-PID/UUID temporary sibling file."""
    encoded = json.dumps(payload, indent=2, allow_nan=False).encode("utf-8")
    atomic_write_bytes(dest, encoded)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant blocked: {token}")


def _parse_finite_json_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite JSON float blocked: {token}")
    return val


def _read_bounded_once(path: pathlib.Path, *, max_bytes: int, label: str) -> bytes:
    if _check_symlink_or_junction(path) or _has_symlink_or_junction_ancestor(path):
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
    return raw


def read_bounded_json_file(
    path: pathlib.Path,
    *,
    max_bytes: int = MAX_MANIFEST_BYTES,
    label: str = "JSON manifest",
) -> Any:
    """Safely read and parse a bounded, non-symlink UTF-8 JSON file (handle-verified)."""
    import time

    _reject_unsafe_win32_path(path, label=label)
    for delay in _REPLACE_RETRY_DELAYS:
        try:
            raw = _read_bounded_once(path, max_bytes=max_bytes, label=label)
            break
        except OSError as exc:
            winerr = getattr(exc, "winerror", None)
            if not (isinstance(exc, PermissionError) or winerr in _RETRYABLE_WINERRORS):
                raise
            time.sleep(delay)
    else:
        raw = _read_bounded_once(path, max_bytes=max_bytes, label=label)
    try:
        parsed = json.loads(
            raw.decode("utf-8-sig", errors="strict"),
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_json_float,
        )
        _check_json_depth(parsed, max_depth=32)
        return parsed
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValueError(f"Corrupt {label}") from exc


def scrub_windows_paths(text: str, *, max_len: int = 280) -> str:
    """Scrub Windows/UNC/device paths, PnP IDs, WASAPI GUIDs, IPs, MACs, env/host & ctrl chars."""
    if max_len <= 0:
        return ""
    norm = _UNICODE_LINE_BREAK_RE.sub(" ", text)
    scrubbed = _WIN_PATH_RE.sub("<path>", scrub_pii_text(norm))
    cleaned = _CTRL_CHARS_RE.sub(" ", scrubbed).strip()
    if len(cleaned) > max_len:
        if max_len <= 3:
            return cleaned[:max_len]
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _trailing_closer_start(rest: str, end: int) -> int:
    pos, step = end, 64
    while pos > 0:
        lo = max(0, pos - step)
        trimmed = len(rest[lo:pos].rstrip(")]"))
        if trimmed > 0:
            return lo + trimmed
        pos = lo
        step = min(step * 2, 4096)
    return 0


def _unbalanced_closer_cut(run: str, ch: str, excess: int) -> int:
    cnt = run.count(ch)
    if cnt <= excess:
        return 0
    if excess <= 0:
        return run.rfind(ch) + 1
    keep = cnt - excess
    return sum(map(len, run.split(ch, keep)[:keep])) + keep


_UNICODE_CLOSER_PAIRS: dict[str, str] = {
    "»": "«", "」": "「", "』": "『", "】": "【", "”": "“", "）": "（", "“": "„", "’": "‘",
}


def _has_punct_closer_prev(
    rest: str, end: int, cp: int, cb: int, uc: dict[str, int], sq_w: bool, edq_w: bool
) -> bool:
    prev = rest[end - 2]
    return (
        (prev == ")" and cp > 0)
        or (prev == "]" and cb > 0)
        or uc.get(prev, 0) > 0
        or (sq_w and prev == "'")
        or (edq_w and end >= 3 and rest[end - 3 : end - 1] == '\\"')
    )


def _peel_trailing_html(rest: str) -> tuple[str, str]:
    if "<" not in rest and ">" not in rest:
        return rest, ""
    if (hm := _TRAIL_HTML_TAG_RE.search(rest)) is not None:
        return rest[: hm.start()], rest[hm.start() :]
    if rest.endswith(">") and rest.count(">") > rest.count("<"):
        return rest[:-1], ">"
    return rest, ""


def _trim_unbalanced_url_closers(
    rest: str, *, sq_wrapped: bool = False, edq_wrapped: bool = False,
    allow_angle: bool = False,
) -> tuple[str, str]:
    html_suf = ""
    if not allow_angle:
        rest, html_suf = _peel_trailing_html(rest)
    cp, cb = rest.count(")") - rest.count("("), rest.count("]") - rest.count("[")
    uc: dict[str, int] = (
        {}
        if rest.isascii()
        else {c: rest.count(c) - rest.count(o) for c, o in _UNICODE_CLOSER_PAIRS.items()}
    )
    suf: list[str] = []
    end = len(rest)
    while end > 0:
        ch = rest[end - 1]
        if (ch == ")" and cp > 0) or (ch == "]" and cb > 0):
            run = rest[_trailing_closer_start(rest, end) : end]
            cut = max(_unbalanced_closer_cut(run, ")", cp), _unbalanced_closer_cut(run, "]", cb))
            stripped = run[cut:]
            if not stripped:
                break
            cp, cb = cp - stripped.count(")"), cb - stripped.count("]")
            suf.append(stripped)
            end -= len(stripped)
            continue
        if uc.get(ch, 0) > 0 or (sq_wrapped and ch == "'"):
            if ch in uc:
                uc[ch] -= 1
            else:
                sq_wrapped = False
            suf.append(ch)
            end -= 1
            continue
        if edq_wrapped and end >= 2 and rest[end - 2 : end] == '\\"':
            edq_wrapped = False
            suf.append('\\"')
            end -= 2
            continue
        if ch in ".,;:!?" and end >= 2 and _has_punct_closer_prev(
            rest, end, cp, cb, uc, sq_wrapped, edq_wrapped
        ):
            suf.append(ch)
            end -= 1
            continue
        break
    return rest[:end], "".join(reversed(suf)) + html_suf


def _scrub_clean_single_url(
    scheme_prefix: str, clean_rest: str, *, sq_wrapped: bool = False, edq_wrapped: bool = False,
    allow_angle: bool = False,
) -> str:
    rest, suffix = _trim_unbalanced_url_closers(
        clean_rest, sq_wrapped=sq_wrapped, edq_wrapped=edq_wrapped, allow_angle=allow_angle
    )
    rest = rest.split("#", 1)[0].split("?", 1)[0]
    authority, sep, path_part = rest.partition("/")
    if sep and "<" in authority and "@" in rest and (hit := _ub.find_html_url_host_at(rest)):
        sl_idx = hit[1]
        authority, sep, path_part = (
            (rest, "", "") if sl_idx == -1 else (rest[:sl_idx], "/", rest[sl_idx + 1 :])
        )
    if "&" in path_part and "=" in path_part.split("&", 1)[1]:
        path_part = path_part.split("&", 1)[0]
    if "://" in path_part and "@" in path_part:
        path_part = _URL_CREDS_RE.sub(_scrub_url_creds_repl, path_part)
    if "@" in authority:
        authority = authority.rsplit("@", 1)[-1]
    return f"{scheme_prefix}{authority}{sep}{path_part}{suffix}"


_Q_OPEN_PREV = " \t\r\n,;=([:{\x01"
_SQ_CLOSE_NEXT = " \t\r\n,;!?)}]>.:'\""


def _step_dq_ctx(text: str, i: int, bs: int, q_ctx: str | None) -> str | None:
    if bs % 2 == 0:
        if q_ctx is None:
            return '"{' if _DOUBLE_JSON_OPEN_RE.match(text, i + 1) is not None else '"'
        if q_ctx == "'":
            return "'"
        if q_ctx == "'{":
            return '\'"' if (i == 0 or text[i - 1] in _Q_OPEN_PREV) else "'{"
        return "'{" if q_ctx == '\'"' else None
    if q_ctx == '"{':
        open_ok = i - bs == 0 or text[i - bs - 1] in _Q_OPEN_PREV
        return '"{edq' if (bs % 4 == 1 and open_ok) else '"{'
    if q_ctx == '"{edq':
        return '"{' if bs % 4 == 1 else '"{edq'
    if q_ctx == '\\"':
        return None if bs % 4 == 1 else '\\"'
    if q_ctx is None and bs == 1:
        return '\\"'
    return q_ctx


def _step_url_q_ctx(text: str, i: int, bs: int, q_ctx: str | None) -> str | None:
    if text[i] == '"':
        return _step_dq_ctx(text, i, bs, q_ctx)
    if q_ctx is None and bs == 0 and (i == 0 or text[i - 1] in _Q_OPEN_PREV):
        return "'{" if _SQ_JSON_OPEN_RE.match(text, i + 1) is not None else "'"
    if q_ctx in ("'", "'{") and bs % 2 == 0 and (
        i + 1 >= len(text) or text[i + 1] in _SQ_CLOSE_NEXT
    ):
        return None
    return q_ctx


def _advance_url_q_ctx(text: str, start: int, end: int, q_ctx: str | None) -> str | None:
    chunk = text[start:end]
    if q_ctx is None and '"' not in chunk and "'" not in chunk:
        return None
    bs = 0
    for i in range(start, end):
        ch = text[i]
        if ch in ("\r", "\n"):
            q_ctx, bs = None, 0
        elif ch == "\\":
            bs += 1
        elif ch in ('"', "'"):
            q_ctx = _step_url_q_ctx(text, i, bs, q_ctx)
            bs = 0
        else:
            bs = 0
    return q_ctx


def _scan_url_span_end(
    text: str, start: int, q_ctx: str | None, *, angle_ctx: bool = False, allow_angle: bool = False
) -> int:
    if allow_angle and q_ctx is None:
        pat = _JSON_LEAF_URL_END_RE
    elif q_ctx in ('"', '"{', '\'"'):
        pat = _DQ_URL_END_RE
    elif q_ctx in ("'", "'{"):
        pat = _SQ_URL_END_RE
    elif q_ctx in ('\\"', '"{edq'):
        pat = _EDQ_URL_END_RE
    else:
        pat = _ANGLE_URL_END_RE if angle_ctx else _BARE_URL_END_RE
    m = pat.match(text, start)
    return start if m is None else m.end()


def _scrub_urls_and_queries_linear(
    text: str, *, include_schemes: bool = True, allow_angle: bool = False
) -> str:
    if (not include_schemes or "://" not in text) and "?" not in text:
        return text
    out: list[str] = []
    cursor, q_ctx, n, raw_end, raw_ctx = 0, None, len(text), -1, None
    while cursor < n:
        if (m := _URL_OR_Q_CAND_RE.search(text, cursor)) is None:
            out.append(text[cursor:])
            break
        q_ctx = _advance_url_q_ctx(text, cursor, m.start(), q_ctx)
        sq_w = q_ctx != "'" and m.start() > 0 and text[m.start() - 1] == "'"
        edq_w = q_ctx == '"' and m.start() >= 2 and text[m.start() - 2 : m.start()] == '\\"'
        scheme = m.group("scheme")
        if scheme is not None and (
            not include_schemes or _URL_HOST_START_RE.match(text, m.end()) is None
        ):
            out.append(text[cursor : m.end()])
            cursor = m.end()
            continue
        ang = (not allow_angle) and q_ctx is None and _ub.is_angle_url_ctx(text, m.start())
        ctx_key = (q_ctx, ang)
        if ctx_key == raw_ctx and m.end() < raw_end:
            end = raw_end
        else:
            end = _scan_url_span_end(
                text, m.end(), q_ctx, angle_ctx=ang, allow_angle=allow_angle
            )
            raw_end, raw_ctx = end, ctx_key
        if (split_at := _ub.find_wrapped_url_close(text, m.start(), end)) != -1:
            end = split_at
        out.append(text[cursor : m.start()])
        keep_ang = allow_angle or (q_ctx is not None)
        if scheme is not None:
            out.append(
                _scrub_clean_single_url(
                    scheme, text[m.end() : end],
                    sq_wrapped=sq_w, edq_wrapped=edq_w, allow_angle=keep_ang,
                )
            )
        else:
            rel = m.group("rel0") or m.group("rel") or ""
            _, suf = _trim_unbalanced_url_closers(
                text[m.end() : end], sq_wrapped=sq_w, edq_wrapped=edq_w, allow_angle=keep_ang
            )
            out.append(rel + suf)
        cursor = end
    return "".join(out)


def _compile_pct_variant_src(encoded: str) -> str:
    parts: list[str] = []
    last = 0
    for m in _PCT_HEX_RE.finditer(encoded):
        if m.start() > last:
            parts.append(re.escape(encoded[last : m.start()]))
        h1, h2 = m.group(1)[0], m.group(1)[1]
        c1 = f"[{h1.lower()}{h1.upper()}]" if h1.isalpha() else re.escape(h1)
        c2 = f"[{h2.lower()}{h2.upper()}]" if h2.isalpha() else re.escape(h2)
        parts.append(f"%{c1}{c2}")
        last = m.end()
    if last < len(encoded):
        parts.append(re.escape(encoded[last:]))
    return "".join(parts)


def _collect_secret_pattern(extra_secrets: Sequence[str]) -> re.Pattern[str] | None:
    items: list[tuple[int, str]] = []
    seen_raw: set[str] = set()
    seen_enc: set[str] = set()
    for secret in extra_secrets:
        if not isinstance(secret, str):
            continue
        stripped = secret.strip()
        for cand in (secret, stripped):
            if cand and cand not in seen_raw:
                seen_raw.add(cand)
                items.append((len(cand), re.escape(cand)))
        if stripped:
            for enc in (
                quote(stripped, safe=""),
                quote(stripped, safe="/"),
                quote_plus(stripped),
                quote_plus(stripped, safe="/"),
            ):
                if enc and enc != stripped and enc not in seen_enc:
                    seen_enc.add(enc)
                    src = _compile_pct_variant_src(enc) if "%" in enc else re.escape(enc)
                    items.append((len(enc), src))
    if not items:
        return None
    items.extend((len(ph), re.escape(ph)) for ph in _SHIELDED_PLACEHOLDERS)
    items.sort(key=lambda pair: pair[0], reverse=True)
    return re.compile("|".join(src for _, src in items))


_SHIELDED_PLACEHOLDERS: frozenset[str] = frozenset({
    "<redacted>", "[REDACTED]", "<endpoint-id>", "<device-id>",
    "<email>", "<path>", "<host>", "<user>", "<mac>", "<ip>",
})


_PRE_EXTRA_KV_KEY_RE = re.compile(r"(?:^|[\s,;&({\[])[A-Za-z_][A-Za-z0-9_.-]{0,48}=$")
_PRE_EXTRA_AFTER_OK = frozenset(" \t\r\n,;)]}\"'")


def _pre_extra_secret_repl(m: re.Match[str]) -> str:
    tok = m.group(0)
    if tok in _SHIELDED_PLACEHOLDERS:
        return tok
    s, e, text = m.start(), m.end(), m.string
    if (
        s > 0 and text[s - 1] == "=" and (e >= len(text) or text[e] in _PRE_EXTRA_AFTER_OK)
        and _PRE_EXTRA_KV_KEY_RE.search(text[max(0, s - 64) : s]) is not None
    ):
        return "<redacted>"
    return tok


def _extra_secret_repl(m: re.Match[str]) -> str:
    tok = m.group(0)
    return tok if tok in _SHIELDED_PLACEHOLDERS else "<redacted>"


def _truncate_scrubbed(text: str, max_len: int) -> str:
    if max_len <= 0:
        return ""
    if len(text) > max_len:
        return text[:max_len] if max_len <= 3 else text[: max_len - 3] + "..."
    return text


def _scrub_url_plain(
    text: str, *, extra_pat: re.Pattern[str] | None, keep_nl: bool, allow_angle: bool = False
) -> str:
    marked = _obf.prepare_url_obf_text(text)
    scrubbed = _scrub_urls_and_queries_linear(
        marked, include_schemes=True, allow_angle=allow_angle
    )
    scrubbed = _strip_ansi_and_ctrl(scrubbed, url_mode=False)
    scrubbed = _scrub_urls_and_queries_linear(
        scrubbed, include_schemes=False, allow_angle=allow_angle
    )
    if not keep_nl:
        scrubbed = _UNICODE_LINE_BREAK_RE.sub(" ", scrubbed)
    if extra_pat is not None:
        scrubbed = extra_pat.sub(_pre_extra_secret_repl, scrubbed)
    scrubbed = _scrub_pii_text_plain(scrubbed)
    if any(ch in scrubbed for ch in "\\/:"):
        scrubbed = _WIN_PATH_RE.sub("<path>", scrubbed)
    if extra_pat is not None:
        scrubbed = extra_pat.sub(_extra_secret_repl, scrubbed)
    return scrubbed if keep_nl else _CTRL_CHARS_RE.sub(" ", scrubbed).strip()


def _norm_url_json_text(s: str) -> str:
    return _strip_ansi_and_ctrl(s, url_mode=True)


def _restore_url_json_pairs(
    text: str,
    pairs: list[tuple[str, str]],
    leaf_fn: Callable[[str], str],
    extra_secrets: Sequence[str],
) -> str:
    res = _sj.restore_masked_json_spans(
        text,
        pairs,
        scrub_leaf=leaf_fn,
        norm_fn=_norm_url_json_text,
        is_secret_key=_is_json_text_secret_key,
        is_mac_key=_is_mac_key,
        mask_mac=mask_mac_address,
        extra_secrets=extra_secrets,
        single_line=True,
    )
    return _CTRL_CHARS_RE.sub(" ", _UNICODE_LINE_BREAK_RE.sub(" ", res)).strip()


def scrub_url_secrets(
    text: str, *, extra_secrets: Sequence[str] = (), max_len: int = 280
) -> str:
    """Scrub URL userinfo, query/fragment tokens, explicit secrets & local PII/paths."""
    if max_len <= 0:
        return ""
    extra_pat = _collect_secret_pattern(extra_secrets)

    def _leaf_json(s: str) -> str:
        return _scrub_url_plain(s, extra_pat=extra_pat, keep_nl=True, allow_angle=True)

    if _sj.may_be_top_level_json(text):
        structured = _sj.scrub_json_text(
            _norm_url_json_text(text),
            scrub_leaf=_leaf_json,
            norm_fn=_norm_url_json_text,
            is_secret_key=_is_json_text_secret_key,
            is_mac_key=_is_mac_key,
            mask_mac=mask_mac_address,
            extra_secrets=extra_secrets,
            single_line=True,
        )
        if structured is not None:
            cleaned = _CTRL_CHARS_RE.sub(" ", _UNICODE_LINE_BREAK_RE.sub(" ", structured)).strip()
            return _truncate_scrubbed(cleaned, max_len)
    masked, pairs = _sj.mask_embedded_json_spans(text, extra_secrets=extra_secrets)
    with _sj.masked_json_context(pairs):
        plain = _scrub_url_plain(masked, extra_pat=extra_pat, keep_nl=False)
    res = _restore_url_json_pairs(plain, pairs, _leaf_json, extra_secrets) if pairs else plain
    has_ctrl_or_obf = (
        "\n" in text or "\r" in text or "\t" in text or _obf.OBF_STRIP_RE.search(text) is not None
    )
    if has_ctrl_or_obf and '"' in res and ("{" in res or "[" in res):
        post_masked, post_pairs = _sj.mask_embedded_json_spans(res, extra_secrets=extra_secrets)
        if post_pairs:
            res = _restore_url_json_pairs(post_masked, post_pairs, _leaf_json, extra_secrets)
    return _truncate_scrubbed(res, max_len)


def _read_prev_manifest_bytes(
    manifest_path: pathlib.Path, is_sym: Callable[[pathlib.Path], bool]
) -> bytes | object:
    _reject_unsafe_win32_path(manifest_path, label="stage manifest")
    if is_sym(manifest_path) or _has_symlink_or_junction_ancestor(manifest_path):
        raise ValueError("Refusing symlink or junction stage manifest")
    if not manifest_path.exists():
        return _MISSING_MANIFEST
    with manifest_path.open("rb") as fh:
        fd = fh.fileno()
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Expected regular file for stage manifest")
        if st.st_size > MAX_MANIFEST_BYTES:
            raise ValueError(f"Oversized stage manifest: exceeds {MAX_MANIFEST_BYTES} bytes")
        _verify_open_handle_path(fd, manifest_path)
        raw_prev = fh.read(MAX_MANIFEST_BYTES + 1)
    if len(raw_prev) > MAX_MANIFEST_BYTES:
        raise ValueError(f"Oversized stage manifest: exceeds {MAX_MANIFEST_BYTES} bytes")
    return raw_prev


def _restore_prev_manifest(
    manifest_path: pathlib.Path,
    prev_manifest: bytes | object,
    is_sym: Callable[[pathlib.Path], bool],
) -> None:
    with contextlib.suppress(OSError, ValueError):
        if is_sym(manifest_path) or _has_symlink_or_junction_ancestor(manifest_path):
            return
        if isinstance(prev_manifest, bytes):
            atomic_write_bytes(manifest_path, prev_manifest)
        elif prev_manifest is _MISSING_MANIFEST and manifest_path.exists():
            _make_writable(manifest_path)
            manifest_path.unlink()


def _assert_safe_stage_dest(
    mod_dir: pathlib.Path, dest: pathlib.Path, is_sym: Callable[[pathlib.Path], bool]
) -> None:
    _reject_unsafe_win32_path(dest, label="staged artifact destination")
    if (
        is_sym(mod_dir)
        or _has_symlink_or_junction_ancestor(mod_dir)
        or is_sym(dest.parent)
        or _has_symlink_or_junction_ancestor(dest.parent)
        or is_sym(dest)
    ):
        raise ValueError("Refusing symlink/junction in staged artifact destination")


def stage_artifact_commit_atomic(
    mod_dir: pathlib.Path,
    dest: pathlib.Path,
    raw_bytes: bytes,
    manifest_payload: dict[str, object],
    *,
    is_sym: Callable[[pathlib.Path], bool] = _is_symlink_or_junction,
    write_json: Callable[[pathlib.Path, dict[str, object]], None] = atomic_write_json,
) -> None:
    """Stage new bytes in a temp file and commit manifest BEFORE replacing dest."""
    _assert_safe_stage_dest(mod_dir, dest, is_sym)
    manifest_path = mod_dir / "stage_manifest.json"
    prev_manifest = _read_prev_manifest_bytes(manifest_path, is_sym)
    safe_stem = dest.stem[:48] or "stage"
    tmp_dest = mod_dir / f".{safe_stem}.{os.getpid()}.{uuid.uuid4().hex}.stage.tmp"
    manifest_committed = False
    try:
        atomic_write_bytes(tmp_dest, raw_bytes)
        write_json(manifest_path, manifest_payload)
        manifest_committed = True
        _assert_safe_stage_dest(mod_dir, dest, is_sym)
        _make_writable(dest)
        _replace_with_retry(tmp_dest, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            if (
                tmp_dest.exists()
                and not is_sym(tmp_dest)
                and not _has_symlink_or_junction_ancestor(tmp_dest)
            ):
                _make_writable(tmp_dest)
                tmp_dest.unlink()
        if manifest_committed:
            _restore_prev_manifest(manifest_path, prev_manifest, is_sym)
        raise


__all__ = [
    "MAX_MANIFEST_BYTES", "_FILE_ATTRIBUTE_REPARSE_POINT", "_FILE_NAME_NORMALIZED",
    "_IO_REPARSE_TAG_MOUNT_POINT", "_LOAD_LIBRARY_SEARCH_SYSTEM32", "_MAX_FINAL_PATH_CHARS",
    "_REPARSE_TAG_NAME_SURROGATE_BIT", "_get_win32_final_path_fn",
    "_has_symlink_or_junction_ancestor", "_is_junction_path", "_is_symlink_or_junction",
    "_lstat_reparse_state", "_make_writable", "_parse_finite_json_float",
    "_reject_json_constant", "_strip_win32_extended_prefix", "_verify_open_handle_path",
    "atomic_write_bytes", "atomic_write_json", "read_bounded_json_file",
    "scrub_url_secrets", "scrub_windows_paths", "stage_artifact_commit_atomic",
]
