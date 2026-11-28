"""Internal filesystem, junction, atomic-write & text-scrubbing helpers (Layer 3)."""

from __future__ import annotations

import contextlib
import json
import os
import pathlib
import re
import stat
import uuid
from typing import Any

MAX_MANIFEST_BYTES: int = 256 * 1024
_IO_REPARSE_TAG_MOUNT_POINT: int = 0xA0000003

_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_WIN_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9:/])//[^/\r\n'\",;:|<>?*\s]+/[^\r\n'\",;:|<>?*\s]*"
    r"|(?:\\\\[?.]\\(?:UNC\\[^\\\r\n'\",;:|<>?*\s]+\\|[A-Za-z]:[\\/]|[^\\\r\n'\",;:|<>?*\s]+)"
    r"|\\\\[^\\\r\n'\",;:|<>?*\s]+\\"
    r"|[A-Za-z]:\\"
    r"|(?<![A-Za-z])[A-Za-z]:/(?!/)"
    r"|(?<![A-Za-z])[A-Za-z]:[^\\\r\n'\",;:|<>?*\s/]+\\)"
    r"(?:(?![A-Za-z]:\\)[^\r\n'\",;:|<>?*])*)"
)


def _is_junction_path(path: pathlib.Path) -> bool:
    """Return True if path is a Windows NTFS junction / mount point."""
    checker = getattr(path, "is_junction", None)
    if callable(checker):
        try:
            return bool(checker())
        except OSError:
            return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return getattr(st, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT


def _is_symlink_or_junction(path: pathlib.Path) -> bool:
    """Return True if path itself is a symlink or NTFS junction."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        return False
    return _is_junction_path(path)


def _make_writable(path: pathlib.Path) -> None:
    """Clear read-only bit on an existing non-symlink file so Windows replace/unlink succeeds."""
    if _is_symlink_or_junction(path):
        return
    if path.exists():
        with contextlib.suppress(OSError):
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)


def atomic_write_bytes(dest: pathlib.Path, data: bytes) -> None:
    """Atomically write bytes via fsync'd unique temporary sibling file (BaseException-safe)."""
    if _is_symlink_or_junction(dest):
        raise ValueError(f"Refusing atomic write to symlink or junction: {dest}")
    safe_stem = dest.stem[:64] or "file"
    tmp = dest.with_name(f".{safe_stem}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        with tmp.open("wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if _is_symlink_or_junction(dest):
            raise ValueError(f"Refusing atomic write to symlink or junction: {dest}")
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


def read_bounded_json_file(
    path: pathlib.Path,
    *,
    max_bytes: int = MAX_MANIFEST_BYTES,
    label: str = "JSON manifest",
) -> Any:
    """Safely read and parse a bounded, non-symlink UTF-8 JSON file."""
    if _is_symlink_or_junction(path):
        raise ValueError(f"Refusing to read symlink/junction {label}")
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Expected regular file for {label}")
    if st.st_size > max_bytes:
        raise ValueError(f"Oversized {label}: exceeds {max_bytes} bytes")
    with path.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"Oversized {label}: exceeds {max_bytes} bytes")
    try:
        return json.loads(raw.decode("utf-8", errors="strict"))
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
