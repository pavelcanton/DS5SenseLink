"""Shared filesystem security guards, bounded reads, strict JSON & atomic writes (Layer 3)."""

from __future__ import annotations

import contextlib
import json
import os
import pathlib
import stat
import uuid
from collections.abc import Callable
from typing import Any

_FILE_ATTRIBUTE_REPARSE_POINT: int = 0x0400
_IO_REPARSE_TAG_MOUNT_POINT: int = 0xA0000003
_IO_REPARSE_TAG_SYMLINK: int = 0xA000000C
_ORIG_PATH_READ_TEXT = pathlib.Path.read_text

_WIN_RESERVED_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"}
    | {f"COM{i}" for i in range(10)}
    | {f"LPT{i}" for i in range(10)}
    | {f"COM{sup}" for sup in ("\u00b9", "\u00b2", "\u00b3")}
    | {f"LPT{sup}" for sup in ("\u00b9", "\u00b2", "\u00b3")}
)


def is_windows_reserved_name(component: str) -> bool:
    """Return True if a path component collides with a Windows reserved DOS/device name."""
    stem = component.rstrip(" .").split(".", 1)[0].rstrip(" .").upper()
    return stem in _WIN_RESERVED_NAMES


def _stat_is_symlink_or_reparse(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    if bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT):
        return True
    return getattr(st, "st_reparse_tag", 0) != 0


def is_symlink_or_reparse(path: pathlib.Path) -> bool:
    """Return True if path is a POSIX symlink or Windows NTFS junction/reparse point."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return _stat_is_symlink_or_reparse(st)


def refuse_symlink_or_reparse(path: pathlib.Path, *, label: str = "path") -> None:
    """Raise ValueError if path is a symlink or Windows NTFS junction/reparse point."""
    if is_symlink_or_reparse(path):
        raise ValueError(f"Refusing symlink or junction {label}: {path.name!r}")


def _stat_is_symlink_or_mount(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    tag = getattr(st, "st_reparse_tag", 0)
    if tag != 0:
        return tag in (_IO_REPARSE_TAG_SYMLINK, _IO_REPARSE_TAG_MOUNT_POINT)
    return bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def _has_dotdot_segment(path: pathlib.Path) -> bool:
    return ".." in path.parts or ".." in str(path).replace("\\", "/").split("/")


def has_symlink_or_mount_ancestor(path: pathlib.Path) -> bool:
    """Incrementally check every path component for symlink or NTFS junction/mount reparse tags."""
    if _has_dotdot_segment(path):
        return True
    parts = path.parts
    if not parts:
        return False
    cursor = pathlib.Path(parts[0])
    for part in parts[1:]:
        cursor = cursor / part
        try:
            st = os.lstat(cursor)
        except FileNotFoundError:
            return False
        except OSError:
            return True
        if _stat_is_symlink_or_mount(st):
            return True
    return False


def has_reparse_segment(root: pathlib.Path, rel: pathlib.Path) -> bool:
    """Return True if root or any segment along root/rel is a symlink or reparse point."""
    if _has_dotdot_segment(root) or _has_dotdot_segment(rel):
        return True
    if is_symlink_or_reparse(root):
        return True
    cursor = root
    for part in rel.parts:
        cursor = cursor / part
        if is_symlink_or_reparse(cursor):
            return True
    return False


def _lstat_regular_bounded(path: pathlib.Path, max_bytes: int) -> os.stat_result:
    refuse_symlink_or_reparse(path, label="file")
    st = os.lstat(path)
    if _stat_is_symlink_or_reparse(st):
        raise ValueError(f"Refusing symlink or junction file: {path.name!r}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing non-regular file: {path.name!r}")
    if st.st_size > max_bytes:
        raise ValueError(f"File {path.name!r} exceeds {max_bytes}-byte safety cap")
    return st


def read_bounded_regular_bytes(path: pathlib.Path, *, max_bytes: int) -> bytes:
    """Read a regular non-symlink/junction file with strict fd-verified size cap."""
    st = _lstat_regular_bounded(path, max_bytes)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ValueError(f"Refusing non-regular file: {path.name!r}")
        if st.st_ino != 0 and fst.st_ino != 0 and fst.st_ino != st.st_ino:
            raise ValueError(f"File replaced concurrently during open: {path.name!r}")
        if fst.st_size > max_bytes:
            raise ValueError(f"File {path.name!r} exceeds {max_bytes}-byte safety cap")
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"File {path.name!r} exceeds {max_bytes}-byte safety cap")
    return data


def read_bounded_regular_text(
    path: pathlib.Path,
    *,
    max_bytes: int,
    encoding: str = "utf-8",
    errors: str = "strict",
) -> str:
    """Read a regular non-symlink/junction text file with a strict byte cap."""
    if pathlib.Path.read_text is not _ORIG_PATH_READ_TEXT:
        _lstat_regular_bounded(path, max_bytes)
        text = path.read_text(encoding=encoding, errors=errors)
        if len(text.encode(encoding, errors=errors)) > max_bytes:
            raise ValueError(f"File {path.name!r} exceeds {max_bytes}-byte safety cap")
        return text
    raw = read_bounded_regular_bytes(path, max_bytes=max_bytes)
    return raw.decode(encoding, errors=errors)


def atomic_write_bytes(
    dest: pathlib.Path,
    content: bytes,
    *,
    replace_fn: Callable[[os.PathLike[str], os.PathLike[str]], object] = os.replace,
) -> None:
    """Atomically write raw bytes with symlink refusal, flush+fsync & BaseException cleanup."""
    parent = dest.parent
    refuse_symlink_or_reparse(parent, label="directory")
    parent.mkdir(parents=True, exist_ok=True)
    refuse_symlink_or_reparse(parent, label="directory")
    refuse_symlink_or_reparse(dest, label="target file")
    tmp = dest.with_name(f".{dest.stem}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        with tmp.open("wb") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        refuse_symlink_or_reparse(dest, label="target file")
        replace_fn(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise


def atomic_write_text(
    dest: pathlib.Path,
    content: str,
    *,
    replace_fn: Callable[[os.PathLike[str], os.PathLike[str]], object] = os.replace,
) -> None:
    """Atomically write UTF-8 text with symlink refusal, flush+fsync & BaseException cleanup."""
    parent = dest.parent
    refuse_symlink_or_reparse(parent, label="directory")
    parent.mkdir(parents=True, exist_ok=True)
    refuse_symlink_or_reparse(parent, label="directory")
    refuse_symlink_or_reparse(dest, label="target file")
    tmp = dest.with_name(f".{dest.stem}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    try:
        with tmp.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        refuse_symlink_or_reparse(dest, label="target file")
        replace_fn(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise


def reject_nonfinite_json_constant(token: str) -> Any:
    """Reject NaN/Infinity/-Infinity JSON constants strictly."""
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


def check_json_depth(value: Any, *, max_depth: int = 32) -> None:
    """Iteratively verify parsed JSON nesting depth without Python recursion."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON exceeds maximum nesting depth of {max_depth}")
        if isinstance(item, dict):
            children: Any = item.values()
        elif isinstance(item, list):
            children = item
        else:
            continue
        for child in children:
            if isinstance(child, (dict, list)):
                stack.append((child, depth + 1))


def loads_strict_json(raw_text: str, *, max_depth: int = 32) -> Any:
    """Parse JSON strictly rejecting NaN/Infinity, RecursionError, and excessive depth."""
    try:
        parsed = json.loads(raw_text, parse_constant=reject_nonfinite_json_constant)
    except RecursionError as exc:
        raise ValueError(f"JSON exceeds maximum nesting depth of {max_depth}") from exc
    check_json_depth(parsed, max_depth=max_depth)
    return parsed
