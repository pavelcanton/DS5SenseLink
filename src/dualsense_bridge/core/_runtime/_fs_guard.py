"""Shared filesystem security guards, bounded reads, strict JSON & atomic writes (Layer 3)."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import glob
import hashlib
import json
import math
import os
import pathlib
import secrets
import stat
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Collection, Iterator, Mapping
from typing import IO, Any

_REPLACE_RETRY_DELAYS: tuple[float, ...] = (0.01, 0.02, 0.04, 0.06, 0.08, 0.10)
_RETRYABLE_WINERRORS: frozenset[int] = frozenset({5, 32})
_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.Lock] = {}


def strip_extended_path_prefix(raw: str) -> str:
    """Strip Windows Win32 extended-length prefix (\\\\?\\) for normalized path comparison."""
    if raw.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw[8:]
    if raw.startswith("\\\\?\\"):
        return raw[4:]
    return raw


def lock_for_path(path: pathlib.Path) -> threading.Lock:
    """Return a process-wide shared lock per normalized path (prevents split-lock lost updates)."""
    norm = strip_extended_path_prefix(os.path.abspath(str(path)))
    key = os.path.normcase(norm)
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _PATH_LOCKS[key] = lock
        return lock


class CrossLoopAsyncGate:
    """Loop-agnostic async mutex safe across concurrent/sequential event loops & cancellation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._busy = False
        self._pending_handoff: tuple[asyncio.AbstractEventLoop, asyncio.Future[None]] | None = None
        self._waiters: deque[tuple[asyncio.AbstractEventLoop, asyncio.Future[None]]] = deque()

    def _reclaim_dead_handoff_locked(self) -> bool:
        pending = self._pending_handoff
        if pending is None:
            return False
        loop, fut = pending
        if not (fut.done() or loop.is_closed() or not loop.is_running()):
            return False
        self._pending_handoff = None
        self._wake_next_locked()
        return True

    def _wake_next_locked(self) -> None:
        self._pending_handoff = None
        while self._waiters:
            loop, fut = self._waiters.popleft()
            if fut.done() or loop.is_closed() or not loop.is_running():
                continue
            self._pending_handoff = (loop, fut)
            try:
                loop.call_soon_threadsafe(self._deliver_handoff, loop, fut)
                return
            except RuntimeError:
                self._pending_handoff = None
                continue
        self._busy = False

    def _deliver_handoff(
        self, loop: asyncio.AbstractEventLoop, fut: asyncio.Future[None]
    ) -> None:
        with self._lock:
            if self._pending_handoff is not None and self._pending_handoff[1] is fut:
                self._pending_handoff = None
                if not fut.done():
                    fut.set_result(None)
                    return
                self._wake_next_locked()
                return
            if fut.done():
                return
            self._reclaim_dead_handoff_locked()
            if not self._busy:
                self._busy = True
                fut.set_result(None)
                return
            self._waiters.appendleft((loop, fut))

    def _cleanup_aborted_waiter(
        self, loop: asyncio.AbstractEventLoop, fut: asyncio.Future[None]
    ) -> None:
        with self._lock:
            if fut.done() and not fut.cancelled() and fut.exception() is None:
                self._wake_next_locked()
                return
            if not fut.done():
                fut.cancel()
            if self._pending_handoff is not None and self._pending_handoff[1] is fut:
                self._pending_handoff = None
                self._wake_next_locked()
                return
            with contextlib.suppress(ValueError):
                self._waiters.remove((loop, fut))

    async def acquire(self) -> None:
        loop = asyncio.get_running_loop()
        with self._lock:
            self._reclaim_dead_handoff_locked()
            if not self._busy:
                self._busy = True
                return
            fut: asyncio.Future[None] = loop.create_future()
            self._waiters.append((loop, fut))
        try:
            while not fut.done():
                done, _ = await asyncio.wait({fut}, timeout=0.05)
                if done:
                    break
                with self._lock:
                    self._reclaim_dead_handoff_locked()
            fut.result()
        except BaseException:
            self._cleanup_aborted_waiter(loop, fut)
            raise

    def release(self) -> None:
        with self._lock:
            if self._pending_handoff is not None:
                self._reclaim_dead_handoff_locked()
                return
            self._wake_next_locked()

    async def __aenter__(self) -> CrossLoopAsyncGate:
        await self.acquire()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        self.release()

_FILE_ATTRIBUTE_REPARSE_POINT: int = 0x0400
_IO_REPARSE_TAG_NAME_SURROGATE: int = 0x20000000
_IO_REPARSE_TAG_MOUNT_POINT: int = 0xA0000003
_IO_REPARSE_TAG_SYMLINK: int = 0xA000000C
_ORIG_PATH_READ_TEXT = pathlib.Path.read_text
_ORIG_PATH_IS_SYMLINK = pathlib.Path.is_symlink

_WIN_RESERVED_NAMES: frozenset[str] = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"}
    | {f"COM{i}" for i in range(10)}
    | {f"LPT{i}" for i in range(10)}
    | {f"COM{sup}" for sup in ("\u00b9", "\u00b2", "\u00b3")}
    | {f"LPT{sup}" for sup in ("\u00b9", "\u00b2", "\u00b3")}
)


def is_windows_reserved_name(component: object) -> bool:
    """Return True if a path component collides with a Windows reserved DOS/device name."""
    if not isinstance(component, str):
        return False
    base = component.split(":", 1)[0]
    stem = base.rstrip(" .").split(".", 1)[0].rstrip(" .").upper()
    return stem in _WIN_RESERVED_NAMES


def _has_ads_segment(path: pathlib.Path) -> bool:
    """Return True if path contains a colon outside a valid rooted Windows drive prefix."""
    raw = str(path)
    if ":" not in raw:
        return False
    drive, parts = path.drive, path.parts
    valid_drive_root = (
        len(drive) == 2
        and drive[0].isascii()
        and drive[0].isalpha()
        and drive[1] == ":"
        and bool(path.root)
        and bool(parts)
        and parts[0] == f"{drive}{path.root}"
    )
    if not valid_drive_root:
        return True
    return any(":" in seg for seg in parts[1:])


def _is_unc_or_device_path(path: pathlib.Path) -> bool:
    raw = str(path)
    return (
        "\x00" in raw
        or raw.replace("\\", "/").startswith(("//", "/??/"))
        or _has_ads_segment(path)
    )


def _stat_is_symlink_or_reparse(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    tag = getattr(st, "st_reparse_tag", 0)
    if tag != 0:
        return bool(tag & _IO_REPARSE_TAG_NAME_SURROGATE)
    return bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def is_symlink_or_reparse(path: pathlib.Path) -> bool:
    """Return True if path is a UNC/device path, POSIX symlink, or name-surrogate reparse point."""
    if _is_unc_or_device_path(path):
        return True
    if type(path).is_symlink is not _ORIG_PATH_IS_SYMLINK:
        try:
            if path.is_symlink():
                return True
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError:
            return True
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    return _stat_is_symlink_or_reparse(st)


def refuse_symlink_or_reparse(path: pathlib.Path, *, label: str = "path") -> None:
    """Raise ValueError if path is UNC/device, a symlink/junction, or has a reparse ancestor."""
    if _is_unc_or_device_path(path):
        raise ValueError(f"Refusing UNC or device {label}: {path.name!r}")
    if has_symlink_or_mount_ancestor(path) or is_symlink_or_reparse(path):
        raise ValueError(f"Refusing symlink or junction {label}: {path.name!r}")


def _stat_is_symlink_or_mount(st: os.stat_result) -> bool:
    return _stat_is_symlink_or_reparse(st)


def _has_dotdot_segment(path: pathlib.Path) -> bool:
    return ".." in path.parts or ".." in str(path).replace("\\", "/").split("/")


def has_symlink_or_mount_ancestor(path: pathlib.Path) -> bool:
    """Incrementally check every path component for symlink or name-surrogate reparse tags."""
    if _is_unc_or_device_path(path) or _has_dotdot_segment(path):
        return True
    target = path if path.is_absolute() else pathlib.Path(os.path.abspath(path))
    if _is_unc_or_device_path(target):
        return True
    parts = target.parts
    if not parts:
        return False
    cursor = pathlib.Path(parts[0])
    for part in parts[1:]:
        cursor = cursor / part
        try:
            st = os.lstat(cursor)
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError:
            return True
        if _stat_is_symlink_or_mount(st):
            return True
    return False


def has_reparse_segment(root: pathlib.Path, rel: pathlib.Path) -> bool:
    """Return True if root or any segment along root/rel is a symlink or reparse point."""
    if (
        _is_unc_or_device_path(root)
        or _is_unc_or_device_path(rel)
        or _has_dotdot_segment(root)
        or _has_dotdot_segment(rel)
        or rel.is_absolute()
        or bool(rel.drive)
        or bool(rel.root)
    ):
        return True
    if has_symlink_or_mount_ancestor(root) or is_symlink_or_reparse(root):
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
    """Read a regular non-symlink/junction file with fd-verified size cap and transient retry."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    delays: tuple[float | None, ...] = (*_REPLACE_RETRY_DELAYS, None)
    for delay in delays:
        try:
            st = _lstat_regular_bounded(path, max_bytes)
            fd = os.open(path, flags)
        except OSError as exc:
            if delay is not None and _is_retryable_replace_error(exc):
                time.sleep(delay)
                continue
            raise
        fh: IO[bytes] | None = None
        replaced_concurrently = False
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise ValueError(f"Refusing non-regular file: {path.name!r}")
            same_dev = st.st_dev == 0 or fst.st_dev == 0 or fst.st_dev == st.st_dev
            same_ino = st.st_ino == 0 or fst.st_ino == 0 or fst.st_ino == st.st_ino
            if not (same_dev and same_ino):
                replaced_concurrently = True
            else:
                if fst.st_size > max_bytes:
                    raise ValueError(f"File {path.name!r} exceeds {max_bytes}-byte safety cap")
                fh = os.fdopen(fd, "rb")
        except BaseException:
            if fh is None:
                os.close(fd)
            else:
                fh.close()
            raise
        if replaced_concurrently or fh is None:
            os.close(fd)
            if delay is not None:
                time.sleep(min(delay, 0.01))
                continue
            raise OSError(errno.EAGAIN, f"File replaced concurrently during open: {path.name!r}")
        with fh:
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"File {path.name!r} exceeds {max_bytes}-byte safety cap")
        return data
    raise OSError(errno.EAGAIN, f"File unavailable after bounded retries: {path.name!r}")


def read_bounded_regular_text(
    path: pathlib.Path,
    *,
    max_bytes: int,
    encoding: str = "utf-8",
    errors: str = "strict",
) -> str:
    """Read a regular non-symlink/junction text file with a strict byte cap."""
    is_utf8 = encoding.lower() in ("utf-8", "utf8", "utf-8-sig")
    if pathlib.Path.read_text is not _ORIG_PATH_READ_TEXT:
        _lstat_regular_bounded(path, max_bytes)
        text = path.read_text(encoding=encoding, errors=errors)
        if len(text.encode(encoding, errors=errors)) > max_bytes:
            raise ValueError(f"File {path.name!r} exceeds {max_bytes}-byte safety cap")
        return text[1:] if is_utf8 and text.startswith("\ufeff") else text
    raw = read_bounded_regular_bytes(path, max_bytes=max_bytes)
    dec = "utf-8-sig" if encoding.lower() in ("utf-8", "utf8") else encoding
    return raw.decode(dec, errors=errors)


def _is_retryable_replace_error(exc: OSError) -> bool:
    winerr = getattr(exc, "winerror", None)
    return isinstance(exc, PermissionError) or winerr in _RETRYABLE_WINERRORS


def _jittered_retry_delay(base: float) -> float:
    return base * (0.5 + secrets.randbelow(501) / 1000.0)


def replace_with_retry(
    src: os.PathLike[str],
    dest: os.PathLike[str],
    *,
    replace_fn: Callable[[os.PathLike[str], os.PathLike[str]], object] = os.replace,
) -> None:
    """Replace dest with src using bounded jittered Windows retry/backoff on WinError 32/5."""
    for delay in _REPLACE_RETRY_DELAYS:
        try:
            replace_fn(src, dest)
            return
        except OSError as exc:
            if not _is_retryable_replace_error(exc):
                raise
            time.sleep(_jittered_retry_delay(delay))
    replace_fn(src, dest)


def atomic_write_bytes(
    dest: pathlib.Path,
    content: bytes,
    *,
    replace_fn: Callable[[os.PathLike[str], os.PathLike[str]], object] = os.replace,
) -> None:
    """Atomically write raw bytes with symlink refusal, exclusive tmp & BaseException cleanup."""
    if _is_unc_or_device_path(dest):
        raise ValueError(f"Refusing UNC, device, or ADS target file: {dest.name!r}")
    if (
        not dest.name
        or dest.name != dest.name.rstrip(" .")
        or is_windows_reserved_name(dest.name)
    ):
        raise ValueError(f"Refusing unsafe or reserved target filename: {dest.name!r}")
    parent = dest.parent
    refuse_symlink_or_reparse(parent, label="directory")
    refuse_symlink_or_reparse(dest, label="target file")
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    refuse_symlink_or_reparse(parent, label="directory")
    refuse_symlink_or_reparse(dest, label="target file")
    tmp = dest.with_name(f".{dest.stem[:48]}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    flags = (
        os.O_WRONLY | os.O_CREAT | os.O_EXCL
        | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    fd: int | None = None
    try:
        fd = os.open(tmp, flags, 0o600)
        fh = os.fdopen(fd, "wb")
        fd = None
        with fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        refuse_symlink_or_reparse(dest, label="target file")
        replace_with_retry(tmp, dest, replace_fn=replace_fn)
    except BaseException:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp.unlink(missing_ok=True)
        raise


def unlink_with_retry(path: pathlib.Path, *, missing_ok: bool = True) -> None:
    """Unlink a regular file using bounded jittered Windows retry/backoff on WinError 32/5."""
    for delay in _REPLACE_RETRY_DELAYS:
        try:
            path.unlink(missing_ok=missing_ok)
            return
        except OSError as exc:
            if not _is_retryable_replace_error(exc):
                raise
            time.sleep(_jittered_retry_delay(delay))
    path.unlink(missing_ok=missing_ok)


def _iter_corrupt_backup_candidates(path: pathlib.Path) -> Iterator[pathlib.Path]:
    yield path.with_name(f"{path.name}.corrupt.bak")
    ts = int(time.time())
    for seq in range(1, 100):
        yield path.with_name(f"{path.name}.corrupt.{ts}.{seq}.bak")
    for _ in range(16):
        yield path.with_name(f"{path.name}.corrupt.{ts}.{uuid.uuid4().hex[:8]}.bak")


def _choose_corrupt_backup_path(path: pathlib.Path) -> pathlib.Path:
    for cand in _iter_corrupt_backup_candidates(path):
        if not is_symlink_or_reparse(cand) and not cand.exists():
            return cand
    return path.with_name(f"{path.name}.corrupt.{int(time.time())}.{uuid.uuid4().hex[:8]}.bak")


def _open_exclusive_corrupt_backup(path: pathlib.Path) -> tuple[pathlib.Path, int]:
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    for cand in _iter_corrupt_backup_candidates(path):
        if is_symlink_or_reparse(cand):
            continue
        try:
            fd = os.open(cand, flags, 0o600)
            return cand, fd
        except FileExistsError:
            continue
        except OSError:
            if cand.exists() or is_symlink_or_reparse(cand):
                continue
            raise
    raise OSError(errno.EEXIST, f"Unable to allocate unique corrupt backup for {path.name!r}")


def _write_exclusive_corrupt_backup(path: pathlib.Path, raw: bytes) -> pathlib.Path:
    bak_path, fd = _open_exclusive_corrupt_backup(path)
    fd_open: int | None = fd
    try:
        fh = os.fdopen(fd, "wb")
        fd_open = None
        with fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        return bak_path
    except BaseException:
        if fd_open is not None:
            with contextlib.suppress(OSError):
                os.close(fd_open)
        with contextlib.suppress(OSError):
            bak_path.unlink(missing_ok=True)
        raise


def _find_identical_corrupt_backup(
    path: pathlib.Path, raw: bytes, *, max_bytes: int
) -> pathlib.Path | None:
    target_digest = hashlib.sha256(raw).digest()
    target_len = len(raw)
    checked = 0
    try:
        candidates = sorted(path.parent.glob(f"{glob.escape(path.name)}.corrupt*.bak"))
    except OSError:
        return None
    for cand in candidates:
        if checked >= 32:
            break
        checked += 1
        try:
            if is_symlink_or_reparse(cand):
                continue
            st = os.lstat(cand)
            if not stat.S_ISREG(st.st_mode) or st.st_size != target_len:
                continue
            existing_raw = read_bounded_regular_bytes(cand, max_bytes=max_bytes)
            if hashlib.sha256(existing_raw).digest() == target_digest:
                return cand
        except (OSError, ValueError):
            continue
    return None


def backup_corrupt_file(
    path: pathlib.Path, *, max_bytes: int = 2_097_152, deduplicate: bool = False
) -> pathlib.Path | None:
    """Preserve corrupt file bytes into a non-clobbering .corrupt.bak sibling safely."""
    try:
        if (
            has_symlink_or_mount_ancestor(path)
            or is_symlink_or_reparse(path)
            or not path.exists()
        ):
            return None
        raw = read_bounded_regular_bytes(path, max_bytes=max_bytes)
        if deduplicate:
            existing = _find_identical_corrupt_backup(path, raw, max_bytes=max_bytes)
            if existing is not None:
                return existing
        return _write_exclusive_corrupt_backup(path, raw)
    except (OSError, ValueError):
        return None


def quarantine_corrupt_file(
    path: pathlib.Path, *, max_bytes: int = 2_097_152, deduplicate: bool = False
) -> pathlib.Path | None:
    """Back up a corrupt file or safely rename it aside if it exceeds max_bytes."""
    backed = backup_corrupt_file(path, max_bytes=max_bytes, deduplicate=deduplicate)
    if backed is not None:
        return backed
    bak_path: pathlib.Path | None = None
    try:
        if (
            has_symlink_or_mount_ancestor(path)
            or is_symlink_or_reparse(path)
            or not path.exists()
        ):
            return None
        st = os.lstat(path)
        if _stat_is_symlink_or_reparse(st) or not stat.S_ISREG(st.st_mode):
            return None
        bak_path, fd = _open_exclusive_corrupt_backup(path)
        os.close(fd)
        refuse_symlink_or_reparse(bak_path, label="corrupt backup")
        replace_with_retry(path, bak_path)
        return bak_path
    except (OSError, ValueError):
        if bak_path is not None:
            with contextlib.suppress(OSError):
                bak_path.unlink(missing_ok=True)
        return None


def sweep_orphan_tmp_files(directory: pathlib.Path, *, max_age_s: float = 300.0) -> int:
    """Safely remove stale orphan .*.tmp files in directory without following symlinks."""
    if is_symlink_or_reparse(directory) or has_symlink_or_mount_ancestor(directory):
        return 0
    try:
        if not directory.is_dir():
            return 0
        entries = list(directory.iterdir())
    except OSError:
        return 0
    cutoff = time.time() - max(0.0, float(max_age_s))
    removed = 0
    for entry in entries:
        name = entry.name
        if not (name.startswith(".") and name.endswith(".tmp")):
            continue
        try:
            if is_symlink_or_reparse(entry):
                continue
            st = os.lstat(entry)
            if not stat.S_ISREG(st.st_mode) or st.st_mtime > cutoff:
                continue
            entry.unlink(missing_ok=True)
            removed += 1
        except OSError:
            continue
    return removed


def _has_ctrl_or_bidi(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if (
            cp < 0x20 or cp == 0x7F or 0x80 <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF
            or cp in (0x061C, 0x200B, 0x200E, 0x200F, 0xFEFF)
            or 0x2028 <= cp <= 0x202E or 0x2066 <= cp <= 0x2069
        ):
            return True
    return False


def is_safe_exe_basename(name: object) -> bool:
    """Validate a Windows .exe basename allowing Unicode/Cyrillic letters safely."""
    if not isinstance(name, str):
        return False
    if not (5 <= len(name) <= 132) or _has_ctrl_or_bidi(name):
        return False
    if name != name.strip() or not name.lower().endswith(".exe"):
        return False
    if any(bad in name for bad in ("/", "\\", ":", "..", "*", "?", '"', "<", ">", "|")):
        return False
    stem = name[:-4]
    if not stem or not (stem[0].isalnum() or stem[0] == "_"):
        return False
    if not all(ch.isalnum() or ch in "._ -" for ch in stem):
        return False
    return not is_windows_reserved_name(name) and not is_windows_reserved_name(stem)


def atomic_write_text(
    dest: pathlib.Path,
    content: str,
    *,
    replace_fn: Callable[[os.PathLike[str], os.PathLike[str]], object] = os.replace,
) -> None:
    """Atomically write UTF-8 text with symlink refusal, flush+fsync & BaseException cleanup."""
    atomic_write_bytes(dest, content.encode("utf-8"), replace_fn=replace_fn)


def reject_nonfinite_json_constant(token: str) -> Any:
    """Reject NaN/Infinity/-Infinity JSON constants strictly."""
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


def _parse_finite_json_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite JSON float rejected: {token}")
    return val


def check_json_depth(value: Any, *, max_depth: int = 32) -> None:
    """Iteratively verify parsed JSON nesting depth without Python recursion."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON exceeds maximum nesting depth of {max_depth}")
        if isinstance(item, Mapping):
            children: Any = item.values()
        elif isinstance(item, (list, tuple)):
            children = item
        else:
            continue
        for child in children:
            if isinstance(child, (Mapping, list, tuple)):
                stack.append((child, depth + 1))


def loads_strict_json(raw_text: str, *, max_depth: int = 32) -> Any:
    """Parse JSON strictly rejecting NaN/Infinity, overflowing floats, and excessive depth."""
    text = raw_text[1:] if raw_text.startswith("\ufeff") else raw_text
    try:
        parsed = json.loads(
            text,
            parse_constant=reject_nonfinite_json_constant,
            parse_float=_parse_finite_json_float,
        )
    except RecursionError as exc:
        raise ValueError(f"JSON exceeds maximum nesting depth of {max_depth}") from exc
    check_json_depth(parsed, max_depth=max_depth)
    return parsed


def split_known_and_extra_fields(
    raw: Mapping[str, Any],
    known_keys: Collection[str],
    *,
    nested: Mapping[str, Collection[str]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Split disk JSON mapping into known model fields and unknown forward-compat extras."""
    known: dict[str, Any] = {}
    extra: dict[str, Any] = {}
    for key, val in raw.items():
        if key not in known_keys:
            extra[key] = val
        elif nested and key in nested and isinstance(val, Mapping):
            sub_k, sub_e = split_known_and_extra_fields(val, nested[key])
            known[key] = sub_k
            if sub_e:
                extra[key] = sub_e
        else:
            known[key] = val
    return known, extra


def merge_preserved_extra(
    dumped: dict[str, Any], extra: Mapping[str, Any] | None
) -> dict[str, Any]:
    """Merge preserved forward-compat unknown keys into a dumped model dict safely."""
    if not extra:
        return dumped
    out = dict(dumped)
    for key, val in extra.items():
        if key not in out:
            out[key] = val
        elif isinstance(out[key], dict) and isinstance(val, Mapping):
            out[key] = merge_preserved_extra(out[key], val)
    return out


MISSING_FILE_SENTINEL: object = object()


def _sanitize_utf8_value(val: Any, depth: int = 0) -> tuple[bool, Any]:
    if depth > 32:
        return False, None
    try:
        json.dumps(val, ensure_ascii=False, allow_nan=False).encode("utf-8")
        return True, val
    except (UnicodeEncodeError, ValueError, TypeError):
        pass
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        for k, v in val.items():
            if not isinstance(k, str):
                continue
            try:
                k.encode("utf-8")
            except UnicodeEncodeError:
                continue
            ok, clean_v = _sanitize_utf8_value(v, depth + 1)
            if ok:
                out[k] = clean_v
        return True, out
    if isinstance(val, list):
        items: list[Any] = []
        for el in val:
            ok, clean_el = _sanitize_utf8_value(el, depth + 1)
            if ok:
                items.append(clean_el)
        return True, items
    return False, None


def sanitize_json_extra_utf8(extra: dict[str, Any]) -> dict[str, Any]:
    """Drop forward-compat extra keys whose values cannot be strictly UTF-8 JSON encoded."""
    if not extra:
        return {}
    _ok, clean = _sanitize_utf8_value(extra, 0)
    return clean if isinstance(clean, dict) else {}


def snapshot_regular_files(
    paths: Collection[pathlib.Path], *, max_bytes: int, label: str = "file"
) -> dict[pathlib.Path, object]:
    """Fail-closed snapshot of existing files (or MISSING_FILE_SENTINEL if absent)."""
    backups: dict[pathlib.Path, object] = {}
    for path in paths:
        refuse_symlink_or_reparse(path, label=label)
        try:
            backups[path] = read_bounded_regular_bytes(path, max_bytes=max_bytes)
        except FileNotFoundError:
            backups[path] = MISSING_FILE_SENTINEL
    return backups


def rollback_regular_files(
    touched: Collection[pathlib.Path],
    backups: Mapping[pathlib.Path, object],
    *,
    label: str = "file",
) -> None:
    """Restore snapshotted bytes or unlink files that were proven absent (never on None/missing)."""
    for path in reversed(tuple(touched)):
        prev = backups.get(path)
        if prev is MISSING_FILE_SENTINEL:
            with contextlib.suppress(OSError, ValueError):
                refuse_symlink_or_reparse(path, label=label)
                unlink_with_retry(path, missing_ok=True)
        elif isinstance(prev, bytes):
            with contextlib.suppress(OSError, ValueError):
                atomic_write_bytes(path, prev)


def encode_bounded_json(
    payload: Any,
    *,
    max_bytes: int,
    max_depth: int = 32,
    label: str = "JSON payload",
    sort_keys: bool = False,
    trailing_newline: bool = False,
) -> str:
    """Validate depth, reject NaN/Inf/surrogates, and enforce UTF-8 cap with compact fallback."""
    check_json_depth(payload, max_depth=max_depth)
    sfx = "\n" if trailing_newline else ""
    try:
        indented = (
            json.dumps(
                payload, indent=2, sort_keys=sort_keys, ensure_ascii=False, allow_nan=False
            )
            + sfx
        )
        if len(indented.encode("utf-8")) <= max_bytes:
            return indented
        compact = (
            json.dumps(
                payload,
                separators=(",", ":"),
                sort_keys=sort_keys,
                ensure_ascii=False,
                allow_nan=False,
            )
            + sfx
        )
        if len(compact.encode("utf-8")) <= max_bytes:
            return compact
    except UnicodeEncodeError as exc:
        raise ValueError(f"{label} contains invalid Unicode surrogate characters") from exc
    raise ValueError(f"{label} exceeds {max_bytes}-byte safety cap")


def parse_positive_int_field(val: Any) -> int | None:
    """Return val if it is a strict positive int (non-bool), else None."""
    return val if isinstance(val, int) and not isinstance(val, bool) and val > 0 else None


def extract_strict_positive_revision(raw_obj: Any, *, label: str) -> int | None:
    """Reject explicitly present non-positive/malformed catalog_revision; return int or None."""
    if isinstance(raw_obj, dict) and "catalog_revision" in raw_obj:
        parsed = parse_positive_int_field(raw_obj["catalog_revision"])
        if parsed is None:
            raise ValueError(
                f"Invalid catalog_revision in {label}: {raw_obj['catalog_revision']!r}"
            )
        return parsed
    return None
