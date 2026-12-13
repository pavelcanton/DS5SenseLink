"""Pure-stdlib Zero-PII rotating diagnostic log, memory ring & crash hooks (Layer 2b)."""

from __future__ import annotations

import collections
import contextlib
import ctypes
import datetime
import json
import logging
import logging.handlers
import os
import pathlib
import stat
import sys
import threading
import time
import traceback
import uuid
from dataclasses import dataclass
from typing import Any

if sys.version_info >= (3, 12):
    from typing import override
else:
    from typing_extensions import override

from dualsense_bridge import __version__
from dualsense_bridge.doctor._fs_primitives import (
    _has_symlink_or_junction_ancestor,
    _make_writable,
    _parse_finite_json_float,
    _reject_json_constant,
    _reject_unsafe_win32_path,
    _verify_open_handle_path,
)
from dualsense_bridge.doctor._scrub import scrub_diag_value, scrub_pii_text
from dualsense_bridge.paths import is_symlink_or_reparse_point, user_data_dir

DIAG_LOG_RING_SIZE: int = 200
DIAG_LOG_MAX_BYTES: int = 256 * 1024
DIAG_LOG_BACKUP_COUNT: int = 1
_MAX_CRASH_BYTES: int = 65_536
_MAX_RAW_TB_CHARS: int = 512 * 1024
_MAX_TAIL_BYTES: int = 131_072
_MAX_RECORD_CHARS: int = 2048
_REPLACE_RETRY_DELAYS: tuple[float, ...] = (0.01, 0.02, 0.04, 0.06, 0.08, 0.10)


def _replace_with_retry(src: pathlib.Path, dest: pathlib.Path) -> None:
    for delay in _REPLACE_RETRY_DELAYS:
        try:
            os.replace(src, dest)
            return
        except OSError as exc:
            winerr = getattr(exc, "winerror", None)
            if not (isinstance(exc, PermissionError) or winerr in (5, 32)):
                raise
            time.sleep(delay)
    os.replace(src, dest)


def _has_reparse_ancestor(path: pathlib.Path) -> bool:
    raw = str(path)
    if not raw or "\x00" in raw or raw.replace("\\", "/").startswith(("//", "/??/")):
        return True
    return _has_symlink_or_junction_ancestor(path)


def _check_json_depth(value: Any, *, max_depth: int = 16) -> None:
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON exceeds maximum nesting depth of {max_depth}")
        if isinstance(item, dict):
            children: Any = item.values()
        elif isinstance(item, (list, tuple)):
            children = item
        else:
            continue
        for child in children:
            if isinstance(child, (dict, list, tuple)):
                stack.append((child, depth + 1))


_SHARED_READ_K32: Any | None = None


def _get_shared_read_kernel32() -> Any:
    global _SHARED_READ_K32
    if _SHARED_READ_K32 is None:
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x00000800)
        k32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        k32.CreateFileW.restype = ctypes.c_void_p
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = wintypes.BOOL
        _SHARED_READ_K32 = k32
    return _SHARED_READ_K32


def _open_shared_read_binary(path: pathlib.Path) -> Any:
    """Open file for reading with FILE_SHARE_READ|WRITE|DELETE on Windows to allow rollover."""
    if os.name != "nt" or sys.platform != "win32":
        return path.open("rb")
    import msvcrt

    k32 = _get_shared_read_kernel32()
    handle = k32.CreateFileW(
        str(path), 0x80000000, 0x00000001 | 0x00000002 | 0x00000004, None, 3, 0x80, None
    )
    h_int = int(handle or 0)
    if h_int in (0, -1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
        err = ctypes.get_last_error()
        raise ctypes.WinError(err)
    try:
        fd = msvcrt.open_osfhandle(h_int, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except OSError:
        k32.CloseHandle(ctypes.c_void_p(h_int))
        raise
    try:
        return os.fdopen(fd, "rb")
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise


def _ensure_safe_logs_dir(data_dir: pathlib.Path | None = None) -> pathlib.Path:
    base = data_dir if data_dir is not None else user_data_dir(create=True)
    logs_dir = base / "logs"
    _reject_unsafe_win32_path(logs_dir, label="diagnostic logs directory")
    if _has_reparse_ancestor(logs_dir) or is_symlink_or_reparse_point(logs_dir):
        raise ValueError("Refusing symlink or junction logs directory")
    logs_dir.mkdir(parents=True, exist_ok=True)
    if _has_reparse_ancestor(logs_dir) or is_symlink_or_reparse_point(logs_dir):
        raise ValueError("Refusing symlink or junction logs directory")
    return logs_dir


def _atomic_write_safe_text(dest: pathlib.Path, content: str) -> None:
    _reject_unsafe_win32_path(dest, label="diagnostic file")
    if _has_reparse_ancestor(dest) or is_symlink_or_reparse_point(dest):
        raise ValueError(f"Refusing symlink or junction file: {dest.name!r}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.stem[:32]}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            _verify_open_handle_path(fh.fileno(), tmp)
            fh.write(content.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        if _has_reparse_ancestor(dest) or is_symlink_or_reparse_point(dest):
            raise ValueError(f"Refusing symlink or junction file: {dest.name!r}")
        _make_writable(dest)
        _replace_with_retry(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
            if not _has_reparse_ancestor(tmp) and not is_symlink_or_reparse_point(tmp):
                tmp.unlink(missing_ok=True)
        raise


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="milliseconds")


class _ScrubbedMemoryRingHandler(logging.Handler):
    """Bounded in-memory ring of Zero-PII scrubbed log records."""

    def __init__(self, maxlen: int = DIAG_LOG_RING_SIZE) -> None:
        super().__init__()
        self._ring_lock = threading.Lock()
        self._entries: collections.deque[dict[str, Any]] = collections.deque(maxlen=maxlen)

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = scrub_pii_text(self.format(record))[:_MAX_RECORD_CHARS]
            entry: dict[str, Any] = {
                "ts": _utc_now_iso(),
                "level": record.levelname,
                "logger": scrub_pii_text(record.name)[:80],
                "message": msg,
            }
            with self._ring_lock:
                self._entries.append(entry)
        except Exception:
            return

    def snapshot(self) -> list[dict[str, Any]]:
        with self._ring_lock:
            return [dict(item) for item in self._entries]


class _ScrubFormatter(logging.Formatter):
    """Formatter applying Zero-PII scrubbing and strict length cap to every log line."""

    def format(self, record: logging.LogRecord) -> str:
        return scrub_pii_text(super().format(record))[:_MAX_RECORD_CHARS]


class _RetryRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """RotatingFileHandler retrying transient Windows WinError 5/32 locks on rollover."""

    def rotate(self, source: str, dest: str) -> None:
        if callable(self.rotator):
            self.rotator(source, dest)
            return
        src_p, dst_p = pathlib.Path(source), pathlib.Path(dest)
        if src_p.exists():
            _make_writable(dst_p)
            _replace_with_retry(src_p, dst_p)

    @override
    def doRollover(self) -> None:
        if self.stream:
            self.stream.close()
            self.stream = None
        if self.backupCount > 0:
            for i in range(self.backupCount - 1, 0, -1):
                sfn = self.rotation_filename(f"{self.baseFilename}.{i}")
                dfn = self.rotation_filename(f"{self.baseFilename}.{i + 1}")
                if os.path.exists(sfn):
                    self.rotate(sfn, dfn)
            dfn = self.rotation_filename(f"{self.baseFilename}.1")
            if os.path.exists(self.baseFilename):
                self.rotate(self.baseFilename, dfn)
        if not self.delay:
            self.stream = self._open()

    @override
    def handleError(self, record: logging.LogRecord) -> None:
        if not logging.raiseExceptions or not sys.stderr:
            return
        with contextlib.suppress(OSError, ValueError):
            msg = scrub_pii_text(traceback.format_exc())[:_MAX_RECORD_CHARS]
            if not msg.endswith("\n"):
                msg += "\n"
            sys.stderr.write(msg)


class _GuardedRotatingFileHandler(logging.Handler):
    """Symlink/reparse-guarded composition wrapper over RotatingFileHandler."""

    def __init__(self, filename: pathlib.Path, *, level: int) -> None:
        super().__init__(level=level)
        _reject_unsafe_win32_path(filename, label="diagnostic log")
        self._target_path = filename
        self._backup_path = pathlib.Path(f"{filename}.1")
        self._closed = False
        if _has_reparse_ancestor(filename) or is_symlink_or_reparse_point(filename):
            raise ValueError("Refusing symlink or junction log file")
        self._inner = _RetryRotatingFileHandler(
            filename,
            mode="a",
            maxBytes=DIAG_LOG_MAX_BYTES,
            backupCount=DIAG_LOG_BACKUP_COUNT,
            encoding="utf-8",
            delay=True,
        )
        self._inner.lock = self.lock
        self._inner.setLevel(level)
        self._inner.setFormatter(
            _ScrubFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        )

    def _is_unsafe(self) -> bool:
        return (
            _has_reparse_ancestor(self._target_path)
            or is_symlink_or_reparse_point(self._target_path)
            or is_symlink_or_reparse_point(self._backup_path)
        )

    def emit(self, record: logging.LogRecord) -> None:
        self.acquire()
        try:
            if self._closed or self._is_unsafe():
                return
            with contextlib.suppress(OSError):
                self._target_path.parent.mkdir(parents=True, exist_ok=True)
            if self._closed or self._is_unsafe():
                return
            self._inner.emit(record)
        finally:
            self.release()

    def flush(self) -> None:
        self.acquire()
        try:
            if not self._closed:
                self._inner.flush()
        finally:
            self.release()

    def close(self) -> None:
        self.acquire()
        try:
            self._closed = True
            self._inner.close()
        finally:
            try:
                super().close()
            finally:
                self.release()


@dataclass(frozen=True, slots=True)
class DiagnosticLogState:
    """Status summary of installed Zero-PII diagnostic logging and crash hooks."""

    installed: bool
    debug_log: bool
    log_path: str
    crash_path: str


_STATE_LOCK = threading.Lock()
_ACTIVE_RING: _ScrubbedMemoryRingHandler | None = None
_ACTIVE_FILE: _GuardedRotatingFileHandler | None = None
_ACTIVE_DATA_DIR: pathlib.Path | None = None
_ORIG_SYS_HOOK: Any = None
_ORIG_THREAD_HOOK: Any = None
_ORIG_PKG_LOG_LEVEL: int | None = None
_HOOKS_INSTALLED: bool = False


def _split_lf_lines(text: str) -> list[str]:
    norm = text.replace("\r\n", "\n")
    parts = norm.split("\n")
    if parts and parts[-1] == "":
        parts.pop()
    return parts


def build_crash_record(
    exc_type: type[BaseException],
    exc_value: BaseException,
    exc_tb: Any,
    *,
    source: str = "sys",
    thread_name: str | None = None,
) -> dict[str, Any]:
    """Construct a Zero-PII scrubbed crash breadcrumb dictionary."""
    raw_frames = traceback.format_exception(exc_type, exc_value, exc_tb, limit=24)
    full_tb = "".join(raw_frames)
    if len(full_tb) > _MAX_RAW_TB_CHARS:
        full_tb = full_tb[-_MAX_RAW_TB_CHARS:]
        nl_idx = full_tb.find("\n")
        full_tb = full_tb[nl_idx + 1 :] if nl_idx != -1 else ""
    scrubbed_tb = [line[:512] for line in _split_lf_lines(scrub_pii_text(full_tb))[-40:]]
    payload: dict[str, Any] = {
        "schema_version": 1,
        "utc": _utc_now_iso(),
        "app_version": __version__,
        "source": scrub_pii_text(source)[:32],
        "thread": scrub_pii_text(thread_name or threading.current_thread().name)[:64],
        "exception_type": scrub_pii_text(exc_type.__name__)[:120],
        "message": scrub_pii_text(str(exc_value))[:512],
        "traceback": scrubbed_tb,
    }
    cleaned: dict[str, Any] = scrub_diag_value(payload)
    return cleaned


def _encode_bounded_crash_json(record: dict[str, Any]) -> str:
    payload = dict(record)
    tb_lines = list(payload.get("traceback") or [])
    for _ in range(len(tb_lines) + 2):
        payload["traceback"] = tb_lines
        encoded = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        if len(encoded.encode("utf-8")) <= _MAX_CRASH_BYTES:
            return encoded
        if tb_lines:
            tb_lines = tb_lines[max(1, len(tb_lines) // 4) :]
        else:
            msg = str(payload.get("message", ""))
            payload["message"] = msg[: max(0, len(msg) // 2)]
    return json.dumps(
        {
            "schema_version": 1,
            "utc": str(payload.get("utc", ""))[:64],
            "app_version": str(payload.get("app_version", ""))[:32],
            "source": str(payload.get("source", ""))[:32],
            "thread": str(payload.get("thread", ""))[:64],
            "exception_type": str(payload.get("exception_type", ""))[:120],
            "message": str(payload.get("message", ""))[:256],
            "traceback": [],
        },
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ) + "\n"


def record_unhandled_exception(
    exc_type: type[BaseException],
    exc_value: BaseException,
    exc_tb: Any,
    *,
    source: str = "sys",
    thread_name: str | None = None,
    data_dir: pathlib.Path | None = None,
) -> dict[str, Any] | None:
    """Write atomic Zero-PII last_crash.json breadcrumb and log ERROR cleanly."""
    if issubclass(exc_type, KeyboardInterrupt):
        return None
    record = build_crash_record(
        exc_type, exc_value, exc_tb, source=source, thread_name=thread_name
    )
    with _STATE_LOCK:
        target_base = data_dir if data_dir is not None else _ACTIVE_DATA_DIR
    with contextlib.suppress(OSError, ValueError):
        logs_dir = _ensure_safe_logs_dir(target_base)
        dest = logs_dir / "last_crash.json"
        _atomic_write_safe_text(dest, _encode_bounded_crash_json(record))
    logging.getLogger("dualsense_bridge.crash").error(
        "Unhandled %s exception (%s): %s",
        record["source"],
        record["exception_type"],
        record["message"],
    )
    return record


def read_last_crash(*, data_dir: pathlib.Path | None = None) -> dict[str, Any] | None:
    """Read and re-scrub user_data_dir()/logs/last_crash.json safely."""
    with _STATE_LOCK:
        active = _ACTIVE_DATA_DIR
    base = data_dir if data_dir is not None else (active or user_data_dir(create=False))
    path = base / "logs" / "last_crash.json"
    try:
        _reject_unsafe_win32_path(path, label="last_crash.json")
        if _has_reparse_ancestor(path) or is_symlink_or_reparse_point(path) or not path.exists():
            return None
        with path.open("rb") as fh:
            fd = fh.fileno()
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_CRASH_BYTES:
                return None
            _verify_open_handle_path(fd, path)
            raw = fh.read(_MAX_CRASH_BYTES + 1)
        if len(raw) > _MAX_CRASH_BYTES:
            return None
        parsed = json.loads(
            raw.decode("utf-8-sig", errors="strict"),
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_json_float,
        )
        _check_json_depth(parsed, max_depth=16)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None
    if "schema_version" in parsed:
        ver = parsed["schema_version"]
        if type(ver) is not int or ver != 1:
            return None
    cleaned: dict[str, Any] = scrub_diag_value(parsed)
    return cleaned


def read_bounded_log_tail(
    *, data_dir: pathlib.Path | None = None, max_lines: int = 200
) -> list[str]:
    """Read a bounded, Zero-PII scrubbed tail of user_data_dir()/logs/bridge.log."""
    if isinstance(max_lines, bool) or not isinstance(max_lines, int) or max_lines <= 0:
        return []
    with _STATE_LOCK:
        active = _ACTIVE_DATA_DIR
    base = data_dir if data_dir is not None else (active or user_data_dir(create=False))
    path = base / "logs" / "bridge.log"
    try:
        _reject_unsafe_win32_path(path, label="bridge.log")
        if _has_reparse_ancestor(path) or is_symlink_or_reparse_point(path) or not path.exists():
            return []
        with _open_shared_read_binary(path) as fh:
            fd = fh.fileno()
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return []
            _verify_open_handle_path(fd, path)
            seek_pos = max(0, st.st_size - _MAX_TAIL_BYTES)
            if seek_pos > 0:
                fh.seek(seek_pos)
            raw = fh.read(_MAX_TAIL_BYTES)
    except (OSError, ValueError):
        return []
    if seek_pos > 0:
        nl_idx = raw.find(b"\n")
        raw = raw[nl_idx + 1 :] if nl_idx != -1 else b""
    decoded = raw.decode("utf-8", errors="replace")
    if not decoded:
        return []
    scrubbed_lines = _split_lf_lines(scrub_pii_text(decoded))[-min(max_lines, 400) :]
    return [line[:_MAX_RECORD_CHARS] for line in scrubbed_lines]


def get_recent_log_entries() -> list[dict[str, Any]]:
    """Return a copy of the scrubbed 200-entry in-memory diagnostic ring."""
    with _STATE_LOCK:
        ring = _ACTIVE_RING
    return ring.snapshot() if ring is not None else []


def _sys_crash_hook(
    exc_type: type[BaseException], exc_value: BaseException, exc_tb: Any
) -> None:
    record_unhandled_exception(exc_type, exc_value, exc_tb, source="sys")
    orig = _ORIG_SYS_HOOK
    if callable(orig):
        orig(exc_type, exc_value, exc_tb)


def _thread_crash_hook(args: Any) -> None:
    exc_type = getattr(args, "exc_type", Exception)
    exc_value = getattr(args, "exc_value", Exception("thread error"))
    exc_tb = getattr(args, "exc_traceback", None)
    th = getattr(args, "thread", None)
    th_name = getattr(th, "name", "thread") if th is not None else "thread"
    record_unhandled_exception(exc_type, exc_value, exc_tb, source="threading", thread_name=th_name)
    orig = _ORIG_THREAD_HOOK
    if callable(orig):
        orig(args)


def install_asyncio_exception_handler(loop: Any) -> None:
    """Attach Zero-PII crash breadcrumb handler to an asyncio event loop."""
    if not hasattr(loop, "set_exception_handler"):
        return

    def _on_loop_exc(evt_loop: Any, context: dict[str, Any]) -> None:
        exc = context.get("exception")
        if isinstance(exc, BaseException):
            record_unhandled_exception(type(exc), exc, exc.__traceback__, source="asyncio")
        else:
            msg = scrub_pii_text(str(context.get("message", "asyncio error")))[:512]
            logging.getLogger("dualsense_bridge.crash").error("Asyncio loop error: %s", msg)
        default_fn = getattr(evt_loop, "default_exception_handler", None)
        if callable(default_fn):
            default_fn(context)

    loop.set_exception_handler(_on_loop_exc)


def _shutdown_diagnostic_logging_locked(pkg_logger: logging.Logger) -> None:
    global _ACTIVE_RING, _ACTIVE_FILE, _ACTIVE_DATA_DIR
    global _ORIG_SYS_HOOK, _ORIG_THREAD_HOOK, _ORIG_PKG_LOG_LEVEL, _HOOKS_INSTALLED
    if _ACTIVE_RING is not None:
        pkg_logger.removeHandler(_ACTIVE_RING)
        _ACTIVE_RING = None
    if _ACTIVE_FILE is not None:
        pkg_logger.removeHandler(_ACTIVE_FILE)
        with contextlib.suppress(OSError):
            _ACTIVE_FILE.close()
        _ACTIVE_FILE = None
    if _ORIG_PKG_LOG_LEVEL is not None:
        pkg_logger.setLevel(_ORIG_PKG_LOG_LEVEL)
        _ORIG_PKG_LOG_LEVEL = None
    if _HOOKS_INSTALLED:
        if _ORIG_SYS_HOOK is not None and _ORIG_SYS_HOOK is not _sys_crash_hook:
            sys.excepthook = _ORIG_SYS_HOOK
        if _ORIG_THREAD_HOOK is not None and _ORIG_THREAD_HOOK is not _thread_crash_hook:
            threading.excepthook = _ORIG_THREAD_HOOK
        _ORIG_SYS_HOOK = None
        _ORIG_THREAD_HOOK = None
        _HOOKS_INSTALLED = False
    _ACTIVE_DATA_DIR = None


def shutdown_diagnostic_logging() -> None:
    """Detach diagnostic log handlers and restore original exception hooks cleanly."""
    pkg_logger = logging.getLogger("dualsense_bridge")
    with _STATE_LOCK:
        _shutdown_diagnostic_logging_locked(pkg_logger)


def _create_guarded_log_handler(
    base: pathlib.Path, *, level: int
) -> tuple[_GuardedRotatingFileHandler | None, str, str]:
    if not base.is_absolute():
        return None, "", ""
    with contextlib.suppress(OSError, ValueError):
        logs_dir = base / "logs"
        if _has_reparse_ancestor(logs_dir) or is_symlink_or_reparse_point(logs_dir):
            raise ValueError("Refusing symlink or junction logs directory")
        log_path, crash_path = logs_dir / "bridge.log", logs_dir / "last_crash.json"
        _reject_unsafe_win32_path(log_path, label="diagnostic log")
        handler = _GuardedRotatingFileHandler(log_path, level=level)
        return handler, str(log_path), str(crash_path)
    return None, "", ""


def install_diagnostic_logging(
    *, data_dir: pathlib.Path | None = None, debug_log: bool = False
) -> DiagnosticLogState:
    """Install Zero-PII 200-entry ring, guarded 2x256 KiB bridge.log & crash hooks."""
    global _ACTIVE_RING, _ACTIVE_FILE, _ACTIVE_DATA_DIR
    global _ORIG_SYS_HOOK, _ORIG_THREAD_HOOK, _ORIG_PKG_LOG_LEVEL, _HOOKS_INSTALLED
    level = logging.DEBUG if debug_log else logging.WARNING
    pkg_logger = logging.getLogger("dualsense_bridge")
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    base = data_dir if data_dir is not None else user_data_dir(create=False)
    with _STATE_LOCK:
        _shutdown_diagnostic_logging_locked(pkg_logger)
        prev_level = pkg_logger.level
        pkg_logger.setLevel(level)
        ring = _ScrubbedMemoryRingHandler(maxlen=DIAG_LOG_RING_SIZE)
        ring.setLevel(level)
        ring.setFormatter(fmt)
        file_handler, log_path_str, crash_path_str = _create_guarded_log_handler(
            base, level=level
        )
        _ORIG_PKG_LOG_LEVEL = prev_level
        _ACTIVE_DATA_DIR = base
        _ACTIVE_RING = ring
        pkg_logger.addHandler(ring)
        if file_handler is not None:
            _ACTIVE_FILE = file_handler
            pkg_logger.addHandler(file_handler)
        if sys.excepthook is not _sys_crash_hook:
            _ORIG_SYS_HOOK = sys.excepthook
        if threading.excepthook is not _thread_crash_hook:
            _ORIG_THREAD_HOOK = threading.excepthook
        sys.excepthook = _sys_crash_hook
        threading.excepthook = _thread_crash_hook
        _HOOKS_INSTALLED = True
    return DiagnosticLogState(
        installed=True,
        debug_log=bool(debug_log),
        log_path=scrub_pii_text(log_path_str),
        crash_path=scrub_pii_text(crash_path_str),
    )


__all__ = [
    "DIAG_LOG_BACKUP_COUNT",
    "DIAG_LOG_MAX_BYTES",
    "DIAG_LOG_RING_SIZE",
    "DiagnosticLogState",
    "build_crash_record",
    "get_recent_log_entries",
    "install_asyncio_exception_handler",
    "install_diagnostic_logging",
    "read_bounded_log_tail",
    "read_last_crash",
    "record_unhandled_exception",
    "shutdown_diagnostic_logging",
]
