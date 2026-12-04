"""Pure-stdlib Zero-PII rotating diagnostic log, memory ring & crash hooks (Layer 2b)."""

from __future__ import annotations

import collections
import contextlib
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

from dualsense_bridge import __version__
from dualsense_bridge.doctor._scrub import scrub_diag_value, scrub_pii_text
from dualsense_bridge.paths import is_symlink_or_reparse_point, user_data_dir

DIAG_LOG_RING_SIZE: int = 200
DIAG_LOG_MAX_BYTES: int = 256 * 1024
DIAG_LOG_BACKUP_COUNT: int = 1
_MAX_CRASH_BYTES: int = 65_536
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
    if "\x00" in raw or raw.replace("\\", "/").startswith(("//", "/??/")):
        return True
    target = path if path.is_absolute() else pathlib.Path(os.path.abspath(path))
    parts = target.parts
    if not parts:
        return True
    cursor = pathlib.Path(parts[0])
    for part in parts[1:]:
        cursor = cursor / part
        if is_symlink_or_reparse_point(cursor):
            return True
    return False


def _ensure_safe_logs_dir(data_dir: pathlib.Path | None = None) -> pathlib.Path:
    base = data_dir if data_dir is not None else user_data_dir(create=True)
    logs_dir = base / "logs"
    if _has_reparse_ancestor(logs_dir) or is_symlink_or_reparse_point(logs_dir):
        raise ValueError("Refusing symlink or junction logs directory")
    logs_dir.mkdir(parents=True, exist_ok=True)
    if _has_reparse_ancestor(logs_dir) or is_symlink_or_reparse_point(logs_dir):
        raise ValueError("Refusing symlink or junction logs directory")
    return logs_dir


def _atomic_write_safe_text(dest: pathlib.Path, content: str) -> None:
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
            fh.write(content.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        if _has_reparse_ancestor(dest) or is_symlink_or_reparse_point(dest):
            raise ValueError(f"Refusing symlink or junction file: {dest.name!r}")
        _replace_with_retry(tmp, dest)
    except BaseException:
        with contextlib.suppress(OSError):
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


class _GuardedRotatingFileHandler(logging.Handler):
    """Symlink/reparse-guarded composition wrapper over RotatingFileHandler."""

    def __init__(self, filename: pathlib.Path, *, level: int) -> None:
        super().__init__(level=level)
        self._target_path = filename
        self._backup_path = pathlib.Path(f"{filename}.1")
        if _has_reparse_ancestor(filename) or is_symlink_or_reparse_point(filename):
            raise ValueError("Refusing symlink or junction log file")
        self._inner = logging.handlers.RotatingFileHandler(
            filename,
            mode="a",
            maxBytes=DIAG_LOG_MAX_BYTES,
            backupCount=DIAG_LOG_BACKUP_COUNT,
            encoding="utf-8",
            delay=True,
        )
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
        if self._is_unsafe():
            return
        with contextlib.suppress(OSError):
            self._target_path.parent.mkdir(parents=True, exist_ok=True)
        if self._is_unsafe():
            return
        self._inner.emit(record)

    def flush(self) -> None:
        self._inner.flush()

    def close(self) -> None:
        try:
            self._inner.close()
        finally:
            super().close()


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
    scrubbed_tb = [scrub_pii_text(line)[:512] for line in "".join(raw_frames).splitlines()[-40:]]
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
        _atomic_write_safe_text(dest, json.dumps(record, indent=2, ensure_ascii=True) + "\n")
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
    if _has_reparse_ancestor(path) or is_symlink_or_reparse_point(path) or not path.exists():
        return None
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return None
        with path.open("rb") as fh:
            raw = fh.read(_MAX_CRASH_BYTES + 1)
        if len(raw) > _MAX_CRASH_BYTES:
            return None
        parsed = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(parsed, dict):
        return None
    cleaned: dict[str, Any] = scrub_diag_value(parsed)
    return cleaned


def read_bounded_log_tail(
    *, data_dir: pathlib.Path | None = None, max_lines: int = 200
) -> list[str]:
    """Read a bounded, Zero-PII scrubbed tail of user_data_dir()/logs/bridge.log."""
    with _STATE_LOCK:
        active = _ACTIVE_DATA_DIR
    base = data_dir if data_dir is not None else (active or user_data_dir(create=False))
    path = base / "logs" / "bridge.log"
    if _has_reparse_ancestor(path) or is_symlink_or_reparse_point(path) or not path.exists():
        return []
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            return []
        with path.open("rb") as fh:
            if st.st_size > _MAX_TAIL_BYTES:
                fh.seek(st.st_size - _MAX_TAIL_BYTES)
            raw = fh.read(_MAX_TAIL_BYTES)
    except OSError:
        return []
    lines = raw.decode("utf-8", errors="replace").splitlines()[-max(1, min(max_lines, 400)) :]
    return [scrub_pii_text(line)[:_MAX_RECORD_CHARS] for line in lines]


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


def shutdown_diagnostic_logging() -> None:
    """Detach diagnostic log handlers and restore original exception hooks cleanly."""
    global _ACTIVE_RING, _ACTIVE_FILE, _ACTIVE_DATA_DIR
    global _ORIG_SYS_HOOK, _ORIG_THREAD_HOOK, _ORIG_PKG_LOG_LEVEL, _HOOKS_INSTALLED
    pkg_logger = logging.getLogger("dualsense_bridge")
    with _STATE_LOCK:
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
            if _ORIG_SYS_HOOK is not None:
                sys.excepthook = _ORIG_SYS_HOOK
            if _ORIG_THREAD_HOOK is not None:
                threading.excepthook = _ORIG_THREAD_HOOK
            _ORIG_SYS_HOOK = None
            _ORIG_THREAD_HOOK = None
            _HOOKS_INSTALLED = False
        _ACTIVE_DATA_DIR = None


def install_diagnostic_logging(
    *, data_dir: pathlib.Path | None = None, debug_log: bool = False
) -> DiagnosticLogState:
    """Install Zero-PII 200-entry ring, guarded 2x256 KiB bridge.log & crash hooks."""
    global _ACTIVE_RING, _ACTIVE_FILE, _ACTIVE_DATA_DIR
    global _ORIG_SYS_HOOK, _ORIG_THREAD_HOOK, _ORIG_PKG_LOG_LEVEL, _HOOKS_INSTALLED
    shutdown_diagnostic_logging()
    level = logging.DEBUG if debug_log else logging.WARNING
    pkg_logger = logging.getLogger("dualsense_bridge")
    prev_level = pkg_logger.level
    pkg_logger.setLevel(level)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    ring = _ScrubbedMemoryRingHandler(maxlen=DIAG_LOG_RING_SIZE)
    ring.setLevel(level)
    ring.setFormatter(fmt)
    file_handler: _GuardedRotatingFileHandler | None = None
    log_path_str, crash_path_str = "", ""
    base = data_dir if data_dir is not None else user_data_dir(create=False)
    if base.is_absolute():
        with contextlib.suppress(OSError, ValueError):
            logs_dir = base / "logs"
            if _has_reparse_ancestor(logs_dir) or is_symlink_or_reparse_point(logs_dir):
                raise ValueError("Refusing symlink or junction logs directory")
            log_path = logs_dir / "bridge.log"
            crash_path = logs_dir / "last_crash.json"
            file_handler = _GuardedRotatingFileHandler(log_path, level=level)
            file_handler.setFormatter(fmt)
            log_path_str, crash_path_str = str(log_path), str(crash_path)
    with _STATE_LOCK:
        _ORIG_PKG_LOG_LEVEL = prev_level
        _ACTIVE_DATA_DIR = base
        _ACTIVE_RING = ring
        pkg_logger.addHandler(ring)
        if file_handler is not None:
            _ACTIVE_FILE = file_handler
            pkg_logger.addHandler(file_handler)
        _ORIG_SYS_HOOK = sys.excepthook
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
