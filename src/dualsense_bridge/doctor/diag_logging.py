"""Public facade for Zero-PII diagnostic logging, crash hooks & Support Bundle I/O (Layer 2b)."""

from __future__ import annotations

import contextlib
import json
import logging
import pathlib
from collections.abc import Iterator, Mapping
from typing import Any

import dualsense_bridge.doctor._diag_log as _diag_log
from dualsense_bridge.doctor._diag_log import (
    DIAG_LOG_BACKUP_COUNT,
    DIAG_LOG_MAX_BYTES,
    DIAG_LOG_RING_SIZE,
    DiagnosticLogState,
    _atomic_write_safe_text,
    _ensure_safe_logs_dir,
    build_crash_record,
    get_recent_log_entries,
    install_asyncio_exception_handler,
    install_diagnostic_logging,
    read_bounded_log_tail,
    read_last_crash,
    record_unhandled_exception,
    shutdown_diagnostic_logging,
)
from dualsense_bridge.doctor._scrub import scrub_diag_value


def ensure_diagnostic_logging(
    *, data_dir: pathlib.Path | None = None, debug_log: bool = False
) -> DiagnosticLogState | None:
    """Install Zero-PII diagnostic logging if not already active (or upgrading to debug_log)."""
    with _diag_log._STATE_LOCK:
        ring = _diag_log._ACTIVE_RING
        active_debug = ring is not None and ring.level <= logging.DEBUG
    if ring is not None and (not debug_log or active_debug):
        return None
    return install_diagnostic_logging(
        data_dir=_resolve_active_data_dir(data_dir), debug_log=debug_log
    )


@contextlib.contextmanager
def diagnostic_logging_session(*, debug_log: bool = False) -> Iterator[None]:
    """Install diagnostic logging for a CLI session and close handles cleanly on exit."""
    installed = False
    with contextlib.suppress(OSError, ValueError):
        installed = ensure_diagnostic_logging(debug_log=debug_log) is not None
    try:
        yield
    finally:
        if installed:
            shutdown_diagnostic_logging()


def _resolve_active_data_dir(data_dir: pathlib.Path | None) -> pathlib.Path | None:
    if data_dir is not None:
        return data_dir
    with _diag_log._STATE_LOCK:
        return _diag_log._ACTIVE_DATA_DIR


def export_tray_support_bundle(*, data_dir: pathlib.Path | None = None) -> pathlib.Path:
    """Run read-only Doctor, build unified Zero-PII Support Bundle, and save under logs/."""
    import sys

    from dualsense_bridge import __version__
    from dualsense_bridge.doctor.checks import run_diagnostics
    from dualsense_bridge.doctor.report_export import build_support_bundle

    effective_dir = _resolve_active_data_dir(data_dir)
    getver = getattr(sys, "getwindowsversion", None)
    os_build = int(getver().build) if (sys.platform == "win32" and callable(getver)) else 0
    bundle = build_support_bundle(
        run_diagnostics(), app_version=__version__, os_build=os_build, data_dir=effective_dir
    )
    return write_support_bundle_file(bundle, data_dir=effective_dir)


def format_doctor_support_bundle_json(report: Any, *, app_version: str) -> str:
    """Build and serialize the unified Zero-PII Support Bundle JSON for CLI `doctor --bundle`."""
    from dualsense_bridge.doctor.report_export import build_support_bundle

    bundle = build_support_bundle(
        report, app_version=app_version, os_build=int(getattr(report, "os_build", 0))
    )
    return json.dumps(bundle, indent=2, ensure_ascii=True, allow_nan=False)


def write_support_bundle_file(
    bundle: Mapping[str, Any], *, data_dir: pathlib.Path | None = None
) -> pathlib.Path:
    """Atomically write a scrubbed Zero-PII support bundle JSON into user_data_dir()/logs/."""
    logs_dir = _ensure_safe_logs_dir(_resolve_active_data_dir(data_dir))
    dest = logs_dir / "dualsense-support-bundle.json"
    safe = scrub_diag_value(dict(bundle))
    _atomic_write_safe_text(
        dest, json.dumps(safe, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    )
    return dest


__all__ = [
    "DIAG_LOG_BACKUP_COUNT",
    "DIAG_LOG_MAX_BYTES",
    "DIAG_LOG_RING_SIZE",
    "DiagnosticLogState",
    "build_crash_record",
    "diagnostic_logging_session",
    "ensure_diagnostic_logging",
    "export_tray_support_bundle",
    "format_doctor_support_bundle_json",
    "get_recent_log_entries",
    "install_asyncio_exception_handler",
    "install_diagnostic_logging",
    "read_bounded_log_tail",
    "read_last_crash",
    "record_unhandled_exception",
    "shutdown_diagnostic_logging",
    "write_support_bundle_file",
]
