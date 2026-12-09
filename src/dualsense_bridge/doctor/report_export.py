"""Zero-PII System Doctor report export (GitHub Markdown EN + JSON, Layer 2b)."""

from __future__ import annotations

import collections
import math
import pathlib
import time
from collections.abc import Mapping
from typing import Any

from dualsense_bridge.doctor._diag_log import (
    get_recent_log_entries,
    read_bounded_log_tail,
    read_last_crash,
)
from dualsense_bridge.doctor._scrub import _MAX_SCRUB_DEPTH, _scrub_diag_value, _scrub_pii_text
from dualsense_bridge.doctor.models import DiagnosticReport

SUPPORT_BUNDLE_KIND: str = "dualsense_bridge_support_bundle"

_SENSITIVE_META_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "authorization",
        "backup_dir",
        "bt_mac",
        "client_secret",
        "cookie",
        "device_mac",
        "device_path",
        "dir",
        "endpoint_id",
        "hid_path",
        "host",
        "hostname",
        "install_dir",
        "instance_id",
        "mac",
        "mac_address",
        "passwd",
        "password",
        "path",
        "private_key",
        "refresh_token",
        "secret",
        "serial",
        "serial_number",
        "staged_path",
        "target_dir",
        "token",
        "user",
        "username",
    }
)
_SENSITIVE_META_TOKENS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "serial",
    "apikey",
    "api_key",
    "private_key",
    "privatekey",
    "authorization",
    "credential",
    "cookie",
    "username",
    "hostname",
    "endpoint_id",
    "instance_id",
    "mac_addr",
    "_mac",
    "mac_",
    "install_dir",
    "target_dir",
    "staged_path",
    "backup_dir",
    "device_path",
    "hid_path",
)


def _is_sensitive_meta_key(norm_key: str) -> bool:
    leaf = norm_key.replace("\\", "/").rsplit("/", 1)[-1]
    return (
        norm_key in _SENSITIVE_META_KEYS
        or leaf in _SENSITIVE_META_KEYS
        or any(tok in norm_key for tok in _SENSITIVE_META_TOKENS)
    )


def _is_secret_holder(value: object) -> bool:
    return callable(getattr(value, "get_secret_value", None)) or any(
        "secret" in cls.__name__.lower() for cls in type(value).__mro__
    )


def _sanitize_scalar_meta_value(value: object, *, key: str | None) -> object:
    scrubbed = _scrub_diag_value(value, key=key)
    if scrubbed is None or isinstance(scrubbed, (str, bool, int)):
        return scrubbed
    if isinstance(scrubbed, float):
        return scrubbed if math.isfinite(scrubbed) else None
    if _is_secret_holder(scrubbed):
        return "<redacted>"
    return _scrub_pii_text(str(scrubbed))


def _sanitize_meta_value(
    value: object,
    *,
    key: str | None = None,
    _depth: int = 0,
    _seen: frozenset[int] = frozenset(),
    _budget: list[int] | None = None,
    _memo: dict[tuple[int, str | None], object] | None = None,
) -> object:
    budget = [16384] if _budget is None else _budget
    memo = {} if _memo is None else _memo
    if _depth >= _MAX_SCRUB_DEPTH or budget[0] <= 0 or _is_secret_holder(value):
        return "<redacted>"
    if key is not None and _is_sensitive_meta_key(key.strip().lower().replace("-", "_")):
        return "<redacted>"
    if isinstance(value, (Mapping, list, tuple, set, frozenset, collections.deque)):
        obj_id = id(value)
        if obj_id in _seen:
            return "<redacted>"
        memo_key = (obj_id, key)
        if memo_key in memo:
            return memo[memo_key]
        budget[0] -= 1
        next_seen = _seen | {obj_id}
        if isinstance(value, Mapping):
            res: object = _sanitize_device_meta(
                value, _depth=_depth + 1, _seen=next_seen, _budget=budget, _memo=memo
            )
            memo[memo_key] = res
            return res
        items: list[object] = []
        for item in value:
            if budget[0] <= 0:
                items.append("<redacted>")
                break
            items.append(
                _sanitize_meta_value(
                    item, key=key, _depth=_depth + 1, _seen=next_seen, _budget=budget, _memo=memo
                )
            )
        out: object = sorted(items, key=str) if isinstance(value, (set, frozenset)) else items
        memo[memo_key] = out
        return out
    budget[0] -= 1
    return _sanitize_scalar_meta_value(value, key=key)


def _sanitize_device_meta(
    device_meta: Mapping[str, object] | None,
    *,
    _depth: int = 0,
    _seen: frozenset[int] = frozenset(),
    _budget: list[int] | None = None,
    _memo: dict[tuple[int, str | None], object] | None = None,
) -> dict[str, object]:
    budget = [16384] if _budget is None else _budget
    memo = {} if _memo is None else _memo
    if not device_meta or _depth >= _MAX_SCRUB_DEPTH or budget[0] <= 0:
        return {}
    next_seen = _seen | {id(device_meta)}
    cleaned: dict[str, object] = {}
    for raw_key, raw_val in device_meta.items():
        if budget[0] <= 0:
            break
        raw_str = str(raw_key)
        raw_norm = raw_str.strip().lower().replace("-", "_")
        key = _scrub_pii_text(raw_str).strip()
        if not key:
            continue
        norm = key.lower().replace("-", "_")
        if _is_sensitive_meta_key(raw_norm) or _is_sensitive_meta_key(norm):
            cleaned[key] = "<redacted>"
            budget[0] -= 1
        else:
            cleaned[key] = _sanitize_meta_value(
                raw_val,
                key=raw_str,
                _depth=_depth + 1,
                _seen=next_seen,
                _budget=budget,
                _memo=memo,
            )
    return cleaned


def _md_cell(value: object) -> str:
    raw = "" if value is None else str(value)
    text = _scrub_pii_text(raw)
    return (
        text.replace("|", "\\|")
        .replace("`", "'")
        .replace("\r", " ")
        .replace("\n", " ")
        .strip()
    )


def _render_meta_section(safe_meta: Mapping[str, object]) -> list[str]:
    if not safe_meta:
        return []
    lines = ["", "### Device & Telemetry Metadata", ""]
    for key in sorted(safe_meta):
        safe_key = _md_cell(key).replace("*", "\\*").replace("#", "\\#")
        lines.append(f"- **{safe_key}:** `{_md_cell(safe_meta[key])}`")
    return lines


def _render_items_section(report_dict: Mapping[str, Any]) -> list[str]:
    items = report_dict.get("items")
    if not isinstance(items, list):
        return []
    lines = [
        "",
        "### Diagnostic Checks",
        "",
        "| Level | Code | Check | Summary |",
        "|---|---|---|---|",
    ]
    recs: list[str] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        lvl = _md_cell(item.get("level", "info")).upper()
        code = _md_cell(item.get("code", "UNKNOWN"))
        title = _md_cell(item.get("title", ""))
        summary = _md_cell(item.get("summary", ""))
        lines.append(f"| `{lvl}` | `{code}` | {title} | {summary} |")
        rec = item.get("recommendation")
        if rec and lvl in ("WARN", "ERROR"):
            recs.append(f"- **`{code}`:** {_md_cell(rec)}")
    if recs:
        lines.extend(["", "### Recommended Actions", ""])
        lines.extend(recs)
    return lines


def build_doctor_export_bundle(
    report: DiagnosticReport,
    *,
    app_version: str,
    os_build: int,
    device_meta: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Build a Zero-PII English GitHub Markdown + JSON export bundle from a DiagnosticReport."""
    safe_version = _scrub_pii_text(str(app_version or "unknown")).strip() or "unknown"
    valid_build = isinstance(os_build, int) and not isinstance(os_build, bool)
    safe_build = int(os_build) if valid_build else 0
    generated_at = round(time.time(), 3)
    safe_meta = _sanitize_device_meta(device_meta)
    report_dict = report.to_dict()
    ok_n = sum(1 for item in report.items if item.level == "ok")
    info_n = sum(1 for item in report.items if item.level == "info")
    warn_n = sum(1 for item in report.items if item.level == "warn")
    err_n = sum(1 for item in report.items if item.level == "error")
    rec_port = report_dict.get("recommended_usbip_port", 3241)

    md_lines: list[str] = [
        "## DS5SenseLink System Doctor Report",
        "",
        f"- **App Version:** `{_md_cell(safe_version)}`",
        f"- **Windows Build:** `{safe_build}`",
        f"- **Checks Summary:** `ok={ok_n}, info={info_n}, warn={warn_n}, error={err_n}`",
        f"- **Recommended USB/IP Port:** `{rec_port}`",
        "- **Privacy:** Zero-PII scrubbed export (no local paths, usernames, MACs, or tokens)",
    ]
    md_lines.extend(_render_meta_section(safe_meta))
    md_lines.extend(_render_items_section(report_dict))
    markdown = _scrub_pii_text("\n".join(md_lines) + "\n")

    json_payload: dict[str, object] = {
        "schema_version": 1,
        "app_version": safe_version,
        "os_build": safe_build,
        "generated_at": generated_at,
        "device_meta": safe_meta,
        "report": report_dict,
    }
    return {
        "markdown": markdown,
        "json": json_payload,
        "generated_at": generated_at,
    }


def build_support_bundle(
    report: DiagnosticReport,
    *,
    app_version: str,
    os_build: int,
    device_meta: Mapping[str, object] | None = None,
    runtime_summary: Mapping[str, object] | None = None,
    data_dir: pathlib.Path | None = None,
) -> dict[str, object]:
    """Build a unified Zero-PII Support Bundle combining Doctor, diagnostic logs, and crash info."""
    doctor_export = build_doctor_export_bundle(
        report, app_version=app_version, os_build=os_build, device_meta=device_meta
    )
    ring_entries = get_recent_log_entries()
    file_tail = read_bounded_log_tail(data_dir=data_dir)
    last_crash = read_last_crash(data_dir=data_dir)
    safe_runtime = _sanitize_device_meta(runtime_summary) if runtime_summary else {}
    safe_ver = _scrub_pii_text(str(app_version or "unknown")).strip() or "unknown"
    valid_build = isinstance(os_build, int) and not isinstance(os_build, bool)
    return {
        "schema_version": 1,
        "kind": SUPPORT_BUNDLE_KIND,
        "app_version": safe_ver,
        "os_build": int(os_build) if valid_build else 0,
        "generated_at": doctor_export["generated_at"],
        "privacy": "Zero-PII scrubbed support bundle (no paths, usernames, emails, MACs, or keys)",
        "doctor": _scrub_diag_value(doctor_export),
        "diagnostic_logs": {
            "ring_count": len(ring_entries),
            "ring": _scrub_diag_value(ring_entries),
            "file_tail": _scrub_diag_value(file_tail),
        },
        "last_crash": _scrub_diag_value(last_crash),
        "runtime_summary": _scrub_diag_value(safe_runtime),
    }


__all__ = ["SUPPORT_BUNDLE_KIND", "build_doctor_export_bundle", "build_support_bundle"]
