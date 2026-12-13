"""Zero-PII System Doctor report export (GitHub Markdown EN + JSON, Layer 2b)."""

from __future__ import annotations

import collections
import functools
import math
import pathlib
import re
import time
from collections.abc import Mapping
from typing import Any

from dualsense_bridge.doctor._diag_log import (
    get_recent_log_entries,
    read_bounded_log_tail,
    read_last_crash,
)
from dualsense_bridge.doctor._scrub import (
    _MAX_SCRUB_DEPTH,
    _is_mac_key,
    _is_secret_object,
    _is_sensitive_key,
    _key_to_str,
    _policy_key_and_leaf,
    _scrub_diag_value,
    _scrub_pii_text,
)
from dualsense_bridge.doctor.models import DiagnosticReport

SUPPORT_BUNDLE_KIND: str = "dualsense_bridge_support_bundle"

_SENSITIVE_META_KEYS: frozenset[str] = frozenset(
    {
        "api_key", "apikey", "access_token", "auth_token", "authorization",
        "backup_dir", "bt_mac", "client_secret", "cookie", "device_mac",
        "device_path", "dir", "endpoint_id", "hid_path", "host", "hostname",
        "install_dir", "instance_id", "mac", "mac_address", "macaddress", "pass",
        "passwd", "password", "path", "private_key", "pwd", "refresh_token",
        "s/n", "s_n", "secret", "serial", "serial_number", "sn", "staged_path",
        "target_dir", "token", "user", "username",
    }
)
_SENSITIVE_META_TOKENS: tuple[str, ...] = (
    "password", "passwd", "secret", "token", "serial", "apikey", "api_key",
    "private_key", "privatekey", "authorization", "credential", "cookie",
    "username", "user_name", "hostname", "host_name", "endpoint_id",
    "endpointid", "instance_id", "instanceid", "mac_addr", "macaddr",
    "install_dir", "target_dir", "staged_path", "backup_dir",
    "device_path", "hid_path", "client_host", "clienthost", "session_id", "sessionid",
)


@functools.lru_cache(maxsize=512)
def _is_sensitive_meta_key(norm_key: str) -> bool:
    if _is_sensitive_key(norm_key) or _is_mac_key(norm_key):
        return True
    clean, leaf = _policy_key_and_leaf(norm_key)
    return (
        clean in _SENSITIVE_META_KEYS
        or leaf in _SENSITIVE_META_KEYS
        or any(tok in clean for tok in _SENSITIVE_META_TOKENS)
    )


def _sanitize_scalar_meta_value(
    value: object, *, key: str | None, str_cache: dict[str, str] | None = None
) -> object:
    scrubbed = _scrub_diag_value(value, key=key, _str_cache=str_cache)
    if scrubbed is None or isinstance(scrubbed, (str, bool, int)):
        return scrubbed
    if isinstance(scrubbed, float):
        return scrubbed if math.isfinite(scrubbed) else None
    if _is_secret_object(scrubbed):
        return "<redacted>"
    return _scrub_pii_text(str(scrubbed))


def _sanitize_meta_value(
    value: object,
    *,
    key: str | None = None,
    _depth: int = 0,
    _seen: frozenset[int] = frozenset(),
    _budget: list[int] | None = None,
    _str_cache: dict[str, str] | None = None,
) -> object:
    budget = [4096] if _budget is None else _budget
    str_cache = {} if _str_cache is None else _str_cache
    if _depth >= _MAX_SCRUB_DEPTH or budget[0] <= 0 or _is_secret_object(value):
        return "<redacted>"
    if key is not None and _is_sensitive_meta_key(key):
        return "<redacted>"
    if isinstance(value, (Mapping, list, tuple, set, frozenset, collections.deque)):
        obj_id = id(value)
        if obj_id in _seen:
            return "<redacted>"
        budget[0] -= 1
        next_seen = _seen | {obj_id}
        if isinstance(value, Mapping):
            return _sanitize_device_meta(
                value, _depth=_depth + 1, _seen=next_seen, _budget=budget, _str_cache=str_cache
            )
        items: list[object] = []
        for item in value:
            if budget[0] <= 0:
                items.append("<redacted>")
                break
            items.append(
                _sanitize_meta_value(
                    item,
                    key=key,
                    _depth=_depth + 1,
                    _seen=next_seen,
                    _budget=budget,
                    _str_cache=str_cache,
                )
            )
        return sorted(items, key=str) if isinstance(value, (set, frozenset)) else items
    budget[0] -= 1
    return _sanitize_scalar_meta_value(value, key=key, str_cache=str_cache)


def _sanitize_device_meta(
    device_meta: Mapping[str, object] | None,
    *,
    _depth: int = 0,
    _seen: frozenset[int] = frozenset(),
    _budget: list[int] | None = None,
    _str_cache: dict[str, str] | None = None,
) -> dict[str, object]:
    budget = [4096] if _budget is None else _budget
    str_cache = {} if _str_cache is None else _str_cache
    if not device_meta or _depth >= _MAX_SCRUB_DEPTH or budget[0] <= 0:
        return {}
    next_seen = _seen | {id(device_meta)}
    cleaned: dict[str, object] = {}
    for raw_key, raw_val in device_meta.items():
        if budget[0] <= 0:
            break
        if _is_secret_object(raw_key):
            cleaned["<redacted>"] = "<redacted>"
            budget[0] -= 1
            continue
        raw_str = _key_to_str(raw_key)
        cached_k = str_cache.get(raw_str)
        if cached_k is None:
            cached_k = _scrub_pii_text(raw_str)
            str_cache[raw_str] = cached_k
        key = cached_k.strip()
        if not key:
            continue
        if _is_sensitive_meta_key(raw_str) or _is_sensitive_meta_key(key):
            cleaned[key] = "<redacted>"
            budget[0] -= 1
        else:
            cleaned[key] = _sanitize_meta_value(
                raw_val,
                key=raw_str,
                _depth=_depth + 1,
                _seen=next_seen,
                _budget=budget,
                _str_cache=str_cache,
            )
    return cleaned


_BS_PIPE_RE = re.compile(r"(\\*)(\|)")


def _md_cell(value: object, *, escape_pipe: bool = True) -> str:
    raw = "" if value is None else str(value)
    text = _scrub_pii_text(raw)
    flat = text.replace("\t", " ").replace("\r", " ").replace("\n", " ")
    if flat != text:
        text = _scrub_pii_text(flat)
    if escape_pipe:
        text = _BS_PIPE_RE.sub(lambda m: m.group(1) * 2 + "\\|", text)
    return text.replace("`", "'").strip()


def _render_meta_section(safe_meta: Mapping[str, object]) -> list[str]:
    if not safe_meta:
        return []
    lines = ["", "### Device & Telemetry Metadata", ""]
    for key in sorted(safe_meta):
        safe_key = _md_cell(key, escape_pipe=False).replace("*", "\\*").replace("#", "\\#")
        val_txt = _md_cell(safe_meta[key], escape_pipe=False) or "none"
        lines.append(f"- **{safe_key}:** `{val_txt}`")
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
        lvl = (_md_cell(item.get("level", "info")) or "info").upper()
        code = _md_cell(item.get("code", "UNKNOWN"), escape_pipe=True) or "none"
        title = _md_cell(item.get("title", ""))
        summary = _md_cell(item.get("summary", ""))
        lines.append(f"| `{lvl}` | `{code}` | {title} | {summary} |")
        rec = item.get("recommendation")
        if rec and lvl in ("WARN", "ERROR"):
            raw_code = _md_cell(item.get("code", "UNKNOWN"), escape_pipe=False) or "none"
            recs.append(f"- **`{raw_code}`:** {_md_cell(rec, escape_pipe=False)}")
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
        f"- **App Version:** `{_md_cell(safe_version, escape_pipe=False)}`",
        f"- **Windows Build:** `{safe_build}`",
        f"- **Checks Summary:** `ok={ok_n}, info={info_n}, warn={warn_n}, error={err_n}`",
        f"- **Recommended USB/IP Port:** `{_md_cell(rec_port, escape_pipe=False)}`",
        "- **Privacy:** Zero-PII scrubbed export (no local paths, usernames, MACs, or tokens)",
    ]
    md_lines.extend(_render_meta_section(safe_meta))
    md_lines.extend(_render_items_section(report_dict))
    markdown = "\n".join(md_lines) + "\n"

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
        "doctor": {
            "markdown": doctor_export["markdown"],
            "json": _scrub_diag_value(doctor_export["json"]),
            "generated_at": doctor_export["generated_at"],
        },
        "diagnostic_logs": {
            "ring_count": len(ring_entries),
            "ring": _scrub_diag_value(ring_entries),
            "file_tail": _scrub_diag_value(file_tail),
        },
        "last_crash": _scrub_diag_value(last_crash),
        "runtime_summary": _scrub_diag_value(safe_runtime),
    }


__all__ = ["SUPPORT_BUNDLE_KIND", "build_doctor_export_bundle", "build_support_bundle"]
