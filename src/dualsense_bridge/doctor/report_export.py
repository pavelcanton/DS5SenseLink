"""Zero-PII System Doctor report export (GitHub Markdown EN + JSON, Layer 2b)."""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any

from dualsense_bridge.doctor._scrub import _scrub_diag_value, _scrub_pii_text
from dualsense_bridge.doctor.models import DiagnosticReport

_SENSITIVE_META_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "access_token",
        "auth_token",
        "client_secret",
        "cookie",
        "device_path",
        "endpoint_id",
        "hid_path",
        "host",
        "hostname",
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
        "token",
        "user",
        "username",
    }
)


def _is_secret_holder(value: object) -> bool:
    cls_name = type(value).__name__.lower()
    return "secret" in cls_name or callable(getattr(value, "get_secret_value", None))


def _sanitize_meta_value(value: object) -> object:
    if _is_secret_holder(value):
        return "<redacted>"
    if isinstance(value, Mapping):
        return _sanitize_device_meta(value)
    if isinstance(value, (list, tuple)):
        return [_sanitize_meta_value(item) for item in value]
    return _scrub_diag_value(value)


def _sanitize_device_meta(device_meta: Mapping[str, object] | None) -> dict[str, object]:
    if not device_meta:
        return {}
    cleaned: dict[str, object] = {}
    for raw_key, raw_val in device_meta.items():
        key = _scrub_pii_text(str(raw_key)).strip()
        if not key:
            continue
        norm = key.lower().replace("-", "_")
        if norm in _SENSITIVE_META_KEYS or any(
            tok in norm for tok in ("password", "secret", "token", "serial", "mac_addr")
        ):
            cleaned[key] = "<redacted>"
        else:
            cleaned[key] = _sanitize_meta_value(raw_val)
    return cleaned


def _md_cell(value: object) -> str:
    text = _scrub_pii_text(str(value or ""))
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def _render_meta_section(safe_meta: Mapping[str, object]) -> list[str]:
    if not safe_meta:
        return []
    lines = ["", "### Device & Telemetry Metadata", ""]
    for key in sorted(safe_meta):
        lines.append(f"- **{key}:** `{_md_cell(safe_meta[key])}`")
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
    counts = report_dict.get("summary_counts", {})
    ok_n = counts.get("ok", 0) if isinstance(counts, Mapping) else 0
    info_n = counts.get("info", 0) if isinstance(counts, Mapping) else 0
    warn_n = counts.get("warn", 0) if isinstance(counts, Mapping) else 0
    err_n = counts.get("error", 0) if isinstance(counts, Mapping) else 0
    rec_port = report_dict.get("recommended_usbip_port", 3241)

    md_lines: list[str] = [
        "## DualSense Bridge System Doctor Report",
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


__all__ = ["build_doctor_export_bundle"]
