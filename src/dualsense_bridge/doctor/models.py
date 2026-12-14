"""Leaf immutable data models for Windows environment diagnostics (Layer 2b — zero cycles)."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Literal

from dualsense_bridge.doctor._scrub import _scrub_diag_value, _scrub_pii_text

DiagnosticLevel = Literal["ok", "warn", "error", "info"]


def _sanitize_json_numbers(value: object, depth: int = 0) -> object:
    if depth > 32:
        return None
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(k): _sanitize_json_numbers(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_json_numbers(v, depth + 1) for v in value]
    return value


@dataclass(frozen=True, slots=True)
class ServiceRecord:
    """Read-only Windows service registry snapshot."""

    name: str
    installed: bool
    display_name: str = ""
    image_path: str = ""
    start_type: int | None = None
    driver_date: str | None = None
    driver_version: str | None = None


@dataclass(frozen=True, slots=True)
class DiagnosticItem:
    """Single structured diagnostic finding."""

    code: str
    title: str
    level: DiagnosticLevel
    summary: str
    recommendation: str | None = None
    details: dict[str, object] | None = None


@dataclass(frozen=True, slots=True)
class DiagnosticReport:
    """Complete immutable environment diagnostic report."""

    os_build: int
    recommended_usbip_port: int
    items: tuple[DiagnosticItem, ...]

    @property
    def has_errors(self) -> bool:
        return any(item.level == "error" for item in self.items)

    @property
    def error_count(self) -> int:
        return sum(1 for item in self.items if item.level == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for item in self.items if item.level == "warn")

    def to_dict(self) -> dict[str, object]:
        return {
            "os_build": self.os_build,
            "recommended_usbip_port": self.recommended_usbip_port,
            "has_errors": self.has_errors,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "items": [
                {
                    "code": _scrub_pii_text(i.code),
                    "title": _scrub_pii_text(i.title),
                    "level": (
                        i.level
                        if i.level in ("ok", "info", "warn", "error")
                        else _scrub_pii_text(str(i.level))
                    ),
                    "summary": _scrub_pii_text(i.summary),
                    "recommendation": (
                        _scrub_pii_text(i.recommendation)
                        if i.recommendation is not None
                        else None
                    ),
                    "details": (
                        _sanitize_json_numbers(_scrub_diag_value(i.details))
                        if i.details
                        else {}
                    ),
                }
                for i in self.items
            ],
        }


__all__ = [
    "DiagnosticItem",
    "DiagnosticLevel",
    "DiagnosticReport",
    "ServiceRecord",
]
