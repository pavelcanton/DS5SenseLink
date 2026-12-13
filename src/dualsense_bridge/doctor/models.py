"""Leaf immutable data models for Windows environment diagnostics (Layer 2b — zero cycles)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from dualsense_bridge.doctor._scrub import _scrub_diag_value, _scrub_pii_text

DiagnosticLevel = Literal["ok", "warn", "error", "info"]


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
                    "details": _scrub_diag_value(i.details) if i.details else {},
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
