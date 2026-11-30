"""Read-only Windows environment doctor (Layer 2b)."""

from dualsense_bridge.doctor._scrub import (
    extract_service_executable,
    mask_mac_address,
    scrub_diag_value,
    scrub_pii_text,
)
from dualsense_bridge.doctor.checks import (
    DiagnosticItem,
    DiagnosticLevel,
    DiagnosticReport,
    SystemProbe,
    WindowsSystemProbe,
    run_diagnostics,
)
from dualsense_bridge.doctor.conflicts import (
    ConflictProbe,
    WindowsConflictProbe,
    run_conflict_checks,
)

__all__ = [
    "ConflictProbe",
    "DiagnosticItem",
    "DiagnosticLevel",
    "DiagnosticReport",
    "SystemProbe",
    "WindowsConflictProbe",
    "WindowsSystemProbe",
    "extract_service_executable",
    "mask_mac_address",
    "run_conflict_checks",
    "run_diagnostics",
    "scrub_diag_value",
    "scrub_pii_text",
]
