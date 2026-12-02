"""Read-only Windows environment doctor (Layer 2b)."""

from dualsense_bridge.doctor._scrub import (
    extract_service_executable,
    mask_mac_address,
    scrub_diag_value,
    scrub_pii_text,
)
from dualsense_bridge.doctor.checks import (
    SystemProbe,
    WindowsSystemProbe,
    run_diagnostics,
)
from dualsense_bridge.doctor.conflicts import (
    ConflictProbe,
    WindowsConflictProbe,
    run_conflict_checks,
)
from dualsense_bridge.doctor.models import (
    DiagnosticItem,
    DiagnosticLevel,
    DiagnosticReport,
    ServiceRecord,
)

__all__ = [
    "ConflictProbe",
    "DiagnosticItem",
    "DiagnosticLevel",
    "DiagnosticReport",
    "ServiceRecord",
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
