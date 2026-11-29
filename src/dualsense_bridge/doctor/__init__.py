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

__all__ = [
    "DiagnosticItem",
    "DiagnosticLevel",
    "DiagnosticReport",
    "SystemProbe",
    "WindowsSystemProbe",
    "extract_service_executable",
    "mask_mac_address",
    "run_diagnostics",
    "scrub_diag_value",
    "scrub_pii_text",
]
