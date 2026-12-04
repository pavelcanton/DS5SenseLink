"""Read-only Windows environment doctor (Layer 2b)."""

from dualsense_bridge.doctor._scrub import (
    extract_service_executable,
    mask_mac_address,
    scrub_diag_value,
    scrub_pii_text,
)
from dualsense_bridge.doctor.actions import (
    ALLOWED_DOCTOR_ACTIONS,
    DoctorActionId,
    execute_doctor_action,
)
from dualsense_bridge.doctor.checks import (
    SystemProbe,
    WindowsSystemProbe,
    run_diagnostics,
)
from dualsense_bridge.doctor.conflicts import (
    ConflictProbe,
    WindowsConflictProbe,
    audit_dualsense_mic_zero_volume,
    run_conflict_checks,
)
from dualsense_bridge.doctor.diag_logging import (
    install_diagnostic_logging,
    shutdown_diagnostic_logging,
)
from dualsense_bridge.doctor.models import (
    DiagnosticItem,
    DiagnosticLevel,
    DiagnosticReport,
    ServiceRecord,
)
from dualsense_bridge.doctor.report_export import (
    SUPPORT_BUNDLE_KIND,
    build_doctor_export_bundle,
    build_support_bundle,
)

__all__ = [
    "ALLOWED_DOCTOR_ACTIONS",
    "SUPPORT_BUNDLE_KIND",
    "ConflictProbe",
    "DiagnosticItem",
    "DiagnosticLevel",
    "DiagnosticReport",
    "DoctorActionId",
    "ServiceRecord",
    "SystemProbe",
    "WindowsConflictProbe",
    "WindowsSystemProbe",
    "audit_dualsense_mic_zero_volume",
    "build_doctor_export_bundle",
    "build_support_bundle",
    "execute_doctor_action",
    "extract_service_executable",
    "install_diagnostic_logging",
    "mask_mac_address",
    "run_conflict_checks",
    "run_diagnostics",
    "scrub_diag_value",
    "scrub_pii_text",
    "shutdown_diagnostic_logging",
]
