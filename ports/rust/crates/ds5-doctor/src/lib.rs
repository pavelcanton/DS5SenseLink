//! Read-only Windows System Doctor, allowlisted repair actions, and 0-OpenProcess Win32 probe (Layer 4).

pub mod actions;
pub mod checks;
pub mod conflicts;
pub mod diag_log;
pub mod models;
pub mod report_export;
pub mod win32_probe;

pub use actions::{run_doctor_action, run_doctor_action_with_backend};
pub use checks::{
    DiagnosticOptions, run_diagnostics, run_diagnostics_with_env, run_diagnostics_with_options,
    run_diagnostics_with_probe, run_diagnostics_with_runtime,
};
pub use diag_log::RotatingDiagLog;
pub use models::{
    CheckStatus, DiagnosticCheck, DiagnosticReport, DoctorActionId, DoctorActionResult,
    DoctorAudioEndpoint, RuntimeDiagnosticContext,
};
pub use report_export::{
    export_json, export_markdown, export_support_bundle, export_support_bundle_with_passport,
};
pub use win32_probe::{
    DiagnosticEnv, DoctorActionBackend, Win32DiagnosticEnv, Win32DoctorActionBackend,
    Win32ProcessWindowProbe, is_service_registered_ro, open_ms_settings_uri,
    query_tcp_listener_owners, query_tcp_listener_ports, query_windows_build_number,
};
