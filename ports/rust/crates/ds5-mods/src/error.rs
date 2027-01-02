//! Domain errors for DSX UDP bridge, Mod Hub catalogs, downloads, and installer transactions.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Actionable domain error codes preserved end-to-end (QW-UI-04, BUG-011/012, SEC-001/002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ModOpErrorCode {
    ModNotStaged,
    GameNotFound,
    ModNotFound,
    BackupCorrupt,
    ModNotInstalled,
    RollbackDriftDetected,
    UnpinnedModDownload,
    CuratedModCollision,
    DependencyCycle,
    BundleTooLarge,
    ManualStepRequired,
    BundleInstallFailed,
}

/// Detailed, Zero-PII report returned when a multi-mod bundle transaction fails and unwinds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleFailureReport {
    pub target_mod_id: String,
    pub failed_mod_id: String,
    pub step_index: usize,
    pub cause_code: Option<ModOpErrorCode>,
    pub cause: String,
    /// Mod IDs rolled back in exact reverse execution order (most recently installed first).
    pub rolled_back_mod_ids: Vec<String>,
    pub rollback_complete: bool,
    pub rollback_errors: Vec<String>,
}

impl fmt::Display for BundleFailureReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "bundle install for '{}' failed at step {} ('{}'): {}; rolled back {} step(s) (complete={})",
            self.target_mod_id,
            self.step_index,
            self.failed_mod_id,
            self.cause,
            self.rolled_back_mod_ids.len(),
            self.rollback_complete
        )?;
        if !self.rollback_errors.is_empty() {
            write!(f, "; rollback errors: {}", self.rollback_errors.join("; "))?;
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum ModsError {
    #[error("safety violation: {0}")]
    Safety(#[from] ds5_safety::SafetyError),

    #[error("protocol violation: {0}")]
    Protocol(#[from] ds5_protocol::ProtocolError),

    #[error("invalid DSX packet: {0}")]
    InvalidDsxPacket(String),

    #[error("network I/O error: {0}")]
    Io(String),

    #[error("mod hub error: {0}")]
    ModHub(String),

    #[error("mod dependency cycle detected: {}", .0.join(" -> "))]
    DependencyCycle(Vec<String>),

    #[error("{0}")]
    BundleInstallFailed(Box<BundleFailureReport>),

    #[error("[{code:?}] {message}")]
    Typed {
        code: ModOpErrorCode,
        message: String,
        backup_intact: bool,
    },
}

impl ModsError {
    pub fn typed(code: ModOpErrorCode, message: impl Into<String>, backup_intact: bool) -> Self {
        Self::Typed {
            code,
            message: message.into(),
            backup_intact,
        }
    }

    pub fn error_code(&self) -> Option<ModOpErrorCode> {
        match self {
            Self::Typed { code, .. } => Some(*code),
            Self::DependencyCycle(_) => Some(ModOpErrorCode::DependencyCycle),
            Self::BundleInstallFailed(report) => Some(
                report
                    .cause_code
                    .unwrap_or(ModOpErrorCode::BundleInstallFailed),
            ),
            _ => None,
        }
    }

    pub fn bundle_failure(&self) -> Option<&BundleFailureReport> {
        match self {
            Self::BundleInstallFailed(report) => Some(report.as_ref()),
            _ => None,
        }
    }
}
