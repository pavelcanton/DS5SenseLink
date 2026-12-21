//! Domain errors for DSX UDP bridge, Mod Hub catalogs, downloads, and installer transactions.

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
            _ => None,
        }
    }
}
