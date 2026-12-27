#![forbid(unsafe_code)]

//! Errors for telemetry receivers, shared memory, and DSU motion server.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum TelemetryError {
    #[error("safety validation failed: {0}")]
    Safety(#[from] ds5_safety::SafetyError),

    #[error("invalid packet or parameter: {0}")]
    InvalidPacket(String),

    #[error("CRC-32 mismatch in DSU packet")]
    CrcMismatch,

    #[error("network I/O error: {0}")]
    Io(String),
}
