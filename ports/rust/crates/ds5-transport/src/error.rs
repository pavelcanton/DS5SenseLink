#![forbid(unsafe_code)]

use ds5_protocol::ProtocolError;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransportError {
    #[error("transport is not connected")]
    NotConnected,

    #[error("device not found: {0}")]
    DeviceNotFound(String),

    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),

    #[error("hardware I/O failed: {0}")]
    Io(String),

    #[error("unsupported operation: {0}")]
    Unsupported(String),

    #[error("operation unsupported in current connection mode")]
    UnsupportedMode,
}
