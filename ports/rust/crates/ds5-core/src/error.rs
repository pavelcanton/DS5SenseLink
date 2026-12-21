//! Domain errors for the DS5SenseLink core application engine.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid identifier or parameter: {0}")]
    InvalidInput(String),

    #[error("profile not found: {0}")]
    ProfileNotFound(String),

    #[error("protocol violation: {0}")]
    Protocol(#[from] ds5_protocol::ProtocolError),

    #[error("safety guard rejected operation: {0}")]
    Safety(#[from] ds5_safety::SafetyError),

    #[error("transport error: {0}")]
    Transport(#[from] ds5_transport::TransportError),

    #[error("audio error: {0}")]
    Audio(#[from] ds5_audio::AudioError),

    #[error("telemetry error: {0}")]
    Telemetry(#[from] ds5_telemetry::TelemetryError),

    #[error("mod bridge error: {0}")]
    Mods(#[from] ds5_mods::ModsError),

    #[error("persistence error: {0}")]
    Storage(String),

    #[error("engine channel closed")]
    EngineClosed,
}
