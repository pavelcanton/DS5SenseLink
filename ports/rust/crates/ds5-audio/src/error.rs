#![deny(unsafe_code)]

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AudioError {
    #[error("invalid audio configuration: {0}")]
    InvalidConfig(String),

    #[error("per-process loopback denied (PPL / anti-cheat E_ACCESSDENIED) for pid {0}")]
    AccessDenied(u32),

    #[error("audio device unavailable or invalidated: {0}")]
    DeviceUnavailable(String),

    #[error("WASAPI / COM error: {0}")]
    Wasapi(String),
}
