use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SafetyError {
    #[error("forbidden port {0} (reserved for local USB/IP / RuDesktop isolation)")]
    ForbiddenPort(u16),

    #[error("non-loopback bind host rejected: {0}")]
    NonLoopbackHost(String),

    #[error("SSRF blocked non-global IP target: {0}")]
    NonGlobalIp(String),

    #[error("unsafe or non-allowlisted URL: {0}")]
    UnsafeUrl(String),

    #[error("unsafe filesystem path: {0}")]
    UnsafePath(String),

    #[error("reparse point / symlink / NTFS junction refused: {0}")]
    ReparsePointRefused(String),

    #[error("ZIP security violation: {0}")]
    ZipViolation(String),

    #[error("I/O error: {0}")]
    Io(String),
}
