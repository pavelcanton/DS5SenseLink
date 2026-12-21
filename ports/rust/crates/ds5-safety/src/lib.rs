//! Zero-PII scrubber, fail-closed filesystem/reparse/Zip-Slip guard, and SSRF/port-3240 safety (Layer 0).

pub mod error;
pub mod net;
pub mod paths;
pub mod pii;
pub mod reparse;
pub mod zip_guard;

pub use error::SafetyError;
