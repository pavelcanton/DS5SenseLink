#![forbid(unsafe_code)]

//! Pure byte-level Sony DualSense, DualSense Edge, and read-only DS5Dongle HID protocol (Layer 0).
//!
//! Zero OS dependencies, zero I/O, zero `unsafe`. Enforces the Trigger Opcode Firewall
//! (`0xFC`..=`0xFE` and deprecated legacy opcodes unconditionally blocked).

pub mod calibration;
pub mod constants;
pub mod crc32;
pub mod error;
pub mod hardware;
pub mod recipes;
pub mod reports;
pub mod triggers;

pub use error::ProtocolError;
