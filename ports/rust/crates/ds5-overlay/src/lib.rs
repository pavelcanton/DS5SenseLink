#![forbid(unsafe_code)]

//! Opt-in loopback-only OBS Browser Source overlay server (Layer 4).

pub mod assets;
pub mod server;

pub use server::{
    DEFAULT_OVERLAY_PORT, MAX_WS_CLIENTS, OverlayError, OverlayServerHandle, OverlayStatus,
    VALID_OVERLAY_LANGS, VALID_OVERLAY_LAYOUTS, VALID_OVERLAY_SECTIONS, VALID_OVERLAY_THEMES,
    build_overlay_url, format_overlay_url, snapshot_to_overlay_json,
};
