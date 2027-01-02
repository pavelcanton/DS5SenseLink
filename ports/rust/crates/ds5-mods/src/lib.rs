#![forbid(unsafe_code)]

//! DSX Legacy UDP mod bridge, Mod Hub catalogs, SSRF-pinned rustls downloader, 9-launcher scanner,
//! and atomic Mod Installer TX with 1-click rollback (Layer 2).

pub mod bundle;
pub mod catalog;
pub mod downloader;
pub mod dsx_codec;
pub mod dsx_udp;
pub mod error;
mod fs_atomic;
pub mod http_safe;
pub mod installer;
pub mod scanners;

pub use bundle::{
    BundleInstallReport, BundleStepResult, MAX_BUNDLE_STEPS, ModInstallPlan, ModInstallStep,
    build_install_plan, build_install_plan_from_entries, is_entry_auto_downloadable,
    is_nexusmods_entry,
};
pub use catalog::{
    CatalogGame, CatalogManager, CatalogSyncReport, ModCatalogEntry, merge_user_mods,
    resolve_mod_page_url, resolve_repo_page_url, sanitize_mod_id, sync_catalogs_from_github,
};
pub use downloader::{DEFAULT_MAX_DOWNLOAD_BYTES, ModDownloader, StagedModRecord};
pub use dsx_codec::{
    DsxDecodedPacket, DsxInstructionType, build_dsx_status_reply, decode_dsx_packet,
    prevalidate_base64_wav, translate_dsx_trigger,
};
pub use dsx_udp::{
    DEFAULT_DSX_UDP_PORT, DsxAudioSink, DsxServerCallbacks, DsxUdpServer, DsxUdpStatus,
    DsxWiretapEvent,
};
pub use error::{BundleFailureReport, ModOpErrorCode, ModsError};
pub use http_safe::{
    ALLOWED_HTTPS_HOSTS, HttpFetcher, HttpResponse, SafeRustlsFetcher,
    is_floating_latest_release_url, validate_allowlisted_https_url, validate_redirect_chain,
};
pub use installer::{InstalledModManifest, ModHealthStatus, ModInstaller, PendingTxRecord};
pub use scanners::{DetectedGameInstall, parse_steam_library_folders, scan_installed_games};
