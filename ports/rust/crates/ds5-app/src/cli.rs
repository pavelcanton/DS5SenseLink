//! Full CLI definitions for DS5SenseLink v1.0 (preserving deprecated v0.8.3 compatibility aliases).

use clap::{Parser, Subcommand, ValueEnum};
use ds5_gui::RendererChoice;
use ds5_protocol::triggers::TriggerSide;
use ds5_transport::ConnectionMode;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum WireModeArg {
    Usb,
    Bluetooth,
}

impl From<WireModeArg> for ConnectionMode {
    fn from(value: WireModeArg) -> Self {
        match value {
            WireModeArg::Usb => Self::Usb,
            WireModeArg::Bluetooth => Self::Bluetooth,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SideArg {
    Left,
    Right,
}

impl From<SideArg> for TriggerSide {
    fn from(value: SideArg) -> Self {
        match value {
            SideArg::Left => Self::Left,
            SideArg::Right => Self::Right,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, ValueEnum)]
pub enum RendererArg {
    #[default]
    Auto,
    Wgpu,
    Glow,
    Software,
}

impl From<RendererArg> for RendererChoice {
    fn from(value: RendererArg) -> Self {
        match value {
            RendererArg::Auto => Self::Auto,
            RendererArg::Wgpu => Self::Wgpu,
            RendererArg::Glow => Self::Glow,
            RendererArg::Software => Self::Software,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "DS5SenseLink",
    version,
    about = "DS5SenseLink v1.0 — Pure Native Rust DualSense PC Adapter, Trigger Lab & Haptics Studio"
)]
pub struct Cli {
    /// Print complete offline OSS NOTICE & Third-Party Licenses and exit.
    #[arg(long, global = true)]
    pub licenses: bool,

    /// Enable verbose debug tracing diagnostics (Zero-PII).
    #[arg(long, global = true)]
    pub debug_log: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Launch DS5SenseLink native Studio & background runtime.
    Serve {
        #[arg(long)]
        mock: bool,
        #[arg(long, value_enum, default_value_t = WireModeArg::Usb)]
        wire_mode: WireModeArg,
        #[arg(long)]
        headless: bool,
        #[arg(long)]
        minimized: bool,
        #[arg(long)]
        tray: bool,
        #[arg(long)]
        overlay: bool,
        #[arg(long, default_value_t = 8765)]
        overlay_port: u16,
        #[arg(long)]
        hotkeys: bool,
        /// Graphics backend override: auto (wgpu->glow->WARP), wgpu, glow, or software.
        #[arg(long, value_enum, default_value_t = RendererArg::Auto)]
        renderer: RendererArg,
        /// Optional custom Named Pipe suffix (for isolated multi-instance testing).
        #[arg(long, hide = true)]
        pipe_name: Option<String>,
        // Deprecated v0.8.3 CLI compatibility aliases (still enforce loopback + port != 3240)
        #[arg(long, default_value = "127.0.0.1", hide = true)]
        host: String,
        #[arg(long, hide = true)]
        port: Option<u16>,
        #[arg(long, hide = true)]
        no_browser: bool,
        #[arg(long, hide = true)]
        app_window: bool,
        #[arg(long, hide = true)]
        browser: bool,
    },
    /// Sub-millisecond Named Pipe IPC remote control for Stream Deck, Playnite, and scripts.
    Ctl {
        #[arg(long, global = true)]
        json: bool,
        #[arg(long, global = true, hide = true)]
        pipe_name: Option<String>,
        // Deprecated v0.8.3 compatibility flags (still enforce loopback + port != 3240)
        #[arg(long, global = true, default_value = "127.0.0.1", hide = true)]
        host: String,
        #[arg(long, global = true, hide = true)]
        port: Option<u16>,
        #[command(subcommand)]
        action: CtlAction,
    },
    /// Run read-only Windows System Doctor diagnostics (Zero-PII).
    Doctor {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        markdown: bool,
        /// Export a Zero-PII diagnostic support_bundle.zip into the user data directory.
        #[arg(long)]
        bundle: bool,
    },
    /// List connected Sony DualSense / Edge HID devices and passive DS5Dongle status.
    ProbeHid,
    /// Encode and send a safe trigger preset with HEX wire output.
    TriggerTest {
        #[arg(long, default_value = "heavy_rifle")]
        preset: String,
        #[arg(long, value_enum, default_value_t = SideArg::Right)]
        side: SideArg,
        #[arg(long)]
        mock: bool,
        #[arg(long, value_enum, default_value_t = WireModeArg::Usb)]
        wire_mode: WireModeArg,
    },
    /// Sync Games & Mods catalogs from pinned upstream GitHub HTTPS repository.
    SyncCatalogs,
    /// Configure Windows HKCU Run autostart entry.
    Autostart {
        #[command(subcommand)]
        action: AutostartAction,
    },
    /// Print offline bundled NOTICE and Third-Party Licenses.
    Licenses,
    /// Hidden deterministic batch evaluator for Dual-Run Differential Oracle QA.
    #[command(hide = true)]
    Oracle {
        #[arg(long)]
        input: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AutostartAction {
    On {
        #[arg(long)]
        overlay: bool,
        #[arg(long, default_value_t = 8765)]
        overlay_port: u16,
    },
    Off,
    Status,
}

#[derive(Debug, Subcommand)]
pub enum CtlAction {
    Status,
    Battery,
    Profile {
        #[command(subcommand)]
        sub: ProfileCtl,
    },
    Trigger {
        #[command(subcommand)]
        sub: TriggerCtl,
    },
    Easy {
        #[command(subcommand)]
        sub: EasyCtl,
    },
    Pause,
    Resume,
    TogglePause,
    WaitReady {
        #[arg(long, default_value_t = 10)]
        timeout_s: u64,
    },
    OverlayUrl {
        #[arg(long, default_value = "dark")]
        theme: String,
        #[arg(long, default_value = "full")]
        layout: String,
        #[arg(long, default_value = "ru")]
        lang: String,
        /// Optional comma-separated overlay sections (triggers,haptics,gyro,battery,pad).
        #[arg(long)]
        show: Option<String>,
        /// Include active game executable badge (`show_exe=1`).
        #[arg(long)]
        show_exe: bool,
    },
    Overlay {
        #[command(subcommand)]
        sub: OverlayCtl,
    },
    Doctor,
    Stop,
    Shutdown,
    Recipe {
        #[command(subcommand)]
        sub: RecipeCtl,
    },
    Haptics {
        #[command(subcommand)]
        sub: ToggleCtl,
    },
    Yield {
        #[command(subcommand)]
        sub: OnOffCtl,
    },
    Dsu {
        #[command(subcommand)]
        sub: StartStopCtl,
    },
    Dsx {
        #[command(subcommand)]
        sub: StartStopCtl,
    },
    BtDisconnect,
    Slot {
        #[command(subcommand)]
        sub: SlotCtl,
    },
    Backup {
        #[command(subcommand)]
        sub: BackupCtl,
    },
    Show,
}

#[derive(Debug, Subcommand)]
pub enum ProfileCtl {
    List,
    Select { id: String },
}

#[derive(Debug, Subcommand)]
pub enum TriggerCtl {
    Apply {
        preset: String,
        #[arg(long, value_enum, default_value_t = SideArg::Right)]
        side: SideArg,
    },
    Disarm,
}

#[derive(Debug, Subcommand)]
pub enum EasyCtl {
    Preset { name: String },
    Cycle,
    /// Switch studio UI mode (`simple` or `pro`).
    Mode { mode: String },
}

#[derive(Debug, Subcommand)]
pub enum OverlayCtl {
    On {
        #[arg(long)]
        overlay_port: Option<u16>,
    },
    Off,
    Status,
}

#[derive(Debug, Subcommand)]
pub enum RecipeCtl {
    Apply { code: String },
}

#[derive(Debug, Subcommand)]
pub enum ToggleCtl {
    Start,
    Stop,
    Toggle,
}

#[derive(Debug, Subcommand)]
pub enum OnOffCtl {
    On,
    Off,
}

#[derive(Debug, Subcommand)]
pub enum StartStopCtl {
    Start {
        #[arg(long)]
        bind_port: Option<u16>,
    },
    Stop,
}

#[derive(Debug, Subcommand)]
pub enum SlotCtl {
    Select { index: usize },
}

#[derive(Debug, Subcommand)]
pub enum BackupCtl {
    Export,
    /// Import a JSON configuration backup payload (positional arg distinct from global `--json`).
    Import {
        #[arg(value_name = "BACKUP_JSON")]
        payload_json: String,
    },
}
