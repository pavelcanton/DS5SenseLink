#![forbid(unsafe_code)]

//! Full CLI definitions and typed exit-code error contracts for DS5SenseLink v1.0
//! (`CONCURRENCY-015`, `QW-FEAT-02`, preserving deprecated v0.8.3 compatibility aliases).

use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use ds5_audio::ChannelTestTarget;
use ds5_core::BackupImportMode;
use ds5_gui::RendererChoice;
use ds5_protocol::triggers::TriggerSide;
use ds5_safety::pii::scrub_pii;
use ds5_transport::ConnectionMode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// Semantic exit code classification for Stream Deck, Playnite, and automation scripts (`QW-FEAT-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliExitKind {
    /// Exit 1: Runtime, hardware, or engine failure (or `doctor` with `fail_count > 0`).
    RuntimeError,
    /// Exit 2: CLI parse error, invalid argument, or forbidden port `3240` rejection.
    InvalidArgs,
    /// Exit 3: Running daemon unreachable or Named Pipe IPC timed out (without `--soft-fail`).
    DaemonUnreachable,
}

impl CliExitKind {
    pub fn exit_code(self) -> ExitCode {
        match self {
            Self::RuntimeError => ExitCode::from(1),
            Self::InvalidArgs => ExitCode::from(2),
            Self::DaemonUnreachable => ExitCode::from(3),
        }
    }

    pub fn error_code_str(self) -> &'static str {
        match self {
            Self::RuntimeError => "runtime_error",
            Self::InvalidArgs => "invalid_argument",
            Self::DaemonUnreachable => "daemon_unreachable",
        }
    }
}

/// Structured CLI error preserving semantic exit codes and `ctl --json` stdout formatting (`QW-FEAT-02`).
#[derive(Debug, Clone)]
pub struct CliError {
    pub kind: CliExitKind,
    pub error_code: &'static str,
    pub message: String,
    pub json_already_emitted: bool,
}

impl CliError {
    pub fn invalid_arg(msg: impl Into<String>) -> Self {
        Self {
            kind: CliExitKind::InvalidArgs,
            error_code: "invalid_argument",
            message: scrub_pii(&msg.into()),
            json_already_emitted: false,
        }
    }

    pub fn forbidden_port(msg: impl Into<String>) -> Self {
        Self {
            kind: CliExitKind::InvalidArgs,
            error_code: "forbidden_port",
            message: scrub_pii(&msg.into()),
            json_already_emitted: false,
        }
    }

    pub fn daemon_unreachable(msg: impl Into<String>) -> Self {
        Self {
            kind: CliExitKind::DaemonUnreachable,
            error_code: "daemon_unreachable",
            message: scrub_pii(&msg.into()),
            json_already_emitted: false,
        }
    }

    pub fn runtime(msg: impl Into<String>) -> Self {
        Self {
            kind: CliExitKind::RuntimeError,
            error_code: "runtime_error",
            message: scrub_pii(&msg.into()),
            json_already_emitted: false,
        }
    }

    pub fn with_json_emitted(mut self) -> Self {
        self.json_already_emitted = true;
        self
    }

    pub fn to_json_envelope(&self) -> Value {
        json!({
            "schema_version": CLI_JSON_SCHEMA_VERSION,
            "ok": false,
            "error_code": self.error_code,
            "message": self.message,
            "data": Value::Null,
        })
    }
}

/// Standard JSON envelope emitted by `ctl --json` across all success and error paths (`QW-FEAT-02`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CtlJsonEnvelope {
    pub schema_version: u32,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub message: String,
    #[serde(default)]
    pub data: Value,
}

/// DualSense controller wire transport mode (`usb` or `bluetooth`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WireModeArg {
    /// Direct USB 2.0 HID + 4-channel WASAPI PCM audio haptics.
    Usb,
    /// Bluetooth Classic HID (`0x31` output + `0x32` 3 kHz TLV haptics).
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

/// Adaptive trigger actuator target side (`left` = L2, `right` = R2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SideArg {
    /// Left adaptive trigger (L2).
    Left,
    /// Right adaptive trigger (R2).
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

/// Native Studio graphics backend selection (`auto`, `wgpu`, `glow`, or `software`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum RendererArg {
    /// Automatically try `wgpu` DX12, then OpenGL `glow`, then WARP software fallback.
    #[default]
    Auto,
    /// DirectX 12 / Vulkan hardware backend via `wgpu`.
    Wgpu,
    /// OpenGL 3.3+ backend via `glow`.
    Glow,
    /// CPU / Direct3D WARP software rasterizer fallback.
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

/// Configuration backup import merge strategy (`merge` or `replace`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum BackupModeArg {
    /// Merge imported profiles and auto-chains with existing user profiles.
    #[default]
    Merge,
    /// Replace existing custom disk profiles and auto-chains with the backup set.
    Replace,
}

impl From<BackupModeArg> for BackupImportMode {
    fn from(value: BackupModeArg) -> Self {
        match value {
            BackupModeArg::Merge => Self::Merge,
            BackupModeArg::Replace => Self::Replace,
        }
    }
}

/// Audio / haptics channel test target (`front-left`, `front-right`, `haptic-left`, `haptic-right`, `all`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ChannelTestTargetArg {
    /// Front-left speaker / headphone channel (USB 4-ch only).
    FrontLeft,
    /// Front-right speaker / headphone channel (USB 4-ch only).
    FrontRight,
    /// Left voice-coil haptic actuator (USB 4-ch or Bluetooth `0x32`).
    HapticLeft,
    /// Right voice-coil haptic actuator (USB 4-ch or Bluetooth `0x32`).
    HapticRight,
    /// Sequential sweep across all audio and voice-coil haptic channels.
    All,
}

impl ChannelTestTargetArg {
    pub fn as_kebab(self) -> &'static str {
        match self {
            Self::FrontLeft => "front-left",
            Self::FrontRight => "front-right",
            Self::HapticLeft => "haptic-left",
            Self::HapticRight => "haptic-right",
            Self::All => "all",
        }
    }
}

impl From<ChannelTestTargetArg> for ChannelTestTarget {
    fn from(value: ChannelTestTargetArg) -> Self {
        match value {
            ChannelTestTargetArg::FrontLeft => Self::FrontLeft,
            ChannelTestTargetArg::FrontRight => Self::FrontRight,
            ChannelTestTargetArg::HapticLeft => Self::HapticLeft,
            ChannelTestTargetArg::HapticRight => Self::HapticRight,
            ChannelTestTargetArg::All => Self::All,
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
    /// Launch with the deterministic Mock DualSense simulator (no physical controller required).
    #[arg(long)]
    pub mock: bool,

    /// Print complete offline OSS NOTICE & Third-Party Licenses and exit.
    #[arg(long, global = true)]
    pub licenses: bool,

    /// Enable verbose Zero-PII debug diagnostics on stderr and `diag_tail.log`.
    #[arg(long, global = true)]
    pub debug_log: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Launch DS5SenseLink native Studio & background runtime.
    Serve {
        /// Use deterministic Mock DualSense simulator instead of physical USB/Bluetooth hardware.
        #[arg(long)]
        mock: bool,
        /// Preferred wire transport mode (`usb` or `bluetooth`).
        #[arg(long, value_enum, default_value_t = WireModeArg::Usb)]
        wire_mode: WireModeArg,
        /// Run background engine and Named Pipe IPC without opening a GUI or tray window.
        #[arg(long)]
        headless: bool,
        /// Start minimized to the Windows System Tray with zero GPU allocation until opened.
        #[arg(long)]
        minimized: bool,
        /// Enable the live Windows System Tray icon and quick context menu.
        #[arg(long)]
        tray: bool,
        /// Start the opt-in loopback OBS Browser Source overlay HTTP/WebSocket server.
        #[arg(long)]
        overlay: bool,
        /// Loopback TCP port for the OBS Browser Source overlay (overrides `settings.overlay_port`; port 3240 blocked).
        #[arg(long)]
        overlay_port: Option<u16>,
        /// Enable opt-in `RegisterHotKey` shortcuts (zero `WH_KEYBOARD_LL` hooks).
        #[arg(long)]
        hotkeys: bool,
        /// Graphics backend override: `auto` (`wgpu`->`glow`->WARP), `wgpu`, `glow`, or `software`.
        #[arg(long, value_enum, default_value_t = RendererArg::Auto)]
        renderer: RendererArg,
        /// Optional custom Named Pipe suffix (alphanumeric/`_`/`-`, <=48 chars, scoped to user SID).
        #[arg(long, hide = true)]
        pipe_name: Option<String>,
        /// Deprecated v0.8.3 loopback host compatibility flag (must be `127.0.0.1` or `localhost`).
        #[arg(long, default_value = "127.0.0.1", hide = true)]
        host: String,
        /// Deprecated v0.8.3 overlay port alias (port 3240 blocked).
        #[arg(long, hide = true)]
        port: Option<u16>,
        /// Deprecated v0.8.3 compatibility no-op flag.
        #[arg(long, hide = true)]
        no_browser: bool,
        /// Deprecated v0.8.3 compatibility no-op flag.
        #[arg(long, hide = true)]
        app_window: bool,
        /// Deprecated v0.8.3 compatibility no-op flag.
        #[arg(long, hide = true)]
        browser: bool,
    },
    /// Sub-millisecond Named Pipe IPC remote control for Stream Deck, Playnite, and scripts.
    Ctl {
        /// Emit a single structured JSON envelope on stdout for both success and error responses.
        #[arg(long, global = true)]
        json: bool,
        /// Exit with code 0 instead of 3 when the DS5SenseLink daemon is not running (Stream Deck / Playnite hook friendly).
        #[arg(long, global = true)]
        soft_fail: bool,
        /// End-to-end Named Pipe IPC deadline in milliseconds (`100..=120000`).
        #[arg(long, global = true, default_value_t = 5_000)]
        timeout_ms: u64,
        /// Optional custom Named Pipe suffix (alphanumeric/`_`/`-`, <=48 chars, scoped to user SID).
        #[arg(long, global = true, hide = true)]
        pipe_name: Option<String>,
        /// Deprecated v0.8.3 loopback host compatibility flag (must be `127.0.0.1` or `localhost`).
        #[arg(long, global = true, default_value = "127.0.0.1", hide = true)]
        host: String,
        /// Optional loopback port override for `overlay on`, `dsu start`, or `dsx start` (port 3240 blocked).
        #[arg(long, hide = true)]
        port: Option<u16>,
        #[command(subcommand)]
        action: CtlAction,
    },
    /// Run read-only Windows System Doctor diagnostics (Zero-PII).
    Doctor {
        /// Print the full `DiagnosticReport` as pretty-formatted JSON.
        #[arg(long)]
        json: bool,
        /// Print the `DiagnosticReport` as a GitHub-Flavored Markdown table.
        #[arg(long)]
        markdown: bool,
        /// Export a Zero-PII diagnostic `support_bundle.zip` into the user data directory.
        #[arg(long)]
        bundle: bool,
    },
    /// List connected Sony DualSense / Edge HID devices and passive read-only DS5Dongle status.
    ProbeHid,
    /// Encode and send a safe adaptive trigger preset with HEX wire output.
    TriggerTest {
        /// Official trigger preset identifier (e.g. `heavy_rifle`, `fps_hair_trigger`, `bow_draw`, `off`).
        #[arg(long, default_value = "heavy_rifle")]
        preset: String,
        /// Target trigger actuator (`left` or `right`).
        #[arg(long, value_enum, default_value_t = SideArg::Right)]
        side: SideArg,
        /// Run against the deterministic Mock DualSense transport instead of physical hardware.
        #[arg(long)]
        mock: bool,
        /// Wire report framing (`usb` 48-byte `0x02` or `bluetooth` 78-byte `0x31` + CRC-32).
        #[arg(long, value_enum, default_value_t = WireModeArg::Usb)]
        wire_mode: WireModeArg,
    },
    /// Sync Games & Mods catalogs from the pinned upstream GitHub HTTPS repository.
    SyncCatalogs,
    /// Configure Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` autostart entry.
    Autostart {
        #[command(subcommand)]
        action: AutostartAction,
    },
    /// Print offline bundled `LICENSE`, `NOTICE`, and `THIRD_PARTY_LICENSES.txt`.
    Licenses,
    /// Hidden deterministic batch evaluator for Dual-Run Differential Oracle QA.
    #[command(hide = true)]
    Oracle {
        /// Optional JSON batch file path (reads from stdin when omitted or `-`).
        #[arg(long)]
        input: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AutostartAction {
    /// Enable Windows login autostart (`serve --tray --minimized`).
    On {
        /// Auto-start the loopback OBS Browser Source overlay on login.
        #[arg(long)]
        overlay: bool,
        /// Loopback TCP port for OBS overlay on login (port 3240 blocked).
        #[arg(long, visible_alias = "port", default_value_t = 8765)]
        overlay_port: u16,
    },
    /// Remove the Windows login autostart registry value.
    Off,
    /// Query whether Windows login autostart is currently enabled.
    Status,
}

#[derive(Debug, Subcommand)]
pub enum CtlAction {
    /// Query live daemon, controller, profile, yield, haptics, and overlay status.
    Status,
    /// Query DualSense battery percentage, charging state, and USB power status.
    Battery,
    /// List or select active DualSense profiles.
    Profile {
        #[command(subcommand)]
        sub: ProfileCtl,
    },
    /// Apply an adaptive trigger preset or run immediate Panic Reset (`disarm`).
    Trigger {
        #[command(subcommand)]
        sub: TriggerCtl,
    },
    /// Control Simple Mode Easy presets (`auto`, `fps`, `race`, `story`, `eco`) or UI mode.
    Easy {
        #[command(subcommand)]
        sub: EasyCtl,
    },
    /// Manually pause bridge output and yield the controller to native games.
    Pause,
    /// Clear manual pause and resume active DualSense profile output.
    Resume,
    /// Toggle manual pause state (independently of automatic native-game yield).
    TogglePause,
    /// Poll Named Pipe IPC until the DS5SenseLink daemon is ready or timeout expires.
    WaitReady {
        /// Maximum wait time in seconds (`1..=120`).
        #[arg(long, default_value_t = 10)]
        timeout_s: u64,
    },
    /// Build a validated loopback OBS Browser Source `/overlay` URL.
    OverlayUrl {
        /// Visual theme (`dark`, `light`, `glass`, `minimal`, `esports`, `chroma`).
        #[arg(long, default_value = "dark")]
        theme: String,
        /// Widget layout (`full`, `compact`, `minimal`, `bar`, `strip`).
        #[arg(long, default_value = "full")]
        layout: String,
        /// Overlay UI language (`ru` or `en`).
        #[arg(long, default_value = "ru")]
        lang: String,
        /// Optional comma-separated overlay sections (`triggers,haptics,gyro,battery,pad`).
        #[arg(long)]
        show: Option<String>,
        /// Include active foreground game executable badge (`show_exe=1`).
        #[arg(long)]
        show_exe: bool,
    },
    /// Hot-start, hot-stop, or inspect the loopback OBS Browser Source overlay server.
    Overlay {
        #[command(subcommand)]
        sub: OverlayCtl,
    },
    /// Run read-only System Doctor diagnostics via the live daemon context.
    Doctor,
    /// Gracefully disarm triggers and stop the running DS5SenseLink daemon.
    Stop,
    /// Alias for `stop`: gracefully disarm triggers and shut down the running daemon.
    Shutdown,
    /// Apply a shareable `DSB1:` / `DSB2:` adaptive trigger recipe string.
    Recipe {
        #[command(subcommand)]
        sub: RecipeCtl,
    },
    /// Start, stop, or toggle live Audio-to-Haptics streaming.
    Haptics {
        #[command(subcommand)]
        sub: ToggleCtl,
    },
    /// Enable or disable automatic native-DualSense game yield detection.
    Yield {
        #[command(subcommand)]
        sub: OnOffCtl,
    },
    /// Start or stop the loopback Cemuhook DSU motion server (default UDP `26760`).
    Dsu {
        #[command(subcommand)]
        sub: StartStopCtl,
    },
    /// Start or stop the loopback DSX UDP mod bridge server (default UDP `6969`).
    Dsx {
        #[command(subcommand)]
        sub: StartStopCtl,
    },
    /// Disarm triggers, close HID, and programmatically disconnect Bluetooth ACL link (never unpairs).
    BtDisconnect,
    /// Run a bounded 4-channel USB or Bluetooth `0x32` audio/haptics channel test.
    ChannelTest {
        /// Target channel (`front-left`, `front-right`, `haptic-left`, `haptic-right`, `all`).
        #[arg(value_enum)]
        target: ChannelTestTargetArg,
    },
    /// Query or toggle Windows `HKCU\...\Run` login autostart (current executable only).
    Autostart {
        #[command(subcommand)]
        sub: CtlAutostartSub,
    },
    /// Query or live-reload opt-in Win32 `RegisterHotKey` global shortcuts.
    Hotkeys {
        #[command(subcommand)]
        sub: HotkeysCtl,
    },
    /// Enable or disable the DualSense hardware haptic low-pass filter (`haptic_lpf`).
    HapticLpf {
        #[command(subcommand)]
        sub: OnOffCtl,
    },
    /// Plan or transactionally install Mod Hub dependency bundles.
    Mod {
        #[command(subcommand)]
        sub: ModCtl,
    },
    /// Select active Multi-Pad controller slot (`0..=3` for P1..P4).
    Slot {
        #[command(subcommand)]
        sub: SlotCtl,
    },
    /// Export or import Zero-PII JSON configuration backups.
    Backup {
        #[command(subcommand)]
        sub: BackupCtl,
    },
    /// Focus or open the native DS5SenseLink Studio window.
    Show,
}

#[derive(Debug, Subcommand)]
pub enum ProfileCtl {
    /// List all available built-in and custom profile IDs.
    List,
    /// Activate a profile by its slug ID (e.g. `default`, `fps_shooter`, `racing_sim`).
    Select {
        /// Target profile ID slug.
        id: String,
    },
    /// Snapshot current manual triggers, LEDs, and haptic LPF into an existing user-editable profile.
    SaveCurrent {
        /// Target custom profile ID slug (built-in profiles are read-only).
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum CtlAutostartSub {
    /// Query whether Windows HKCU Run login autostart is currently enabled.
    Status,
    /// Enable Windows HKCU Run login autostart for the current executable.
    On,
    /// Disable Windows HKCU Run login autostart.
    Off,
}

#[derive(Debug, Subcommand)]
pub enum HotkeysCtl {
    /// Query live global hotkey bindings and OS `RegisterHotKey` registration status.
    Status,
    /// Update global hotkey settings and live-reload OS `RegisterHotKey` registrations.
    Set {
        /// Enable or disable global hotkeys (`true` or `false`).
        #[arg(long)]
        enabled: Option<bool>,
        /// Modifier-required shortcut combo for cycling presets (e.g. `Ctrl+Alt+F9`).
        #[arg(long)]
        cycle: Option<String>,
        /// Modifier-required shortcut combo for toggling manual pause (e.g. `Ctrl+Alt+F10`).
        #[arg(long)]
        pause: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ModCtl {
    /// Compute a cycle-safe topological dependency install plan for a catalog mod.
    Plan {
        /// Target catalog mod ID (e.g. `oldkrab_rdr2_dualsense`).
        mod_id: String,
    },
    /// Transactionally install a mod and its dependencies with automatic reverse rollback on failure.
    InstallBundle {
        /// Target catalog mod ID.
        mod_id: String,
        /// Target catalog game ID (e.g. `rdr2`).
        #[arg(long)]
        game_id: String,
        /// Target game installation directory (refuses system directories and symlinks).
        #[arg(long)]
        game_dir: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum TriggerCtl {
    /// Apply a named trigger preset onto L2 or R2 (accepts positional `<PRESET>` or `--preset <PRESET>`).
    Apply {
        /// Positional trigger preset name (e.g. `heavy_rifle`, `fps_hair_trigger`, `bow_draw`, `off`).
        #[arg(value_name = "PRESET", required_unless_present = "preset_flag")]
        preset: Option<String>,
        /// Flag alias `--preset <PRESET>` for Stream Deck / Playnite scripts.
        #[arg(long = "preset", value_name = "PRESET", conflicts_with = "preset")]
        preset_flag: Option<String>,
        /// Target trigger side (`left` or `right`).
        #[arg(long, value_enum, default_value_t = SideArg::Right)]
        side: SideArg,
    },
    /// Atomic Panic Reset: clear all active trigger/haptics layers and disarm L2/R2 + rumble to OFF.
    Disarm,
}

#[derive(Debug, Subcommand)]
pub enum EasyCtl {
    /// Activate a Simple Mode Easy preset (`auto`, `fps`, `race` [`racing`], `story`, `eco` [`silent`]).
    Preset {
        /// Preset name: `auto`, `fps`, `race` (or `racing`), `story`, `eco` (or `silent`).
        name: String,
    },
    /// Cycle to the next Simple Mode Easy preset (`auto -> fps -> race -> story -> eco -> auto`).
    Cycle,
    /// Switch Studio UI layout mode (`simple` or `pro`).
    Mode {
        /// Target UI mode (`simple` or `pro`).
        mode: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum OverlayCtl {
    /// Hot-start the loopback OBS Browser Source overlay server.
    On {
        /// Loopback TCP port (`0` for OS-assigned ephemeral port; port 3240 blocked).
        #[arg(long = "overlay-port", visible_alias = "port", alias = "bind-port")]
        overlay_port: Option<u16>,
    },
    /// Stop the OBS Browser Source overlay server and close all listening sockets.
    Off,
    /// Query whether the OBS Browser Source overlay server is running and its bound port.
    Status,
}

#[derive(Debug, Subcommand)]
pub enum RecipeCtl {
    /// Decode and apply a `DSB1:` or `DSB2:` shareable recipe code.
    Apply {
        /// Recipe string starting with `DSB1:` or `DSB2:`.
        code: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ToggleCtl {
    /// Start streaming.
    Start,
    /// Stop streaming.
    Stop,
    /// Toggle streaming state.
    Toggle,
}

#[derive(Debug, Subcommand)]
pub enum OnOffCtl {
    /// Enable feature.
    On,
    /// Disable feature.
    Off,
}

#[derive(Debug, Subcommand)]
pub enum StartStopCtl {
    /// Start loopback UDP server on the default or specified port (port 3240 blocked).
    Start {
        /// Loopback UDP port override (aliases: `--port`, `--dsu-port`, `--udp-port`; port 3240 blocked).
        #[arg(
            long = "bind-port",
            visible_alias = "port",
            alias = "dsu-port",
            alias = "udp-port"
        )]
        bind_port: Option<u16>,
    },
    /// Stop loopback UDP server.
    Stop,
}

#[derive(Debug, Subcommand)]
pub enum SlotCtl {
    /// Select active Multi-Pad slot index (`0` = P1, `1` = P2, `2` = P3, `3` = P4).
    Select {
        /// Zero-based controller slot index (`0..=3`).
        index: usize,
    },
}

#[derive(Debug, Subcommand)]
pub enum BackupCtl {
    /// Export a Zero-PII configuration backup JSON payload (optionally writing atomically to `--file`).
    Export {
        /// Optional destination `.json` file path (refuses symlinks/reparse points and reserved device names).
        #[arg(long, short = 'f')]
        file: Option<String>,
    },
    /// Import a Zero-PII configuration backup from positional `<BACKUP_JSON>`, `--file <PATH>`, or `--file -` (stdin).
    Import {
        /// Inline JSON backup payload (omit when using `--file <PATH>` or `--file -` for >32 KiB backups).
        #[arg(value_name = "BACKUP_JSON", required_unless_present = "file")]
        payload_json: Option<String>,
        /// Path to backup JSON file, or `-` to read bounded JSON from stdin (bypasses Windows 32 KiB CLI limit).
        #[arg(long, short = 'f', conflicts_with = "payload_json")]
        file: Option<String>,
        /// Import merge policy (`merge` preserves unreferenced profiles; `replace` prunes unreferenced custom profiles).
        #[arg(long, value_enum, default_value_t = BackupModeArg::Merge)]
        mode: BackupModeArg,
    },
}
