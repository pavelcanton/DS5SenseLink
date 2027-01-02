//! Dedicated Win32 STA message-pump thread for HiDPI System Tray (`Shell_NotifyIconW` with live
//! `NIM_MODIFY` Zero-PII telemetry, branded resource icon, Quick Presets, Panic Reset, Copy OBS URL,
//! `TaskbarCreated` recovery, and KB135788 `WM_NULL` fix — `QW-FEAT-03`), opt-in custom global hotkeys
//! (`RegisterHotKey` / `WM_HOTKEY`, ZERO `SetWindowsHookExW`), and Windows 10/11 Modern Standby S0 /
//! S3 / Session-Lock / Shutdown disarm barriers (`CONCURRENCY-014`, `HW-010`, `TEST-001`, `TEST-012`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ds5_core::automation::YieldReason;
use ds5_core::{EasyPresetId, EngineHandle, EngineSnapshot};
pub use ds5_gui::HotkeyStatus;
use ds5_overlay::{OverlayServerHandle, OverlayStatus};
use ds5_protocol::reports::BatteryStatus;
use ds5_transport::ConnectionMode;

/// Win32 modifier bit constants (kept portable so pure hotkey parser tests run on all targets).
pub const MOD_ALT_BIT: u32 = 0x0001;
pub const MOD_CONTROL_BIT: u32 = 0x0002;
pub const MOD_SHIFT_BIT: u32 = 0x0004;
pub const MOD_WIN_BIT: u32 = 0x0008;
pub const MOD_NOREPEAT_BIT: u32 = 0x4000;

/// Tray context menu command IDs (`QW-FEAT-03`).
pub const CMD_OPEN: usize = 1001;
pub const CMD_PAUSE: usize = 1002;
pub const CMD_OVERLAY: usize = 1003;
pub const CMD_EXIT: usize = 1004;
pub const CMD_PANIC_RESET: usize = 1005;
pub const CMD_COPY_OBS_URL: usize = 1006;
pub const CMD_BT_DISCONNECT: usize = 1007;
pub const CMD_PRESET_AUTO: usize = 1101;
pub const CMD_PRESET_FPS: usize = 1102;
pub const CMD_PRESET_RACE: usize = 1103;
pub const CMD_PRESET_STORY: usize = 1104;
pub const CMD_PRESET_ECO: usize = 1105;

/// Custom Win32 STA message (`WM_APP + 4`) triggering live `UnregisterHotKey` + `RegisterHotKey` reload.
pub const WM_RELOAD_HOTKEYS: u32 = 0x8000 + 4;

const LOW_BATTERY_WARN_THRESHOLD_PCT: u8 = 15;
const HIGH_BT_JITTER_P95_US: u64 = 18_000;
const WARNING_COOLDOWN: Duration = Duration::from_secs(300);

/// Parses an `AppSettings` hotkey binding string (e.g. `"Ctrl+Alt+F9"`, `"Shift+Ctrl+P"`)
/// into `(modifiers | MOD_NOREPEAT, virtual_key_code)` (`CONCURRENCY-014`).
pub fn parse_hotkey_binding(spec: &str) -> Result<(u32, u32), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return Err("hotkey binding must be 1..=48 characters".into());
    }
    let mut mods = 0u32;
    let mut vk: Option<u32> = None;

    for raw_part in trimmed.split('+') {
        let tok = raw_part.trim().to_ascii_uppercase();
        if tok.is_empty() {
            return Err(format!("empty token in hotkey binding '{trimmed}'"));
        }
        match tok.as_str() {
            "CTRL" | "CONTROL" => mods |= MOD_CONTROL_BIT,
            "ALT" => mods |= MOD_ALT_BIT,
            "SHIFT" => mods |= MOD_SHIFT_BIT,
            "WIN" | "SUPER" | "META" => mods |= MOD_WIN_BIT,
            key => {
                if vk.is_some() {
                    return Err(format!("multiple primary keys in hotkey binding '{trimmed}'"));
                }
                vk = Some(parse_virtual_key(key)?);
            }
        }
    }

    if mods == 0 {
        return Err("global hotkey binding must include at least one modifier (Ctrl/Alt/Shift/Win)".into());
    }
    let Some(key_vk) = vk else {
        return Err("global hotkey binding is missing a primary key".into());
    };
    Ok((mods | MOD_NOREPEAT_BIT, key_vk))
}

fn parse_virtual_key(tok: &str) -> Result<u32, String> {
    if let Some(f_num) = tok.strip_prefix('F')
        && let Ok(n) = f_num.parse::<u32>()
        && (1..=24).contains(&n)
    {
        return Ok(0x70 + (n - 1));
    }
    if tok.len() == 1 {
        let b = tok.as_bytes()[0];
        if b.is_ascii_uppercase() || b.is_ascii_digit() {
            return Ok(u32::from(b));
        }
    }
    match tok {
        "SPACE" => Ok(0x20),
        "PGUP" | "PAGEUP" => Ok(0x21),
        "PGDN" | "PAGEDOWN" => Ok(0x22),
        "END" => Ok(0x23),
        "HOME" => Ok(0x24),
        "LEFT" => Ok(0x25),
        "UP" => Ok(0x26),
        "RIGHT" => Ok(0x27),
        "DOWN" => Ok(0x28),
        "INS" | "INSERT" => Ok(0x2D),
        "DEL" | "DELETE" => Ok(0x2E),
        "PAUSE" => Ok(0x13),
        _ => Err(format!("unsupported hotkey key token '{tok}'")),
    }
}

fn preset_badge(preset: EasyPresetId) -> &'static str {
    match preset {
        EasyPresetId::Auto => "Auto",
        EasyPresetId::Fps => "FPS",
        EasyPresetId::Race => "Racing",
        EasyPresetId::Story => "Story",
        EasyPresetId::Eco => "Silent",
    }
}

/// Pure Zero-PII System Tray tooltip formatter (`QW-FEAT-03`):
/// produces a concise status string (e.g. `"DS5SenseLink · BT 65% · FPS"`) strictly bounded
/// to `<= 127` UTF-16 code units (`szTip` is `[u16; 128]` including trailing NUL).
pub fn format_tray_tooltip(
    snap: &EngineSnapshot,
    overlay: &OverlayStatus,
    warning_tag: Option<&str>,
) -> String {
    let link = if !snap.connected {
        "Offline".to_string()
    } else {
        let mode = match snap.device.connection_mode {
            ConnectionMode::Bluetooth => "BT",
            ConnectionMode::Usb => "USB",
            ConnectionMode::Mock => "MOCK",
        };
        let chg = if snap.input.battery_status == BatteryStatus::Charging {
            "+"
        } else {
            ""
        };
        format!("{mode} {}%{chg}", snap.input.battery_percent.min(100))
    };

    let state = if snap.yield_state.paused {
        match snap.yield_state.reason {
            YieldReason::ManualPause => "Paused",
            YieldReason::PowerSuspend => "Sleep",
            _ => "Yield",
        }
    } else {
        preset_badge(snap.easy_mode.preset)
    };

    let mut base = format!("DS5SenseLink \u{00b7} {link} \u{00b7} {state}");
    if overlay.running {
        base.push_str(&format!(" \u{00b7} OBS:{}", overlay.port));
    }
    if let Some(w) = warning_tag.filter(|s| !s.is_empty()) {
        base.push_str(&format!(" \u{00b7} {w}"));
    }

    truncate_utf16_bounded(&base, 127)
}

pub fn encode_sz_tip_utf16(text: &str) -> [u16; 128] {
    let mut tip = [0u16; 128];
    for (dst, unit) in tip.iter_mut().take(127).zip(text.encode_utf16()) {
        *dst = unit;
    }
    tip
}

fn truncate_utf16_bounded(text: &str, max_units: usize) -> String {
    let mut count = 0usize;
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() {
            continue;
        }
        let w = ch.len_utf16();
        if count + w > max_units {
            break;
        }
        count += w;
        out.push(ch);
    }
    out
}

/// Throttled user-space low-battery / high-BT-latency warning tracker (`QW-FEAT-03`).
/// Never spams balloon notifications; updates tooltip indicator with a 5-minute cooldown.
#[derive(Debug)]
pub struct TrayWarningThrottle {
    last_low_bat_at: Option<Instant>,
    last_bt_lat_at: Option<Instant>,
    active_tag: Option<&'static str>,
}

impl Default for TrayWarningThrottle {
    fn default() -> Self {
        Self::new()
    }
}

impl TrayWarningThrottle {
    pub fn new() -> Self {
        Self {
            last_low_bat_at: None,
            last_bt_lat_at: None,
            active_tag: None,
        }
    }

    pub fn evaluate(&mut self, snap: &EngineSnapshot, now: Instant) -> Option<&'static str> {
        let low_bat = snap.connected
            && snap.input.battery_status == BatteryStatus::Discharging
            && snap.input.battery_percent <= LOW_BATTERY_WARN_THRESHOLD_PCT;
        let high_bt_jitter = snap.connected
            && snap.device.connection_mode == ConnectionMode::Bluetooth
            && snap.jitter.sample_count >= 32
            && snap.jitter.p95_us >= HIGH_BT_JITTER_P95_US;

        if low_bat {
            if self
                .last_low_bat_at
                .is_none_or(|t| now.duration_since(t) >= WARNING_COOLDOWN)
            {
                self.last_low_bat_at = Some(now);
            }
            self.active_tag = Some("LOW BAT");
        } else if high_bt_jitter {
            if self
                .last_bt_lat_at
                .is_none_or(|t| now.duration_since(t) >= WARNING_COOLDOWN)
            {
                self.last_bt_lat_at = Some(now);
            }
            self.active_tag = Some("BT JITTER");
        } else {
            self.active_tag = None;
        }
        self.active_tag
    }
}

/// Maps a tray `CMD_PRESET_*` menu ID to its `EasyPresetId`.
pub fn menu_cmd_to_preset(cmd_id: usize) -> Option<EasyPresetId> {
    match cmd_id {
        CMD_PRESET_AUTO => Some(EasyPresetId::Auto),
        CMD_PRESET_FPS => Some(EasyPresetId::Fps),
        CMD_PRESET_RACE => Some(EasyPresetId::Race),
        CMD_PRESET_STORY => Some(EasyPresetId::Story),
        CMD_PRESET_ECO => Some(EasyPresetId::Eco),
        _ => None,
    }
}

/// Returns `true` when the System Tray 1-click Bluetooth power-off item should be enabled
/// (connected Bluetooth pad — or Bluetooth Mock simulator — with no disconnect already running).
pub fn is_tray_bt_disconnect_enabled(snap: &EngineSnapshot) -> bool {
    let is_bt = snap.device.connection_mode == ConnectionMode::Bluetooth
        || (snap.device.connection_mode == ConnectionMode::Mock
            && snap.device.path.ends_with("/bluetooth"));
    is_bt && snap.connected && !snap.bt_disconnect_busy
}

/// Configuration bundle for starting the Win32 STA tray/hotkey/power pump.
pub struct TrayPowerConfig {
    pub enable_tray_icon: bool,
    pub enable_hotkeys: bool,
    pub engine: EngineHandle,
    pub overlay: OverlayServerHandle,
    pub show_request: Arc<AtomicBool>,
    pub shutdown_request: Arc<AtomicBool>,
    pub wakeup: Option<Arc<(Mutex<()>, Condvar)>>,
}

pub(crate) struct InitBarrierState {
    pub(crate) initialized: bool,
}

pub(crate) struct ReloadSyncState {
    pub(crate) generation: u64,
    pub(crate) stopped: bool,
}

pub struct TrayPowerHandle {
    #[cfg(windows)]
    hwnd_raw: Arc<Mutex<isize>>,
    init_state: Arc<(Mutex<InitBarrierState>, Condvar)>,
    live_hotkey_status: Arc<RwLock<HotkeyStatus>>,
    reload_sync: Arc<(Mutex<ReloadSyncState>, Condvar)>,
    stop_flag: Arc<AtomicBool>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl TrayPowerHandle {
    pub fn start(cfg: TrayPowerConfig) -> Result<Self, String> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_flag);
        let init_state = Arc::new((
            Mutex::new(InitBarrierState { initialized: false }),
            Condvar::new(),
        ));
        let init_bg = Arc::clone(&init_state);
        let initial_enabled = cfg.enable_hotkeys || cfg.engine.snapshot().settings.hotkeys_enabled;
        let live_hotkey_status = Arc::new(RwLock::new(HotkeyStatus {
            enabled: initial_enabled,
            cycle_preset_registered: false,
            toggle_pause_registered: false,
        }));
        let live_hk_bg = Arc::clone(&live_hotkey_status);
        let reload_sync = Arc::new((
            Mutex::new(ReloadSyncState {
                generation: 0,
                stopped: false,
            }),
            Condvar::new(),
        ));
        let reload_sync_bg = Arc::clone(&reload_sync);
        #[cfg(windows)]
        let hwnd_raw = Arc::new(Mutex::new(0isize));
        #[cfg(windows)]
        let hwnd_bg = Arc::clone(&hwnd_raw);

        let jh = thread::Builder::new()
            .name("ds5-win32-sta".to_string())
            .spawn(move || {
                #[cfg(windows)]
                win32_sta::run_sta_pump(win32_sta::StaPumpArgs {
                    cfg,
                    hwnd_slot: hwnd_bg,
                    init_state: init_bg,
                    live_hotkey_status: live_hk_bg,
                    reload_sync: reload_sync_bg,
                    stop_flag: stop_bg,
                });
                #[cfg(not(windows))]
                {
                    let _ = (cfg, stop_bg, live_hk_bg);
                    {
                        let mut st = init_bg.0.lock().unwrap_or_else(|p| p.into_inner());
                        st.initialized = true;
                        init_bg.1.notify_all();
                    }
                    let mut rs = reload_sync_bg.0.lock().unwrap_or_else(|p| p.into_inner());
                    rs.stopped = true;
                    reload_sync_bg.1.notify_all();
                }
            })
            .map_err(|e| format!("spawn Win32 STA thread: {e}"))?;

        Ok(Self {
            #[cfg(windows)]
            hwnd_raw,
            init_state,
            live_hotkey_status,
            reload_sync,
            stop_flag,
            join: Mutex::new(Some(jh)),
        })
    }

    /// Returns the live shared `Arc<RwLock<ds5_gui::HotkeyStatus>>` updated on every registration or hot-reload.
    pub fn shared_hotkey_status(&self) -> Arc<RwLock<HotkeyStatus>> {
        Arc::clone(&self.live_hotkey_status)
    }

    /// Returns a `ds5_gui::HotkeyStatusReaderFn` closure backed by the live shared `RwLock`.
    pub fn hotkey_status_reader(&self) -> ds5_gui::HotkeyStatusReaderFn {
        let shared = Arc::clone(&self.live_hotkey_status);
        Arc::new(move || shared.read().unwrap_or_else(|p| p.into_inner()).clone())
    }

    /// Triggers a bounded, deadlock-free `WM_RELOAD_HOTKEYS` reload on the STA thread and returns
    /// the freshly updated `HotkeyStatus`.
    pub fn reload_hotkeys_sync(&self) -> HotkeyStatus {
        let _ = self.get_hotkey_status(0.5);
        #[cfg(windows)]
        {
            reload_hotkeys_via_handles(
                &self.hwnd_raw,
                &self.live_hotkey_status,
                &self.reload_sync,
                true,
            )
        }
        #[cfg(not(windows))]
        {
            self.live_hotkey_status
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        }
    }

    /// Returns an `Arc` hook callable by `NamedPipeServer` to synchronously reload hotkeys
    /// after `ctl hotkeys set` without retaining ownership of `TrayPowerHandle`.
    /// Passing `adopt_enabled = false` preserves `--hotkeys` CLI boot mode when `--enabled` was omitted.
    pub fn hotkey_reload_hook(&self) -> Arc<dyn Fn(bool) -> HotkeyStatus + Send + Sync> {
        let live = Arc::clone(&self.live_hotkey_status);
        #[cfg(windows)]
        {
            let hwnd_slot = Arc::clone(&self.hwnd_raw);
            let reload_sync = Arc::clone(&self.reload_sync);
            Arc::new(move |adopt_enabled| {
                reload_hotkeys_via_handles(&hwnd_slot, &live, &reload_sync, adopt_enabled)
            })
        }
        #[cfg(not(windows))]
        {
            Arc::new(move |_adopt_enabled| {
                live.read().unwrap_or_else(|p| p.into_inner()).clone()
            })
        }
    }

    /// Queries global hotkey registration status, synchronizing on the STA init Condvar up to `wait_s` (`CONCURRENCY-014`).
    pub fn get_hotkey_status(&self, wait_s: f64) -> Result<HotkeyStatus, String> {
        if !wait_s.is_finite() || !(0.0..=60.0).contains(&wait_s) {
            return Err("wait_s must be a finite number in 0.0..=60.0".into());
        }
        let mut guard = self
            .init_state
            .0
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !guard.initialized && wait_s > 0.0 {
            let deadline = Instant::now() + Duration::from_secs_f64(wait_s);
            while !guard.initialized {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (next_g, timeout_res) = self
                    .init_state
                    .1
                    .wait_timeout(guard, deadline.duration_since(now))
                    .unwrap_or_else(|p| p.into_inner());
                guard = next_g;
                if timeout_res.timed_out() {
                    break;
                }
            }
        }
        drop(guard);
        Ok(self
            .live_hotkey_status
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone())
    }

    /// Synchronously dispatches a Win32 message to the STA hidden `HWND` (used by integration tests
    /// to verify `WM_POWERBROADCAST`, Modern Standby `PBT_POWERSETTINGCHANGE`, `WM_WTSSESSION_CHANGE`,
    /// `WM_HOTKEY`, `WM_RELOAD_HOTKEYS`, `WM_ENDSESSION`, `WM_COMMAND`, and `HMENU` construction on the live STA thread, `TEST-012`).
    #[doc(hidden)]
    pub fn send_sta_message(&self, msg: u32, wparam: usize, lparam: isize) -> Option<isize> {
        let _ = self.get_hotkey_status(2.0);
        #[cfg(windows)]
        {
            let raw = *self.hwnd_raw.lock().unwrap_or_else(|p| p.into_inner());
            if raw != 0 {
                return Some(win32_sta::send_sync_message(raw, msg, wparam, lparam));
            }
            None
        }
        #[cfg(not(windows))]
        {
            let _ = (msg, wparam, lparam);
            None
        }
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            // CONCURRENCY-014: hold `hwnd_raw` lock while posting `WM_CANCELMODE` + `WM_CLOSE`
            // so `DestroyWindow` cannot race with `PostMessageW` and any open `TrackPopupMenu`
            // immediately cancels instead of deadlocking `join()`!
            let guard = self.hwnd_raw.lock().unwrap_or_else(|p| p.into_inner());
            if *guard != 0 {
                win32_sta::post_cancel_and_close(*guard);
            }
        }
        if let Some(jh) = self.join.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = jh.join();
        }
    }
}

#[cfg(windows)]
fn reload_hotkeys_via_handles(
    hwnd_slot: &Arc<Mutex<isize>>,
    live_hotkey_status: &Arc<RwLock<HotkeyStatus>>,
    reload_sync: &Arc<(Mutex<ReloadSyncState>, Condvar)>,
    force_adopt_settings: bool,
) -> HotkeyStatus {
    let target_gen = {
        let rs = reload_sync.0.lock().unwrap_or_else(|p| p.into_inner());
        if rs.stopped {
            return live_hotkey_status
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone();
        }
        rs.generation.saturating_add(1)
    };
    let posted = {
        let guard = hwnd_slot.lock().unwrap_or_else(|p| p.into_inner());
        if *guard != 0 {
            win32_sta::post_reload_hotkeys(*guard, force_adopt_settings);
            true
        } else {
            false
        }
    };
    if posted {
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut rs = reload_sync.0.lock().unwrap_or_else(|p| p.into_inner());
        while rs.generation < target_gen && !rs.stopped {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (next_g, timeout_res) = reload_sync
                .1
                .wait_timeout(rs, deadline.duration_since(now))
                .unwrap_or_else(|p| p.into_inner());
            rs = next_g;
            if timeout_res.timed_out() {
                break;
            }
        }
    }
    live_hotkey_status
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
}

impl Drop for TrayPowerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(windows)]
mod win32_sta {
    use std::mem::size_of;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Condvar, Mutex, RwLock, mpsc};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use ds5_core::automation::YieldReason;
    use ds5_core::{EasyPresetId, EngineCommand, EngineHandle, PowerEvent};
    use ds5_overlay::{OverlayServerHandle, format_overlay_url};
    use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Power::{
        HPOWERNOTIFY, POWERBROADCAST_SETTING, RegisterPowerSettingNotification,
        RegisterSuspendResumeNotification, UnregisterPowerSettingNotification,
        UnregisterSuspendResumeNotification,
    };
    use windows::Win32::System::RemoteDesktop::{
        NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
    };
    use windows::Win32::System::SystemServices::GUID_CONSOLE_DISPLAY_STATE;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        HOT_KEY_MODIFIERS, RegisterHotKey, UnregisterHotKey,
    };
    use windows::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
        Shell_NotifyIconW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DEVICE_NOTIFY_WINDOW_HANDLE,
        DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GWLP_USERDATA,
        GetCursorPos, GetMessageW, GetWindowLongPtrW, HICON, HMENU, IDI_APPLICATION, IMAGE_ICON,
        LR_DEFAULTSIZE, LoadIconW, LoadImageW, MF_CHECKED, MF_GRAYED, MF_POPUP, MF_SEPARATOR,
        MF_STRING, MSG, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
        PBT_POWERSETTINGCHANGE, PostMessageW, PostQuitMessage, RegisterClassW,
        RegisterWindowMessageW, SendMessageW, SetForegroundWindow, SetWindowLongPtrW,
        TPM_BOTTOMALIGN, TPM_LEFTALIGN, TrackPopupMenu, TranslateMessage, UnregisterClassW,
        WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CANCELMODE, WM_CLOSE, WM_COMMAND, WM_DESTROY,
        WM_ENDSESSION, WM_HOTKEY, WM_LBUTTONDBLCLK, WM_NULL, WM_POWERBROADCAST, WM_RBUTTONUP,
        WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_SESSION_LOCK, WTS_SESSION_UNLOCK,
    };
    use windows::core::{PCWSTR, w};

    use crate::win32_shell::copy_loopback_url_to_clipboard;

    use super::{
        CMD_BT_DISCONNECT, CMD_COPY_OBS_URL, CMD_EXIT, CMD_OPEN, CMD_OVERLAY, CMD_PANIC_RESET,
        CMD_PAUSE, CMD_PRESET_AUTO, CMD_PRESET_ECO, CMD_PRESET_FPS, CMD_PRESET_RACE,
        CMD_PRESET_STORY, HotkeyStatus, InitBarrierState, ReloadSyncState, TrayPowerConfig,
        TrayWarningThrottle, encode_sz_tip_utf16, format_tray_tooltip,
        is_tray_bt_disconnect_enabled, menu_cmd_to_preset, parse_hotkey_binding,
    };

    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_TRAY_TELEMETRY_TICK: u32 = WM_APP + 2;
    const WM_TRAY_BUILD_MENU_DRYRUN: u32 = WM_APP + 3;
    const WM_RELOAD_HOTKEYS: u32 = WM_APP + 4;
    const TRAY_UID: u32 = 1;
    const HOTKEY_CYCLE_PRESET: i32 = 1;
    const HOTKEY_TOGGLE_PAUSE: i32 = 2;

    enum StaWorkerTask {
        ToggleOverlay,
        CopyObsUrl,
        ShutdownApp,
        StopWorker,
    }

    pub(crate) struct StaPumpArgs {
        pub(crate) cfg: TrayPowerConfig,
        pub(crate) hwnd_slot: Arc<Mutex<isize>>,
        pub(crate) init_state: Arc<(Mutex<InitBarrierState>, Condvar)>,
        pub(crate) live_hotkey_status: Arc<RwLock<HotkeyStatus>>,
        pub(crate) reload_sync: Arc<(Mutex<ReloadSyncState>, Condvar)>,
        pub(crate) stop_flag: Arc<AtomicBool>,
    }

    struct ActiveHotkeyReg {
        effective_enabled: bool,
        last_settings_enabled: bool,
        cycle_registered: bool,
        pause_registered: bool,
    }

    struct StaContext {
        engine: EngineHandle,
        overlay: OverlayServerHandle,
        show_request: Arc<AtomicBool>,
        shutdown_request: Arc<AtomicBool>,
        wakeup: Option<Arc<(Mutex<()>, Condvar)>>,
        worker_tx: mpsc::Sender<StaWorkerTask>,
        enable_tray_icon: bool,
        branded_icon: HICON,
        taskbar_created_msg: u32,
        menu_open: AtomicBool,
        last_tooltip: Mutex<String>,
        warn_throttle: Mutex<TrayWarningThrottle>,
        hotkey_reg: Mutex<ActiveHotkeyReg>,
        live_hotkey_status: Arc<RwLock<HotkeyStatus>>,
        reload_sync: Arc<(Mutex<ReloadSyncState>, Condvar)>,
        started_at: Instant,
        seen_initial_display_state: AtomicBool,
    }

    impl StaContext {
        fn notify_wakeup(&self) {
            if let Some(ref pair) = self.wakeup {
                let _g = pair.0.lock().unwrap_or_else(|p| p.into_inner());
                pair.1.notify_all();
            }
        }
    }

    struct ScopedMenu(HMENU);

    impl Drop for ScopedMenu {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0.0.is_null() {
                // SAFETY: Destroying transient Win32 popup HMENU on scope exit (WAIVER-006).
                let _ = unsafe { DestroyMenu(self.0) };
            }
        }
    }

    pub(crate) fn post_cancel_and_close(raw_hwnd: isize) {
        let hwnd = HWND(raw_hwnd as *mut core::ffi::c_void);
        // SAFETY: [WAIVER-006] Posting WM_CANCELMODE (to dismiss open TrackPopupMenu) then WM_CLOSE while holding hwnd_slot lock.
        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_CANCELMODE, WPARAM(0), LPARAM(0));
            let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
    }

    pub(crate) fn post_reload_hotkeys(raw_hwnd: isize, force_adopt_settings: bool) {
        let hwnd = HWND(raw_hwnd as *mut core::ffi::c_void);
        // SAFETY: [WAIVER-006] Posting async WM_RELOAD_HOTKEYS to live STA HWND while caller holds hwnd_slot lock.
        let _ = unsafe {
            PostMessageW(
                Some(hwnd),
                WM_RELOAD_HOTKEYS,
                WPARAM(usize::from(force_adopt_settings)),
                LPARAM(0),
            )
        };
    }

    pub(crate) fn send_sync_message(
        raw_hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        let hwnd = HWND(raw_hwnd as *mut core::ffi::c_void);
        // SAFETY: [WAIVER-006] Sending synchronous message to our live STA HWND (`SendMessageW` marshals across threads safely).
        unsafe { SendMessageW(hwnd, msg, Some(WPARAM(wparam)), Some(LPARAM(lparam))).0 }
    }

    fn signal_init_ready(init_state: &Arc<(Mutex<InitBarrierState>, Condvar)>) {
        let mut st = init_state.0.lock().unwrap_or_else(|p| p.into_inner());
        st.initialized = true;
        init_state.1.notify_all();
    }

    fn mark_reload_sync_stopped(reload_sync: &Arc<(Mutex<ReloadSyncState>, Condvar)>) {
        let mut rs = reload_sync.0.lock().unwrap_or_else(|p| p.into_inner());
        rs.stopped = true;
        reload_sync.1.notify_all();
    }

    /// Unregisters any currently active hotkeys on `hwnd`, then (when enabled) parses and registers
    /// the current modifier-required `AppSettings` hotkey bindings via `RegisterHotKey`, updating the
    /// shared live `Arc<RwLock<HotkeyStatus>>` (`ZERO SetWindowsHookEx / WH_KEYBOARD_LL`).
    fn reload_hotkeys_on_sta(
        hwnd: HWND,
        ctx: &StaContext,
        force_adopt_settings_enabled: bool,
    ) -> HotkeyStatus {
        let snap = ctx.engine.snapshot();
        let mut reg = ctx.hotkey_reg.lock().unwrap_or_else(|p| p.into_inner());

        // SAFETY: [WAIVER-006] Unregistering previously registered Win32 RegisterHotKey IDs owned by this STA HWND.
        unsafe {
            if reg.cycle_registered {
                let _ = UnregisterHotKey(Some(hwnd), HOTKEY_CYCLE_PRESET);
                reg.cycle_registered = false;
            }
            if reg.pause_registered {
                let _ = UnregisterHotKey(Some(hwnd), HOTKEY_TOGGLE_PAUSE);
                reg.pause_registered = false;
            }
        }

        if force_adopt_settings_enabled || reg.last_settings_enabled != snap.settings.hotkeys_enabled
        {
            reg.effective_enabled = snap.settings.hotkeys_enabled;
            reg.last_settings_enabled = snap.settings.hotkeys_enabled;
        }

        if reg.effective_enabled {
            if let Ok((cyc_mods, cyc_vk)) = parse_hotkey_binding(&snap.settings.hotkey_cycle_preset)
            {
                // SAFETY: [WAIVER-006] Standard Win32 RegisterHotKey with modifier-required combo on our STA HWND (ZERO hooks).
                reg.cycle_registered = unsafe {
                    RegisterHotKey(
                        Some(hwnd),
                        HOTKEY_CYCLE_PRESET,
                        HOT_KEY_MODIFIERS(cyc_mods),
                        cyc_vk,
                    )
                }
                .is_ok();
            }
            if let Ok((pau_mods, pau_vk)) = parse_hotkey_binding(&snap.settings.hotkey_toggle_pause)
            {
                // SAFETY: [WAIVER-006] Standard Win32 RegisterHotKey with modifier-required combo on our STA HWND (ZERO hooks).
                reg.pause_registered = unsafe {
                    RegisterHotKey(
                        Some(hwnd),
                        HOTKEY_TOGGLE_PAUSE,
                        HOT_KEY_MODIFIERS(pau_mods),
                        pau_vk,
                    )
                }
                .is_ok();
            }
        }

        let status = HotkeyStatus {
            enabled: reg.effective_enabled,
            cycle_preset_registered: reg.cycle_registered,
            toggle_pause_registered: reg.pause_registered,
        };
        *ctx.live_hotkey_status
            .write()
            .unwrap_or_else(|p| p.into_inner()) = status.clone();
        status
    }

    fn unregister_active_hotkeys_on_exit(hwnd: HWND, ctx: &StaContext) {
        let mut reg = ctx.hotkey_reg.lock().unwrap_or_else(|p| p.into_inner());
        // SAFETY: [WAIVER-006] Unregistering any active RegisterHotKey IDs owned by `hwnd` before DestroyWindow.
        unsafe {
            if reg.cycle_registered {
                let _ = UnregisterHotKey(Some(hwnd), HOTKEY_CYCLE_PRESET);
                reg.cycle_registered = false;
            }
            if reg.pause_registered {
                let _ = UnregisterHotKey(Some(hwnd), HOTKEY_TOGGLE_PAUSE);
                reg.pause_registered = false;
            }
        }
        *ctx.live_hotkey_status
            .write()
            .unwrap_or_else(|p| p.into_inner()) = HotkeyStatus {
            enabled: false,
            cycle_preset_registered: false,
            toggle_pause_registered: false,
        };
    }

    /// Loads the embedded branded icon resource (winresource ID `1` via `"#1"`), falling back cleanly to `IDI_APPLICATION` (`QW-FEAT-03`).
    fn load_branded_or_default_icon(hinst: windows::Win32::Foundation::HMODULE) -> (HICON, bool) {
        // SAFETY: Loading embedded resource ID 1 (`"#1"`) from our own module handle (WAIVER-006).
        let res = unsafe {
            LoadImageW(
                Some(hinst.into()),
                w!("#1"),
                IMAGE_ICON,
                0,
                0,
                LR_DEFAULTSIZE,
            )
        };
        if let Ok(h) = res
            && !h.is_invalid()
            && !h.0.is_null()
        {
            return (HICON(h.0), true);
        }
        // SAFETY: Fallback to shared system IDI_APPLICATION icon (not owned, must not DestroyIcon) (WAIVER-006).
        let fallback = unsafe { LoadIconW(None, IDI_APPLICATION) }.unwrap_or_default();
        (fallback, false)
    }

    fn spawn_sta_worker(
        engine: EngineHandle,
        overlay: OverlayServerHandle,
        shutdown_request: Arc<AtomicBool>,
        wakeup: Option<Arc<(Mutex<()>, Condvar)>>,
        hwnd_slot: Arc<Mutex<isize>>,
    ) -> (mpsc::Sender<StaWorkerTask>, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel::<StaWorkerTask>();
        let jh = thread::Builder::new()
            .name("ds5-tray-ops".to_string())
            .spawn(move || {
                while let Ok(task) = rx.recv() {
                    match task {
                        StaWorkerTask::ToggleOverlay => {
                            if overlay.status().running {
                                overlay.stop();
                            } else {
                                let port = engine.snapshot().settings.overlay_port;
                                let _ = overlay.start(port, engine.clone());
                            }
                            let raw = *hwnd_slot.lock().unwrap_or_else(|p| p.into_inner());
                            if raw != 0 {
                                let hwnd = HWND(raw as *mut core::ffi::c_void);
                                // SAFETY: Notifying STA window to refresh tooltip after overlay toggle (WAIVER-006).
                                let _ = unsafe {
                                    PostMessageW(
                                        Some(hwnd),
                                        WM_TRAY_TELEMETRY_TICK,
                                        WPARAM(0),
                                        LPARAM(0),
                                    )
                                };
                            }
                        }
                        StaWorkerTask::CopyObsUrl => {
                            let snap = engine.snapshot();
                            let ov = overlay.status();
                            let port = if ov.running {
                                ov.port
                            } else {
                                snap.settings.overlay_port
                            };
                            let lang = if snap.settings.language.eq_ignore_ascii_case("en") {
                                "en"
                            } else {
                                "ru"
                            };
                            let theme = if snap.settings.ui_theme.eq_ignore_ascii_case("light") {
                                "light"
                            } else {
                                "dark"
                            };
                            let url = format_overlay_url(port, theme, "full", lang);
                            let _ = copy_loopback_url_to_clipboard(&url);
                        }
                        StaWorkerTask::ShutdownApp => {
                            let _ = engine.query(|reply| EngineCommand::DisarmTriggers {
                                reply: Some(reply),
                            });
                            shutdown_request.store(true, Ordering::SeqCst);
                            if let Some(ref pair) = wakeup {
                                let _g = pair.0.lock().unwrap_or_else(|p| p.into_inner());
                                pair.1.notify_all();
                            }
                            overlay.stop();
                            engine.shutdown();
                        }
                        StaWorkerTask::StopWorker => break,
                    }
                }
            })
            .unwrap_or_else(|_| thread::spawn(|| {}));
        (tx, jh)
    }

    /// Event-driven watcher over `engine.subscribe()` (0% idle CPU, zero 50ms sleep polling):
    /// - Immediately posts `WM_RELOAD_HOTKEYS` whenever `settings.hotkeys_enabled`,
    ///   `settings.hotkey_cycle_preset`, or `settings.hotkey_toggle_pause` changes (even when tray icon is off!).
    /// - When `enable_tray_icon` is true, posts coalesced `WM_TRAY_TELEMETRY_TICK` notifications.
    fn spawn_snapshot_watcher(
        engine: EngineHandle,
        enable_tray_icon: bool,
        hwnd_slot: Arc<Mutex<isize>>,
        stop_flag: Arc<AtomicBool>,
        park_slot: Arc<Mutex<Option<thread::Thread>>>,
    ) -> Option<JoinHandle<()>> {
        let mut rx = engine.subscribe();
        let init_snap = Arc::clone(&rx.borrow_and_update());
        let mut prev_hk = (
            init_snap.settings.hotkeys_enabled,
            init_snap.settings.hotkey_cycle_preset.clone(),
            init_snap.settings.hotkey_toggle_pause.clone(),
        );
        let mut prev_tray_key = (
            init_snap.connected,
            init_snap.device.connection_mode,
            init_snap.input.battery_percent,
            init_snap.input.battery_status,
            init_snap.yield_state.paused,
            init_snap.yield_state.reason,
            init_snap.easy_mode.preset,
            init_snap.bt_disconnect_busy,
        );
        let mut last_telem_post: Option<Instant> = None;

        thread::Builder::new()
            .name("ds5-tray-telemetry".to_string())
            .spawn(move || {
                while !stop_flag.load(Ordering::Acquire) {
                    let Some(res) =
                        crate::block_on_or_stop(rx.changed(), &stop_flag, &park_slot)
                    else {
                        break;
                    };
                    if res.is_err() || stop_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let next = Arc::clone(&rx.borrow_and_update());
                    let next_hk = (
                        next.settings.hotkeys_enabled,
                        next.settings.hotkey_cycle_preset.clone(),
                        next.settings.hotkey_toggle_pause.clone(),
                    );
                    if next_hk != prev_hk {
                        prev_hk = next_hk;
                        let guard = hwnd_slot.lock().unwrap_or_else(|p| p.into_inner());
                        if *guard != 0 {
                            post_reload_hotkeys(*guard, false);
                        }
                    }
                    if enable_tray_icon {
                        let next_tray_key = (
                            next.connected,
                            next.device.connection_mode,
                            next.input.battery_percent,
                            next.input.battery_status,
                            next.yield_state.paused,
                            next.yield_state.reason,
                            next.easy_mode.preset,
                            next.bt_disconnect_busy,
                        );
                        let discrete_changed = next_tray_key != prev_tray_key;
                        let cooldown_ready = last_telem_post
                            .is_none_or(|t| t.elapsed() >= Duration::from_millis(500));
                        if discrete_changed || cooldown_ready {
                            prev_tray_key = next_tray_key;
                            last_telem_post = Some(Instant::now());
                            let guard = hwnd_slot.lock().unwrap_or_else(|p| p.into_inner());
                            if *guard != 0 {
                                let hwnd = HWND(*guard as *mut core::ffi::c_void);
                                // SAFETY: [WAIVER-006] Posting async telemetry tick to live STA HWND while holding hwnd_slot lock.
                                let _ = unsafe {
                                    PostMessageW(
                                        Some(hwnd),
                                        WM_TRAY_TELEMETRY_TICK,
                                        WPARAM(0),
                                        LPARAM(0),
                                    )
                                };
                            }
                        }
                    }
                }
            })
            .ok()
    }

    pub(crate) fn run_sta_pump(args: StaPumpArgs) {
        let StaPumpArgs {
            cfg,
            hwnd_slot,
            init_state,
            live_hotkey_status,
            reload_sync,
            stop_flag,
        } = args;

        // SAFETY: [WAIVER-006] Querying own executable HMODULE.
        let Ok(hinst) = (unsafe { GetModuleHandleW(PCWSTR::null()) }) else {
            mark_reload_sync_stopped(&reload_sync);
            signal_init_ready(&init_state);
            return;
        };

        // Unique per-instance class name so parallel STA tests or restarts never collide on `UnregisterClassW`.
        static NEXT_WNDCLASS_SEQ: AtomicU64 = AtomicU64::new(1);
        let wndclass_seq = NEXT_WNDCLASS_SEQ.fetch_add(1, Ordering::Relaxed);
        let class_str = format!(
            "DS5SenseLinkStaWnd_{}_{}\0",
            std::process::id(),
            wndclass_seq
        );
        let class_wide: Vec<u16> = class_str.encode_utf16().collect();
        let class_name = PCWSTR(class_wide.as_ptr());

        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinst.into(),
            lpszClassName: class_name,
            ..Default::default()
        };
        // SAFETY: [WAIVER-006] Registering thread-local STA window class; unregistered on exit below.
        let _ = unsafe { RegisterClassW(&wc) };

        // SAFETY: [WAIVER-006] Registering Explorer crash recovery broadcast message ("TaskbarCreated").
        let taskbar_created_msg = unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) };
        let (branded_icon, owns_branded_icon) = load_branded_or_default_icon(hinst);

        let (worker_tx, worker_jh) = spawn_sta_worker(
            cfg.engine.clone(),
            cfg.overlay.clone(),
            Arc::clone(&cfg.shutdown_request),
            cfg.wakeup.clone(),
            Arc::clone(&hwnd_slot),
        );

        let init_snap = cfg.engine.snapshot();
        let initial_tip = format_tray_tooltip(&init_snap, &cfg.overlay.status(), None);
        let boot_hotkeys_enabled = cfg.enable_hotkeys || init_snap.settings.hotkeys_enabled;

        let ctx = Box::new(StaContext {
            engine: cfg.engine.clone(),
            overlay: cfg.overlay,
            show_request: cfg.show_request,
            shutdown_request: cfg.shutdown_request,
            wakeup: cfg.wakeup,
            worker_tx: worker_tx.clone(),
            enable_tray_icon: cfg.enable_tray_icon,
            branded_icon,
            taskbar_created_msg,
            menu_open: AtomicBool::new(false),
            last_tooltip: Mutex::new(initial_tip.clone()),
            warn_throttle: Mutex::new(TrayWarningThrottle::new()),
            hotkey_reg: Mutex::new(ActiveHotkeyReg {
                effective_enabled: boot_hotkeys_enabled,
                last_settings_enabled: init_snap.settings.hotkeys_enabled,
                cycle_registered: false,
                pause_registered: false,
            }),
            live_hotkey_status: Arc::clone(&live_hotkey_status),
            reload_sync: Arc::clone(&reload_sync),
            started_at: Instant::now(),
            seen_initial_display_state: AtomicBool::new(false),
        });
        let ctx_ptr = Box::into_raw(ctx);

        // SAFETY: [WAIVER-006] Creating hidden top-level window (NOT HWND_MESSAGE, so WM_POWERBROADCAST & TaskbarCreated arrive).
        let Ok(hwnd) = (unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE(0),
                class_name,
                w!("DS5SenseLink"),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                None,
                None,
                Some(hinst.into()),
                None,
            )
        }) else {
            let _ = worker_tx.send(StaWorkerTask::StopWorker);
            let _ = worker_jh.join();
            if owns_branded_icon && !branded_icon.is_invalid() {
                // SAFETY: [WAIVER-006] Destroying owned HICON on early window failure.
                let _ = unsafe { DestroyIcon(branded_icon) };
            }
            // SAFETY: [WAIVER-006] Unregistering window class and reclaiming `StaContext` Box on early failure.
            unsafe {
                let _ = UnregisterClassW(class_name, Some(hinst.into()));
                let _ = Box::from_raw(ctx_ptr);
            }
            mark_reload_sync_stopped(&reload_sync);
            signal_init_ready(&init_state);
            return;
        };

        // SAFETY: [WAIVER-006] Storing owned `StaContext` pointer in GWLP_USERDATA until cleared before DestroyWindow.
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, ctx_ptr as isize) };
        {
            let mut slot = hwnd_slot.lock().unwrap_or_else(|p| p.into_inner());
            *slot = hwnd.0 as isize;
            if stop_flag.load(Ordering::SeqCst) {
                post_cancel_and_close(*slot);
            }
        }

        // SAFETY: [WAIVER-006] Subscribing to Windows session lock/unlock events.
        let _ = unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) };

        // HW-010: Register for Windows 10/11 Modern Standby S0 Low Power Idle suspend/resume
        // AND console display state notifications per Microsoft Learn!
        // SAFETY: [WAIVER-006] Registering valid STA HWND for Modern Standby suspend/resume notifications.
        let suspend_notify: Option<HPOWERNOTIFY> = unsafe {
            RegisterSuspendResumeNotification(HANDLE(hwnd.0), DEVICE_NOTIFY_WINDOW_HANDLE)
        }
        .ok();
        let console_display_guid = GUID_CONSOLE_DISPLAY_STATE;
        // SAFETY: [WAIVER-006] Registering valid STA HWND for GUID_CONSOLE_DISPLAY_STATE Modern Standby display transitions.
        let display_notify: Option<HPOWERNOTIFY> = unsafe {
            RegisterPowerSettingNotification(
                HANDLE(hwnd.0),
                &raw const console_display_guid,
                DEVICE_NOTIFY_WINDOW_HANDLE,
            )
        }
        .ok();

        if cfg.enable_tray_icon {
            add_or_modify_tray_icon(hwnd, branded_icon, &initial_tip, false);
        }

        // SAFETY: [WAIVER-006] `ctx_ptr` is owned on this STA thread and remains valid until reclaimed at pump exit.
        if let Some(ctx_ref) = unsafe { ctx_ptr.as_ref() } {
            let _ = reload_hotkeys_on_sta(hwnd, ctx_ref, false);
        }

        // Always watch `engine.subscribe()` for live hotkey setting changes even when tray icon is off.
        let telem_park_slot = Arc::new(Mutex::new(None));
        let telem_jh = spawn_snapshot_watcher(
            cfg.engine.clone(),
            cfg.enable_tray_icon,
            Arc::clone(&hwnd_slot),
            Arc::clone(&stop_flag),
            Arc::clone(&telem_park_slot),
        );

        signal_init_ready(&init_state);

        let mut msg = MSG::default();
        while !stop_flag.load(Ordering::Relaxed) {
            // SAFETY: [WAIVER-006] Standard Win32 blocking GetMessageW pump (0% idle CPU, zero 50ms polling).
            let status = unsafe { GetMessageW(&mut msg, None, 0, 0) };
            if status.0 <= 0 {
                break;
            }
            // SAFETY: [WAIVER-006] Translating and dispatching retrieved STA message.
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        stop_flag.store(true, Ordering::SeqCst);

        // CONCURRENCY-014: clear `hwnd_slot` under lock BEFORE `DestroyWindow(hwnd)` so external
        // callers (`stop()` / telemetry watcher / reload hook) can NEVER `PostMessageW` to a destroyed/recycled HWND!
        *hwnd_slot.lock().unwrap_or_else(|p| p.into_inner()) = 0;
        mark_reload_sync_stopped(&reload_sync);

        if let Some(th) = telem_park_slot
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            th.unpark();
        }
        if let Some(jh) = telem_jh {
            let _ = jh.join();
        }
        let _ = worker_tx.send(StaWorkerTask::StopWorker);
        let _ = worker_jh.join();

        // SAFETY: [WAIVER-006] `ctx_ptr` is still valid before GWLP_USERDATA clear and Box::from_raw below.
        if let Some(ctx_ref) = unsafe { ctx_ptr.as_ref() } {
            unregister_active_hotkeys_on_exit(hwnd, ctx_ref);
        }
        if cfg.enable_tray_icon {
            remove_tray_icon(hwnd);
        }
        if let Some(h) = display_notify {
            // SAFETY: Unregistering `GUID_CONSOLE_DISPLAY_STATE` notification handle before DestroyWindow (WAIVER-006).
            let _ = unsafe { UnregisterPowerSettingNotification(h) };
        }
        if let Some(h) = suspend_notify {
            // SAFETY: Unregistering Modern Standby suspend/resume notification handle before DestroyWindow (WAIVER-006).
            let _ = unsafe { UnregisterSuspendResumeNotification(h) };
        }
        // SAFETY: Unregistering WTS session notifications, clearing GWLP_USERDATA, destroying HWND, freeing icon & class (WAIVER-006).
        unsafe {
            let _ = WTSUnRegisterSessionNotification(hwnd);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let _ = DestroyWindow(hwnd);
            if owns_branded_icon && !branded_icon.is_invalid() {
                let _ = DestroyIcon(branded_icon);
            }
            let _ = UnregisterClassW(class_name, Some(hinst.into()));
            let _ = Box::from_raw(ctx_ptr);
        }
    }

    fn add_or_modify_tray_icon(hwnd: HWND, hicon: HICON, tooltip: &str, modify: bool) {
        let nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_UID,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_TRAY_CALLBACK,
            hIcon: hicon,
            szTip: encode_sz_tip_utf16(tooltip),
            ..Default::default()
        };
        let op = if modify { NIM_MODIFY } else { NIM_ADD };
        // SAFETY: Adding or updating tray icon & bounded 128-u16 tooltip via Shell_NotifyIconW (WAIVER-006).
        let _ = unsafe { Shell_NotifyIconW(op, &nid) };
    }

    fn remove_tray_icon(hwnd: HWND) {
        let nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_UID,
            ..Default::default()
        };
        // SAFETY: Removing tray icon via Shell_NotifyIconW (WAIVER-006).
        let _ = unsafe { Shell_NotifyIconW(NIM_DELETE, &nid) };
    }

    /// Dispatches `PowerEvent::Suspending` + `DisarmTriggers` and awaits a bounded (`<= 750 ms`)
    /// synchronous flush acknowledgement so Windows never suspends while triggers stay armed (`HW-010`).
    fn flush_power_suspend_bounded(engine: &EngineHandle) {
        let eng = engine.clone();
        let (done_tx, done_rx) = mpsc::channel();
        if thread::Builder::new()
            .name("ds5-suspend-ack".to_string())
            .spawn(move || {
                let _ = eng.query(|reply| EngineCommand::NotifyPowerEvent {
                    event: PowerEvent::Suspending,
                    reply: Some(reply),
                });
                let _ = eng.query(|reply| EngineCommand::DisarmTriggers { reply: Some(reply) });
                let _ = done_tx.send(());
            })
            .is_ok()
        {
            let _ = done_rx.recv_timeout(Duration::from_millis(750));
        } else {
            let _ = engine.send(EngineCommand::NotifyPowerEvent {
                event: PowerEvent::Suspending,
                reply: None,
            });
            let _ = engine.send(EngineCommand::DisarmTriggers { reply: None });
        }
    }

    fn refresh_tray_telemetry(hwnd: HWND, ctx: &StaContext) {
        if !ctx.enable_tray_icon {
            return;
        }
        let snap = ctx.engine.snapshot();
        let ov = ctx.overlay.status();
        let warn_tag = ctx
            .warn_throttle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .evaluate(&snap, Instant::now());
        let next_tip = format_tray_tooltip(&snap, &ov, warn_tag);
        let mut last = ctx.last_tooltip.lock().unwrap_or_else(|p| p.into_inner());
        if *last != next_tip {
            *last = next_tip.clone();
            drop(last);
            add_or_modify_tray_icon(hwnd, ctx.branded_icon, &next_tip, true);
        }
    }

    fn toggle_manual_pause_clean(engine: &EngineHandle) {
        let ys = engine.snapshot().yield_state.clone();
        let is_manual = ys.paused && ys.reason == YieldReason::ManualPause;
        let _ = engine.send(EngineCommand::SetManualPause {
            paused: !is_manual,
        });
    }

    // SAFETY: Standard Win32 WNDPROC callback invoked by OS message pump on our STA thread (WAIVER-006).
    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        // SAFETY: Reading GWLP_USERDATA pointer stored during run_sta_pump (WAIVER-006).
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const StaContext;
        // SAFETY: `ptr` is valid for the lifetime of `hwnd` until cleared before DestroyWindow (WAIVER-006).
        if let Some(ctx) = unsafe { ptr.as_ref() } {
            if ctx.enable_tray_icon && ctx.taskbar_created_msg != 0 && msg == ctx.taskbar_created_msg
            {
                // CONCURRENCY-014: re-add tray icon automatically after `explorer.exe` restarts!
                let tip = ctx
                    .last_tooltip
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                add_or_modify_tray_icon(hwnd, ctx.branded_icon, &tip, false);
                return LRESULT(0);
            }
            match msg {
                WM_TRAY_TELEMETRY_TICK => {
                    refresh_tray_telemetry(hwnd, ctx);
                    return LRESULT(0);
                }
                WM_TRAY_BUILD_MENU_DRYRUN => {
                    let ok = build_context_popup_menu(ctx).is_some();
                    return LRESULT(isize::from(ok));
                }
                WM_RELOAD_HOTKEYS => {
                    let force_adopt = wparam.0 != 0;
                    let _ = reload_hotkeys_on_sta(hwnd, ctx, force_adopt);
                    let mut rs = ctx.reload_sync.0.lock().unwrap_or_else(|p| p.into_inner());
                    rs.generation = rs.generation.saturating_add(1);
                    ctx.reload_sync.1.notify_all();
                    return LRESULT(1);
                }
                WM_POWERBROADCAST => {
                    let ev = wparam.0 as u32;
                    if ev == PBT_APMSUSPEND {
                        ctx.seen_initial_display_state.store(true, Ordering::Release);
                        flush_power_suspend_bounded(&ctx.engine);
                    } else if ev == PBT_APMRESUMESUSPEND || ev == PBT_APMRESUMEAUTOMATIC {
                        ctx.seen_initial_display_state.store(true, Ordering::Release);
                        let _ = ctx.engine.send(EngineCommand::NotifyPowerEvent {
                            event: PowerEvent::Resumed,
                            reply: None,
                        });
                    } else if ev == PBT_POWERSETTINGCHANGE && lparam.0 != 0 {
                        let pbs = lparam.0 as *const POWERBROADCAST_SETTING;
                        // SAFETY: [WAIVER-006] OS guarantees `lparam` points to a valid `POWERBROADCAST_SETTING` during `PBT_POWERSETTINGCHANGE`.
                        let setting = unsafe { &*pbs };
                        if setting.PowerSetting == GUID_CONSOLE_DISPLAY_STATE
                            && setting.DataLength >= 4
                        {
                            // SAFETY: [WAIVER-006] `DataLength >= 4` guarantees 4 readable bytes starting at `setting.Data`.
                            let display_state = unsafe {
                                u32::from_le_bytes(
                                    *setting.Data.as_ptr().cast::<[u8; 4]>(),
                                )
                            };
                            let is_initial_probe =
                                !ctx.seen_initial_display_state.swap(true, Ordering::AcqRel);
                            // 0 = Display Off (Modern Standby S0 screen-off entry), 1 = On, 2 = Dimmed.
                            // RegisterPowerSettingNotification immediately delivers one initial snapshot
                            // of the current display state; ignore a boot-time Display-Off probe so
                            // headless / monitor-off launches do not start permanently suspended.
                            if display_state == 0 {
                                if !is_initial_probe
                                    || ctx.started_at.elapsed() >= Duration::from_secs(2)
                                {
                                    flush_power_suspend_bounded(&ctx.engine);
                                }
                            } else if display_state == 1 {
                                let _ = ctx.engine.send(EngineCommand::NotifyPowerEvent {
                                    event: PowerEvent::Resumed,
                                    reply: None,
                                });
                            }
                        }
                    }
                    return LRESULT(1);
                }
                WM_WTSSESSION_CHANGE => {
                    let ev = wparam.0 as u32;
                    if ev == WTS_SESSION_LOCK {
                        let _ = ctx.engine.send(EngineCommand::NotifyPowerEvent {
                            event: PowerEvent::SessionLocked,
                            reply: None,
                        });
                    } else if ev == WTS_SESSION_UNLOCK {
                        let _ = ctx.engine.send(EngineCommand::NotifyPowerEvent {
                            event: PowerEvent::SessionUnlocked,
                            reply: None,
                        });
                    }
                    return LRESULT(0);
                }
                WM_ENDSESSION => {
                    // CONCURRENCY-014: disarm triggers cleanly on Windows logoff / OS shutdown!
                    if wparam.0 != 0 {
                        flush_power_suspend_bounded(&ctx.engine);
                        ctx.shutdown_request.store(true, Ordering::SeqCst);
                        ctx.notify_wakeup();
                    }
                    return LRESULT(0);
                }
                WM_HOTKEY => {
                    let id = wparam.0 as i32;
                    if id == HOTKEY_CYCLE_PRESET {
                        let _ = ctx
                            .engine
                            .send(EngineCommand::CycleEasyPreset { reply: None });
                    } else if id == HOTKEY_TOGGLE_PAUSE {
                        toggle_manual_pause_clean(&ctx.engine);
                    }
                    return LRESULT(0);
                }
                WM_TRAY_CALLBACK => {
                    let evt = (lparam.0 & 0xFFFF) as u32;
                    if evt == WM_RBUTTONUP {
                        show_context_menu(hwnd, ctx);
                    } else if evt == WM_LBUTTONDBLCLK {
                        ctx.show_request.store(true, Ordering::Release);
                        ctx.notify_wakeup();
                    }
                    return LRESULT(0);
                }
                WM_COMMAND => {
                    let cmd_id = wparam.0 & 0xFFFF;
                    if let Some(preset) = menu_cmd_to_preset(cmd_id) {
                        let _ = ctx.engine.send(EngineCommand::SetEasyPreset {
                            preset,
                            reply: None,
                        });
                    } else {
                        match cmd_id {
                            CMD_OPEN => {
                                ctx.show_request.store(true, Ordering::Release);
                                ctx.notify_wakeup();
                            }
                            CMD_PANIC_RESET => {
                                let _ = ctx
                                    .engine
                                    .send(EngineCommand::DisarmTriggers { reply: None });
                            }
                            CMD_PAUSE => toggle_manual_pause_clean(&ctx.engine),
                            CMD_BT_DISCONNECT => {
                                let _ = ctx
                                    .engine
                                    .send(EngineCommand::DisconnectBluetooth { reply: None });
                            }
                            // CONCURRENCY-014: offload blocking overlay start/stop & shutdown off `wnd_proc`!
                            CMD_OVERLAY => {
                                let _ = ctx.worker_tx.send(StaWorkerTask::ToggleOverlay);
                            }
                            CMD_COPY_OBS_URL => {
                                let _ = ctx.worker_tx.send(StaWorkerTask::CopyObsUrl);
                            }
                            CMD_EXIT => {
                                let _ = ctx.worker_tx.send(StaWorkerTask::ShutdownApp);
                                // SAFETY: Ending STA message loop on user Exit (WAIVER-006).
                                unsafe { PostQuitMessage(0) };
                            }
                            _ => {}
                        }
                    }
                    return LRESULT(0);
                }
                WM_CLOSE | WM_DESTROY => {
                    // SAFETY: Exiting STA message loop cleanly (WAIVER-006).
                    unsafe { PostQuitMessage(0) };
                    return LRESULT(0);
                }
                _ => {}
            }
        }
        // SAFETY: Default window procedure for unhandled messages (WAIVER-006).
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    fn build_context_popup_menu(ctx: &StaContext) -> Option<ScopedMenu> {
        // SAFETY: Creating transient root popup menu wrapped immediately in ScopedMenu RAII Drop guard (WAIVER-006).
        let Ok(hmenu_raw) = (unsafe { CreatePopupMenu() }) else {
            return None;
        };
        let root_menu = ScopedMenu(hmenu_raw);

        // SAFETY: Creating transient Quick Presets submenu; ownership transfers to `root_menu` once `MF_POPUP` succeeds (WAIVER-006).
        let Ok(sub_raw) = (unsafe { CreatePopupMenu() }) else {
            return None;
        };
        let mut sub_guard = Some(ScopedMenu(sub_raw));

        let snap = ctx.engine.snapshot();
        let is_ru = !snap.settings.language.eq_ignore_ascii_case("en");
        let manual_paused =
            snap.yield_state.paused && snap.yield_state.reason == YieldReason::ManualPause;
        let active_preset = snap.easy_mode.preset;
        let ov_on = ctx.overlay.status().running;

        let presets: &[(usize, EasyPresetId, PCWSTR, PCWSTR)] = &[
            (CMD_PRESET_AUTO, EasyPresetId::Auto, w!("Авто (Игра)"), w!("Auto (Game)")),
            (CMD_PRESET_FPS, EasyPresetId::Fps, w!("Шутер (FPS)"), w!("FPS Shooter")),
            (CMD_PRESET_RACE, EasyPresetId::Race, w!("Гонки (Racing)"), w!("Racing")),
            (CMD_PRESET_STORY, EasyPresetId::Story, w!("Сюжет (Story)"), w!("Story")),
            (CMD_PRESET_ECO, EasyPresetId::Eco, w!("Тихий (Eco)"), w!("Silent (Eco)")),
        ];

        for &(id, pid, ru_lbl, en_lbl) in presets {
            let flags = if active_preset == pid {
                MF_STRING | MF_CHECKED
            } else {
                MF_STRING
            };
            let lbl = if is_ru { ru_lbl } else { en_lbl };
            // SAFETY: Appending static UTF-16 preset item to `sub_raw` (WAIVER-006).
            let _ = unsafe { AppendMenuW(sub_raw, flags, id, lbl) };
        }

        let open_lbl = if is_ru {
            w!("Открыть DS5SenseLink")
        } else {
            w!("Open DS5SenseLink")
        };
        let presets_lbl = if is_ru {
            w!("Быстрый режим")
        } else {
            w!("Quick Presets")
        };
        let panic_lbl = if is_ru {
            w!("Сброс курков (Panic Reset)")
        } else {
            w!("Panic Reset (Disarm Triggers)")
        };
        let pause_lbl = match (is_ru, manual_paused) {
            (true, true) => w!("Возобновить мост"),
            (true, false) => w!("Пауза (Уступка)"),
            (false, true) => w!("Resume Bridge"),
            (false, false) => w!("Pause (Yield)"),
        };
        let bt_disc_lbl = if is_ru {
            w!("Отключить DualSense (BT)")
        } else {
            w!("Disconnect DualSense (BT)")
        };
        let bt_disc_flags = if is_tray_bt_disconnect_enabled(&snap) {
            MF_STRING
        } else {
            MF_STRING | MF_GRAYED
        };
        let ov_lbl = match (is_ru, ov_on) {
            (true, true) => w!("Выключить OBS Оверлей"),
            (true, false) => w!("Включить OBS Оверлей"),
            (false, true) => w!("Stop OBS Overlay"),
            (false, false) => w!("Start OBS Overlay"),
        };
        let copy_obs_lbl = if is_ru {
            w!("Копировать URL OBS Оверлея")
        } else {
            w!("Copy OBS Overlay URL")
        };
        let exit_lbl = if is_ru { w!("Выход") } else { w!("Exit") };

        // SAFETY: Populating root popup menu and transferring `sub_raw` ownership via `MF_POPUP` (WAIVER-006).
        unsafe {
            let _ = AppendMenuW(root_menu.0, MF_STRING, CMD_OPEN, open_lbl);
            if AppendMenuW(
                root_menu.0,
                MF_POPUP,
                sub_raw.0 as usize,
                presets_lbl,
            )
            .is_ok()
                && let Some(mut transferred) = sub_guard.take()
            {
                transferred.0 = HMENU::default();
            }
            let _ = AppendMenuW(root_menu.0, MF_STRING, CMD_PANIC_RESET, panic_lbl);
            let _ = AppendMenuW(root_menu.0, MF_STRING, CMD_PAUSE, pause_lbl);
            let _ = AppendMenuW(root_menu.0, bt_disc_flags, CMD_BT_DISCONNECT, bt_disc_lbl);
            let _ = AppendMenuW(root_menu.0, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(root_menu.0, MF_STRING, CMD_OVERLAY, ov_lbl);
            let _ = AppendMenuW(root_menu.0, MF_STRING, CMD_COPY_OBS_URL, copy_obs_lbl);
            let _ = AppendMenuW(root_menu.0, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(root_menu.0, MF_STRING, CMD_EXIT, exit_lbl);
        }
        Some(root_menu)
    }

    fn show_context_menu(hwnd: HWND, ctx: &StaContext) {
        // CONCURRENCY-014: re-entrancy guard prevents nested `TrackPopupMenu` pumps on rapid right-clicks.
        if ctx.menu_open.swap(true, Ordering::AcqRel) {
            return;
        }
        struct MenuReentrancyReset<'a>(&'a AtomicBool);
        impl Drop for MenuReentrancyReset<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _reentrancy_guard = MenuReentrancyReset(&ctx.menu_open);

        let Some(root_menu) = build_context_popup_menu(ctx) else {
            return;
        };

        // SAFETY: Tracking transient `root_menu.0` on STA HWND and posting Microsoft KB135788 `WM_NULL` fix (WAIVER-006).
        unsafe {
            let mut pt = POINT::default();
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(hwnd);
            let _ = TrackPopupMenu(
                root_menu.0,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN,
                pt.x,
                pt.y,
                None,
                hwnd,
                None,
            );
            let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
        }
    }
}
