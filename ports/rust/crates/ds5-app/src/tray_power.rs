//! Dedicated Win32 STA message-pump thread for HiDPI System Tray (`Shell_NotifyIconW`),
//! opt-in global hotkeys (`RegisterHotKey` / `WM_HOTKEY`, ZERO `SetWindowsHookExW`), and
//! Windows OS suspend/resume & session lock notifications (`WM_POWERBROADCAST` / `WM_WTSSESSION_CHANGE`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use ds5_core::EngineHandle;
use ds5_overlay::OverlayServerHandle;

/// Configuration bundle for starting the Win32 STA tray/hotkey/power pump.
pub struct TrayPowerConfig {
    pub enable_tray_icon: bool,
    pub enable_hotkeys: bool,
    pub engine: EngineHandle,
    pub overlay: OverlayServerHandle,
    pub show_request: Arc<AtomicBool>,
    pub shutdown_request: Arc<AtomicBool>,
}

/// Snapshot of registered global hotkey state (BUG-025).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotkeyStatus {
    pub enabled: bool,
    pub cycle_preset_registered: bool,
    pub toggle_pause_registered: bool,
}

pub struct TrayPowerHandle {
    #[cfg(windows)]
    hwnd_raw: Arc<Mutex<isize>>,
    hotkey_status: Arc<Mutex<HotkeyStatus>>,
    stop_flag: Arc<AtomicBool>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl TrayPowerHandle {
    pub fn start(cfg: TrayPowerConfig) -> Result<Self, String> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_flag);
        let hotkey_status = Arc::new(Mutex::new(HotkeyStatus {
            enabled: cfg.enable_hotkeys,
            cycle_preset_registered: false,
            toggle_pause_registered: false,
        }));
        let hk_bg = Arc::clone(&hotkey_status);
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
                    hotkey_status: hk_bg,
                    stop_flag: stop_bg,
                });
                #[cfg(not(windows))]
                {
                    let _ = (cfg, hk_bg, stop_bg);
                }
            })
            .map_err(|e| format!("spawn Win32 STA thread: {e}"))?;

        Ok(Self {
            #[cfg(windows)]
            hwnd_raw,
            hotkey_status,
            stop_flag,
            join: Mutex::new(Some(jh)),
        })
    }

    /// Queries global hotkey registration status with strict validation against NaN/Inf/negative wait (BUG-025).
    pub fn get_hotkey_status(&self, wait_s: f64) -> Result<HotkeyStatus, String> {
        if !wait_s.is_finite() || !(0.0..=60.0).contains(&wait_s) {
            return Err("wait_s must be a finite number in 0.0..=60.0".into());
        }
        Ok(self
            .hotkey_status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone())
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            let raw = *self.hwnd_raw.lock().unwrap_or_else(|p| p.into_inner());
            if raw != 0 {
                win32_sta::post_close(raw);
            }
        }
        if let Some(jh) = self.join.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = jh.join();
        }
    }
}

impl Drop for TrayPowerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(windows)]
mod win32_sta {
    use std::mem::size_of;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use ds5_core::{EngineCommand, EngineHandle, PowerEvent};
    use ds5_overlay::OverlayServerHandle;
    use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::RemoteDesktop::{
        NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
    };
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, RegisterHotKey, UnregisterHotKey,
    };
    use windows::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
        DispatchMessageW, GWLP_USERDATA, GetCursorPos, GetMessageW, GetWindowLongPtrW,
        IDI_APPLICATION, LoadIconW, MF_STRING, MSG, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND,
        PBT_APMSUSPEND, PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow,
        SetWindowLongPtrW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TrackPopupMenu, TranslateMessage,
        WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_DESTROY, WM_HOTKEY,
        WM_LBUTTONDBLCLK, WM_POWERBROADCAST, WM_RBUTTONUP, WM_WTSSESSION_CHANGE, WNDCLASSW,
        WTS_SESSION_LOCK, WTS_SESSION_UNLOCK,
    };
    use windows::core::{PCWSTR, w};

    use super::{HotkeyStatus, TrayPowerConfig};

    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const TRAY_UID: u32 = 1;
    const CMD_OPEN: usize = 1001;
    const CMD_PAUSE: usize = 1002;
    const CMD_OVERLAY: usize = 1003;
    const CMD_EXIT: usize = 1004;
    const HOTKEY_CYCLE_PRESET: i32 = 1;
    const HOTKEY_TOGGLE_PAUSE: i32 = 2;

    pub(crate) struct StaPumpArgs {
        pub(crate) cfg: TrayPowerConfig,
        pub(crate) hwnd_slot: Arc<Mutex<isize>>,
        pub(crate) hotkey_status: Arc<Mutex<HotkeyStatus>>,
        pub(crate) stop_flag: Arc<AtomicBool>,
    }

    struct StaContext {
        engine: EngineHandle,
        overlay: OverlayServerHandle,
        show_request: Arc<AtomicBool>,
        shutdown_request: Arc<AtomicBool>,
    }

    pub(crate) fn post_close(raw_hwnd: isize) {
        let hwnd = HWND(raw_hwnd as *mut core::ffi::c_void);
        // SAFETY: Posting WM_CLOSE to our own hidden STA message window (WAIVER-006).
        let _ = unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) };
    }

    pub(crate) fn run_sta_pump(args: StaPumpArgs) {
        let StaPumpArgs {
            cfg,
            hwnd_slot,
            hotkey_status,
            stop_flag,
        } = args;

        // SAFETY: Querying own executable HINSTANCE (WAIVER-006).
        let Ok(hinst) = (unsafe { GetModuleHandleW(PCWSTR::null()) }) else {
            return;
        };
        let class_name = w!("DS5SenseLinkHiddenStaWnd");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinst.into(),
            lpszClassName: class_name,
            ..Default::default()
        };
        // SAFETY: Registering window class on STA thread (WAIVER-006).
        let _ = unsafe { RegisterClassW(&wc) };

        let ctx = Box::new(StaContext {
            engine: cfg.engine,
            overlay: cfg.overlay,
            show_request: cfg.show_request,
            shutdown_request: cfg.shutdown_request,
        });
        let ctx_ptr = Box::into_raw(ctx);

        // SAFETY: Creating hidden top-level STA window for power/session/tray messages (WAIVER-006).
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
            // SAFETY: Reclaiming leaked Box on CreateWindowExW failure (WAIVER-006).
            let _ = unsafe { Box::from_raw(ctx_ptr) };
            return;
        };

        // SAFETY: Storing owned `StaContext` pointer in GWLP_USERDATA until cleanup below (WAIVER-006).
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, ctx_ptr as isize) };
        *hwnd_slot.lock().unwrap_or_else(|p| p.into_inner()) = hwnd.0 as isize;

        // SAFETY: Subscribing to Windows session lock/unlock events (WAIVER-006).
        let _ = unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) };

        if cfg.enable_tray_icon {
            add_tray_icon(hwnd);
        }
        if cfg.enable_hotkeys {
            // Opt-in Ctrl+Alt+F9 (cycle Easy preset) & Ctrl+Alt+F10 (toggle pause) — ZERO keyboard hooks.
            // SAFETY: Standard Win32 RegisterHotKey on our STA HWND (WAIVER-006).
            let cycle_ok = unsafe {
                RegisterHotKey(
                    Some(hwnd),
                    HOTKEY_CYCLE_PRESET,
                    MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                    0x78,
                )
            }
            .is_ok();
            // SAFETY: Standard Win32 RegisterHotKey on our STA HWND (WAIVER-006).
            let pause_ok = unsafe {
                RegisterHotKey(
                    Some(hwnd),
                    HOTKEY_TOGGLE_PAUSE,
                    MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                    0x79,
                )
            }
            .is_ok();
            let mut st = hotkey_status.lock().unwrap_or_else(|p| p.into_inner());
            st.cycle_preset_registered = cycle_ok;
            st.toggle_pause_registered = pause_ok;
        }

        let mut msg = MSG::default();
        while !stop_flag.load(Ordering::Relaxed) {
            // SAFETY: Standard Win32 GetMessageW message pump (WAIVER-006).
            let status = unsafe { GetMessageW(&mut msg, None, 0, 0) };
            if status.0 <= 0 {
                break;
            }
            // SAFETY: Translating and dispatching retrieved STA message (WAIVER-006).
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        if cfg.enable_hotkeys {
            // SAFETY: Unregistering hotkeys owned by `hwnd` (WAIVER-006).
            unsafe {
                let _ = UnregisterHotKey(Some(hwnd), HOTKEY_CYCLE_PRESET);
                let _ = UnregisterHotKey(Some(hwnd), HOTKEY_TOGGLE_PAUSE);
            }
        }
        if cfg.enable_tray_icon {
            remove_tray_icon(hwnd);
        }
        // SAFETY: Unregistering session notification, clearing GWLP_USERDATA, and destroying window (WAIVER-006).
        unsafe {
            let _ = WTSUnRegisterSessionNotification(hwnd);
        }
        *hwnd_slot.lock().unwrap_or_else(|p| p.into_inner()) = 0;
        // SAFETY: Clearing userdata pointer and destroying window before reclaiming `StaContext` (WAIVER-006).
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let _ = DestroyWindow(hwnd);
            let _ = Box::from_raw(ctx_ptr);
        }
    }

    fn add_tray_icon(hwnd: HWND) {
        let mut tip = [0u16; 128];
        for (dst, ch) in tip.iter_mut().zip("DS5SenseLink v1.0".encode_utf16()) {
            *dst = ch;
        }
        // SAFETY: Loading standard application icon for tray presence (WAIVER-006).
        let hicon = unsafe { LoadIconW(None, IDI_APPLICATION) }.unwrap_or_default();
        let nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_UID,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_TRAY_CALLBACK,
            hIcon: hicon,
            szTip: tip,
            ..Default::default()
        };
        // SAFETY: Adding tray icon via Shell_NotifyIconW (WAIVER-006).
        let _ = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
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
            match msg {
                WM_POWERBROADCAST => {
                    let ev = wparam.0 as u32;
                    if ev == PBT_APMSUSPEND {
                        let _ = ctx.engine.send(EngineCommand::NotifyPowerEvent {
                            event: PowerEvent::Suspending,
                            reply: None,
                        });
                    } else if ev == PBT_APMRESUMESUSPEND || ev == PBT_APMRESUMEAUTOMATIC {
                        let _ = ctx.engine.send(EngineCommand::NotifyPowerEvent {
                            event: PowerEvent::Resumed,
                            reply: None,
                        });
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
                WM_HOTKEY => {
                    let id = wparam.0 as i32;
                    if id == HOTKEY_CYCLE_PRESET {
                        let _ = ctx
                            .engine
                            .send(EngineCommand::CycleEasyPreset { reply: None });
                    } else if id == HOTKEY_TOGGLE_PAUSE {
                        let paused = ctx.engine.snapshot().yield_state.paused;
                        let _ = ctx
                            .engine
                            .send(EngineCommand::SetManualPause { paused: !paused });
                    }
                    return LRESULT(0);
                }
                WM_TRAY_CALLBACK => {
                    let evt = (lparam.0 & 0xFFFF) as u32;
                    if evt == WM_RBUTTONUP {
                        show_context_menu(hwnd, ctx);
                    } else if evt == WM_LBUTTONDBLCLK {
                        ctx.show_request.store(true, Ordering::Release);
                    }
                    return LRESULT(0);
                }
                WM_COMMAND => {
                    match wparam.0 & 0xFFFF {
                        CMD_OPEN => ctx.show_request.store(true, Ordering::Release),
                        CMD_PAUSE => {
                            let paused = ctx.engine.snapshot().yield_state.paused;
                            let _ = ctx
                                .engine
                                .send(EngineCommand::SetManualPause { paused: !paused });
                        }
                        CMD_OVERLAY => {
                            if ctx.overlay.status().running {
                                ctx.overlay.stop();
                            } else {
                                let port = ctx.engine.snapshot().settings.overlay_port;
                                let _ = ctx.overlay.start(port, ctx.engine.clone());
                            }
                        }
                        CMD_EXIT => {
                            ctx.overlay.stop();
                            ctx.shutdown_request.store(true, Ordering::SeqCst);
                            ctx.engine.shutdown();
                            // SAFETY: Ending STA message loop on Exit (WAIVER-006).
                            unsafe { PostQuitMessage(0) };
                        }
                        _ => {}
                    }
                    return LRESULT(0);
                }
                WM_CLOSE => {
                    // SAFETY: Exiting STA message loop cleanly (WAIVER-006).
                    unsafe { PostQuitMessage(0) };
                    return LRESULT(0);
                }
                WM_DESTROY => {
                    // SAFETY: Final STA loop quit (WAIVER-006).
                    unsafe { PostQuitMessage(0) };
                    return LRESULT(0);
                }
                _ => {}
            }
        }
        // SAFETY: Default window procedure for unhandled messages (WAIVER-006).
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    fn show_context_menu(hwnd: HWND, ctx: &StaContext) {
        // SAFETY: Creating transient Win32 popup menu destroyed immediately after TrackPopupMenu (WAIVER-006).
        let Ok(hmenu) = (unsafe { CreatePopupMenu() }) else {
            return;
        };
        let is_ru = !ctx
            .engine
            .snapshot()
            .settings
            .language
            .eq_ignore_ascii_case("en");
        let paused = ctx.engine.snapshot().yield_state.paused;
        let ov_on = ctx.overlay.status().running;

        let open_lbl = if is_ru {
            w!("Открыть DS5SenseLink")
        } else {
            w!("Open DS5SenseLink")
        };
        let pause_lbl = match (is_ru, paused) {
            (true, true) => w!("Возобновить мост"),
            (true, false) => w!("Пауза (Уступка)"),
            (false, true) => w!("Resume Bridge"),
            (false, false) => w!("Pause (Yield)"),
        };
        let ov_lbl = match (is_ru, ov_on) {
            (true, true) => w!("Выключить OBS Оверлей"),
            (true, false) => w!("Включить OBS Оверлей"),
            (false, true) => w!("Stop OBS Overlay"),
            (false, false) => w!("Start OBS Overlay"),
        };
        let exit_lbl = if is_ru { w!("Выход") } else { w!("Exit") };

        // SAFETY: Appending static UTF-16 menu items and destroying `hmenu` immediately after tracking (WAIVER-006).
        unsafe {
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_OPEN, open_lbl);
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_PAUSE, pause_lbl);
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_OVERLAY, ov_lbl);
            let _ = AppendMenuW(hmenu, MF_STRING, CMD_EXIT, exit_lbl);
            let mut pt = POINT::default();
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(hwnd);
            let _ = TrackPopupMenu(
                hmenu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN,
                pt.x,
                pt.y,
                None,
                hwnd,
                None,
            );
            let _ = DestroyMenu(hmenu);
        }
    }
}
