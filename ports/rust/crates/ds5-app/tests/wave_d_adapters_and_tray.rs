//! Comprehensive unit & integration tests for `autostart`, `single_instance`, `tray_power`,
//! `win32_shell`, `PidFileGuard`, `RotatingDiagLog` wiring, and `trigger-test` (`SEC-022`,
//! `SEC-025`, `CONCURRENCY-012`, `CONCURRENCY-014`, `CONCURRENCY-015`, `HW-010`, `BUG-025`,
//! `PERF-014`, `QW-FEAT-03`, `QW-FEAT-04`, `TEST-012`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ds5_app::autostart::{
    AutostartRegistryBackend, Win32AutostartRegistry, format_autostart_command,
    read_autostart_status, read_autostart_status_with_backend, set_autostart_with_backend,
    validate_autostart_exe_path,
};
use ds5_app::cli::{BackupModeArg, CliExitKind, RendererArg, SideArg, WireModeArg};
use ds5_app::single_instance::{MutexBackend, SingleInstanceGuard, validate_session_key};
use ds5_app::tray_power::{
    CMD_COPY_OBS_URL, CMD_EXIT, CMD_OPEN, CMD_OVERLAY, CMD_PANIC_RESET, CMD_PAUSE,
    CMD_PRESET_AUTO, CMD_PRESET_ECO, CMD_PRESET_FPS, CMD_PRESET_RACE, CMD_PRESET_STORY,
    MOD_ALT_BIT, MOD_CONTROL_BIT, MOD_NOREPEAT_BIT, MOD_SHIFT_BIT, MOD_WIN_BIT, TrayPowerConfig,
    TrayPowerHandle, TrayWarningThrottle, encode_sz_tip_utf16, format_tray_tooltip,
    menu_cmd_to_preset, parse_hotkey_binding,
};
use ds5_app::win32_shell::{
    LONG_PATH_UTF16_CAP, attach_parent_console_if_cli, copy_loopback_url_to_clipboard,
    copy_loopback_url_to_clipboard_with_mode, decode_open_filename_buffer,
    harden_process_dll_search_order, install_console_ctrl_handler, is_ds5_pid_alive,
    is_ds5_pid_alive_with, is_pid_alive, is_pid_alive_with, prepare_zip_dialog_buffers,
    stderr_is_interactive_console, trigger_console_shutdown_signal, validate_picked_zip_path,
};
use ds5_app::{
    PidFileGuard, ServeOptions, build_tracing_filter_directive, catalog_game_to_engine_entry,
    env_flag_val, load_game_catalog_for_engine, open_runtime_diag_log,
    record_snapshot_diag_transitions, run_from_args, run_serve, run_trigger_test_with,
    wait_until_shutdown_or_show,
};
use ds5_core::automation::{MockProcessWindowProbe, PassthroughMode, YieldReason};
use ds5_core::{EasyPresetId, EngineCommand, EngineConfig, EngineRuntime, PowerAction};
use ds5_mods::CatalogGame;
use ds5_overlay::{OverlayServerHandle, OverlayStatus};
use ds5_protocol::reports::BatteryStatus;
use ds5_protocol::triggers::TriggerSide;
use ds5_transport::{ConnectionMode, MockTransport, SimulatedInputPatch, TransportError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos));
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct MockAutostartRegistry {
    stored: Mutex<Option<String>>,
    fail_write: AtomicBool,
    fail_delete: AtomicBool,
    fail_read: AtomicBool,
}

impl AutostartRegistryBackend for MockAutostartRegistry {
    fn write_run_command(&self, command: &str) -> Result<(), String> {
        if self.fail_write.load(Ordering::Relaxed) {
            return Err("ERROR_ACCESS_DENIED simulated write".into());
        }
        *self.stored.lock().unwrap_or_else(|p| p.into_inner()) = Some(command.to_string());
        Ok(())
    }

    fn delete_run_command(&self) -> Result<(), String> {
        if self.fail_delete.load(Ordering::Relaxed) {
            return Err("ERROR_ACCESS_DENIED simulated delete".into());
        }
        *self.stored.lock().unwrap_or_else(|p| p.into_inner()) = None;
        Ok(())
    }

    fn read_run_command(&self) -> Result<Option<String>, String> {
        if self.fail_read.load(Ordering::Relaxed) {
            return Err("RegQueryValueExW simulated failure".into());
        }
        Ok(self.stored.lock().unwrap_or_else(|p| p.into_inner()).clone())
    }
}

#[test]
fn sec_025_autostart_path_validation_port_3240_and_registry_backend() -> TestResult {
    let tmp = TempDirGuard::new("ds5_autostart_test");
    let fake_exe = tmp.path().join("DS5SenseLink.exe");
    std::fs::write(&fake_exe, b"MZ-fake")?;

    // Reject empty, relative, quotes, control chars, NUL, trailing backslash, and port 3240
    assert!(validate_autostart_exe_path(Path::new("")).is_err());
    assert!(validate_autostart_exe_path(Path::new("relative\\DS5SenseLink.exe")).is_err());
    assert!(validate_autostart_exe_path(Path::new("C:\\Program Files\\DS5\"Quote.exe")).is_err());
    assert!(validate_autostart_exe_path(Path::new("C:\\Program Files\\DS5\nLine.exe")).is_err());
    assert!(validate_autostart_exe_path(Path::new("C:\\Program Files\\Trailing\\")).is_err());
    assert!(format_autostart_command(&fake_exe, true, 3240).is_err());
    assert!(format_autostart_command(&fake_exe, true, 0).is_err());

    let cmd_plain = format_autostart_command(&fake_exe, false, 8765)?;
    assert!(cmd_plain.ends_with("\" serve --tray --minimized"));

    let cmd_ov = format_autostart_command(&fake_exe, true, 9010)?;
    assert!(cmd_ov.ends_with("\" serve --tray --minimized --overlay --overlay-port 9010"));

    let reg = MockAutostartRegistry::default();
    let written = set_autostart_with_backend(&reg, Some(&fake_exe), true, true, 8899)?;
    assert!(written.contains("--overlay-port 8899"));
    assert_eq!(read_autostart_status_with_backend(&reg)?, Some(written));

    // SEC-025: delete errors MUST propagate instead of returning `"Autostart disabled"`!
    reg.fail_delete.store(true, Ordering::Relaxed);
    assert!(set_autostart_with_backend(&reg, Some(&fake_exe), false, false, 8765).is_err());
    reg.fail_delete.store(false, Ordering::Relaxed);
    let disabled = set_autostart_with_backend(&reg, Some(&fake_exe), false, false, 8765)?;
    assert_eq!(disabled, "Autostart disabled");
    assert_eq!(read_autostart_status_with_backend(&reg)?, None);

    // Long (>1024 char) path formatting & storage round-trip without truncation
    let deep_dir = tmp.path().join("a".repeat(120)).join("b".repeat(120));
    if std::fs::create_dir_all(&deep_dir).is_ok() {
        let long_exe = deep_dir.join("DS5SenseLink.exe");
        if std::fs::write(&long_exe, b"MZ").is_ok() {
            let long_cmd = set_autostart_with_backend(&reg, Some(&long_exe), true, false, 8765)?;
            assert_eq!(
                read_autostart_status_with_backend(&reg).ok().flatten(),
                Some(long_cmd)
            );
        }
    }

    // Live Win32 HKCU isolated test subkey (never touches user's real Run key; cleaned up in Drop!)
    let _ = read_autostart_status();
    assert!(Win32AutostartRegistry::production().remove_isolated_test_subkey().is_err());

    struct HkcuCleanupGuard(Win32AutostartRegistry);
    impl Drop for HkcuCleanupGuard {
        fn drop(&mut self) {
            let _ = self.0.delete_run_command();
            let _ = self.0.remove_isolated_test_subkey();
        }
    }
    let test_subkey = format!(r"Software\DS5SenseLink_AutostartUnitTest_{}", std::process::id());
    let win_reg = Win32AutostartRegistry::with_hkcu_target(&test_subkey, "TestRunVal");
    let _hkcu_guard = HkcuCleanupGuard(win_reg.clone());

    assert_eq!(read_autostart_status_with_backend(&win_reg)?, None);
    assert_eq!(
        set_autostart_with_backend(&win_reg, Some(&fake_exe), false, false, 8765)?,
        "Autostart disabled"
    );

    let live_cmd = set_autostart_with_backend(&win_reg, Some(&fake_exe), true, true, 8877)?;
    assert_eq!(read_autostart_status_with_backend(&win_reg)?, Some(live_cmd));

    // Write + read >2048-char value exercising dynamic two-call RegQueryValueExW buffer sizing!
    let huge_val = format!("\"{}\" --flag {}", fake_exe.display(), "X".repeat(2400));
    win_reg.write_run_command(&huge_val)?;
    assert_eq!(win_reg.read_run_command()?, Some(huge_val));
    assert!(win_reg.write_run_command("bad\0nul").is_err());
    win_reg.delete_run_command()?;
    assert_eq!(win_reg.read_run_command()?, None);
    Ok(())
}

struct MockMutexBackend {
    mode: &'static str,
}

impl MutexBackend for MockMutexBackend {
    type Token = u32;
    fn acquire_named_mutex(
        &self,
        full_name: &str,
        _user_sid: Option<&str>,
    ) -> Result<(Option<Self::Token>, bool), String> {
        assert!(full_name.starts_with(r"Local\DS5SenseLink_SingleInstance_"));
        match self.mode {
            "primary" => Ok((Some(1), false)),
            "already_exists" | "access_denied_elevated" => Ok((None, true)),
            _ => Err("simulated mutex error".into()),
        }
    }
}

#[test]
fn concurrency_014_single_instance_key_validation_and_live_win32_mutex() -> TestResult {
    assert!(validate_session_key("").is_err());
    assert!(validate_session_key("bad\\slash").is_err());
    assert!(validate_session_key("bad/slash").is_err());
    assert!(validate_session_key("bad\0nul").is_err());
    assert!(validate_session_key(&"x".repeat(65)).is_err());
    assert_eq!(validate_session_key("valid_key-01"), Ok("valid_key-01"));

    let g1 = SingleInstanceGuard::acquire_with_backend(
        &MockMutexBackend { mode: "primary" },
        "sid123",
        None,
    )?;
    assert!(!g1.already_running());

    let g2 = SingleInstanceGuard::acquire_with_backend(
        &MockMutexBackend {
            mode: "access_denied_elevated",
        },
        "sid123",
        None,
    )?;
    assert!(g2.already_running());

    // Live Win32 per-user SID DACL mutex acquisition + second-instance detection + Drop release
    let live_key = format!("unit_{}", std::process::id());
    let first = SingleInstanceGuard::acquire(&live_key)?;
    assert!(!first.already_running());
    let second = SingleInstanceGuard::acquire(&live_key)?;
    assert!(second.already_running());
    drop(second);
    drop(first);
    let third = SingleInstanceGuard::acquire(&live_key)?;
    assert!(!third.already_running());
    Ok(())
}

#[test]
fn concurrency_015_pid_file_guard_protects_live_instance_and_cleans_up_atomically() -> TestResult {
    let tmp = TempDirGuard::new("ds5_pid_guard");
    let pid_file = tmp.path().join("runtime.pid");

    // 1. Live foreign DS5SenseLink PID must NEVER be overwritten or deleted!
    std::fs::write(&pid_file, "4242\n")?;
    let live_probe =
        MockProcessWindowProbe::new(vec![(4242, "DS5SenseLink.exe".into(), true)], Some(4242));
    let refused = PidFileGuard::acquire_with_probe(Some(tmp.path()), 9999, &live_probe);
    assert!(
        refused.is_err(),
        "CONCURRENCY-015: must refuse overwriting live DS5SenseLink runtime.pid"
    );
    assert_eq!(
        std::fs::read_to_string(&pid_file).unwrap_or_default().trim(),
        "4242"
    );

    // 2. Dead/stale PID is safely replaced and unlinked on Drop ONLY if still owned by us
    let dead_probe = MockProcessWindowProbe::new(vec![], None);
    let guard = PidFileGuard::acquire_with_probe(Some(tmp.path()), 9999, &dead_probe)?;
    assert_eq!(
        std::fs::read_to_string(&pid_file).unwrap_or_default().trim(),
        "9999"
    );

    // Simulate another instance taking ownership before Drop: Drop must NOT delete 7777!
    std::fs::write(&pid_file, "7777\n")?;
    drop(guard);
    assert_eq!(
        std::fs::read_to_string(&pid_file).unwrap_or_default().trim(),
        "7777",
        "PidFileGuard::drop must not delete another PID's marker"
    );

    // Normal release when owned by our PID deletes runtime.pid cleanly
    std::fs::remove_file(&pid_file).ok();
    let guard_own = PidFileGuard::acquire_with_probe(Some(tmp.path()), 8888, &dead_probe)?;
    assert!(pid_file.is_file());
    drop(guard_own);
    assert!(!pid_file.exists(), "PidFileGuard must unlink own runtime.pid on Drop");
    Ok(())
}

#[test]
fn qw_feat_03_and_hw_010_tray_tooltip_hotkeys_warnings_and_live_sta_lifecycle() -> TestResult {
    // 1. Custom hotkey binding parser
    assert_eq!(
        parse_hotkey_binding("Ctrl+Alt+F9"),
        Ok((MOD_CONTROL_BIT | MOD_ALT_BIT | MOD_NOREPEAT_BIT, 0x78))
    );
    assert_eq!(
        parse_hotkey_binding("Shift+Win+P"),
        Ok((MOD_SHIFT_BIT | MOD_WIN_BIT | MOD_NOREPEAT_BIT, u32::from(b'P')))
    );
    assert_eq!(
        parse_hotkey_binding("Alt+Space"),
        Ok((MOD_ALT_BIT | MOD_NOREPEAT_BIT, 0x20))
    );
    assert!(parse_hotkey_binding("F9").is_err(), "modifier required");
    assert!(parse_hotkey_binding("Ctrl+").is_err());
    assert!(parse_hotkey_binding("Ctrl+UnknownKey").is_err());

    // 2. Menu preset mapping
    assert_eq!(menu_cmd_to_preset(CMD_PRESET_AUTO), Some(EasyPresetId::Auto));
    assert_eq!(menu_cmd_to_preset(CMD_PRESET_FPS), Some(EasyPresetId::Fps));
    assert_eq!(menu_cmd_to_preset(CMD_PRESET_RACE), Some(EasyPresetId::Race));
    assert_eq!(menu_cmd_to_preset(CMD_PRESET_STORY), Some(EasyPresetId::Story));
    assert_eq!(menu_cmd_to_preset(CMD_PRESET_ECO), Some(EasyPresetId::Eco));
    assert_eq!(menu_cmd_to_preset(9999), None);

    // 3. Spin up in-process EngineRuntime + TrayPowerHandle STA pump
    let tmp = TempDirGuard::new("ds5_tray_sta");
    let mock = Arc::new(MockTransport::new(ConnectionMode::Bluetooth));
    let mut rt = EngineRuntime::start(
        mock,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        Some(Box::new(MockProcessWindowProbe::default())),
        None,
    )?;
    let handle = rt.handle();
    let overlay = OverlayServerHandle::new();

    // Tooltip formatting & <=127 UTF-16 bound + warning throttle
    let mut snap = (*handle.snapshot()).clone();
    snap.device.connection_mode = ConnectionMode::Bluetooth;
    snap.input.battery_percent = 12;
    snap.input.battery_status = BatteryStatus::Discharging;
    snap.easy_mode.preset = EasyPresetId::Fps;

    let mut throttle = TrayWarningThrottle::new();
    let warn = throttle.evaluate(&snap, Instant::now());
    assert_eq!(warn, Some("LOW BAT"));

    let ov_status = OverlayStatus {
        running: true,
        port: 8765,
        url: "http://127.0.0.1:8765/overlay".into(),
    };
    let tip = format_tray_tooltip(&snap, &ov_status, warn);
    assert!(tip.contains("BT 12%"));
    assert!(tip.contains("FPS"));
    assert!(tip.contains("OBS:8765"));
    assert!(tip.contains("LOW BAT"));
    assert!(tip.encode_utf16().count() <= 127);
    let encoded_tip = encode_sz_tip_utf16(&tip);
    assert_eq!(encoded_tip[127], 0, "szTip must always be NUL-terminated");

    // Start live Win32 STA pump with safe synthetic hotkeys (Ctrl+Alt+Shift+F23/F24) & tray telemetry
    let mut custom_hk_settings = handle.snapshot().settings.clone();
    custom_hk_settings.hotkey_cycle_preset = "Ctrl+Alt+Shift+F23".into();
    custom_hk_settings.hotkey_toggle_pause = "Ctrl+Alt+Shift+F24".into();
    let _ = handle.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(custom_hk_settings),
        reply: Some(reply),
    });

    let show_req = Arc::new(AtomicBool::new(false));
    let shut_req = Arc::new(AtomicBool::new(false));
    let wakeup = Arc::new((Mutex::new(()), Condvar::new()));

    let tray = TrayPowerHandle::start(TrayPowerConfig {
        enable_tray_icon: true,
        enable_hotkeys: true,
        engine: handle.clone(),
        overlay: overlay.clone(),
        show_request: Arc::clone(&show_req),
        shutdown_request: Arc::clone(&shut_req),
        wakeup: Some(Arc::clone(&wakeup)),
    })?;

    assert!(tray.get_hotkey_status(f64::NAN).is_err());
    assert!(tray.get_hotkey_status(-1.0).is_err());
    let hk = tray.get_hotkey_status(2.0)?;
    assert!(hk.enabled);

    // Exercise live STA `wnd_proc` branches synchronously without modal popups (`TEST-012`)
    assert_eq!(tray.send_sta_message(0x8000 + 3, 0, 0), Some(1));
    let mut en_settings = handle.snapshot().settings.clone();
    en_settings.language = "en".into();
    let _ = handle.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(en_settings),
        reply: Some(reply),
    });
    assert_eq!(tray.send_sta_message(0x8000 + 3, 0, 0), Some(1));

    let _ = tray.send_sta_message(0x8000 + 2, 0, 0);
    let _ = tray.send_sta_message(0x8000 + 1, 0, 0x0203);
    assert!(show_req.load(Ordering::Acquire));
    show_req.store(false, Ordering::Release);

    for cmd_id in [
        CMD_OPEN,
        CMD_PRESET_FPS,
        CMD_PRESET_RACE,
        CMD_PRESET_STORY,
        CMD_PRESET_ECO,
        CMD_PRESET_AUTO,
        CMD_PANIC_RESET,
        CMD_PAUSE,
        CMD_PAUSE,
        CMD_OVERLAY,
        CMD_COPY_OBS_URL,
    ] {
        let _ = tray.send_sta_message(0x0111, cmd_id, 0);
    }
    std::thread::sleep(Duration::from_millis(80));
    if overlay.status().running {
        let _ = tray.send_sta_message(0x0111, CMD_OVERLAY, 0);
        std::thread::sleep(Duration::from_millis(80));
    }

    let _ = tray.send_sta_message(0x0312, 1, 0);
    let _ = tray.send_sta_message(0x0312, 2, 0);
    let _ = tray.send_sta_message(0x0312, 2, 0);
    let _ = tray.send_sta_message(0x02B1, 7, 0);
    let _ = tray.send_sta_message(0x02B1, 8, 0);

    let _ = tray.send_sta_message(0x0218, 4, 0);
    assert_eq!(handle.snapshot().power_action, PowerAction::SuspendedPause);
    assert_eq!(handle.snapshot().yield_state.reason, YieldReason::PowerSuspend);
    let _ = tray.send_sta_message(0x0218, 18, 0);

    #[cfg(windows)]
    {
        use windows::Win32::System::SystemServices::GUID_CONSOLE_DISPLAY_STATE;
        #[repr(C)]
        struct WinPowerBroadcast {
            guid: windows::core::GUID,
            data_len: u32,
            data: u32,
        }
        let disp_off = WinPowerBroadcast {
            guid: GUID_CONSOLE_DISPLAY_STATE,
            data_len: 4,
            data: 0,
        };
        let _ = tray.send_sta_message(0x0218, 0x8013, (&raw const disp_off) as isize);
        assert_eq!(handle.snapshot().power_action, PowerAction::SuspendedPause);
        let disp_on = WinPowerBroadcast {
            guid: GUID_CONSOLE_DISPLAY_STATE,
            data_len: 4,
            data: 1,
        };
        let _ = tray.send_sta_message(0x0218, 0x8013, (&raw const disp_on) as isize);
    }

    let _ = tray.send_sta_message(0x0016, 1, 0);
    assert!(shut_req.load(Ordering::Acquire));

    let mut jitter_snap = (*handle.snapshot()).clone();
    jitter_snap.connected = true;
    jitter_snap.device.connection_mode = ConnectionMode::Bluetooth;
    jitter_snap.input.battery_percent = 85;
    jitter_snap.jitter.sample_count = 64;
    jitter_snap.jitter.p95_us = 25_000;
    assert_eq!(throttle.evaluate(&jitter_snap, Instant::now()), Some("BT JITTER"));

    tray.stop();
    overlay.stop();
    rt.stop();
    Ok(())
}

#[test]
fn bug_025_qw_feat_04_and_perf_014_diag_log_transitions_and_event_wait() -> TestResult {
    let tmp = TempDirGuard::new("ds5_diag_transitions");
    let log = open_runtime_diag_log(Some(tmp.path()), true).ok_or("failed opening diag_tail.log")?;

    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        mock.clone(),
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        Some(Box::new(MockProcessWindowProbe::default())),
        None,
    )?;
    let handle = rt.handle();

    let prev = handle.snapshot();
    let _ = handle.send(EngineCommand::SetManualPause { paused: true });
    let _ = handle.request(|reply| EngineCommand::SelectProfile {
        profile_id: "fps_shooter".into(),
        reply: Some(reply),
    });
    let mut next = (*handle.snapshot()).clone();
    next.hid_open_blocked = true;
    next.last_error = Some("C:\\Users\\Alice\\secret_error.json failed".into());
    record_snapshot_diag_transitions(&log, &prev, &next, true);

    let tail = log.read_tail(64 * 1024);
    assert!(tail.contains("runtime initialized"));
    assert!(tail.contains("hid_open_blocked") || tail.contains("HID"));
    assert!(
        !tail.contains("Alice"),
        "Zero-PII invariant: diag_tail.log must scrub user paths: {tail}"
    );

    let wakeup = Arc::new((Mutex::new(()), Condvar::new()));
    let shut = Arc::new(AtomicBool::new(false));
    let show = Arc::new(AtomicBool::new(false));
    let wakeup_bg = Arc::clone(&wakeup);
    let show_bg = Arc::clone(&show);
    let t0 = Instant::now();
    let notifier = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(15));
        show_bg.store(true, Ordering::Release);
        let _g = wakeup_bg.0.lock().unwrap_or_else(|p| p.into_inner());
        wakeup_bg.1.notify_all();
    });
    wait_until_shutdown_or_show(&wakeup, &shut, &show, &handle, true);
    let _ = notifier.join();
    assert!(t0.elapsed() < Duration::from_millis(500));

    let _ = mock.set_simulated_input(SimulatedInputPatch {
        battery_percent: Some(55),
        ..Default::default()
    });
    rt.stop();
    Ok(())
}

#[test]
fn sec_022_concurrency_012_015_win32_shell_and_trigger_test_no_silent_mock() -> TestResult {
    harden_process_dll_search_order();
    attach_parent_console_if_cli();
    let _ = stderr_is_interactive_console();
    let ctrl_flag = Arc::new(AtomicBool::new(false));
    let ctrl_wake = Arc::new((Mutex::new(()), Condvar::new()));
    install_console_ctrl_handler(Arc::clone(&ctrl_flag), Arc::clone(&ctrl_wake));
    assert!(trigger_console_shutdown_signal());

    let (flt, ttl, fbuf, flags) = prepare_zip_dialog_buffers();
    assert!(!flt.is_empty() && !ttl.is_empty());
    assert_eq!(fbuf.len(), LONG_PATH_UTF16_CAP);
    assert_ne!(flags & 0x0010_0000, 0, "OFN_NODEREFERENCELINKS must be set");

    assert!(
        copy_loopback_url_to_clipboard_with_mode(
            "http://127.0.0.1:8765/overlay?theme=dark&layout=full&lang=ru",
            false
        )
        .is_ok()
    );
    let _ = is_ds5_pid_alive(std::process::id());

    assert_eq!(ConnectionMode::from(WireModeArg::Usb), ConnectionMode::Usb);
    assert_eq!(
        ConnectionMode::from(WireModeArg::Bluetooth),
        ConnectionMode::Bluetooth
    );
    assert_eq!(TriggerSide::from(SideArg::Left), TriggerSide::Left);
    assert_eq!(TriggerSide::from(SideArg::Right), TriggerSide::Right);
    assert_eq!(
        ds5_gui::RendererChoice::from(RendererArg::Auto),
        ds5_gui::RendererChoice::Auto
    );
    assert_eq!(
        ds5_gui::RendererChoice::from(RendererArg::Wgpu),
        ds5_gui::RendererChoice::Wgpu
    );
    assert_eq!(
        ds5_gui::RendererChoice::from(RendererArg::Glow),
        ds5_gui::RendererChoice::Glow
    );
    assert_eq!(
        ds5_gui::RendererChoice::from(RendererArg::Software),
        ds5_gui::RendererChoice::Software
    );
    assert_eq!(
        ds5_core::BackupImportMode::from(BackupModeArg::Merge),
        ds5_core::BackupImportMode::Merge
    );
    assert_eq!(
        ds5_core::BackupImportMode::from(BackupModeArg::Replace),
        ds5_core::BackupImportMode::Replace
    );
    assert_eq!(CliExitKind::RuntimeError.error_code_str(), "runtime_error");
    assert_eq!(CliExitKind::InvalidArgs.error_code_str(), "invalid_argument");
    assert_eq!(
        CliExitKind::DaemonUnreachable.error_code_str(),
        "daemon_unreachable"
    );

    assert!(env_flag_val(Some("1")));
    assert!(env_flag_val(Some("TRUE")));
    assert!(env_flag_val(Some("yes")));
    assert!(!env_flag_val(Some("0")));
    assert!(!env_flag_val(None));

    let filt_dbg = build_tracing_filter_directive(true);
    assert!(filt_dbg.contains("naga=warn") && filt_dbg.contains("wgpu=warn"));
    let filt_prod = build_tracing_filter_directive(false);
    assert!(filt_prod.contains("naga=error"));

    let probe = MockProcessWindowProbe::new(vec![(1234, "DS5SenseLink.exe".into(), true)], None);
    assert!(is_pid_alive_with(&probe, 1234));
    assert!(!is_pid_alive_with(&probe, 0));
    assert!(is_ds5_pid_alive_with(&probe, 1234));
    assert!(!is_ds5_pid_alive_with(&probe, 9999));
    assert!(is_pid_alive(std::process::id()));

    let tmp = TempDirGuard::new("ds5_zip_pick");
    assert!(decode_open_filename_buffer(&[0u16; 8]).is_none());
    assert!(
        validate_picked_zip_path(tmp.path()).is_none(),
        "directory must be rejected"
    );
    let zip_file = tmp.path().join("mod.zip");
    std::fs::write(&zip_file, b"PK\x03\x04")?;
    let mut wide: Vec<u16> = zip_file.to_string_lossy().encode_utf16().collect();
    wide.push(0);
    assert_eq!(decode_open_filename_buffer(&wide), Some(zip_file));

    assert!(copy_loopback_url_to_clipboard("https://evil.example/steal").is_err());
    assert!(copy_loopback_url_to_clipboard("http://127.0.0.1:8765/overlay\nInjected").is_err());

    let entry = catalog_game_to_engine_entry(CatalogGame {
        id: "cyberpunk".into(),
        title: "Cyberpunk 2077".into(),
        exe_names: vec!["Cyberpunk2077.exe".into()],
        profile_id: "cyberpunk_2077".into(),
        category: "Action".into(),
        native_dualsense_usb: true,
        native_dualsense_bt: false,
        passthrough_mode: "native_usb_yield".into(),
        telemetry_source: None,
        recommended_mods: vec![],
        steam_app_id: Some(1091500),
        notes: String::new(),
        extra: std::collections::BTreeMap::new(),
    });
    assert_eq!(entry.passthrough_mode, PassthroughMode::NativeUsbYield);
    assert!(!load_game_catalog_for_engine(Some(tmp.path())).is_empty());

    let no_hw_err = run_trigger_test_with(
        "heavy_rifle",
        TriggerSide::Right,
        false,
        ConnectionMode::Usb,
        || Ok(Vec::new()),
        |_| Err(TransportError::DeviceNotFound("none".into())),
    );
    assert!(
        no_hw_err.is_err(),
        "CONCURRENCY-015: trigger-test without --mock must NEVER silently fake USB output via MockTransport"
    );

    let mock_ok = run_trigger_test_with(
        "heavy_rifle",
        TriggerSide::Left,
        true,
        ConnectionMode::Bluetooth,
        || Ok(Vec::new()),
        |_| Err(TransportError::DeviceNotFound("none".into())),
    )
    .map_err(|e| e.message)?;
    assert!(mock_ok.contains("Mode=mock-bluetooth") && mock_ok.contains("Len=78B"));

    assert_eq!(
        run_from_args(["DS5SenseLink", "--help"]),
        std::process::ExitCode::SUCCESS
    );
    assert_eq!(
        run_from_args([
            "DS5SenseLink",
            "ctl",
            "--json",
            "dsu",
            "start",
            "--port",
            "3240",
        ]),
        std::process::ExitCode::from(2)
    );
    assert_eq!(
        run_from_args([
            "DS5SenseLink",
            "ctl",
            "--json",
            "--pipe-name",
            "nonexistent_daemon_slot",
            "--timeout-ms",
            "150",
            "status",
        ]),
        std::process::ExitCode::from(3)
    );
    assert_eq!(
        run_from_args([
            "DS5SenseLink",
            "ctl",
            "--json",
            "--soft-fail",
            "--pipe-name",
            "nonexistent_daemon_slot",
            "--timeout-ms",
            "150",
            "status",
        ]),
        std::process::ExitCode::SUCCESS
    );

    let srv_sandbox = TempDirGuard::new("ds5_inproc_serve");
    let pipe_inproc = format!("inproc_{}", std::process::id());
    let pipe_c = pipe_inproc.clone();
    let dir_c = srv_sandbox.path().to_path_buf();

    let srv_jh = std::thread::spawn(move || {
        run_serve(ServeOptions {
            host: "127.0.0.1".into(),
            port_override: None,
            overlay_flag: true,
            overlay_port: Some(0),
            prefer_mock: true,
            wire_mode: ConnectionMode::Usb,
            headless: true,
            minimized: false,
            enable_tray: false,
            enable_hotkeys: false,
            renderer: ds5_gui::RendererChoice::Auto,
            pipe_name: Some(pipe_c),
            debug_log: true,
            data_dir_override: Some(dir_c),
        })
    });

    assert_eq!(
        run_from_args([
            "DS5SenseLink",
            "ctl",
            "--pipe-name",
            &pipe_inproc,
            "wait-ready",
            "--timeout-s",
            "5",
        ]),
        std::process::ExitCode::SUCCESS
    );

    assert!(
        run_serve(ServeOptions {
            host: "127.0.0.1".into(),
            port_override: None,
            overlay_flag: false,
            overlay_port: None,
            prefer_mock: true,
            wire_mode: ConnectionMode::Usb,
            headless: false,
            minimized: false,
            enable_tray: false,
            enable_hotkeys: false,
            renderer: ds5_gui::RendererChoice::Auto,
            pipe_name: Some(pipe_inproc.clone()),
            debug_log: false,
            data_dir_override: Some(srv_sandbox.path().to_path_buf()),
        })
        .is_ok()
    );

    let bk_export_file = srv_sandbox.path().join("inproc_bk.json");
    let bk_export_str = bk_export_file.to_string_lossy().to_string();

    let ctl_matrix: &[&[&str]] = &[
        &["status"],
        &["--json", "status"],
        &["battery"],
        &["profile", "list"],
        &["profile", "select", "fps_shooter"],
        &["trigger", "apply", "heavy_rifle", "--side", "right"],
        &["trigger", "apply", "--preset", "bow_draw", "--side", "left"],
        &["trigger", "disarm"],
        &["easy", "preset", "fps"],
        &["easy", "preset", "racing"],
        &["easy", "preset", "silent"],
        &["easy", "cycle"],
        &["easy", "mode", "pro"],
        &["easy", "mode", "simple"],
        &["pause"],
        &["toggle-pause"],
        &["resume"],
        &["overlay", "status"],
        &["overlay-url", "--theme", "dark", "--layout", "compact", "--lang", "en"],
        &["overlay", "off"],
        &["overlay-url", "--show", "triggers,pad", "--show-exe"],
        &["overlay", "on", "--port", "0"],
        &["doctor"],
        &["haptics", "start"],
        &["haptics", "toggle"],
        &["haptics", "stop"],
        &["yield", "off"],
        &["yield", "on"],
        &["dsu", "start", "--port", "0"],
        &["dsu", "stop"],
        &["dsx", "start", "--port", "0"],
        &["dsx", "stop"],
        &["slot", "select", "0"],
        &["show"],
        &["backup", "export"],
        &["backup", "export", "--file", &bk_export_str],
        &["backup", "import", "--file", &bk_export_str, "--mode", "merge"],
    ];

    for sub in ctl_matrix {
        let mut argv = vec!["DS5SenseLink", "ctl", "--pipe-name", &pipe_inproc];
        argv.extend_from_slice(sub);
        assert_eq!(
            run_from_args(&argv),
            std::process::ExitCode::SUCCESS,
            "in-process ctl failed for {sub:?}"
        );
    }

    for bad_ctl in [
        &["DS5SenseLink", "ctl", "--json", "--host", "0.0.0.0", "status"][..],
        &["DS5SenseLink", "ctl", "--json", "--timeout-ms", "10", "status"][..],
        &["DS5SenseLink", "ctl", "--json", "slot", "select", "9"][..],
        &["DS5SenseLink", "ctl", "--json", "easy", "preset", "bogus"][..],
        &["DS5SenseLink", "ctl", "--json", "easy", "mode", "bogus"][..],
        &["DS5SenseLink", "ctl", "--json", "trigger", "apply", "bogus"][..],
        &["DS5SenseLink", "ctl", "--json", "unknown-clap-cmd"][..],
        &["DS5SenseLink", "ctl", "--pipe-name", &pipe_inproc, "--json", "recipe", "apply", "BAD"][..],
    ] {
        assert_ne!(
            run_from_args(bad_ctl),
            std::process::ExitCode::SUCCESS,
            "expected failure for {bad_ctl:?}"
        );
    }

    assert_eq!(
        run_from_args(["DS5SenseLink", "ctl", "--pipe-name", &pipe_inproc, "bt-disconnect"]),
        std::process::ExitCode::from(1),
        "Wave 3B: ctl bt-disconnect on USB mock transport must return exit 1 (not in Bluetooth mode)"
    );

    assert_eq!(
        run_from_args(["DS5SenseLink", "ctl", "--pipe-name", &pipe_inproc, "shutdown"]),
        std::process::ExitCode::SUCCESS
    );
    let srv_res = srv_jh.join().map_err(|_| "headless server thread panicked")?;
    assert!(srv_res.is_ok());

    let min_sandbox = TempDirGuard::new("ds5_inproc_min");
    let pipe_min = format!("inprocmin_{}", std::process::id());
    let pipe_min_c = pipe_min.clone();
    let dir_min_c = min_sandbox.path().to_path_buf();
    let min_jh = std::thread::spawn(move || {
        run_serve(ServeOptions {
            host: "127.0.0.1".into(),
            port_override: None,
            overlay_flag: false,
            overlay_port: None,
            prefer_mock: true,
            wire_mode: ConnectionMode::Bluetooth,
            headless: false,
            minimized: true,
            enable_tray: false,
            enable_hotkeys: false,
            renderer: ds5_gui::RendererChoice::Auto,
            pipe_name: Some(pipe_min_c),
            debug_log: false,
            data_dir_override: Some(dir_min_c),
        })
    });
    assert_eq!(
        run_from_args([
            "DS5SenseLink",
            "ctl",
            "--pipe-name",
            &pipe_min,
            "wait-ready",
            "--timeout-s",
            "5",
        ]),
        std::process::ExitCode::SUCCESS
    );
    assert_eq!(
        run_from_args([
            "DS5SenseLink",
            "ctl",
            "--pipe-name",
            &pipe_min,
            "bt-disconnect",
        ]),
        std::process::ExitCode::SUCCESS
    );
    assert_eq!(
        run_from_args(["DS5SenseLink", "ctl", "--pipe-name", &pipe_min, "stop"]),
        std::process::ExitCode::SUCCESS
    );
    let min_res = min_jh
        .join()
        .map_err(|_| "minimized server thread panicked")?;
    assert!(min_res.is_ok());

    for top_ok in [
        &["DS5SenseLink", "--version"][..],
        &["DS5SenseLink", "--licenses"][..],
        &["DS5SenseLink", "licenses"][..],
        &["DS5SenseLink", "probe-hid"][..],
        &["DS5SenseLink", "trigger-test", "--mock", "--preset", "heavy_rifle", "--side", "right"][..],
        &["DS5SenseLink", "autostart", "status"][..],
        &["DS5SenseLink", "doctor", "--markdown"][..],
        &["DS5SenseLink", "doctor", "--json"][..],
    ] {
        let _ = run_from_args(top_ok);
    }
    assert_eq!(
        run_from_args(["DS5SenseLink", "autostart", "on", "--port", "3240"]),
        std::process::ExitCode::from(2)
    );
    Ok(())
}

#[test]
fn test_012_remaining_lib_tray_autostart_and_cli_branches() -> TestResult {
    let tmp = TempDirGuard::new("ds5_extra_cov");

    // 1. All 6 catalog passthrough modes
    for (raw_mode, expected) in [
        ("native_usb_yield", PassthroughMode::NativeUsbYield),
        ("direct_hid_mod_yield", PassthroughMode::DirectHidModYield),
        ("telemetry", PassthroughMode::Telemetry),
        ("dsx_udp", PassthroughMode::DsxUdp),
        ("dsu", PassthroughMode::Dsu),
        ("profile", PassthroughMode::Profile),
    ] {
        let entry = catalog_game_to_engine_entry(CatalogGame {
            id: format!("g_{raw_mode}"),
            title: "Test".into(),
            exe_names: vec!["game.exe".into()],
            profile_id: "default".into(),
            category: "Action".into(),
            native_dualsense_usb: false,
            native_dualsense_bt: false,
            passthrough_mode: raw_mode.into(),
            telemetry_source: None,
            recommended_mods: vec![],
            steam_app_id: None,
            notes: String::new(),
            extra: std::collections::BTreeMap::new(),
        });
        assert_eq!(entry.passthrough_mode, expected);
    }

    // 2. Autostart negative branches (directory path, nonexistent path, backend read/write failure)
    assert!(validate_autostart_exe_path(tmp.path()).is_err());
    assert!(validate_autostart_exe_path(&tmp.path().join("missing_ds5.exe")).is_err());
    let fake_exe = tmp.path().join("DS5SenseLink.exe");
    std::fs::write(&fake_exe, b"MZ")?;
    let fail_reg = MockAutostartRegistry::default();
    fail_reg.fail_write.store(true, Ordering::Relaxed);
    assert!(set_autostart_with_backend(&fail_reg, Some(&fake_exe), true, false, 8765).is_err());
    fail_reg.fail_read.store(true, Ordering::Relaxed);
    assert!(read_autostart_status_with_backend(&fail_reg).is_err());

    // 3. Hotkey parser remaining virtual keys & error branches
    for spec in [
        "Ctrl+5",
        "Ctrl+PgUp",
        "Ctrl+PgDn",
        "Ctrl+End",
        "Ctrl+Home",
        "Ctrl+Left",
        "Ctrl+Up",
        "Ctrl+Right",
        "Ctrl+Down",
        "Ctrl+Ins",
        "Ctrl+Del",
        "Ctrl+Pause",
    ] {
        assert!(parse_hotkey_binding(spec).is_ok(), "expected valid hotkey: {spec}");
    }
    assert!(parse_hotkey_binding("").is_err());
    assert!(parse_hotkey_binding(&"X".repeat(60)).is_err());
    assert!(parse_hotkey_binding("Ctrl+A+B").is_err());

    // 4. Tray tooltip formatting branches + control-char stripping & 127-u16 truncation + CMD_EXIT
    let mock_tp = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        mock_tp,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        Some(Box::new(MockProcessWindowProbe::default())),
        None,
    )?;
    let handle = rt.handle();
    let ov_off = OverlayStatus {
        running: false,
        port: 8765,
        url: String::new(),
    };

    let mut snap = (*handle.snapshot()).clone();
    snap.connected = false;
    assert!(format_tray_tooltip(&snap, &ov_off, None).contains("Offline"));

    snap.connected = true;
    snap.device.connection_mode = ConnectionMode::Usb;
    snap.input.battery_status = BatteryStatus::Charging;
    snap.input.battery_percent = 80;
    for preset in [
        EasyPresetId::Auto,
        EasyPresetId::Race,
        EasyPresetId::Story,
        EasyPresetId::Eco,
    ] {
        snap.easy_mode.preset = preset;
        let t = format_tray_tooltip(&snap, &ov_off, None);
        assert!(t.contains("USB 80%+"));
    }

    snap.device.connection_mode = ConnectionMode::Mock;
    snap.yield_state.paused = true;
    for reason in [
        YieldReason::ManualPause,
        YieldReason::PowerSuspend,
        YieldReason::NativeUsbGame,
    ] {
        snap.yield_state.reason = reason;
        let _ = format_tray_tooltip(&snap, &ov_off, None);
    }

    let long_warn = format!("WARN\n\t{}", "W".repeat(160));
    let truncated_tip = format_tray_tooltip(&snap, &ov_off, Some(&long_warn));
    assert!(truncated_tip.encode_utf16().count() <= 127);
    assert!(!truncated_tip.contains('\n'));

    // Diag transition remaining branches (debug_log=false, link_transition, haptics_state, wasapi_error)
    if let Some(log) = open_runtime_diag_log(Some(tmp.path()), false) {
        let prev_s = handle.snapshot();
        let mut next_s = (*prev_s).clone();
        next_s.connected = !prev_s.connected;
        next_s.haptics_status.running = !prev_s.haptics_status.running;
        next_s.haptics_status.last_error = Some("WASAPI endpoint unplugged".into());
        record_snapshot_diag_transitions(&log, &prev_s, &next_s, false);
    }

    // Exercise TrayPowerHandle TaskbarCreated & CMD_EXIT worker shutdown
    let overlay_srv = OverlayServerHandle::new();
    let show_f = Arc::new(AtomicBool::new(false));
    let shut_f = Arc::new(AtomicBool::new(false));
    let wake_f = Arc::new((Mutex::new(()), Condvar::new()));
    let tray_exit = TrayPowerHandle::start(TrayPowerConfig {
        enable_tray_icon: true,
        enable_hotkeys: false,
        engine: handle.clone(),
        overlay: overlay_srv.clone(),
        show_request: Arc::clone(&show_f),
        shutdown_request: Arc::clone(&shut_f),
        wakeup: Some(Arc::clone(&wake_f)),
    })?;
    #[cfg(windows)]
    {
        // SAFETY: Registering/looking up standard Windows Explorer TaskbarCreated broadcast ID in test (WAIVER-006).
        let tb_msg = unsafe {
            windows::Win32::UI::WindowsAndMessaging::RegisterWindowMessageW(windows::core::w!(
                "TaskbarCreated"
            ))
        };
        if tb_msg != 0 {
            let _ = tray_exit.send_sta_message(tb_msg, 0, 0);
        }
    }
    let _ = tray_exit.send_sta_message(0x0111, CMD_EXIT, 0);
    std::thread::sleep(Duration::from_millis(60));
    assert!(shut_f.load(Ordering::Acquire));
    tray_exit.stop();
    rt.stop();

    // 5. `run_trigger_test_with` remaining branches (invalid preset, wire_mode mismatch, matched non-mock transport)
    assert!(
        run_trigger_test_with(
            "nonexistent_preset",
            TriggerSide::Right,
            true,
            ConnectionMode::Usb,
            || Ok(Vec::new()),
            |_| Err(TransportError::DeviceNotFound("none".into())),
        )
        .is_err()
    );

    let fake_bt_dev = ds5_transport::DeviceInfo {
        path: "mock://bt".into(),
        vid: 0x054C,
        pid: 0x0CE6,
        product_name: "DualSense".into(),
        connection_mode: ConnectionMode::Bluetooth,
        serial: String::new(),
        is_edge: false,
        is_ds5_dongle: false,
        firmware_version: None,
        update_version: None,
        hardware_info: None,
        build_date: None,
    };
    let mismatch_err = run_trigger_test_with(
        "heavy_rifle",
        TriggerSide::Right,
        false,
        ConnectionMode::Usb,
        || Ok(vec![fake_bt_dev.clone()]),
        |_| Ok(Box::new(MockTransport::new(ConnectionMode::Bluetooth))),
    );
    assert!(mismatch_err.is_err());

    let fake_usb_dev = ds5_transport::DeviceInfo {
        connection_mode: ConnectionMode::Usb,
        ..fake_bt_dev
    };
    let matched_hw = run_trigger_test_with(
        "heavy_rifle",
        TriggerSide::Right,
        false,
        ConnectionMode::Usb,
        || Ok(vec![fake_usb_dev]),
        |_| Ok(Box::new(MockTransport::new(ConnectionMode::Usb))),
    )
    .map_err(|e| e.message)?;
    assert!(matched_hw.contains("Mode=usb"));

    // 6. `run_serve` validation errors + non-JSON `ctl` error branches + `doctor` plain + `oracle` CLI
    assert!(
        run_serve(ServeOptions {
            host: "0.0.0.0".into(),
            port_override: None,
            overlay_flag: false,
            overlay_port: None,
            prefer_mock: true,
            wire_mode: ConnectionMode::Usb,
            headless: true,
            minimized: false,
            enable_tray: false,
            enable_hotkeys: false,
            renderer: ds5_gui::RendererChoice::Auto,
            pipe_name: None,
            debug_log: false,
            data_dir_override: Some(tmp.path().to_path_buf()),
        })
        .is_err()
    );
    assert_eq!(
        run_from_args(["DS5SenseLink", "serve", "--port", "3240"]),
        std::process::ExitCode::from(2)
    );
    assert_eq!(
        run_from_args(["DS5SenseLink", "serve", "--overlay-port", "3240"]),
        std::process::ExitCode::from(2)
    );
    assert_eq!(
        run_from_args(["DS5SenseLink", "serve", "--pipe-name", "../bad"]),
        std::process::ExitCode::from(2)
    );

    let oracle_file = tmp.path().join("cli_oracle.json");
    std::fs::write(
        &oracle_file,
        r#"[{"op":"pii_scrub","args":{"input":"clean"}}]"#,
    )?;
    let oracle_file_s = oracle_file.to_string_lossy().to_string();
    assert_eq!(
        run_from_args(["DS5SenseLink", "oracle", "--input", &oracle_file_s]),
        std::process::ExitCode::SUCCESS
    );
    let _ = run_from_args(["DS5SenseLink", "doctor"]);

    // Plain + JSON `wait-ready` timeout & soft-fail + plain `ctl` client errors
    for args in [
        &["DS5SenseLink", "ctl", "--pipe-name", "no_such_pipe_x", "wait-ready", "--timeout-s", "1"][..],
        &["DS5SenseLink", "ctl", "--json", "--pipe-name", "no_such_pipe_x", "wait-ready", "--timeout-s", "1"][..],
        &["DS5SenseLink", "ctl", "--host", "0.0.0.0", "status"][..],
        &["DS5SenseLink", "ctl", "--timeout-ms", "10", "status"][..],
        &["DS5SenseLink", "ctl", "--port", "3240", "status"][..],
        &["DS5SenseLink", "ctl", "--pipe-name", "../bad", "status"][..],
        &["DS5SenseLink", "ctl", "--pipe-name", "no_such_pipe_x", "--timeout-ms", "150", "status"][..],
        &["DS5SenseLink", "ctl", "backup", "import"][..],
        &["DS5SenseLink", "ctl", "--", "--json"][..],
    ] {
        assert_ne!(run_from_args(args), std::process::ExitCode::SUCCESS);
    }
    for soft_ok in [
        &["DS5SenseLink", "ctl", "--soft-fail", "--pipe-name", "no_such_pipe_x", "wait-ready", "--timeout-s", "1"][..],
        &["DS5SenseLink", "ctl", "--json", "--soft-fail", "--pipe-name", "no_such_pipe_x", "wait-ready", "--timeout-s", "1"][..],
        &["DS5SenseLink", "ctl", "--soft-fail", "--pipe-name", "no_such_pipe_x", "--timeout-ms", "150", "status"][..],
    ] {
        assert_eq!(run_from_args(soft_ok), std::process::ExitCode::SUCCESS);
    }

    // Live headless server with explicit non-zero port sync, second headless instance, JSON wait-ready,
    // inline backup import, reserved-filename export failure, and plain server-side error
    let srv_dir = TempDirGuard::new("ds5_extra_srv");
    let pipe_extra = format!("extra_{}", std::process::id());
    let pipe_extra_c = pipe_extra.clone();
    let srv_dir_c = srv_dir.path().to_path_buf();
    let jh = std::thread::spawn(move || {
        run_serve(ServeOptions {
            host: "127.0.0.1".into(),
            port_override: None,
            overlay_flag: false,
            overlay_port: None,
            prefer_mock: true,
            wire_mode: ConnectionMode::Usb,
            headless: true,
            minimized: false,
            enable_tray: false,
            enable_hotkeys: false,
            renderer: ds5_gui::RendererChoice::Auto,
            pipe_name: Some(pipe_extra_c),
            debug_log: false,
            data_dir_override: Some(srv_dir_c),
        })
    });

    assert_eq!(
        run_from_args([
            "DS5SenseLink",
            "ctl",
            "--json",
            "--pipe-name",
            &pipe_extra,
            "wait-ready",
            "--timeout-s",
            "5",
        ]),
        std::process::ExitCode::SUCCESS
    );

    // Second headless launch must return Ok without popping GUI
    assert!(
        run_serve(ServeOptions {
            host: "127.0.0.1".into(),
            port_override: None,
            overlay_flag: false,
            overlay_port: None,
            prefer_mock: true,
            wire_mode: ConnectionMode::Usb,
            headless: true,
            minimized: false,
            enable_tray: false,
            enable_hotkeys: false,
            renderer: ds5_gui::RendererChoice::Auto,
            pipe_name: Some(pipe_extra.clone()),
            debug_log: false,
            data_dir_override: Some(srv_dir.path().to_path_buf()),
        })
        .is_ok()
    );

    // Reserved Windows device filename export must fail cleanly
    assert_eq!(
        run_from_args([
            "DS5SenseLink",
            "ctl",
            "--pipe-name",
            &pipe_extra,
            "backup",
            "export",
            "--file",
            "CON.json",
        ]),
        std::process::ExitCode::from(2)
    );

    // Plain (non-JSON) server-side IPC error branch
    assert_eq!(
        run_from_args([
            "DS5SenseLink",
            "ctl",
            "--pipe-name",
            &pipe_extra,
            "recipe",
            "apply",
            "INVALID_RECIPE",
        ]),
        std::process::ExitCode::from(1)
    );

    assert_eq!(
        run_from_args(["DS5SenseLink", "ctl", "--pipe-name", &pipe_extra, "stop"]),
        std::process::ExitCode::SUCCESS
    );
    let _ = jh.join();

    // Verify `run_serve` fails cleanly when explicit `--overlay` cannot bind an already-occupied TCP port
    if let Ok(occupied_listener) = std::net::TcpListener::bind("127.0.0.1:0")
        && let Ok(addr) = occupied_listener.local_addr()
    {
        let clash_dir = TempDirGuard::new("ds5_ov_clash");
        let clash_res = run_serve(ServeOptions {
            host: "127.0.0.1".into(),
            port_override: None,
            overlay_flag: true,
            overlay_port: Some(addr.port()),
            prefer_mock: true,
            wire_mode: ConnectionMode::Usb,
            headless: true,
            minimized: false,
            enable_tray: false,
            enable_hotkeys: false,
            renderer: ds5_gui::RendererChoice::Auto,
            pipe_name: Some(format!("clash_{}", std::process::id())),
            debug_log: true,
            data_dir_override: Some(clash_dir.path().to_path_buf()),
        });
        assert!(
            clash_res.is_err(),
            "CONCURRENCY-015: explicit --overlay must surface bind errors instead of continuing silently"
        );
        drop(occupied_listener);
    }

    for port_block in [
        &["DS5SenseLink", "ctl", "overlay", "on", "--port", "3240"][..],
        &["DS5SenseLink", "ctl", "--json", "overlay", "on", "--port", "3240"][..],
        &["DS5SenseLink", "ctl", "dsx", "start", "--port", "3240"][..],
        &["DS5SenseLink", "ctl", "--json", "dsx", "start", "--port", "3240"][..],
    ] {
        assert_eq!(run_from_args(port_block), std::process::ExitCode::from(2));
    }

    // Exercise `run_serve` startup auto-enable of DSU + DSX + Overlay from persisted `settings.json`,
    // explicit non-zero `--overlay-port` persistence sync, `prefer_mock: false` hotplug standby init,
    // inline positional `ctl backup import <JSON> --mode replace`, and empty-path backup export rejection.
    let free_ov_port = std::net::TcpListener::bind("127.0.0.1:0")
        .ok()
        .and_then(|l| l.local_addr().ok().map(|a| a.port()))
        .unwrap_or(0);
    let preseed_dir = TempDirGuard::new("ds5_preseed_srv");
    std::fs::write(
        preseed_dir.path().join("settings.json"),
        r#"{"dsu_enabled":true,"dsx_udp_enabled":true,"overlay_enabled":true,"overlay_port":8765}"#,
    )?;
    let pipe_pre = format!("preseed_{}", std::process::id());
    let pipe_pre_c = pipe_pre.clone();
    let preseed_dir_c = preseed_dir.path().to_path_buf();
    let pre_jh = std::thread::spawn(move || {
        run_serve(ServeOptions {
            host: "127.0.0.1".into(),
            port_override: None,
            overlay_flag: true,
            overlay_port: Some(free_ov_port),
            prefer_mock: false,
            wire_mode: ConnectionMode::Usb,
            headless: true,
            minimized: false,
            enable_tray: false,
            enable_hotkeys: false,
            renderer: ds5_gui::RendererChoice::Auto,
            pipe_name: Some(pipe_pre_c),
            debug_log: true,
            data_dir_override: Some(preseed_dir_c),
        })
    });
    assert_eq!(
        run_from_args([
            "DS5SenseLink",
            "ctl",
            "--pipe-name",
            &pipe_pre,
            "wait-ready",
            "--timeout-s",
            "5",
        ]),
        std::process::ExitCode::SUCCESS
    );
    let valid_inline_bk = ds5_core::ConfigBackup::new(
        ds5_core::AppSettings::default(),
        ds5_core::EasyModeState::default(),
        Vec::new(),
        Vec::new(),
    )
    .to_scrubbed_json()?;
    assert_eq!(
        run_from_args([
            "DS5SenseLink",
            "ctl",
            "--pipe-name",
            &pipe_pre,
            "backup",
            "import",
            &valid_inline_bk,
            "--mode",
            "replace",
        ]),
        std::process::ExitCode::SUCCESS
    );
    assert_eq!(
        run_from_args([
            "DS5SenseLink",
            "ctl",
            "--pipe-name",
            &pipe_pre,
            "backup",
            "export",
            "--file",
            "   ",
        ]),
        std::process::ExitCode::from(2)
    );
    assert_eq!(
        run_from_args(["DS5SenseLink", "ctl", "--pipe-name", &pipe_pre, "stop"]),
        std::process::ExitCode::SUCCESS
    );
    let _ = pre_jh.join();
    Ok(())
}
