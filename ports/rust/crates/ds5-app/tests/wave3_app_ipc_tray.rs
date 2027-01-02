//! Wave 3B integration tests for `ds5-app`:
//! - Real programmatic `bt_disconnect` IPC + System Tray 1-click BT power-off (`CMD_BT_DISCONNECT`)
//! - Live Global Hotkeys hot-reload (`WM_RELOAD_HOTKEYS`) + shared `Arc<RwLock<HotkeyStatus>>`
//!   (including STA running with tray icon OFF and `--hotkeys` NOT passed at boot)
//! - New IPC/CLI commands (`channel-test`, `autostart`, `hotkeys status|set`, `haptic-lpf`,
//!   `profile save-current`, `mod plan`, `mod install-bundle`) preserving `--json` `schema_version: 1`
//!   and semantic exit codes `0/1/2/3`
//! - Hermetic `AutostartController` adapter (mock backend; ZERO host Windows registry mutation)
//! - Win32 native `.json` Save/Open dialog option/path helpers & `build_studio_platform_hooks`.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ds5_app::autostart::{AutostartRegistryBackend, RegistryAutostartController};
use ds5_app::build_studio_platform_hooks;
use ds5_app::ipc_pipe::{
    IpcDispatchContext, IpcRequest, IpcRuntimeHooks, NamedPipeServer, NamedPipeServerConfig,
    dispatch_ipc_request_with_hooks, resolve_pipe_path, send_pipe_request,
};
use ds5_app::tray_power::{
    CMD_BT_DISCONNECT, HotkeyStatus, TrayPowerConfig, TrayPowerHandle, WM_RELOAD_HOTKEYS,
    is_tray_bt_disconnect_enabled,
};
use ds5_app::win32_shell::{
    backup_json_open_dialog_options, backup_json_save_dialog_options,
    sanitize_suggested_json_filename, validate_picked_json_open_path,
    validate_picked_json_save_path,
};
use ds5_app::run_from_args;
use ds5_core::automation::MockProcessWindowProbe;
use ds5_core::{EngineCommand, EngineConfig, EngineRuntime};
use ds5_gui::AutostartController;
use ds5_overlay::OverlayServerHandle;
use ds5_protocol::triggers::{TriggerSide, trigger_preset};
use ds5_transport::{
    BtDisconnectBackend, BtDisconnectError, BtDisconnectOutcome, ConnectionMode, MockTransport,
    SYNTHETIC_MOCK_BTH_ADDR, mask_bth_addr,
};
use serde_json::{Value, json};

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

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Default)]
struct MockAutostartBackend {
    stored: Mutex<Option<String>>,
    fail_write: AtomicBool,
    fail_delete: AtomicBool,
    fail_read: AtomicBool,
}

impl AutostartRegistryBackend for MockAutostartBackend {
    fn write_run_command(&self, command: &str) -> Result<(), String> {
        if self.fail_write.load(Ordering::Relaxed) {
            return Err("simulated HKCU write denied".into());
        }
        *self.stored.lock().unwrap_or_else(|p| p.into_inner()) = Some(command.to_string());
        Ok(())
    }

    fn delete_run_command(&self) -> Result<(), String> {
        if self.fail_delete.load(Ordering::Relaxed) {
            return Err("simulated HKCU delete denied".into());
        }
        *self.stored.lock().unwrap_or_else(|p| p.into_inner()) = None;
        Ok(())
    }

    fn read_run_command(&self) -> Result<Option<String>, String> {
        if self.fail_read.load(Ordering::Relaxed) {
            return Err("simulated HKCU read failed".into());
        }
        Ok(self.stored.lock().unwrap_or_else(|p| p.into_inner()).clone())
    }
}

struct RecordingBtBackend {
    calls: Mutex<Vec<u64>>,
    fail_access_denied: AtomicBool,
}

impl RecordingBtBackend {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            fail_access_denied: AtomicBool::new(false),
        }
    }

    fn calls(&self) -> Vec<u64> {
        self.calls.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

impl BtDisconnectBackend for RecordingBtBackend {
    fn disconnect_bt_device(&self, bth_addr: u64) -> Result<BtDisconnectOutcome, BtDisconnectError> {
        self.calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(bth_addr);
        let masked = mask_bth_addr(bth_addr);
        if self.fail_access_denied.load(Ordering::Relaxed) {
            return Err(BtDisconnectError::AccessDenied {
                masked_mac: masked,
                radios_tried: 1,
            });
        }
        Ok(BtDisconnectOutcome {
            masked_mac: masked,
            radios_tried: 1,
        })
    }
}

#[test]
fn wave3_autostart_controller_mock_backend_and_json_dialog_hooks() -> TestResult {
    let tmp = TempDirGuard::new("ds5_w3_hooks");
    let fake_exe = tmp.path().join("DS5SenseLink.exe");
    std::fs::write(&fake_exe, b"MZ-test")?;

    // 1. AutostartController adapter backed by mock registry (zero host HKCU writes)
    let ctrl = Arc::new(RegistryAutostartController::with_backend(
        MockAutostartBackend::default(),
        Some(fake_exe.clone()),
    ));
    assert!(!ctrl.is_enabled()?);
    assert!(ctrl.set_enabled(true)?);
    assert!(ctrl.is_enabled()?);
    let stored_cmd = ctrl
        .backend()
        .read_run_command()?
        .ok_or("expected stored autostart run command")?;
    assert!(stored_cmd.contains("serve --tray --minimized"));

    ctrl.backend().fail_delete.store(true, Ordering::Relaxed);
    assert!(ctrl.set_enabled(false).is_err());
    ctrl.backend().fail_delete.store(false, Ordering::Relaxed);
    assert!(!ctrl.set_enabled(false)?);
    assert!(!ctrl.is_enabled()?);

    ctrl.backend().fail_write.store(true, Ordering::Relaxed);
    assert!(ctrl.set_enabled(true).is_err());
    ctrl.backend().fail_read.store(true, Ordering::Relaxed);
    assert!(ctrl.is_enabled().is_err());

    // 2. Native .json Save/Open dialog option flags, filename sanitizer, and path validation
    let save_opts = backup_json_save_dialog_options();
    assert_ne!(save_opts & 0x0000_0040, 0, "FOS_FORCEFILESYSTEM required");
    assert_ne!(save_opts & 0x0000_0002, 0, "FOS_OVERWRITEPROMPT required");
    assert_ne!(save_opts & 0x0000_0800, 0, "FOS_PATHMUSTEXIST required");
    assert_ne!(save_opts & 0x0010_0000, 0, "FOS_NODEREFERENCELINKS required");

    let open_opts = backup_json_open_dialog_options();
    assert_ne!(open_opts & 0x0000_0040, 0, "FOS_FORCEFILESYSTEM required");
    assert_ne!(open_opts & 0x0000_1000, 0, "FOS_FILEMUSTEXIST required");
    assert_ne!(open_opts & 0x0010_0000, 0, "FOS_NODEREFERENCELINKS required");

    assert_eq!(
        sanitize_suggested_json_filename("my_backup"),
        "my_backup.json"
    );
    assert_eq!(
        sanitize_suggested_json_filename("ds5_export.JSON"),
        "ds5_export.JSON"
    );
    assert_eq!(
        sanitize_suggested_json_filename("CON"),
        "ds5senselink_backup.json"
    );
    assert_eq!(
        sanitize_suggested_json_filename("..\\..\\evil:name"),
        "evilname.json"
    );

    let valid_json = tmp.path().join("backup.json");
    std::fs::write(&valid_json, b"{}")?;
    assert_eq!(validate_picked_json_open_path(&valid_json), Some(valid_json.clone()));
    assert!(validate_picked_json_open_path(tmp.path()).is_none());
    assert!(validate_picked_json_open_path(&tmp.path().join("missing.json")).is_none());

    let new_save = tmp.path().join("fresh_export.json");
    assert_eq!(validate_picked_json_save_path(&new_save), Some(new_save));
    assert!(validate_picked_json_save_path(tmp.path()).is_none());
    assert!(validate_picked_json_save_path(Path::new("CON.json")).is_none());

    // 3. StudioPlatformHooks wiring + live RwLock<HotkeyStatus> reader observation
    let shared_hk = Arc::new(RwLock::new(HotkeyStatus::default()));
    let hooks = build_studio_platform_hooks(
        ctrl as Arc<dyn AutostartController>,
        HotkeyStatus::default(),
        Arc::clone(&shared_hk),
    );
    assert!(hooks.autostart_controller.is_some());
    assert!(hooks.json_save_picker.is_some());
    assert!(hooks.json_open_picker.is_some());
    assert_eq!(hooks.hotkey_status, Some(HotkeyStatus::default()));

    let reader = hooks
        .hotkey_status_reader
        .as_ref()
        .ok_or("missing hotkey_status_reader")?;
    assert!(!reader().enabled);
    *shared_hk.write().unwrap_or_else(|p| p.into_inner()) = HotkeyStatus {
        enabled: true,
        cycle_preset_registered: true,
        toggle_pause_registered: true,
    };
    assert_eq!(
        reader(),
        HotkeyStatus {
            enabled: true,
            cycle_preset_registered: true,
            toggle_pause_registered: true,
        }
    );
    Ok(())
}

#[test]
fn wave3_live_hotkeys_reload_and_tray_bt_disconnect_without_boot_hotkeys() -> TestResult {
    let tmp = TempDirGuard::new("ds5_w3_tray_hk");
    let bt_backend = Arc::new(RecordingBtBackend::new());
    let mock_bt = Arc::new(MockTransport::new(ConnectionMode::Bluetooth).with_synthetic_bt_mac());
    let mut rt = EngineRuntime::start_with_bt_backend(
        mock_bt,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        Some(Box::new(MockProcessWindowProbe::default())),
        None,
        Arc::clone(&bt_backend) as Arc<dyn BtDisconnectBackend>,
    )?;
    let handle = rt.handle();
    let overlay = OverlayServerHandle::new();
    let show_req = Arc::new(AtomicBool::new(false));
    let shut_req = Arc::new(AtomicBool::new(false));
    let wakeup = Arc::new((Mutex::new(()), Condvar::new()));

    // Verify `is_tray_bt_disconnect_enabled` truth table
    let mut snap = (*handle.snapshot()).clone();
    snap.connected = true;
    snap.bt_disconnect_busy = false;
    snap.device.connection_mode = ConnectionMode::Bluetooth;
    assert!(is_tray_bt_disconnect_enabled(&snap));

    snap.bt_disconnect_busy = true;
    assert!(!is_tray_bt_disconnect_enabled(&snap));
    snap.bt_disconnect_busy = false;
    snap.connected = false;
    assert!(!is_tray_bt_disconnect_enabled(&snap));

    snap.connected = true;
    snap.device.connection_mode = ConnectionMode::Usb;
    assert!(!is_tray_bt_disconnect_enabled(&snap));

    snap.device.connection_mode = ConnectionMode::Mock;
    snap.device.path = "mock://dualsense/usb".into();
    assert!(!is_tray_bt_disconnect_enabled(&snap));
    snap.device.path = "mock://dualsense/bluetooth".into();
    assert!(is_tray_bt_disconnect_enabled(&snap));

    // Boot STA with tray icon OFF and hotkeys OFF (strictly opt-in at boot!)
    let tray = TrayPowerHandle::start(TrayPowerConfig {
        enable_tray_icon: false,
        enable_hotkeys: false,
        engine: handle.clone(),
        overlay: overlay.clone(),
        show_request: Arc::clone(&show_req),
        shutdown_request: Arc::clone(&shut_req),
        wakeup: Some(Arc::clone(&wakeup)),
    })?;

    let boot_hk = tray.get_hotkey_status(2.0)?;
    assert!(
        !boot_hk.enabled && !boot_hk.cycle_preset_registered && !boot_hk.toggle_pause_registered,
        "hotkeys must remain strictly disabled at boot when opt-in is false: {boot_hk:?}"
    );
    let reader = tray.hotkey_status_reader();
    assert_eq!(reader(), boot_hk);

    // Mutate AppSettings live (`hotkeys_enabled: true` + rare F21/F22 combos) and verify the
    // `engine.subscribe()` watcher posts `WM_RELOAD_HOTKEYS` automatically without restarting!
    let mut enable_settings = handle.snapshot().settings.clone();
    enable_settings.hotkeys_enabled = true;
    enable_settings.hotkey_cycle_preset = "Ctrl+Alt+Shift+F21".into();
    enable_settings.hotkey_toggle_pause = "Ctrl+Alt+Shift+F22".into();
    handle.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(enable_settings),
        reply: Some(reply),
    })?;

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        let cur = reader();
        if cur.enabled && cur.cycle_preset_registered && cur.toggle_pause_registered {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    let after_enable = reader();
    assert!(
        after_enable.enabled,
        "live WM_RELOAD_HOTKEYS must enable hotkeys: {after_enable:?}"
    );
    #[cfg(windows)]
    {
        assert!(
            after_enable.cycle_preset_registered && after_enable.toggle_pause_registered,
            "expected RegisterHotKey to register Ctrl+Alt+Shift+F21/F22: {after_enable:?}"
        );
    }

    // Also verify explicit synchronous `WM_RELOAD_HOTKEYS` message and disable hot-reload
    let mut disable_settings = handle.snapshot().settings.clone();
    disable_settings.hotkeys_enabled = false;
    handle.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(disable_settings),
        reply: Some(reply),
    })?;
    let _ = tray.send_sta_message(WM_RELOAD_HOTKEYS, 1, 0);
    let after_disable = tray.reload_hotkeys_sync();
    assert_eq!(
        after_disable,
        HotkeyStatus {
            enabled: false,
            cycle_preset_registered: false,
            toggle_pause_registered: false,
        }
    );
    assert_eq!(reader(), after_disable);

    // Exercise dry-run popup menu creation (RU & EN) including the BT disconnect item
    assert_eq!(tray.send_sta_message(0x8000 + 3, 0, 0), Some(1));
    let mut en_settings = handle.snapshot().settings.clone();
    en_settings.language = "en".into();
    handle.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(en_settings),
        reply: Some(reply),
    })?;
    assert_eq!(tray.send_sta_message(0x8000 + 3, 0, 0), Some(1));

    // Trigger System Tray 1-click BT power-off (`CMD_BT_DISCONNECT`) on live STA thread
    let _ = tray.send_sta_message(0x0111, CMD_BT_DISCONNECT, 0);
    let bt_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < bt_deadline {
        if !bt_backend.calls().is_empty()
            && !handle.snapshot().bt_disconnect_busy
            && handle.snapshot().last_bt_disconnect_status.is_some()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(bt_backend.calls(), vec![SYNTHETIC_MOCK_BTH_ADDR]);
    let status = handle
        .snapshot()
        .last_bt_disconnect_status
        .clone()
        .unwrap_or_default();
    assert!(
        status.contains("02:11:22:**:**:**") && !status.contains("33:44:55"),
        "tray BT disconnect status must contain Zero-PII masked MAC only: {status}"
    );

    tray.stop();
    overlay.stop();
    rt.stop();
    Ok(())
}

#[test]
fn wave3_ipc_dispatcher_and_named_pipe_ops_with_mock_autostart_and_bt() -> TestResult {
    let tmp = TempDirGuard::new("ds5_w3_ipc_ops");
    let fake_exe = tmp.path().join("DS5SenseLink.exe");
    std::fs::write(&fake_exe, b"MZ-test")?;

    // 1. USB runtime for channel-test, haptic-lpf, profile save-current, hotkeys, autostart, mod plan
    let mock_usb = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt_usb = EngineRuntime::start(
        mock_usb,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        Some(Box::new(MockProcessWindowProbe::default())),
        None,
    )?;
    let handle = rt_usb.handle();
    let overlay = OverlayServerHandle::new();
    let show_req = Arc::new(AtomicBool::new(false));
    let shut_req = Arc::new(AtomicBool::new(false));
    let wakeup = Arc::new((Mutex::new(()), Condvar::new()));

    let tray = TrayPowerHandle::start(TrayPowerConfig {
        enable_tray_icon: false,
        enable_hotkeys: false,
        engine: handle.clone(),
        overlay: overlay.clone(),
        show_request: Arc::clone(&show_req),
        shutdown_request: Arc::clone(&shut_req),
        wakeup: Some(Arc::clone(&wakeup)),
    })?;
    let _ = tray.get_hotkey_status(1.0)?;

    let mock_auto_ctrl: Arc<dyn AutostartController> = Arc::new(
        RegistryAutostartController::with_backend(
            MockAutostartBackend::default(),
            Some(fake_exe),
        ),
    );
    let hooks = IpcRuntimeHooks {
        hotkey_status: Some(tray.shared_hotkey_status()),
        hotkey_reload: Some(tray.hotkey_reload_hook()),
        autostart_controller: Some(Arc::clone(&mock_auto_ctrl)),
    };

    let call = |op: &str, args: Value| {
        let ctx = IpcDispatchContext {
            engine: &handle,
            overlay: &overlay,
            show_request: &show_req,
            wakeup: Some(&wakeup),
            headless: true,
        };
        dispatch_ipc_request_with_hooks(
            IpcRequest {
                op: op.into(),
                args,
            },
            &ctx,
            &hooks,
        )
        .0
    };

    // channel_test across all 5 valid targets + invalid target + paused fail-closed
    for target in ["front-left", "front-right", "haptic-left", "haptic-right", "all"] {
        let r = call("channel_test", json!({"target": target}));
        assert!(r.ok, "channel_test({target}) failed: {}", r.message);
        assert_eq!(r.data["target"], target);
    }
    assert!(!call("channel_test", json!({"target": "subwoofer"})).ok);
    assert!(!call("channel_test", Value::Null).ok);

    assert!(call("pause", Value::Null).ok);
    let paused_ct = call("channel_test", json!({"target": "haptic-left"}));
    assert!(!paused_ct.ok, "channel_test must fail closed while paused");
    assert!(call("resume", Value::Null).ok);

    // autostart via mock controller + strict rejection of arbitrary path parameters
    let a0 = call("autostart", json!({"action": "status"}));
    assert!(a0.ok && a0.data["enabled"] == false);
    let a1 = call("autostart", json!({"action": "on"}));
    assert!(a1.ok && a1.data["enabled"] == true);
    let a2 = call("autostart", json!({"action": "status"}));
    assert!(a2.ok && a2.data["enabled"] == true);
    let a3 = call("autostart", json!({"action": "off"}));
    assert!(a3.ok && a3.data["enabled"] == false);

    for bad_key in ["path", "exe", "exe_path", "command", "cmd", "binary"] {
        let rejected = call(
            "autostart",
            json!({"action": "on", bad_key: "C:\\Windows\\System32\\calc.exe"}),
        );
        assert!(
            !rejected.ok,
            "security invariant: autostart IPC must reject '{bad_key}' argument"
        );
    }
    assert!(!call("autostart", json!({"action": "bogus"})).ok);

    // hotkeys_status + hotkeys_set live reload through STA window
    let hk0 = call("hotkeys_status", Value::Null);
    assert!(hk0.ok && hk0.data["enabled"] == false);

    assert!(!call("hotkeys_set", json!({})).ok);
    assert!(!call("hotkeys_set", json!({"enabled": "yes"})).ok);
    assert!(!call("hotkeys_set", json!({"cycle": "F9"})).ok);
    assert!(!call("hotkeys_set", json!({"pause": "BadKey"})).ok);

    let hk1 = call(
        "hotkeys_set",
        json!({
            "enabled": true,
            "cycle": "Ctrl+Alt+Shift+F21",
            "pause": "Ctrl+Alt+Shift+F22"
        }),
    );
    assert!(hk1.ok, "hotkeys_set enable failed: {}", hk1.message);
    assert_eq!(hk1.data["enabled"], true);
    assert_eq!(hk1.data["cycle_preset"], "Ctrl+Alt+Shift+F21");
    assert_eq!(hk1.data["toggle_pause"], "Ctrl+Alt+Shift+F22");
    #[cfg(windows)]
    {
        assert_eq!(hk1.data["cycle_preset_registered"], true);
        assert_eq!(hk1.data["toggle_pause_registered"], true);
    }

    let hk2 = call("hotkeys_set", json!({"enabled": false}));
    assert!(hk2.ok && hk2.data["enabled"] == false);
    assert_eq!(hk2.data["cycle_preset_registered"], false);
    assert_eq!(hk2.data["toggle_pause_registered"], false);

    // haptic_lpf on/off + snapshot verification
    assert!(!call("haptic_lpf", json!({"enabled": "on"})).ok);
    let lpf_on = call("haptic_lpf", json!({"enabled": true}));
    assert!(lpf_on.ok && lpf_on.data["haptic_lpf"] == true);
    let lpf_deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < lpf_deadline && !handle.snapshot().haptic_lpf {
        std::thread::sleep(Duration::from_millis(8));
    }
    assert!(handle.snapshot().haptic_lpf);

    // profile_save_current: rejects immutable built-in, succeeds on custom profile
    assert!(
        !call("profile_save_current", json!({"id": "default"})).ok,
        "built-in profile must be read-only"
    );
    let mut custom = ds5_core::profiles::builtin_profiles()
        .remove("default")
        .ok_or("missing default builtin")?;
    custom.id = "custom_w3_save".into();
    custom.name = "Custom W3 Save".into();
    handle.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(custom),
        reply: Some(reply),
    })?;
    if let Some(eff) = trigger_preset("heavy_rifle") {
        handle.request(|reply| EngineCommand::ApplyManualTrigger {
            side: TriggerSide::Right,
            effect: eff,
            label: "heavy_rifle".into(),
            ttl_s: None,
            reply: Some(reply),
        })?;
    }
    let saved = call("profile_save_current", json!({"id": "custom_w3_save"}));
    assert!(saved.ok && saved.data["saved"] == true, "save failed: {saved:?}");

    let lpf_off = call("haptic_lpf", json!({"enabled": false}));
    assert!(lpf_off.ok && lpf_off.data["haptic_lpf"] == false);

    // mod_plan & mod_install_bundle validation
    let plan = call("mod_plan", json!({"mod_id": "oldkrab_rdr2_dualsense"}));
    assert!(plan.ok, "mod_plan failed: {}", plan.message);
    assert_eq!(plan.data["target_mod_id"], "oldkrab_rdr2_dualsense");
    let steps = plan.data["steps"]
        .as_array()
        .ok_or("mod_plan missing steps array")?;
    assert!(
        steps.len() >= 2,
        "expected dependency prerequisite(s) + target mod in plan, got {steps:?}"
    );
    assert_eq!(
        steps.last().and_then(|s| s["mod_id"].as_str()),
        Some("oldkrab_rdr2_dualsense")
    );
    assert!(!call("mod_plan", json!({"mod_id": "nonexistent_mod_xyz"})).ok);
    assert!(
        !call(
            "mod_install_bundle",
            json!({
                "mod_id": "oldkrab_rdr2_dualsense",
                "game_id": "rdr2",
                "game_dir": "C:\\Windows\\System32"
            })
        )
        .ok,
        "mod_install_bundle must refuse protected system directory"
    );
    assert!(
        !call(
            "mod_install_bundle",
            json!({
                "mod_id": "oldkrab_rdr2_dualsense",
                "game_id": "rdr2",
                "game_dir": "C:\\Games\\bad|pipe"
            })
        )
        .ok
    );

    tray.stop();
    overlay.stop();
    rt_usb.stop();

    // 2. Live Named Pipe server backed by Bluetooth MockTransport + RecordingBtBackend
    let bt_backend = Arc::new(RecordingBtBackend::new());
    let mock_bt = Arc::new(MockTransport::new(ConnectionMode::Bluetooth).with_synthetic_bt_mac());
    let mut rt_bt = EngineRuntime::start_with_bt_backend(
        mock_bt,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        Some(Box::new(MockProcessWindowProbe::default())),
        None,
        Arc::clone(&bt_backend) as Arc<dyn BtDisconnectBackend>,
    )?;
    let bt_handle = rt_bt.handle();
    let pipe_bt = resolve_pipe_path(Some(&format!("w3bt_{}", std::process::id())))?;
    let srv_bt = NamedPipeServer::start_with_hooks(
        NamedPipeServerConfig {
            pipe_path: pipe_bt.clone(),
            engine: bt_handle,
            overlay: OverlayServerHandle::new(),
            show_request: Arc::new(AtomicBool::new(false)),
            shutdown_request: Arc::new(AtomicBool::new(false)),
            wakeup: None,
            headless: true,
        },
        IpcRuntimeHooks::default(),
    )?;

    let bt_resp = send_pipe_request(
        &pipe_bt,
        &IpcRequest {
            op: "bt_disconnect".into(),
            args: Value::Null,
        },
        Duration::from_secs(5),
    )?;
    assert!(bt_resp.ok, "BT disconnect over pipe failed: {bt_resp:?}");
    assert_eq!(bt_resp.data["disconnected"], true);
    assert!(
        bt_resp.message.contains("02:11:22:**:**:**") && !bt_resp.message.contains("33:44:55"),
        "bt_disconnect IPC must return Zero-PII masked MAC only: {}",
        bt_resp.message
    );
    assert_eq!(bt_backend.calls(), vec![SYNTHETIC_MOCK_BTH_ADDR]);

    srv_bt.stop();
    rt_bt.stop();
    Ok(())
}

#[test]
fn wave3_cli_ctl_json_envelopes_exit_codes_and_help_contracts() -> TestResult {
    // 1. Clean --help across all new ctl subcommands
    for help_argv in [
        &["DS5SenseLink", "ctl", "--help"][..],
        &["DS5SenseLink", "ctl", "channel-test", "--help"][..],
        &["DS5SenseLink", "ctl", "autostart", "--help"][..],
        &["DS5SenseLink", "ctl", "hotkeys", "--help"][..],
        &["DS5SenseLink", "ctl", "hotkeys", "set", "--help"][..],
        &["DS5SenseLink", "ctl", "haptic-lpf", "--help"][..],
        &["DS5SenseLink", "ctl", "profile", "--help"][..],
        &["DS5SenseLink", "ctl", "mod", "--help"][..],
        &["DS5SenseLink", "ctl", "mod", "install-bundle", "--help"][..],
    ] {
        assert_eq!(
            run_from_args(help_argv),
            ExitCode::SUCCESS,
            "expected clean --help exit 0 for {help_argv:?}"
        );
    }

    // 2. Client-side argument validation -> exit code 2 (even without daemon)
    for bad_argv in [
        &["DS5SenseLink", "ctl", "--json", "hotkeys", "set"][..],
        &["DS5SenseLink", "ctl", "--json", "hotkeys", "set", "--cycle", "F9"][..],
        &["DS5SenseLink", "ctl", "--json", "hotkeys", "set", "--pause", "NotAKey"][..],
        &[
            "DS5SenseLink",
            "ctl",
            "--json",
            "hotkeys",
            "set",
            "--cycle",
            "Ctrl+Alt+F9",
            "--pause",
            "alt+control+f9",
        ][..],
        &["DS5SenseLink", "ctl", "--json", "profile", "save-current", "   "][..],
        &["DS5SenseLink", "ctl", "--json", "mod", "plan", "   "][..],
        &[
            "DS5SenseLink",
            "ctl",
            "--json",
            "mod",
            "install-bundle",
            "oldkrab_rdr2_dualsense",
            "--game-id",
            "rdr2",
            "--game-dir",
            "C:\\bad|dir",
        ][..],
    ] {
        assert_eq!(
            run_from_args(bad_argv),
            ExitCode::from(2),
            "expected exit code 2 for invalid args {bad_argv:?}"
        );
    }

    // 3. Live subprocess `serve --headless --mock` exercising new CLI `ctl --json` commands end-to-end
    let exe = env!("CARGO_BIN_EXE_DS5SenseLink");
    let sandbox = TempDirGuard::new("ds5_w3_cli_e2e");
    let unique_pipe = format!("w3cli_{}", std::process::id());
    let cmd_in_sandbox = || {
        let mut c = Command::new(exe);
        c.env("DUALSENSE_DATA_DIR", sandbox.path());
        c
    };

    let child = cmd_in_sandbox()
        .args(["serve", "--headless", "--mock", "--pipe-name", &unique_pipe])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut guard = ChildGuard(Some(child));

    let ready = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "wait-ready",
            "--timeout-s",
            "8",
        ])
        .output()?;
    assert!(ready.status.success(), "wait-ready failed");

    // `ctl --json channel-test haptic-left`
    let ct = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "channel-test",
            "haptic-left",
        ])
        .output()?;
    assert!(ct.status.success(), "ctl channel-test failed");
    assert!(ct.stderr.is_empty());
    let ct_json: Value = serde_json::from_slice(&ct.stdout)?;
    assert_eq!(ct_json["schema_version"], 1);
    assert_eq!(ct_json["ok"], true);
    assert_eq!(ct_json["data"]["target"], "haptic-left");

    // `ctl --json haptic-lpf on` & `off`
    let lpf = cmd_in_sandbox()
        .args(["ctl", "--pipe-name", &unique_pipe, "--json", "haptic-lpf", "on"])
        .output()?;
    assert!(lpf.status.success());
    let lpf_json: Value = serde_json::from_slice(&lpf.stdout)?;
    assert_eq!(lpf_json["schema_version"], 1);
    assert_eq!(lpf_json["data"]["haptic_lpf"], true);

    let lpf_off = cmd_in_sandbox()
        .args(["ctl", "--pipe-name", &unique_pipe, "--json", "haptic-lpf", "off"])
        .output()?;
    assert!(lpf_off.status.success());

    // `ctl --json hotkeys status` (strictly disabled at boot) -> live `set --enabled true` -> `set --enabled false`
    let hk0 = cmd_in_sandbox()
        .args(["ctl", "--pipe-name", &unique_pipe, "--json", "hotkeys", "status"])
        .output()?;
    assert!(hk0.status.success());
    let hk0_json: Value = serde_json::from_slice(&hk0.stdout)?;
    assert_eq!(hk0_json["schema_version"], 1);
    assert_eq!(hk0_json["data"]["enabled"], false);

    let hk1 = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "hotkeys",
            "set",
            "--enabled",
            "true",
            "--cycle",
            "Ctrl+Alt+Shift+F21",
            "--pause",
            "Ctrl+Alt+Shift+F22",
        ])
        .output()?;
    assert!(hk1.status.success(), "ctl hotkeys set failed");
    let hk1_json: Value = serde_json::from_slice(&hk1.stdout)?;
    assert_eq!(hk1_json["schema_version"], 1);
    assert_eq!(hk1_json["data"]["enabled"], true);
    assert_eq!(hk1_json["data"]["cycle_preset"], "Ctrl+Alt+Shift+F21");

    let hk2 = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "hotkeys",
            "set",
            "--enabled",
            "false",
        ])
        .output()?;
    assert!(hk2.status.success());
    let hk2_json: Value = serde_json::from_slice(&hk2.stdout)?;
    assert_eq!(hk2_json["data"]["enabled"], false);

    // Server-side duplicate hotkey check (setting --cycle to current --pause in different case/order) -> rc=2 + invalid_argument
    let dup_hk = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "hotkeys",
            "set",
            "--cycle",
            "shift+alt+control+f22",
        ])
        .output()?;
    assert_eq!(
        dup_hk.status.code(),
        Some(2),
        "duplicate normalized hotkey combo must exit with semantic rc=2, stdout={}, stderr={}",
        String::from_utf8_lossy(&dup_hk.stdout),
        String::from_utf8_lossy(&dup_hk.stderr)
    );
    assert!(dup_hk.stderr.is_empty());
    let dup_hk_json: Value = serde_json::from_slice(&dup_hk.stdout)?;
    assert_eq!(dup_hk_json["schema_version"], 1);
    assert_eq!(dup_hk_json["ok"], false);
    assert_eq!(dup_hk_json["error_code"], "invalid_argument");

    // `ctl --json mod plan oldkrab_rdr2_dualsense`
    let plan = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "mod",
            "plan",
            "oldkrab_rdr2_dualsense",
        ])
        .output()?;
    assert!(plan.status.success(), "ctl mod plan failed");
    let plan_json: Value = serde_json::from_slice(&plan.stdout)?;
    assert_eq!(plan_json["schema_version"], 1);
    assert_eq!(plan_json["ok"], true);
    assert_eq!(plan_json["data"]["target_mod_id"], "oldkrab_rdr2_dualsense");

    // `ctl --json profile save-current default` -> exit code 1 (immutable built-in) + clean JSON stdout / 0 stderr
    let bad_save = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "profile",
            "save-current",
            "default",
        ])
        .output()?;
    assert_eq!(bad_save.status.code(), Some(1));
    assert!(bad_save.stderr.is_empty());
    let bad_save_json: Value = serde_json::from_slice(&bad_save.stdout)?;
    assert_eq!(bad_save_json["schema_version"], 1);
    assert_eq!(bad_save_json["ok"], false);

    // `ctl --json autostart status` (read-only query; never mutates host HKCU!)
    let auto_st = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "autostart",
            "status",
        ])
        .output()?;
    assert!(auto_st.status.success());
    let auto_st_json: Value = serde_json::from_slice(&auto_st.stdout)?;
    assert_eq!(auto_st_json["schema_version"], 1);
    assert!(auto_st_json["data"]["enabled"].is_boolean());

    // Clean stop
    let stop = cmd_in_sandbox()
        .args(["ctl", "--pipe-name", &unique_pipe, "stop"])
        .output()?;
    assert!(stop.status.success());
    if let Some(mut c) = guard.0.take() {
        for _ in 0..40 {
            if let Ok(Some(st)) = c.try_wait() {
                assert!(st.success());
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = c.kill();
        let _ = c.wait();
    }
    Ok(())
}

#[test]
fn wave3_hotkeys_boot_mode_preserved_on_cycle_update_and_duplicate_combo_rejected() -> TestResult {
    let tmp = TempDirGuard::new("ds5_w3_hk_boot_dup");
    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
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
    let show_req = Arc::new(AtomicBool::new(false));
    let shut_req = Arc::new(AtomicBool::new(false));
    let wakeup = Arc::new((Mutex::new(()), Condvar::new()));

    // Ensure settings.hotkeys_enabled is false, with rare non-colliding initial bindings
    let mut init_settings = handle.snapshot().settings.clone();
    init_settings.hotkeys_enabled = false;
    init_settings.hotkey_cycle_preset = "Ctrl+Alt+Shift+F19".into();
    init_settings.hotkey_toggle_pause = "Ctrl+Alt+Shift+F20".into();
    handle.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(init_settings),
        reply: Some(reply),
    })?;

    // Boot STA with `--hotkeys` CLI mode enabled while settings.hotkeys_enabled == false
    let tray = TrayPowerHandle::start(TrayPowerConfig {
        enable_tray_icon: false,
        enable_hotkeys: true,
        engine: handle.clone(),
        overlay: overlay.clone(),
        show_request: Arc::clone(&show_req),
        shutdown_request: Arc::clone(&shut_req),
        wakeup: Some(Arc::clone(&wakeup)),
    })?;
    let boot_hk = tray.get_hotkey_status(2.0)?;
    assert!(
        boot_hk.enabled,
        "CLI --hotkeys boot mode must start with hotkeys enabled: {boot_hk:?}"
    );

    // Concurrent second STA pump starts cleanly with unique monotonic WNDCLASS suffix
    let tray2 = TrayPowerHandle::start(TrayPowerConfig {
        enable_tray_icon: false,
        enable_hotkeys: false,
        engine: handle.clone(),
        overlay: overlay.clone(),
        show_request: Arc::clone(&show_req),
        shutdown_request: Arc::clone(&shut_req),
        wakeup: None,
    })?;
    let _ = tray2.get_hotkey_status(2.0)?;
    tray2.stop();

    let hooks = IpcRuntimeHooks {
        hotkey_status: Some(tray.shared_hotkey_status()),
        hotkey_reload: Some(tray.hotkey_reload_hook()),
        autostart_controller: None,
    };
    let call = |op: &str, args: Value| {
        let ctx = IpcDispatchContext {
            engine: &handle,
            overlay: &overlay,
            show_request: &show_req,
            wakeup: Some(&wakeup),
            headless: true,
        };
        dispatch_ipc_request_with_hooks(
            IpcRequest {
                op: op.into(),
                args,
            },
            &ctx,
            &hooks,
        )
        .0
    };

    // 1. Updating --cycle WITHOUT --enabled MUST preserve `--hotkeys` boot mode (`enabled == true`)!
    let updated = call("hotkeys_set", json!({"cycle": "Ctrl+Alt+Shift+F21"}));
    assert!(updated.ok, "cycle update failed: {}", updated.message);
    assert_eq!(
        updated.data["enabled"], true,
        "updating --cycle without --enabled must NOT overwrite --hotkeys boot mode: {updated:?}"
    );
    assert_eq!(updated.data["cycle_preset"], "Ctrl+Alt+Shift+F21");
    #[cfg(windows)]
    {
        assert_eq!(updated.data["cycle_preset_registered"], true);
        assert_eq!(updated.data["toggle_pause_registered"], true);
    }

    // 2. Reject duplicate normalized (mods, vk) combos via both explicit pair and against current binding
    let dup_both = call(
        "hotkeys_set",
        json!({
            "cycle": "Ctrl+Alt+Shift+F23",
            "pause": "shift+control+alt+f23"
        }),
    );
    assert!(!dup_both.ok, "equal normalized cycle/pause must be rejected");
    assert_eq!(dup_both.error_code.as_deref(), Some("invalid_argument"));

    let dup_against_existing = call("hotkeys_set", json!({"pause": "alt+shift+control+f21"}));
    assert!(
        !dup_against_existing.ok,
        "setting pause equal to existing normalized cycle must be rejected"
    );
    assert_eq!(
        dup_against_existing.error_code.as_deref(),
        Some("invalid_argument")
    );
    // Existing settings & boot mode untouched after rejected call
    assert_eq!(
        handle.snapshot().settings.hotkey_toggle_pause,
        "Ctrl+Alt+Shift+F20"
    );

    // 3. Explicit `--enabled false` still cleanly disables hotkeys even when settings.hotkeys_enabled was already false
    let disabled = call("hotkeys_set", json!({"enabled": false}));
    assert!(disabled.ok, "explicit disable failed: {}", disabled.message);
    assert_eq!(disabled.data["enabled"], false);
    assert_eq!(disabled.data["cycle_preset_registered"], false);
    assert_eq!(disabled.data["toggle_pause_registered"], false);

    tray.stop();
    overlay.stop();
    rt.stop();
    Ok(())
}
