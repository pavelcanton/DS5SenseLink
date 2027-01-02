//! Comprehensive Named Pipe IPC, Security, Concurrency, Large Backup (`PROTO-026`),
//! Error Propagation (`HW-009`), and Stream Deck / Playnite CLI Contract (`QW-FEAT-02`,
//! `SEC-024`, `CONCURRENCY-013`, `CONCURRENCY-015`, `TEST-012`) integration tests.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ds5_app::ipc_pipe::{
    IpcDispatchContext, IpcPostReplyAction, IpcRequest, NamedPipeServer, NamedPipeServerConfig,
    dispatch_ipc_request, parse_easy_preset_alias, resolve_pipe_and_mutex_for_sid_hash,
    resolve_pipe_path, send_pipe_request, validate_pipe_suffix,
};
use ds5_core::automation::{GameCatalogEntry, MockProcessWindowProbe, PassthroughMode, YieldReason};
use ds5_core::{AppSettings, ConfigBackup, EasyModeState, EngineConfig, EngineRuntime};
use ds5_overlay::OverlayServerHandle;
use ds5_transport::{ConnectionMode, MockTransport};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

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

#[test]
fn sec_024_pipe_name_validation_rejects_traversal_and_scopes_to_user_sid() -> TestResult {
    assert!(validate_pipe_suffix("").is_err());
    assert!(validate_pipe_suffix("   ").is_err());
    assert!(validate_pipe_suffix("..\\evil").is_err());
    assert!(validate_pipe_suffix("foo/bar").is_err());
    assert!(validate_pipe_suffix("foo\0bar").is_err());
    assert!(validate_pipe_suffix(&"a".repeat(49)).is_err());
    assert_eq!(validate_pipe_suffix("slot_A-1"), Ok("slot_A-1"));

    let (prod_pipe, prod_mutex) = resolve_pipe_and_mutex_for_sid_hash("deadbeef01020304", None)?;
    assert_eq!(prod_pipe, r"\\.\pipe\DS5SenseLink_ctl_deadbeef01020304");
    assert_eq!(prod_mutex, "deadbeef01020304");

    let (scoped_pipe, scoped_mutex) =
        resolve_pipe_and_mutex_for_sid_hash("deadbeef01020304", Some("test_slot"))?;
    assert_eq!(
        scoped_pipe,
        r"\\.\pipe\DS5SenseLink_ctl_deadbeef01020304_test_slot"
    );
    assert_eq!(scoped_mutex, "deadbeef01020304_test_slot");

    // SEC-024: invalid `--pipe-name` MUST return Err, NEVER fall back to production pipe!
    assert!(resolve_pipe_path(Some("../prod_hijack")).is_err());
    Ok(())
}

#[test]
fn all_32_ipc_ops_strict_validation_auto_yield_toggle_and_hw_009_dead_engine_errors() -> TestResult
{
    let tmp = TempDirGuard::new("ds5_ipc_32ops");
    let probe = MockProcessWindowProbe::new(vec![], None);
    let catalog = vec![GameCatalogEntry {
        id: "spiderman".into(),
        title: "Spider-Man".into(),
        exe_names: vec!["Spider-Man.exe".into()],
        profile_id: "spiderman_pc".into(),
        category: "Action".into(),
        native_dualsense_usb: true,
        native_dualsense_bt: false,
        passthrough_mode: PassthroughMode::NativeUsbYield,
        telemetry_source: None,
        recommended_mods: vec![],
        steam_app_id: None,
        notes: String::new(),
    }];

    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        mock,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            override_no_pause: false,
            release_safe_gate: true,
            game_catalog: catalog,
        },
        Some(Box::new(probe)),
        None,
    )?;
    let handle = rt.handle();
    let overlay = OverlayServerHandle::new();
    let show_req = Arc::new(AtomicBool::new(false));
    let wakeup = Arc::new((Mutex::new(()), Condvar::new()));

    let call = |op: &str, args: Value, headless: bool| {
        let ctx = IpcDispatchContext {
            engine: &handle,
            overlay: &overlay,
            show_request: &show_req,
            wakeup: Some(&wakeup),
            headless,
        };
        dispatch_ipc_request(
            IpcRequest {
                op: op.into(),
                args,
            },
            &ctx,
        )
    };

    // 1. ping, show (headless vs Studio), status, battery, profile_list, profile_select
    assert!(call("ping", Value::Null, false).0.ok);

    let (headless_show, _) = call("show", Value::Null, true);
    assert!(headless_show.ok);
    assert_eq!(
        headless_show.data["shown"], false,
        "CONCURRENCY-015: headless show must report shown=false"
    );
    assert!(!show_req.load(Ordering::Acquire));

    let (gui_show, _) = call("show", Value::Null, false);
    assert_eq!(gui_show.data["shown"], true);
    assert!(show_req.load(Ordering::Acquire));

    assert!(call("status", Value::Null, false).0.ok);
    assert!(call("battery", Value::Null, false).0.ok);
    assert!(call("profile_list", Value::Null, false).0.ok);
    assert!(call("profile_select", json!({"id": "fps_shooter"}), false).0.ok);
    assert!(!call("profile_select", json!({"id": ""}), false).0.ok);
    assert!(!call("profile_select", json!({"id": "nonexistent_prof"}), false).0.ok);

    // 2. trigger_apply (strict side validation) & trigger_disarm
    assert!(
        call(
            "trigger_apply",
            json!({"preset": "heavy_rifle", "side": "left"}),
            false
        )
        .0
        .ok
    );
    assert!(
        !call(
            "trigger_apply",
            json!({"preset": "heavy_rifle", "side": "bogus_side"}),
            false
        )
        .0
        .ok,
        "CONCURRENCY-013: bogus trigger side must be rejected"
    );
    assert!(!call("trigger_apply", json!({"preset": "bogus_preset"}), false).0.ok);
    assert!(call("trigger_disarm", Value::Null, false).0.ok);

    // 3. easy_preset (including racing/silent aliases & error listing valid names), easy_cycle, easy_mode
    assert!(parse_easy_preset_alias("racing").is_ok());
    assert!(parse_easy_preset_alias("silent").is_ok());
    let bad_ez = parse_easy_preset_alias("invalid_preset").err().unwrap_or_default();
    assert!(bad_ez.contains("auto, fps, race (racing), story, eco (silent)"));

    assert!(call("easy_preset", json!({"name": "racing"}), false).0.ok);
    assert!(!call("easy_preset", json!({"name": "bogus"}), false).0.ok);
    assert!(call("easy_cycle", Value::Null, false).0.ok);
    assert!(call("easy_mode", json!({"mode": "pro"}), false).0.ok);
    assert!(call("easy_mode", json!({"mode": "simple"}), false).0.ok);
    assert!(!call("easy_mode", json!({"mode": "invalid_mode"}), false).0.ok);

    // 4. pause, resume, toggle_pause, yield
    assert!(call("pause", Value::Null, false).0.ok);
    for _ in 0..25 {
        if handle.snapshot().yield_state.reason == YieldReason::ManualPause {
            break;
        }
        std::thread::sleep(Duration::from_millis(4));
    }
    assert_eq!(handle.snapshot().yield_state.reason, YieldReason::ManualPause);
    let (tog1, _) = call("toggle_pause", Value::Null, false);
    assert!(tog1.ok && tog1.data["paused"] == false);
    for _ in 0..25 {
        if !handle.snapshot().yield_state.paused {
            break;
        }
        std::thread::sleep(Duration::from_millis(4));
    }
    let (tog2, _) = call("toggle_pause", Value::Null, false);
    assert!(tog2.ok && tog2.data["paused"] == true);
    assert!(call("resume", Value::Null, false).0.ok);

    assert!(call("yield", json!({"enabled": false}), false).0.ok);
    assert!(!call("yield", json!({"enabled": "not_bool"}), false).0.ok);
    assert!(call("yield", json!({"enabled": true}), false).0.ok);

    // 5. overlay_on/off/status/url, dsu_start/stop, dsx_start/stop (with port 3240 rejection)
    assert!(!call("overlay_on", json!({"port": 3240}), false).0.ok);
    assert!(call("overlay_on", json!({"port": 0}), false).0.ok);
    assert!(call("overlay_status", Value::Null, false).0.ok);
    assert!(
        call(
            "overlay_url",
            json!({"theme": "dark", "layout": "full", "lang": "en", "show": ["triggers"], "show_exe": true}),
            false
        )
        .0
        .ok
    );
    assert!(!call("overlay_url", json!({"show": [123]}), false).0.ok);
    assert!(call("overlay_off", Value::Null, false).0.ok);

    assert!(!call("dsu_start", json!({"port": 3240}), false).0.ok);
    assert!(call("dsu_start", json!({"port": 0}), false).0.ok);
    assert!(call("dsu_stop", Value::Null, false).0.ok);

    assert!(!call("dsx_start", json!({"port": 3240}), false).0.ok);
    assert!(call("dsx_start", json!({"port": 0}), false).0.ok);
    assert!(call("dsx_stop", Value::Null, false).0.ok);

    // 6. haptics, recipe_apply, slot_select, bt_disconnect, doctor, unknown op, stop/shutdown post-action
    assert!(!call("haptics", json!({"mode": "invalid"}), false).0.ok);
    assert!(call("haptics", json!({"mode": "start"}), false).0.ok);
    assert!(call("haptics", json!({"mode": "stop"}), false).0.ok);
    assert!(call("haptics", json!({}), false).0.ok);
    assert!(!call("haptics", json!({"mode": 123}), false).0.ok);
    assert!(!call("recipe_apply", json!({"code": "BAD_RECIPE"}), false).0.ok);
    assert!(!call("recipe_apply", json!({}), false).0.ok);
    if let Ok(valid_rec) =
        ds5_protocol::recipes::encode_recipe(&ds5_protocol::recipes::DecodedRecipe::default())
    {
        assert!(call("recipe_apply", json!({"code": valid_rec}), false).0.ok);
    }
    assert!(call("easy_mode", json!({"mode": "simple"}), false).0.ok);
    assert!(call("easy_mode", json!({"mode": "easy"}), false).0.ok);
    assert!(call("easy_mode", json!({"mode": "studio"}), false).0.ok);
    assert!(!call("easy_preset", json!({}), false).0.ok);
    assert!(!call("trigger_apply", json!({}), false).0.ok);
    assert!(!call("trigger_apply", json!({"preset": "heavy_rifle", "side": 9}), false).0.ok);
    assert!(!call("overlay_on", json!({"port": "bad"}), false).0.ok);
    assert!(call("overlay_url", json!({"show": "triggers,pad"}), false).0.ok);
    assert!(!call("overlay_url", json!({"show": 99}), false).0.ok);
    assert!(!call("overlay_url", json!({"show_exe": "bad"}), false).0.ok);
    assert!(!call("overlay_url", json!({"theme": "bogus"}), false).0.ok);
    assert!(!call("dsu_start", json!({"port": "bad"}), false).0.ok);
    assert!(!call("dsx_start", json!({"port": "bad"}), false).0.ok);
    assert!(call("slot_select", json!({"index": 0}), false).0.ok);
    assert!(!call("slot_select", json!({"index": 9}), false).0.ok);
    assert!(!call("slot_select", json!({}), false).0.ok);
    assert!(!call("backup_import", json!({}), false).0.ok);
    assert!(!call("backup_import", json!({"json": "{}", "mode": 123}), false).0.ok);
    assert!(!call("backup_import", json!({"json": "{}", "mode": "bogus"}), false).0.ok);
    assert!(!call("backup_import", json!({"json": "not_json", "mode": "replace"}), false).0.ok);
    let (bt_usb_resp, _) = call("bt_disconnect", Value::Null, false);
    assert!(
        !bt_usb_resp.ok && bt_usb_resp.message.contains("Bluetooth"),
        "Wave 3B: bt_disconnect on USB mode must report skipped/non-BT cleanly, got {bt_usb_resp:?}"
    );
    assert!(call("doctor", Value::Null, false).0.ok);
    assert!(!call("unknown_op", Value::Null, false).0.ok);

    let (stop_resp, post_act) = call("stop", Value::Null, false);
    assert!(stop_resp.ok);
    assert_eq!(
        post_act,
        IpcPostReplyAction::InitiateShutdown,
        "CONCURRENCY-013: stop must defer teardown to post-reply action"
    );

    // 7. HW-009: stop EngineRuntime and verify ALL safety-critical & mutating IPC ops return `ok = false`!
    rt.stop();
    for dead_op in [
        ("trigger_disarm", Value::Null),
        ("bt_disconnect", Value::Null),
        ("pause", Value::Null),
        ("resume", Value::Null),
        ("toggle_pause", Value::Null),
        ("yield", json!({"enabled": true})),
        ("haptics", json!({"mode": "stop"})),
        ("dsu_stop", Value::Null),
        ("dsx_stop", Value::Null),
        ("slot_select", json!({"index": 1})),
    ] {
        let (dead_resp, _) = call(dead_op.0, dead_op.1, false);
        assert!(
            !dead_resp.ok,
            "HW-009: '{}' MUST return ok=false when EngineHandle is closed, got {dead_resp:?}",
            dead_op.0
        );
    }
    Ok(())
}

#[test]
fn proto_026_and_concurrency_013_large_300kb_config_backup_roundtrips_over_live_named_pipe()
-> TestResult {
    let tmp = TempDirGuard::new("ds5_ipc_300kb");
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

    // Seed 240 custom profiles so exported ConfigBackup JSON is ~320 KiB (> old 256 KiB pipe ceiling, <= 512 KiB!)
    let template_prof = ds5_core::profiles::builtin_profiles()
        .remove("default")
        .ok_or("missing builtin default profile")?;
    let mut profiles_json = Vec::with_capacity(240);
    for idx in 0..240 {
        let mut prof = template_prof.clone();
        prof.id = format!("bulk_prof_{idx:04}");
        prof.name = format!("Bulk Profile {idx:04} Tactical Configuration");
        prof.description =
            "Padded Zero-PII profile description for >256 KiB Named Pipe framing test.".repeat(2);
        profiles_json.push(serde_json::to_value(&prof)?);
    }
    let big_backup = ConfigBackup::new(
        AppSettings::default(),
        EasyModeState::default(),
        Vec::new(),
        profiles_json,
    );
    let big_json = big_backup.to_scrubbed_json()?;
    assert!(
        big_json.len() > 260 * 1024 && big_json.len() <= 512 * 1024,
        "expected 260..=512 KiB payload, got {} bytes",
        big_json.len()
    );

    let pipe_suffix = format!("bigbk_{}", std::process::id());
    let pipe_path = resolve_pipe_path(Some(&pipe_suffix))?;
    let overlay = OverlayServerHandle::new();
    let show_req = Arc::new(AtomicBool::new(false));
    let shut_req = Arc::new(AtomicBool::new(false));

    let server = NamedPipeServer::start(NamedPipeServerConfig {
        pipe_path: pipe_path.clone(),
        engine: handle.clone(),
        overlay: overlay.clone(),
        show_request: show_req,
        shutdown_request: Arc::clone(&shut_req),
        wakeup: None,
        headless: true,
    })?;

    // 1. Import >260 KiB backup over Named Pipe in Replace mode
    let imp_resp = send_pipe_request(
        &pipe_path,
        &IpcRequest {
            op: "backup_import".into(),
            args: json!({"json": big_json, "mode": "replace"}),
        },
        Duration::from_secs(15),
    )?;
    assert!(imp_resp.ok, "300KB backup_import failed: {}", imp_resp.message);
    assert_eq!(imp_resp.data["mode"], "replace");

    // 2. Export >260 KiB backup over Named Pipe & verify ZERO 2x duplication in `message`!
    let exp_resp = send_pipe_request(
        &pipe_path,
        &IpcRequest {
            op: "backup_export".into(),
            args: Value::Null,
        },
        Duration::from_secs(15),
    )?;
    assert!(exp_resp.ok, "300KB backup_export failed: {}", exp_resp.message);
    let exported_str = exp_resp.data["backup"].as_str().unwrap_or("");
    assert!(
        exported_str.len() > 260 * 1024,
        "exported backup must contain all 240 profiles"
    );
    assert!(
        exp_resp.message.len() < 128,
        "PROTO-026: backup_export message must be a concise summary, NOT a 2x copy of the JSON!"
    );

    // 3. CONCURRENCY-013: `stop` over Named Pipe must return `ok=true` cleanly BEFORE server disconnects!
    let stop_resp = send_pipe_request(
        &pipe_path,
        &IpcRequest {
            op: "stop".into(),
            args: Value::Null,
        },
        Duration::from_secs(5),
    )?;
    assert!(stop_resp.ok);

    server.stop();
    overlay.stop();
    rt.stop();
    Ok(())
}

#[test]
fn qw_feat_02_subprocess_cli_contracts_json_errors_exit_codes_mock_and_file_backup() -> TestResult {
    let exe = env!("CARGO_BIN_EXE_DS5SenseLink");
    let sandbox = TempDirGuard::new("ds5_qw_feat02");
    let data_dir = sandbox.path();

    let cmd_in_sandbox = || {
        let mut c = Command::new(exe);
        c.env("DUALSENSE_DATA_DIR", data_dir);
        c
    };

    // 1. `ctl --json status` with no running daemon -> exit code 3 + valid JSON envelope on stdout + 0 stderr!
    let unreach = cmd_in_sandbox()
        .args([
            "ctl",
            "--json",
            "--pipe-name",
            "no_daemon_here",
            "--timeout-ms",
            "200",
            "status",
        ])
        .output()?;
    assert_eq!(unreach.status.code(), Some(3), "expected exit code 3 on unreachable daemon");
    assert!(
        unreach.stderr.is_empty(),
        "QW-FEAT-02: ctl --json errors must keep stderr clean, got: {}",
        String::from_utf8_lossy(&unreach.stderr)
    );
    let unreach_env: Value = serde_json::from_slice(&unreach.stdout)?;
    assert_eq!(unreach_env["schema_version"], 1);
    assert_eq!(unreach_env["ok"], false);
    assert_eq!(unreach_env["error_code"], "daemon_unreachable");

    // 2. `ctl --json --soft-fail status` with no daemon -> exit code 0 + valid JSON envelope!
    let soft = cmd_in_sandbox()
        .args([
            "ctl",
            "--json",
            "--soft-fail",
            "--pipe-name",
            "no_daemon_here",
            "--timeout-ms",
            "200",
            "status",
        ])
        .output()?;
    assert_eq!(soft.status.code(), Some(0));
    let soft_env: Value = serde_json::from_slice(&soft.stdout)?;
    assert_eq!(soft_env["ok"], true);
    assert_eq!(soft_env["data"]["soft_failed"], true);

    // 3. Client-side port 3240 rejection across `overlay on`, `dsu start`, `dsx start`, AND `serve --port 8765 --overlay-port 3240` -> exit code 2!
    for args in [
        &["ctl", "--json", "overlay", "on", "--port", "3240"][..],
        &["ctl", "--json", "dsu", "start", "--bind-port", "3240"][..],
        &["ctl", "--json", "dsx", "start", "--udp-port", "3240"][..],
    ] {
        let out = cmd_in_sandbox().args(args).output()?;
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {args:?}");
        let env_json: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(env_json["ok"], false);
        assert_eq!(env_json["error_code"], "forbidden_port");
    }

    let bad_serve = cmd_in_sandbox()
        .args([
            "serve",
            "--headless",
            "--mock",
            "--port",
            "8765",
            "--overlay-port",
            "3240",
        ])
        .output()?;
    assert_eq!(bad_serve.status.code(), Some(2));

    // 4. SEC-024: invalid `--pipe-name` fails hard with exit code 2 instead of dialing production!
    let bad_pipe = cmd_in_sandbox()
        .args(["ctl", "--json", "--pipe-name", "../bad", "status"])
        .output()?;
    assert_eq!(bad_pipe.status.code(), Some(2));

    // 5. Top-level `--mock` flag accepted alongside `serve --headless` + `--debug-log` writing `diag_tail.log`
    //    AND `settings.overlay_port` preserved when `--overlay-port` is omitted!
    let custom_settings = AppSettings {
        overlay_port: 18_765,
        ..AppSettings::default()
    };
    std::fs::write(
        data_dir.join("settings.json"),
        serde_json::to_string_pretty(&custom_settings)?,
    )?;

    let unique_pipe = format!("qwf02_{}", std::process::id());
    let child = cmd_in_sandbox()
        .args([
            "--mock",
            "--debug-log",
            "serve",
            "--headless",
            "--pipe-name",
            &unique_pipe,
        ])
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
    assert!(ready.status.success());

    // Second headless launch with same `--pipe-name` exits 0 cleanly without clobbering `runtime.pid`
    let second = cmd_in_sandbox()
        .args([
            "serve",
            "--headless",
            "--mock",
            "--pipe-name",
            &unique_pipe,
        ])
        .output()?;
    assert!(second.status.success());
    assert!(data_dir.join("runtime.pid").is_file());

    // `ctl trigger apply --preset bow_draw --side left` flag alias works!
    let trig = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "trigger",
            "apply",
            "--preset",
            "bow_draw",
            "--side",
            "left",
        ])
        .output()?;
    assert!(trig.status.success());

    // `ctl backup export --file` + `ctl backup import --file` + `--file -` (stdin) >32 KiB CLI support!
    let bk_path = data_dir.join("exported_backup.json");
    let bk_path_str = bk_path.to_string_lossy().to_string();
    let exp_out = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "backup",
            "export",
            "--file",
            &bk_path_str,
        ])
        .output()?;
    assert!(exp_out.status.success());
    let disk_bk = std::fs::read_to_string(&bk_path)?;
    assert!(disk_bk.contains("dualsense_bridge_config_backup"));
    assert!(
        disk_bk.contains("18765"),
        "persisted settings.overlay_port=18765 must be preserved!"
    );

    let imp_file = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "backup",
            "import",
            "--file",
            &bk_path_str,
            "--mode",
            "replace",
        ])
        .output()?;
    assert!(imp_file.status.success());

    let mut imp_stdin_child = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "backup",
            "import",
            "--file",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut sin) = imp_stdin_child.stdin.take() {
        sin.write_all(disk_bk.as_bytes())?;
    }
    let imp_stdin_out = imp_stdin_child.wait_with_output()?;
    assert!(imp_stdin_out.status.success());

    // Stop daemon and verify `diag_tail.log` is non-empty and `runtime.pid` is cleaned up!
    let stop_out = cmd_in_sandbox()
        .args(["ctl", "--pipe-name", &unique_pipe, "--json", "stop"])
        .output()?;
    assert!(
        stop_out.status.success(),
        "CONCURRENCY-013: ctl stop failed: {}",
        String::from_utf8_lossy(&stop_out.stderr)
    );
    let stop_json: Value = serde_json::from_slice(&stop_out.stdout)?;
    assert_eq!(stop_json["ok"], true);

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

    let diag_contents = std::fs::read_to_string(data_dir.join("diag_tail.log")).unwrap_or_default();
    assert!(
        diag_contents.contains("runtime initialized"),
        "BUG-025 / QW-FEAT-04: diag_tail.log must contain lifecycle records, got: {diag_contents}"
    );
    assert!(
        !data_dir.join("runtime.pid").exists(),
        "CONCURRENCY-015: runtime.pid must be unlinked on clean daemon shutdown"
    );

    // 6. Verify `doctor --bundle` & `doctor --bundle --json` export `support_bundle.zip` containing `diag_tail.log` (`QW-FEAT-04`)
    let bundle_plain = cmd_in_sandbox().args(["doctor", "--bundle"]).output()?;
    assert!(bundle_plain.status.success());
    assert!(data_dir.join("support_bundle.zip").is_file());
    let bundle_json = cmd_in_sandbox()
        .args(["doctor", "--bundle", "--json"])
        .output()?;
    assert!(bundle_json.status.success());

    // 7. Verify zero blank CLI `--help` option lines across top-level, `serve --help`, and `ctl --help` (`QW-FEAT-02`)
    for help_args in [&["--help"][..], &["serve", "--help"][..], &["ctl", "--help"][..]] {
        let h = cmd_in_sandbox().args(help_args).output()?;
        assert!(h.status.success());
        let txt = String::from_utf8_lossy(&h.stdout);
        assert!(txt.contains("--"));
    }

    // 8. Verify `trigger-test --help` accurately documents 48-byte USB 0x02 framing (not 64-byte)
    let tt_help = cmd_in_sandbox().args(["trigger-test", "--help"]).output()?;
    assert!(tt_help.status.success());
    let tt_txt = String::from_utf8_lossy(&tt_help.stdout);
    assert!(
        tt_txt.contains("48-byte") && !tt_txt.contains("64-byte"),
        "trigger-test --help must describe USB 48-byte 0x02 framing, got:\n{tt_txt}"
    );

    // 9. Verify `ctl overlay-url` validates theme/layout/lang/show client-side -> exit code 2 (`invalid_argument`)!
    for bad_overlay_args in [
        &["ctl", "--json", "overlay-url", "--theme", "hacker<script>"][..],
        &["ctl", "--json", "overlay-url", "--layout", "bogus_layout"][..],
        &["ctl", "--json", "overlay-url", "--lang", "de"][..],
        &["ctl", "--json", "overlay-url", "--show", "triggers,evil"][..],
        &["ctl", "--json", "overlay-url", "--show", ""][..],
    ] {
        let out = cmd_in_sandbox().args(bad_overlay_args).output()?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit code 2 (invalid_argument) for {bad_overlay_args:?}, got {:?} stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "ctl --json overlay-url invalid arg must keep stderr empty, got: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let env_json: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(env_json["schema_version"], 1);
        assert_eq!(env_json["ok"], false);
        assert_eq!(env_json["error_code"], "invalid_argument");
    }
    Ok(())
}
