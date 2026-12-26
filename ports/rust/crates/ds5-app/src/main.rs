#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod autostart;
mod cli;
mod ipc_pipe;
mod oracle;
mod single_instance;
mod tray_power;
mod win32_shell;

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use clap::Parser;
use ds5_audio::Win32AudioEndpointController;
use ds5_core::automation::{GameCatalogEntry, PassthroughMode};
use ds5_core::{EngineConfig, EngineRuntime};
use ds5_doctor::{
    RotatingDiagLog, Win32ProcessWindowProbe, export_json as export_doctor_json,
    export_markdown as export_doctor_md, export_support_bundle_with_passport, run_diagnostics,
};
use ds5_gui::{
    BUNDLED_LICENSE_TEXT, BUNDLED_NOTICE_TEXT, BUNDLED_THIRD_PARTY_LICENSES, RendererChoice,
    StudioLaunchConfig,
};
use ds5_mods::{CatalogManager, SafeRustlsFetcher, sync_catalogs_from_github};
use ds5_overlay::OverlayServerHandle;
use ds5_protocol::reports::OutputCommand;
use ds5_protocol::triggers::{TriggerSide, trigger_preset, trigger_preset_names};
use ds5_safety::net::{validate_loopback_host, validate_port};
use ds5_safety::paths::resolve_user_data_dir;
use ds5_safety::pii::scrub_pii;
use ds5_transport::{
    ConnectionMode, ControllerTransport, enumerate_dualsense_devices, open_transport,
    probe_ds5_dongle_status,
};
use serde_json::{Value, json};

use crate::cli::{
    AutostartAction, BackupCtl, Cli, Commands, CtlAction, EasyCtl, OnOffCtl, OverlayCtl,
    ProfileCtl, RecipeCtl, SlotCtl, StartStopCtl, ToggleCtl, TriggerCtl,
};
use crate::ipc_pipe::{
    IpcRequest, NamedPipeServer, current_user_sid_and_hash, default_pipe_path, send_pipe_request,
};
use crate::single_instance::SingleInstanceGuard;
use crate::tray_power::{TrayPowerConfig, TrayPowerHandle};

struct ServeOptions {
    host: String,
    port_override: Option<u16>,
    overlay_flag: bool,
    overlay_port: u16,
    prefer_mock: bool,
    wire_mode: ConnectionMode,
    headless: bool,
    minimized: bool,
    enable_tray: bool,
    enable_hotkeys: bool,
    renderer: RendererChoice,
    pipe_name: Option<String>,
}

fn env_flag(name: &str) -> bool {
    std::env::var(name)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn load_game_catalog_for_engine(data_dir: Option<&std::path::Path>) -> Vec<GameCatalogEntry> {
    let cat_dir = data_dir.map(|d| d.join("catalogs"));
    let Ok(mgr) = CatalogManager::load_bundled(cat_dir.as_deref()) else {
        return Vec::new();
    };
    mgr.games_snapshot()
        .into_iter()
        .map(|g| GameCatalogEntry {
            id: g.id,
            title: g.title,
            exe_names: g.exe_names,
            profile_id: g.profile_id,
            category: g.category,
            native_dualsense_usb: g.native_dualsense_usb,
            native_dualsense_bt: g.native_dualsense_bt,
            passthrough_mode: match g.passthrough_mode.as_str() {
                "native_usb_yield" => PassthroughMode::NativeUsbYield,
                "direct_hid_mod_yield" => PassthroughMode::DirectHidModYield,
                "telemetry" => PassthroughMode::Telemetry,
                "dsx_udp" => PassthroughMode::DsxUdp,
                "dsu" => PassthroughMode::Dsu,
                _ => PassthroughMode::Profile,
            },
            telemetry_source: g.telemetry_source,
            recommended_mods: g.recommended_mods,
            steam_app_id: g.steam_app_id,
            notes: g.notes,
        })
        .collect()
}

fn print_offline_licenses() {
    println!("{BUNDLED_LICENSE_TEXT}\n\n{BUNDLED_NOTICE_TEXT}\n\n{BUNDLED_THIRD_PARTY_LICENSES}");
}

fn run_probe_hid() -> Result<(), String> {
    let devices = enumerate_dualsense_devices().map_err(|e| scrub_pii(&e.to_string()))?;
    println!("Sony DualSense HID devices found: {}", devices.len());
    for (idx, dev) in devices.iter().enumerate() {
        let model = if dev.is_edge {
            "DualSense Edge"
        } else {
            "DualSense"
        };
        let dongle = if dev.is_ds5_dongle {
            " [DS5Dongle RO]"
        } else {
            ""
        };
        println!(
            "  #{idx}: {model} ({}) mode={} VID=0x{:04X} PID=0x{:04X}{dongle}",
            scrub_pii(&dev.product_name),
            dev.connection_mode.as_str(),
            dev.vid,
            dev.pid
        );
    }
    let probe = probe_ds5_dongle_status();
    println!(
        "Dongle probe: kind={:?} usb={} bt={} pico_usb={} pico_bootsel={}",
        probe.connection_kind,
        probe.dualsense_usb_count,
        probe.dualsense_bt_count,
        probe.pico_usb_detected,
        probe.pico_bootsel_detected
    );
    Ok(())
}

fn run_trigger_test(
    preset_name: &str,
    side: TriggerSide,
    prefer_mock: bool,
    wire_mode: ConnectionMode,
) -> Result<(), String> {
    let effect = trigger_preset(preset_name).ok_or_else(|| {
        format!(
            "Unknown trigger preset '{preset_name}'. Available: {}",
            trigger_preset_names().join(", ")
        )
    })?;

    let transport = open_transport(prefer_mock, wire_mode);
    transport.open().map_err(|e| scrub_pii(&e.to_string()))?;

    let mut cmd = OutputCommand::new();
    match side {
        TriggerSide::Left => cmd.left_trigger = Some(effect),
        TriggerSide::Right => cmd.right_trigger = Some(effect),
    }
    let raw = transport
        .send_output(&cmd)
        .map_err(|e| scrub_pii(&e.to_string()))?;
    let hex: String = raw
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    println!(
        "Preset={preset_name} Side={side:?} Mode={} Len={}B",
        transport.wire_mode().as_str(),
        raw.len()
    );
    println!("HEX: {hex}");
    transport.close().map_err(|e| scrub_pii(&e.to_string()))?;
    Ok(())
}

fn cleanup_stale_pid_marker(data_dir: Option<&std::path::Path>) {
    let Some(dir) = data_dir else {
        return;
    };
    let pid_path = dir.join("runtime.pid");
    if ds5_safety::reparse::refuse_symlink_or_reparse(&pid_path).is_err() {
        return;
    }
    if let Ok(raw) = std::fs::read_to_string(&pid_path)
        && let Ok(old_pid) = raw.trim().parse::<u32>()
        && !win32_shell::is_pid_alive(old_pid)
    {
        let _ = std::fs::remove_file(&pid_path);
    }
    let _ = std::fs::write(&pid_path, std::process::id().to_string());
}

fn remove_pid_marker(data_dir: Option<&std::path::Path>) {
    if let Some(dir) = data_dir {
        let pid_path = dir.join("runtime.pid");
        if ds5_safety::reparse::refuse_symlink_or_reparse(&pid_path).is_ok() {
            let _ = std::fs::remove_file(pid_path);
        }
    }
}

fn run_serve(opts: ServeOptions) -> Result<(), String> {
    validate_loopback_host(&opts.host).map_err(|e| scrub_pii(&e.to_string()))?;
    let eff_overlay_port = opts.port_override.unwrap_or(opts.overlay_port);
    if eff_overlay_port != 0 {
        validate_port(eff_overlay_port, true).map_err(|e| scrub_pii(&e.to_string()))?;
    }

    let pipe_path = default_pipe_path(opts.pipe_name.as_deref());
    let (_, sid_hash) = current_user_sid_and_hash();
    let mutex_key = opts
        .pipe_name
        .as_deref()
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 48
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
        .unwrap_or(&sid_hash);
    let _single = SingleInstanceGuard::acquire(mutex_key)?;
    if _single.already_running() {
        let _ = send_pipe_request(
            &pipe_path,
            &IpcRequest {
                op: "show".into(),
                args: Value::Null,
            },
            Duration::from_secs(2),
        );
        return Ok(());
    }

    let data_dir = Some(resolve_user_data_dir(true).map_err(|e| scrub_pii(&e.to_string()))?);
    cleanup_stale_pid_marker(data_dir.as_deref());
    let catalog = load_game_catalog_for_engine(data_dir.as_deref());
    let transport: Arc<dyn ControllerTransport> =
        Arc::from(open_transport(opts.prefer_mock, opts.wire_mode));
    let ep_ctrl = if opts.prefer_mock {
        None
    } else {
        Some(Arc::new(Win32AudioEndpointController) as Arc<dyn ds5_audio::AudioEndpointController>)
    };

    let cfg = EngineConfig {
        data_dir: data_dir.clone(),
        override_no_pause: env_flag("DUALSENSE_NO_PAUSE"),
        release_safe_gate: true,
        game_catalog: catalog,
    };

    let mut engine_rt = EngineRuntime::start(
        transport,
        cfg,
        Some(Box::new(Win32ProcessWindowProbe)),
        ep_ctrl,
    )
    .map_err(|e| scrub_pii(&e.to_string()))?;
    let handle = engine_rt.handle();
    let overlay = OverlayServerHandle::new();

    if opts.overlay_flag || handle.snapshot().settings.overlay_enabled {
        let _ = overlay.start(eff_overlay_port, handle.clone());
    }

    let show_request = Arc::new(AtomicBool::new(false));
    let shutdown_request = Arc::new(AtomicBool::new(false));

    let ipc_server = NamedPipeServer::start(
        pipe_path,
        handle.clone(),
        overlay.clone(),
        Arc::clone(&show_request),
        Arc::clone(&shutdown_request),
    )?;

    if opts.headless {
        println!(
            "DS5SenseLink headless runtime ready (mode={})",
            handle.snapshot().device.connection_mode.as_str()
        );
        while !shutdown_request.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(50));
        }
        ipc_server.stop();
        overlay.stop();
        engine_rt.stop();
        remove_pid_marker(data_dir.as_deref());
        return Ok(());
    }

    let tray_power = TrayPowerHandle::start(TrayPowerConfig {
        enable_tray_icon: opts.enable_tray || opts.minimized,
        enable_hotkeys: opts.enable_hotkeys || handle.snapshot().settings.hotkeys_enabled,
        engine: handle.clone(),
        overlay: overlay.clone(),
        show_request: Arc::clone(&show_request),
        shutdown_request: Arc::clone(&shutdown_request),
    })?;
    let _ = tray_power.get_hotkey_status(0.0);

    // Deferred viewport: when launched with `--minimized`, consume <25 MB RAM / 0% GPU
    // with zero GPU context until user clicks Open in Tray or launches a second instance.
    if opts.minimized {
        while !shutdown_request.load(Ordering::Relaxed) && !show_request.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    let gui_res = if !shutdown_request.load(Ordering::Relaxed) {
        ds5_gui::run_studio_app(StudioLaunchConfig {
            engine: handle.clone(),
            overlay: overlay.clone(),
            show_request: Arc::clone(&show_request),
            shutdown_request: Arc::clone(&shutdown_request),
            renderer: opts.renderer,
            zip_picker: Some(Arc::new(win32_shell::pick_local_zip_file)),
        })
    } else {
        Ok(())
    };

    tray_power.stop();
    ipc_server.stop();
    overlay.stop();
    engine_rt.stop();
    remove_pid_marker(data_dir.as_deref());
    gui_res.map_err(|e| scrub_pii(&e.to_string()))
}

fn run_ctl(
    json_out: bool,
    pipe_name: Option<String>,
    host: &str,
    port: Option<u16>,
    action: CtlAction,
) -> Result<(), String> {
    validate_loopback_host(host).map_err(|e| scrub_pii(&e.to_string()))?;
    if let Some(p) = port {
        validate_port(p, true).map_err(|e| scrub_pii(&e.to_string()))?;
    }
    let pipe_path = default_pipe_path(pipe_name.as_deref());

    if let CtlAction::WaitReady { timeout_s } = action {
        let deadline = Instant::now() + Duration::from_secs(timeout_s.clamp(1, 120));
        loop {
            if let Ok(resp) = send_pipe_request(
                &pipe_path,
                &IpcRequest {
                    op: "status".into(),
                    args: Value::Null,
                },
                Duration::from_millis(500),
            ) && resp.ok
            {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).unwrap_or_default()
                    );
                } else {
                    println!("Ready: {}", resp.message);
                }
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err("timed out waiting for DS5SenseLink runtime".into());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    let req = match action {
        CtlAction::Status => IpcRequest {
            op: "status".into(),
            args: Value::Null,
        },
        CtlAction::Battery => IpcRequest {
            op: "battery".into(),
            args: Value::Null,
        },
        CtlAction::Profile { sub } => match sub {
            ProfileCtl::List => IpcRequest {
                op: "profile_list".into(),
                args: Value::Null,
            },
            ProfileCtl::Select { id } => IpcRequest {
                op: "profile_select".into(),
                args: json!({"id": id}),
            },
        },
        CtlAction::Trigger { sub } => match sub {
            TriggerCtl::Apply { preset, side } => IpcRequest {
                op: "trigger_apply".into(),
                args: json!({"preset": preset, "side": match side { cli::SideArg::Left => "left", cli::SideArg::Right => "right" }}),
            },
            TriggerCtl::Disarm => IpcRequest {
                op: "trigger_disarm".into(),
                args: Value::Null,
            },
        },
        CtlAction::Easy { sub } => match sub {
            EasyCtl::Preset { name } => IpcRequest {
                op: "easy_preset".into(),
                args: json!({"name": name}),
            },
            EasyCtl::Cycle => IpcRequest {
                op: "easy_cycle".into(),
                args: Value::Null,
            },
            EasyCtl::Mode { mode } => IpcRequest {
                op: "easy_mode".into(),
                args: json!({"mode": mode}),
            },
        },
        CtlAction::Pause => IpcRequest {
            op: "pause".into(),
            args: Value::Null,
        },
        CtlAction::Resume => IpcRequest {
            op: "resume".into(),
            args: Value::Null,
        },
        CtlAction::TogglePause => IpcRequest {
            op: "toggle_pause".into(),
            args: Value::Null,
        },
        CtlAction::OverlayUrl {
            theme,
            layout,
            lang,
            show,
            show_exe,
        } => IpcRequest {
            op: "overlay_url".into(),
            args: json!({
                "theme": theme,
                "layout": layout,
                "lang": lang,
                "show": show,
                "show_exe": show_exe,
            }),
        },
        CtlAction::Overlay { sub } => match sub {
            OverlayCtl::On { overlay_port } => {
                let eff_port = overlay_port.or(port);
                if let Some(p) = eff_port {
                    validate_port(p, true).map_err(|e| scrub_pii(&e.to_string()))?;
                }
                IpcRequest {
                    op: "overlay_on".into(),
                    args: json!({"port": eff_port}),
                }
            }
            OverlayCtl::Off => IpcRequest {
                op: "overlay_off".into(),
                args: Value::Null,
            },
            OverlayCtl::Status => IpcRequest {
                op: "overlay_status".into(),
                args: Value::Null,
            },
        },
        CtlAction::Doctor => IpcRequest {
            op: "doctor".into(),
            args: Value::Null,
        },
        CtlAction::Stop | CtlAction::Shutdown => IpcRequest {
            op: "stop".into(),
            args: Value::Null,
        },
        CtlAction::Recipe {
            sub: RecipeCtl::Apply { code },
        } => IpcRequest {
            op: "recipe_apply".into(),
            args: json!({"code": code}),
        },
        CtlAction::Haptics { sub } => IpcRequest {
            op: "haptics".into(),
            args: json!({"mode": match sub { ToggleCtl::Start => "start", ToggleCtl::Stop => "stop", ToggleCtl::Toggle => "toggle" }}),
        },
        CtlAction::Yield { sub } => IpcRequest {
            op: "yield".into(),
            args: json!({"enabled": matches!(sub, OnOffCtl::On)}),
        },
        CtlAction::Dsu { sub } => match sub {
            StartStopCtl::Start { bind_port } => IpcRequest {
                op: "dsu_start".into(),
                args: json!({"port": bind_port.or(port)}),
            },
            StartStopCtl::Stop => IpcRequest {
                op: "dsu_stop".into(),
                args: Value::Null,
            },
        },
        CtlAction::Dsx { sub } => match sub {
            StartStopCtl::Start { bind_port } => IpcRequest {
                op: "dsx_start".into(),
                args: json!({"port": bind_port.or(port)}),
            },
            StartStopCtl::Stop => IpcRequest {
                op: "dsx_stop".into(),
                args: Value::Null,
            },
        },
        CtlAction::BtDisconnect => IpcRequest {
            op: "bt_disconnect".into(),
            args: Value::Null,
        },
        CtlAction::Slot {
            sub: SlotCtl::Select { index },
        } => IpcRequest {
            op: "slot_select".into(),
            args: json!({"index": index}),
        },
        CtlAction::Backup { sub } => match sub {
            BackupCtl::Export => IpcRequest {
                op: "backup_export".into(),
                args: Value::Null,
            },
            BackupCtl::Import { payload_json } => IpcRequest {
                op: "backup_import".into(),
                args: json!({"json": payload_json}),
            },
        },
        CtlAction::Show => IpcRequest {
            op: "show".into(),
            args: Value::Null,
        },
        CtlAction::WaitReady { .. } => unreachable_ready(),
    };

    let is_overlay_url = req.op == "overlay_url";
    let resp = send_pipe_request(&pipe_path, &req, Duration::from_secs(5))?;
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        if is_overlay_url && resp.data.get("overlay_running") == Some(&Value::Bool(false)) {
            eprintln!(
                "NOTE: OBS overlay server is currently stopped (start via `ctl overlay on`)."
            );
        }
        println!("{}", resp.message);
    }
    if resp.ok { Ok(()) } else { Err(resp.message) }
}

fn unreachable_ready() -> IpcRequest {
    IpcRequest {
        op: "status".into(),
        args: Value::Null,
    }
}

fn run(cli: Cli) -> Result<(), String> {
    if cli.licenses {
        print_offline_licenses();
        return Ok(());
    }
    let env_mock = env_flag("DUALSENSE_MOCK");
    match cli.command {
        Some(Commands::Licenses) => {
            print_offline_licenses();
            Ok(())
        }
        Some(Commands::Oracle { input }) => oracle::run_oracle(input.as_deref()),
        Some(Commands::ProbeHid) => run_probe_hid(),
        Some(Commands::Doctor {
            json,
            markdown,
            bundle,
        }) => {
            let report = run_diagnostics(None);
            if bundle {
                let data_dir =
                    resolve_user_data_dir(true).map_err(|e| scrub_pii(&e.to_string()))?;
                let dest = data_dir.join("support_bundle.zip");
                let diag_tail = RotatingDiagLog::open(data_dir.join("diag_tail.log"))
                    .map(|log| log.read_tail(64 * 1024))
                    .unwrap_or_default();
                export_support_bundle_with_passport(&report, &diag_tail, None, &dest)
                    .map_err(|e| scrub_pii(&e))?;
                if json {
                    println!(
                        "{}",
                        json!({
                            "ok": true,
                            "bundle": "support_bundle.zip",
                            "ok_count": report.ok_count,
                            "warn_count": report.warn_count,
                            "fail_count": report.fail_count,
                        })
                    );
                } else {
                    println!(
                        "Zero-PII support bundle exported: {} ({} OK, {} Warn, {} Fail)",
                        scrub_pii(&dest.display().to_string()),
                        report.ok_count,
                        report.warn_count,
                        report.fail_count
                    );
                }
            } else if json {
                let out = export_doctor_json(&report).map_err(|e| scrub_pii(&e))?;
                println!("{out}");
            } else if markdown {
                println!("{}", export_doctor_md(&report));
            } else {
                println!(
                    "DS5SenseLink System Doctor (Win build {}): {} OK, {} Warn, {} Fail",
                    report.windows_build, report.ok_count, report.warn_count, report.fail_count
                );
                for c in &report.checks {
                    println!("  [{:?}] {}: {}", c.status, c.title, c.summary);
                }
            }
            Ok(())
        }
        Some(Commands::SyncCatalogs) => {
            let data_dir = resolve_user_data_dir(true).map_err(|e| scrub_pii(&e.to_string()))?;
            let fetcher = SafeRustlsFetcher::new().map_err(|e| scrub_pii(&e.to_string()))?;
            let report = sync_catalogs_from_github(&fetcher, &data_dir.join("catalogs"))
                .map_err(|e| scrub_pii(&e.to_string()))?;
            println!(
                "Synced catalogs: {} games, {} mods (fallback_path={})",
                report.games_count, report.mods_count, report.used_fallback_path
            );
            Ok(())
        }
        Some(Commands::Autostart { action }) => match action {
            AutostartAction::On {
                overlay,
                overlay_port,
            } => {
                let cmd = autostart::set_autostart(true, overlay, overlay_port)?;
                println!("Autostart enabled: {}", scrub_pii(&cmd));
                Ok(())
            }
            AutostartAction::Off => {
                let msg = autostart::set_autostart(false, false, 8765)?;
                println!("{msg}");
                Ok(())
            }
            AutostartAction::Status => {
                match autostart::read_autostart_status() {
                    Some(v) => println!("Autostart: ENABLED ({})", scrub_pii(&v)),
                    None => println!("Autostart: DISABLED"),
                }
                Ok(())
            }
        },
        Some(Commands::TriggerTest {
            preset,
            side,
            mock,
            wire_mode,
        }) => run_trigger_test(&preset, side.into(), mock || env_mock, wire_mode.into()),
        Some(Commands::Ctl {
            json,
            pipe_name,
            host,
            port,
            action,
        }) => run_ctl(json, pipe_name, &host, port, action),
        Some(Commands::Serve {
            mock,
            wire_mode,
            headless,
            minimized,
            tray,
            overlay,
            overlay_port,
            hotkeys,
            renderer,
            pipe_name,
            host,
            port,
            no_browser: _,
            app_window: _,
            browser: _,
        }) => run_serve(ServeOptions {
            host,
            port_override: port,
            overlay_flag: overlay,
            overlay_port,
            prefer_mock: mock || env_mock,
            wire_mode: wire_mode.into(),
            headless,
            minimized,
            enable_tray: tray,
            enable_hotkeys: hotkeys,
            renderer: renderer.into(),
            pipe_name,
        }),
        None => run_serve(ServeOptions {
            host: "127.0.0.1".to_string(),
            port_override: None,
            overlay_flag: false,
            overlay_port: 8765,
            prefer_mock: env_mock,
            wire_mode: ConnectionMode::Usb,
            headless: false,
            minimized: false,
            enable_tray: true,
            enable_hotkeys: false,
            renderer: RendererChoice::Auto,
            pipe_name: None,
        }),
    }
}

fn main() -> ExitCode {
    win32_shell::attach_parent_console_if_cli();
    let cli = Cli::parse();
    let filter = if cli.debug_log {
        tracing_subscriber::EnvFilter::new("debug")
    } else {
        tracing_subscriber::EnvFilter::from_default_env()
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ERROR: {}", scrub_pii(&msg));
            ExitCode::FAILURE
        }
    }
}
