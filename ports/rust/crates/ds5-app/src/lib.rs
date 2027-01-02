//! Pure-native Windows application runtime, CLI, Named Pipe IPC, System Tray STA,
//! HKCU Run autostart, and Dual-Run Differential Oracle for `DS5SenseLink` (`TEST-012`).

pub mod autostart;
pub mod cli;
pub mod ipc_pipe;
pub mod oracle;
pub mod single_instance;
pub mod tray_power;
pub mod win32_shell;

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use clap::Parser;
use ds5_audio::Win32AudioEndpointController;
use ds5_core::automation::{GameCatalogEntry, PassthroughMode, ProcessWindowProbe};
use ds5_core::{
    BackupImportMode, EngineCommand, EngineConfig, EngineHandle, EngineRuntime, EngineSnapshot,
};
use ds5_doctor::{
    RotatingDiagLog, Win32ProcessWindowProbe, export_json as export_doctor_json,
    export_markdown as export_doctor_md, export_support_bundle_with_passport, run_diagnostics,
};
use ds5_gui::{
    AutostartController, BUNDLED_LICENSE_TEXT, BUNDLED_NOTICE_TEXT, BUNDLED_THIRD_PARTY_LICENSES,
    HotkeyStatus, RendererChoice, StudioLaunchConfig, StudioPlatformHooks,
};
use ds5_mods::{
    CatalogGame, CatalogManager, DEFAULT_DSX_UDP_PORT, SafeRustlsFetcher,
    sync_catalogs_from_github,
};
use ds5_overlay::{DEFAULT_OVERLAY_PORT, OverlayServerHandle, build_overlay_url};
use ds5_protocol::reports::OutputCommand;
use ds5_protocol::triggers::{TriggerSide, trigger_preset, trigger_preset_names};
use ds5_safety::net::{validate_loopback_host, validate_port};
use ds5_safety::paths::{
    has_invalid_windows_path_syntax, is_windows_reserved_filename, remove_file_with_retry,
    rename_with_retry, resolve_user_data_dir,
};
use ds5_safety::pii::scrub_pii;
use ds5_safety::reparse::{ensure_safe_dir_all, refuse_symlink_or_reparse};
use ds5_telemetry::DSU_DEFAULT_PORT;
use ds5_transport::{
    ConnectionMode, ControllerTransport, MockTransport, enumerate_dualsense_devices,
    make_win32_transport, open_transport, probe_ds5_dongle_status,
};
use serde_json::{Value, json};

use crate::cli::{
    AutostartAction, BackupCtl, CLI_JSON_SCHEMA_VERSION, Cli, CliError, Commands, CtlAction,
    CtlAutostartSub, CtlJsonEnvelope, EasyCtl, HotkeysCtl, ModCtl, OnOffCtl, OverlayCtl,
    ProfileCtl, RecipeCtl, SlotCtl, StartStopCtl, ToggleCtl, TriggerCtl,
};
use crate::ipc_pipe::{
    IpcRequest, IpcResponse, IpcRuntimeHooks, NamedPipeServer, NamedPipeServerConfig,
    current_user_sid_and_hash, is_pipe_unreachable_error, parse_easy_preset_alias,
    resolve_pipe_and_mutex_for_sid_hash, resolve_pipe_path, send_pipe_request,
};
use crate::oracle::read_bounded_safe_input;
use crate::single_instance::SingleInstanceGuard;
use crate::tray_power::{TrayPowerConfig, TrayPowerHandle};

static PID_TMP_NONCE: AtomicU64 = AtomicU64::new(1);
static TRACING_INIT: std::sync::Once = std::sync::Once::new();

pub struct ServeOptions {
    pub host: String,
    pub port_override: Option<u16>,
    pub overlay_flag: bool,
    pub overlay_port: Option<u16>,
    pub prefer_mock: bool,
    pub wire_mode: ConnectionMode,
    pub headless: bool,
    pub minimized: bool,
    pub enable_tray: bool,
    pub enable_hotkeys: bool,
    pub renderer: RendererChoice,
    pub pipe_name: Option<String>,
    pub debug_log: bool,
    pub data_dir_override: Option<PathBuf>,
}

pub fn env_flag_val(val: Option<&str>) -> bool {
    val.map(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
    .unwrap_or(false)
}

pub fn env_flag(name: &str) -> bool {
    env_flag_val(std::env::var(name).ok().as_deref())
}

/// Converts a `ds5_mods::CatalogGame` entry into a `ds5_core::GameCatalogEntry` (`ARCH-002`).
pub fn catalog_game_to_engine_entry(g: CatalogGame) -> GameCatalogEntry {
    let passthrough_mode = match g.passthrough_mode.as_str() {
        "native_usb_yield" => PassthroughMode::NativeUsbYield,
        "direct_hid_mod_yield" => PassthroughMode::DirectHidModYield,
        "telemetry" => PassthroughMode::Telemetry,
        "dsx_udp" => PassthroughMode::DsxUdp,
        "dsu" => PassthroughMode::Dsu,
        _ => PassthroughMode::Profile,
    };
    GameCatalogEntry {
        id: g.id,
        title: g.title,
        exe_names: g.exe_names,
        profile_id: g.profile_id,
        category: g.category,
        native_dualsense_usb: g.native_dualsense_usb,
        native_dualsense_bt: g.native_dualsense_bt,
        passthrough_mode,
        telemetry_source: g.telemetry_source,
        recommended_mods: g.recommended_mods,
        steam_app_id: g.steam_app_id,
        notes: g.notes,
    }
}

pub fn load_game_catalog_for_engine(data_dir: Option<&Path>) -> Vec<GameCatalogEntry> {
    let cat_dir = data_dir.map(|d| d.join("catalogs"));
    let Ok(mgr) = CatalogManager::load_bundled(cat_dir.as_deref()) else {
        return Vec::new();
    };
    mgr.games_snapshot()
        .into_iter()
        .map(catalog_game_to_engine_entry)
        .collect()
}

pub fn print_offline_licenses() {
    println!("{BUNDLED_LICENSE_TEXT}\n\n{BUNDLED_NOTICE_TEXT}\n\n{BUNDLED_THIRD_PARTY_LICENSES}");
}

/// RAII `runtime.pid` marker guard (`CONCURRENCY-015`):
/// - Refuses symlinks/NTFS junctions before read, write, or unlink.
/// - Checks live PID ownership via Toolhelp32 (`0 OpenProcess`) so another live `DS5SenseLink`
///   instance's `runtime.pid` is NEVER overwritten or unlinked!
/// - Writes atomically via `create_new(true)` + `sync_all()` + `rename_with_retry`.
/// - Unlinks strictly when `runtime.pid` still contains `self.own_pid` on `Drop`.
pub struct PidFileGuard {
    pid_path: Option<PathBuf>,
    own_pid: u32,
}

impl PidFileGuard {
    pub fn acquire(data_dir: Option<&Path>) -> Result<Self, String> {
        Self::acquire_with_probe(
            data_dir,
            std::process::id(),
            &Win32ProcessWindowProbe,
        )
    }

    pub fn acquire_with_probe<P: ProcessWindowProbe>(
        data_dir: Option<&Path>,
        own_pid: u32,
        probe: &P,
    ) -> Result<Self, String> {
        let Some(dir) = data_dir else {
            return Ok(Self {
                pid_path: None,
                own_pid,
            });
        };
        ensure_safe_dir_all(dir).map_err(|e| scrub_pii(&e.to_string()))?;
        let pid_path = dir.join("runtime.pid");
        refuse_symlink_or_reparse(&pid_path).map_err(|e| scrub_pii(&e.to_string()))?;

        if let Ok(raw) = std::fs::read_to_string(&pid_path)
            && let Ok(existing_pid) = raw.trim().parse::<u32>()
            && existing_pid != 0
            && existing_pid != own_pid
        {
            if win32_shell::is_ds5_pid_alive_with(probe, existing_pid) {
                return Err(format!(
                    "another live DS5SenseLink instance (PID {existing_pid}) owns runtime.pid"
                ));
            }
            let _ = remove_file_with_retry(&pid_path, 4);
        }

        let seq = PID_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!(".runtime.pid.{own_pid}.{seq}.tmp"));
        refuse_symlink_or_reparse(&tmp_path).map_err(|e| scrub_pii(&e.to_string()))?;

        let mut fh = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| scrub_pii(&format!("create runtime.pid temp failed: {e}")))?;
        let payload = format!("{own_pid}\n");
        if let Err(e) = fh.write_all(payload.as_bytes()).and_then(|()| fh.sync_all()) {
            drop(fh);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(scrub_pii(&format!("write runtime.pid failed: {e}")));
        }
        drop(fh);

        if let Err(e) = rename_with_retry(&tmp_path, &pid_path, 6) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(scrub_pii(&format!("commit runtime.pid failed: {e}")));
        }

        Ok(Self {
            pid_path: Some(pid_path),
            own_pid,
        })
    }

    pub fn release(&mut self) {
        let Some(path) = self.pid_path.take() else {
            return;
        };
        if refuse_symlink_or_reparse(&path).is_err() {
            return;
        }
        // CONCURRENCY-015: verify `runtime.pid` still belongs to `self.own_pid` before unlinking!
        if let Ok(raw) = std::fs::read_to_string(&path)
            && raw.trim().parse::<u32>().ok() == Some(self.own_pid)
        {
            let _ = remove_file_with_retry(&path, 4);
        }
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// Opens `diag_tail.log` in `data_dir` and logs startup context (`BUG-025`, `QW-FEAT-04`).
pub fn open_runtime_diag_log(data_dir: Option<&Path>, debug_log: bool) -> Option<Arc<RotatingDiagLog>> {
    let dir = data_dir?;
    let log = RotatingDiagLog::open(dir.join("diag_tail.log")).ok()?;
    let _ = log.append_line(
        "INFO",
        &format!(
            "DS5SenseLink v{} runtime initialized (debug_log={debug_log})",
            env!("CARGO_PKG_VERSION")
        ),
    );
    Some(Arc::new(log))
}

/// Records rate-limited Zero-PII lifecycle, hotplug, yield, audio, and error transitions into
/// `RotatingDiagLog` so exported `support_bundle.zip` always carries populated `diag_tail.log` (`BUG-025`, `QW-FEAT-04`).
pub fn record_snapshot_diag_transitions(
    diag_log: &RotatingDiagLog,
    prev: &EngineSnapshot,
    next: &EngineSnapshot,
    debug_log: bool,
) {
    let min_iv = if debug_log {
        Duration::from_millis(200)
    } else {
        Duration::from_secs(2)
    };

    if prev.connected != next.connected
        || prev.device.connection_mode != next.device.connection_mode
    {
        let _ = diag_log.append_rate_limited(
            "INFO",
            "link_transition",
            min_iv,
            &format!(
                "Controller link transition: connected={} mode={} edge={} dongle={}",
                next.connected,
                next.device.connection_mode.as_str(),
                next.device.is_edge,
                next.device.is_ds5_dongle
            ),
        );
    }
    if !prev.hid_open_blocked && next.hid_open_blocked {
        let _ = diag_log.append_rate_limited(
            "WARN",
            "hid_open_blocked",
            Duration::from_secs(5),
            "DualSense HID exclusive/shared open blocked by external software (HidHide/DS4Windows/Steam)",
        );
    }
    if prev.yield_state.paused != next.yield_state.paused
        || prev.yield_state.reason != next.yield_state.reason
    {
        let _ = diag_log.append_rate_limited(
            "INFO",
            "yield_transition",
            min_iv,
            &format!(
                "Yield transition: paused={} reason={:?}",
                next.yield_state.paused, next.yield_state.reason
            ),
        );
    }
    if prev.haptics_status.running != next.haptics_status.running {
        let _ = diag_log.append_rate_limited(
            "INFO",
            "haptics_state",
            min_iv,
            &format!(
                "Live Audio-to-Haptics running={} sink={:?}",
                next.haptics_status.running, next.haptics_status.sink_mode
            ),
        );
    }
    if next.haptics_status.last_error != prev.haptics_status.last_error
        && let Some(ref err) = next.haptics_status.last_error
    {
        let _ = diag_log.append_rate_limited(
            "WARN",
            "wasapi_error",
            Duration::from_secs(5),
            &format!("WASAPI haptics error: {err}"),
        );
    }
    if next.last_error != prev.last_error
        && let Some(ref err) = next.last_error
    {
        let _ = diag_log.append_rate_limited(
            "ERROR",
            "engine_error",
            Duration::from_secs(2),
            &format!("Engine error: {err}"),
        );
    }
    if debug_log && prev.selected_profile_id != next.selected_profile_id {
        let _ = diag_log.append_rate_limited(
            "DEBUG",
            "profile_switch",
            Duration::from_millis(100),
            &format!("Selected profile switched to '{}'", next.selected_profile_id),
        );
    }
}

/// Minimal zero-dependency blocking executor for pure waker-backed futures (`watch::Receiver::changed()`)
/// with atomic stop-flag interruption (`PERF-014`: zero 50ms sleep polling, zero `unsafe` blocks, zero Cargo.lock changes).
pub(crate) fn block_on_or_stop<F: std::future::Future>(
    fut: F,
    stop: &AtomicBool,
    park_thread: &Arc<Mutex<Option<thread::Thread>>>,
) -> Option<F::Output> {
    struct ThreadUnparkWake(thread::Thread);

    impl std::task::Wake for ThreadUnparkWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    let cur = thread::current();
    *park_thread.lock().unwrap_or_else(|p| p.into_inner()) = Some(cur.clone());
    let waker = std::task::Waker::from(Arc::new(ThreadUnparkWake(cur)));
    let mut cx = std::task::Context::from_waker(&waker);
    let mut pinned = std::pin::pin!(fut);

    loop {
        if stop.load(Ordering::Acquire) {
            *park_thread.lock().unwrap_or_else(|p| p.into_inner()) = None;
            return None;
        }
        match pinned.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(val) => {
                *park_thread.lock().unwrap_or_else(|p| p.into_inner()) = None;
                return Some(val);
            }
            std::task::Poll::Pending => {
                if stop.load(Ordering::Acquire) {
                    *park_thread.lock().unwrap_or_else(|p| p.into_inner()) = None;
                    return None;
                }
                thread::park_timeout(Duration::from_secs(2));
            }
        }
    }
}

fn unpark_watcher_thread(slot: &Arc<Mutex<Option<thread::Thread>>>) {
    if let Some(th) = slot.lock().unwrap_or_else(|p| p.into_inner()).as_ref() {
        th.unpark();
    }
}

/// Event-driven background watcher subscribing to `EngineHandle::subscribe()` without 50 ms busy polling (`PERF-014`).
/// Logs lifecycle transitions into `RotatingDiagLog` (`BUG-025`, `QW-FEAT-04`) and wakes the main wait Condvar if the engine stops.
fn spawn_runtime_lifecycle_watcher(
    engine: EngineHandle,
    diag_log: Option<Arc<RotatingDiagLog>>,
    debug_log: bool,
    stop_watcher: Arc<AtomicBool>,
    park_thread: Arc<Mutex<Option<thread::Thread>>>,
    wakeup: Arc<(Mutex<()>, Condvar)>,
) -> Option<JoinHandle<()>> {
    let mut rx = engine.subscribe();
    let mut prev = Arc::clone(&rx.borrow_and_update());
    thread::Builder::new()
        .name("ds5-lifecycle-watch".to_string())
        .spawn(move || {
            while !stop_watcher.load(Ordering::Acquire) {
                let Some(res) = block_on_or_stop(rx.changed(), &stop_watcher, &park_thread) else {
                    break;
                };
                if res.is_err() || stop_watcher.load(Ordering::Acquire) {
                    let _g = wakeup.0.lock().unwrap_or_else(|p| p.into_inner());
                    wakeup.1.notify_all();
                    break;
                }
                let next = Arc::clone(&rx.borrow_and_update());
                if let Some(ref log) = diag_log {
                    record_snapshot_diag_transitions(log, &prev, &next, debug_log);
                }
                if !next.running {
                    let _g = wakeup.0.lock().unwrap_or_else(|p| p.into_inner());
                    wakeup.1.notify_all();
                    break;
                }
                prev = next;
            }
        })
        .ok()
}

/// Event-driven wait loop replacing `thread::sleep(50ms)` busy polling (`PERF-014`, `CONCURRENCY-015`).
/// Wakes immediately on `shutdown_request`, `show_request` (when `wake_on_show` is true), or engine stop!
pub fn wait_until_shutdown_or_show(
    wakeup: &Arc<(Mutex<()>, Condvar)>,
    shutdown_request: &AtomicBool,
    show_request: &AtomicBool,
    engine: &EngineHandle,
    wake_on_show: bool,
) {
    let mut guard = wakeup.0.lock().unwrap_or_else(|p| p.into_inner());
    loop {
        if shutdown_request.load(Ordering::Acquire)
            || !engine.snapshot().running
            || (wake_on_show && show_request.load(Ordering::Acquire))
        {
            break;
        }
        let (next_g, _) = wakeup
            .1
            .wait_timeout(guard, Duration::from_secs(2))
            .unwrap_or_else(|p| p.into_inner());
        guard = next_g;
    }
}

pub fn run_probe_hid() -> Result<(), CliError> {
    let devices =
        enumerate_dualsense_devices().map_err(|e| CliError::runtime(e.to_string()))?;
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

/// Encodes and sends a safe trigger preset (`CONCURRENCY-015`: NEVER silently falls back to `MockTransport`
/// pretending real USB hardware when `prefer_mock == false` and 0 physical DualSense controllers are attached!).
pub fn run_trigger_test_with<E, F>(
    preset_name: &str,
    side: TriggerSide,
    prefer_mock: bool,
    wire_mode: ConnectionMode,
    enumerate_fn: E,
    mut make_fn: F,
) -> Result<String, CliError>
where
    E: FnOnce() -> Result<Vec<ds5_transport::DeviceInfo>, ds5_transport::TransportError>,
    F: FnMut(
        ds5_transport::DeviceInfo,
    ) -> Result<Box<dyn ControllerTransport>, ds5_transport::TransportError>,
{
    let effect = trigger_preset(preset_name).ok_or_else(|| {
        CliError::invalid_arg(format!(
            "Unknown trigger preset '{preset_name}'. Available: {}",
            trigger_preset_names().join(", ")
        ))
    })?;

    let transport: Box<dyn ControllerTransport> = if prefer_mock {
        let m = MockTransport::new(wire_mode);
        m.open().map_err(|e| CliError::runtime(e.to_string()))?;
        Box::new(m)
    } else {
        let devices = enumerate_fn().map_err(|e| CliError::runtime(e.to_string()))?;
        if devices.is_empty() {
            return Err(CliError::runtime(
                "No physical Sony DualSense / DualSense Edge controller detected (pass `--mock` to test in simulator mode)",
            ));
        }
        let mut opened: Option<Box<dyn ControllerTransport>> = None;
        let mut any_blocked = false;
        for dev in devices {
            if dev.connection_mode != wire_mode {
                continue;
            }
            if let Ok(hid) = make_fn(dev) {
                if hid.open().is_ok() {
                    opened = Some(hid);
                    break;
                }
                any_blocked |= hid.is_hid_open_blocked();
            }
        }
        if opened.is_none() {
            // Try any attached DualSense wire mode if exact wire_mode wasn't matched.
            if let Some(reason) = any_blocked.then_some(
                "Sony DualSense HID open blocked by external software (checkHidHide / DS4Windows / Steam Input)",
            ) {
                return Err(CliError::runtime(reason));
            }
            return Err(CliError::runtime(format!(
                "No accessible Sony DualSense controller found in '{}' mode (pass `--mock` for simulator mode)",
                wire_mode.as_str()
            )));
        }
        opened.ok_or_else(|| CliError::runtime("failed opening DualSense HID transport"))?
    };

    let mut cmd = OutputCommand::new();
    match side {
        TriggerSide::Left => cmd.left_trigger = Some(effect),
        TriggerSide::Right => cmd.right_trigger = Some(effect),
    }
    let send_res = transport.send_output(&cmd);
    let close_res = transport.close();
    let raw = send_res.map_err(|e| CliError::runtime(e.to_string()))?;
    close_res.map_err(|e| CliError::runtime(e.to_string()))?;

    let hex: String = raw
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let mode_label = if prefer_mock {
        format!("mock-{}", transport.wire_mode().as_str())
    } else {
        transport.wire_mode().as_str().to_string()
    };
    let out = format!(
        "Preset={preset_name} Side={side:?} Mode={mode_label} Len={}B\nHEX: {hex}",
        raw.len()
    );
    Ok(out)
}

pub fn run_trigger_test(
    preset_name: &str,
    side: TriggerSide,
    prefer_mock: bool,
    wire_mode: ConnectionMode,
) -> Result<(), CliError> {
    let summary = run_trigger_test_with(
        preset_name,
        side,
        prefer_mock,
        wire_mode,
        enumerate_dualsense_devices,
        make_win32_transport,
    )?;
    println!("{summary}");
    Ok(())
}

fn validate_cli_port(port: u16, allow_ephemeral_zero: bool) -> Result<(), CliError> {
    validate_port(port, allow_ephemeral_zero).map_err(|e| {
        if port == 3240 {
            CliError::forbidden_port(e.to_string())
        } else {
            CliError::invalid_arg(e.to_string())
        }
    })
}

fn atomic_write_backup_export_file(dest_raw: &str, json_text: &str) -> Result<(), CliError> {
    let trimmed = dest_raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || has_invalid_windows_path_syntax(trimmed) {
        return Err(CliError::invalid_arg(
            "invalid or reserved Windows backup output file path",
        ));
    }
    let dest = Path::new(trimmed);
    if let Some(fname) = dest.file_name().and_then(|n| n.to_str())
        && is_windows_reserved_filename(fname)
    {
        return Err(CliError::invalid_arg(
            "refused Windows reserved device filename for backup export",
        ));
    }
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_safe_dir_all(parent).map_err(|e| CliError::runtime(e.to_string()))?;
    }
    refuse_symlink_or_reparse(dest).map_err(|e| CliError::runtime(e.to_string()))?;

    let seq = PID_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let stem = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup.json");
    let tmp = dest.with_file_name(format!(".{stem}.{pid}.{seq}.tmp"));
    refuse_symlink_or_reparse(&tmp).map_err(|e| CliError::runtime(e.to_string()))?;

    let mut fh = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| CliError::runtime(format!("create backup file failed: {e}")))?;
    if let Err(e) = fh
        .write_all(json_text.as_bytes())
        .and_then(|()| fh.sync_all())
    {
        drop(fh);
        let _ = std::fs::remove_file(&tmp);
        return Err(CliError::runtime(format!("write backup file failed: {e}")));
    }
    drop(fh);
    if let Err(e) = rename_with_retry(&tmp, dest, 6) {
        let _ = std::fs::remove_file(&tmp);
        return Err(CliError::runtime(format!("commit backup file failed: {e}")));
    }
    Ok(())
}

pub fn run_serve(opts: ServeOptions) -> Result<(), CliError> {
    validate_loopback_host(&opts.host).map_err(|e| CliError::invalid_arg(e.to_string()))?;
    // CONCURRENCY-015: validate BOTH `--port` AND `--overlay-port` client-side so port 3240 is never ignored!
    if let Some(p) = opts.port_override {
        validate_cli_port(p, true)?;
    }
    if let Some(op) = opts.overlay_port {
        validate_cli_port(op, true)?;
    }

    let (sid_opt, sid_hash) = current_user_sid_and_hash();
    // SEC-024: reject invalid explicit `--pipe-name` immediately with exit code 2 instead of falling back!
    let (pipe_path, mutex_key) =
        resolve_pipe_and_mutex_for_sid_hash(&sid_hash, opts.pipe_name.as_deref())
            .map_err(CliError::invalid_arg)?;

    let _single = SingleInstanceGuard::acquire_with_sid(&mutex_key, sid_opt.as_deref())
        .map_err(CliError::runtime)?;
    if _single.already_running() {
        // CONCURRENCY-015: do NOT pop open a visible GUI window when the second launch explicitly
        // requested `--headless` or `--minimized`!
        if !opts.headless && !opts.minimized {
            let _ = send_pipe_request(
                &pipe_path,
                &IpcRequest {
                    op: "show".into(),
                    args: Value::Null,
                },
                Duration::from_secs(2),
            );
        }
        return Ok(());
    }

    let data_dir = match opts.data_dir_override {
        Some(ref custom_dir) => {
            ensure_safe_dir_all(custom_dir).map_err(|e| CliError::runtime(e.to_string()))?;
            Some(custom_dir.clone())
        }
        None => Some(resolve_user_data_dir(true).map_err(|e| CliError::runtime(e.to_string()))?),
    };
    let mut pid_guard =
        PidFileGuard::acquire(data_dir.as_deref()).map_err(CliError::runtime)?;
    let diag_log = open_runtime_diag_log(data_dir.as_deref(), opts.debug_log);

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
    .map_err(|e| {
        if let Some(ref log) = diag_log {
            let _ = log.append_line("ERROR", &format!("EngineRuntime::start failed: {e}"));
        }
        CliError::runtime(e.to_string())
    })?;
    let handle = engine_rt.handle();

    // CONCURRENCY-015: when `opts.prefer_mock == false` and 0 physical DualSense pads are plugged in,
    // `open_transport(false, ...)` returns a fallback `MockTransport` (`device.connection_mode == Mock`).
    // Call `ReconnectHardware { prefer_mock: false, .. }` so `user_explicit_mock` becomes `false`,
    // allowing real USB/BT hotplug arrivals to take over automatically!
    if !opts.prefer_mock {
        let _ = handle.request(|reply| EngineCommand::ReconnectHardware {
            prefer_mock: false,
            wire_mode: opts.wire_mode,
            reply: Some(reply),
        });
    }

    let init_snap = handle.snapshot();
    // CONCURRENCY-015: honor persisted `settings.dsu_enabled` and `settings.dsx_udp_enabled` at startup!
    if init_snap.settings.dsu_enabled
        && let Err(e) = handle.request(|reply| EngineCommand::StartDsu {
            port: DSU_DEFAULT_PORT,
            reply: Some(reply),
        })
    {
        let msg = scrub_pii(&format!("Auto-start DSU server failed: {e}"));
        eprintln!("WARN: {msg}");
        if let Some(ref log) = diag_log {
            let _ = log.append_line("WARN", &msg);
        }
    }
    if init_snap.settings.dsx_udp_enabled
        && let Err(e) = handle.request(|reply| EngineCommand::StartDsx {
            port: DEFAULT_DSX_UDP_PORT,
            reply: Some(reply),
        })
    {
        let msg = scrub_pii(&format!("Auto-start DSX UDP server failed: {e}"));
        eprintln!("WARN: {msg}");
        if let Some(ref log) = diag_log {
            let _ = log.append_line("WARN", &msg);
        }
    }

    let overlay = OverlayServerHandle::new();
    let cli_explicit_port = opts.port_override.or(opts.overlay_port);
    let eff_overlay_port = cli_explicit_port.unwrap_or(init_snap.settings.overlay_port);

    if opts.overlay_flag || init_snap.settings.overlay_enabled {
        match overlay.start(eff_overlay_port, handle.clone()) {
            Ok(bound_port) => {
                // If user passed an explicit valid non-zero CLI `--overlay-port`, sync `settings.overlay_port`
                // so `ctl overlay off` followed by `ctl overlay on` preserves that port (`CONCURRENCY-015`).
                if let Some(explicit_p) = cli_explicit_port
                    && explicit_p != 0
                    && explicit_p != init_snap.settings.overlay_port
                {
                    let mut next_settings = handle.snapshot().settings.clone();
                    next_settings.overlay_port = bound_port;
                    let _ = handle.request(|reply| EngineCommand::UpdateSettings {
                        settings: Box::new(next_settings),
                        reply: Some(reply),
                    });
                }
                if let Some(ref log) = diag_log {
                    let _ = log.append_line(
                        "INFO",
                        &format!("OBS overlay server started on 127.0.0.1:{bound_port}"),
                    );
                }
            }
            Err(e) => {
                let msg = scrub_pii(&format!("OBS overlay server failed to bind: {e}"));
                if let Some(ref log) = diag_log {
                    let _ = log.append_line("ERROR", &msg);
                }
                if opts.overlay_flag {
                    engine_rt.stop();
                    pid_guard.release();
                    return Err(CliError::runtime(msg));
                }
                eprintln!("WARN: {msg}");
            }
        }
    }

    let show_request = Arc::new(AtomicBool::new(false));
    let shutdown_request = Arc::new(AtomicBool::new(false));
    let wakeup = Arc::new((Mutex::new(()), Condvar::new()));

    win32_shell::install_console_ctrl_handler(
        Arc::clone(&shutdown_request),
        Arc::clone(&wakeup),
    );

    let stop_watcher = Arc::new(AtomicBool::new(false));
    let watcher_park_slot = Arc::new(Mutex::new(None));
    let watcher_jh = spawn_runtime_lifecycle_watcher(
        handle.clone(),
        diag_log.clone(),
        opts.debug_log,
        Arc::clone(&stop_watcher),
        Arc::clone(&watcher_park_slot),
        Arc::clone(&wakeup),
    );

    // Always run the hidden Win32 STA pump for serve/GUI sessions (even when tray icon is off
    // or `--hotkeys` wasn't passed at boot) so live `WM_RELOAD_HOTKEYS` and Modern Standby
    // power disarm barriers work dynamically while keeping `hotkeys_enabled: false` strictly opt-in at boot.
    let tray_power = match TrayPowerHandle::start(TrayPowerConfig {
        enable_tray_icon: !opts.headless && (opts.enable_tray || opts.minimized),
        enable_hotkeys: opts.enable_hotkeys || handle.snapshot().settings.hotkeys_enabled,
        engine: handle.clone(),
        overlay: overlay.clone(),
        show_request: Arc::clone(&show_request),
        shutdown_request: Arc::clone(&shutdown_request),
        wakeup: Some(Arc::clone(&wakeup)),
    }) {
        Ok(tp) => tp,
        Err(e) => {
            stop_watcher.store(true, Ordering::Release);
            unpark_watcher_thread(&watcher_park_slot);
            overlay.stop();
            engine_rt.stop();
            if let Some(jh) = watcher_jh {
                let _ = jh.join();
            }
            pid_guard.release();
            return Err(CliError::runtime(e));
        }
    };
    let initial_hotkey_status = tray_power.get_hotkey_status(0.25).unwrap_or_default();
    let shared_hotkey_status = tray_power.shared_hotkey_status();
    let autostart_ctrl: Arc<dyn AutostartController> =
        Arc::new(autostart::Win32AutostartController::production());

    let ipc_server = match NamedPipeServer::start_with_hooks(
        NamedPipeServerConfig {
            pipe_path,
            engine: handle.clone(),
            overlay: overlay.clone(),
            show_request: Arc::clone(&show_request),
            shutdown_request: Arc::clone(&shutdown_request),
            wakeup: Some(Arc::clone(&wakeup)),
            headless: opts.headless,
        },
        IpcRuntimeHooks {
            hotkey_status: Some(Arc::clone(&shared_hotkey_status)),
            hotkey_reload: Some(tray_power.hotkey_reload_hook()),
            autostart_controller: Some(Arc::clone(&autostart_ctrl)),
        },
    ) {
        Ok(srv) => srv,
        Err(e) => {
            stop_watcher.store(true, Ordering::Release);
            unpark_watcher_thread(&watcher_park_slot);
            tray_power.stop();
            overlay.stop();
            engine_rt.stop();
            if let Some(jh) = watcher_jh {
                let _ = jh.join();
            }
            pid_guard.release();
            return Err(CliError::runtime(e));
        }
    };

    if opts.headless {
        let cur_snap = handle.snapshot();
        let mode_display = if opts.prefer_mock {
            "mock"
        } else if cur_snap.device.connection_mode == ConnectionMode::Mock {
            "standby-no-hw"
        } else {
            cur_snap.device.connection_mode.as_str()
        };
        println!("DS5SenseLink headless runtime ready (mode={mode_display})");
        wait_until_shutdown_or_show(&wakeup, &shutdown_request, &show_request, &handle, false);

        // CONCURRENCY-015: disarm triggers cleanly on Ctrl+C / shutdown before stopping transport!
        let _ = handle.query(|reply| EngineCommand::DisarmTriggers { reply: Some(reply) });
        stop_watcher.store(true, Ordering::Release);
        unpark_watcher_thread(&watcher_park_slot);
        ipc_server.stop();
        tray_power.stop();
        overlay.stop();
        engine_rt.stop();
        if let Some(jh) = watcher_jh {
            let _ = jh.join();
        }
        if let Some(ref log) = diag_log {
            let _ = log.append_line("INFO", "DS5SenseLink headless runtime stopped cleanly");
        }
        pid_guard.release();
        return Ok(());
    }

    // Deferred viewport: when launched with `--minimized`, consume <25 MB RAM / 0% GPU
    // with zero GPU context & zero 50ms sleep polling until user clicks Open in Tray (`PERF-014`).
    if opts.minimized {
        wait_until_shutdown_or_show(&wakeup, &shutdown_request, &show_request, &handle, true);
    }

    let gui_res = if !shutdown_request.load(Ordering::Relaxed) && handle.snapshot().running {
        let launch_cfg = StudioLaunchConfig {
            engine: handle.clone(),
            overlay: overlay.clone(),
            show_request: Arc::clone(&show_request),
            shutdown_request: Arc::clone(&shutdown_request),
            renderer: opts.renderer,
            zip_picker: Some(Arc::new(win32_shell::pick_local_zip_file)),
        };
        let hooks = build_studio_platform_hooks(
            autostart_ctrl,
            initial_hotkey_status,
            shared_hotkey_status,
        );
        ds5_gui::run_studio_app_with_hooks(launch_cfg, hooks)
    } else {
        Ok(())
    };

    let _ = handle.query(|reply| EngineCommand::DisarmTriggers { reply: Some(reply) });
    stop_watcher.store(true, Ordering::Release);
    unpark_watcher_thread(&watcher_park_slot);
    ipc_server.stop();
    tray_power.stop();
    overlay.stop();
    engine_rt.stop();
    if let Some(jh) = watcher_jh {
        let _ = jh.join();
    }
    if let Some(ref log) = diag_log {
        let _ = log.append_line("INFO", "DS5SenseLink Studio runtime stopped cleanly");
    }
    pid_guard.release();
    gui_res.map_err(|e| CliError::runtime(e.to_string()))
}

/// Builds the OS integration `StudioPlatformHooks` passed to `ds5_gui::run_studio_app_with_hooks`.
pub fn build_studio_platform_hooks(
    autostart_controller: Arc<dyn AutostartController>,
    initial_hotkey_status: HotkeyStatus,
    shared_hotkey_status: Arc<RwLock<HotkeyStatus>>,
) -> StudioPlatformHooks {
    StudioPlatformHooks {
        autostart_controller: Some(autostart_controller),
        json_save_picker: Some(Arc::new(win32_shell::pick_backup_json_save_file)),
        json_open_picker: Some(Arc::new(win32_shell::pick_backup_json_open_file)),
        hotkey_status: Some(initial_hotkey_status),
        hotkey_status_reader: Some(Arc::new(move || {
            shared_hotkey_status
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        })),
    }
}

fn emit_ctl_json_response(resp: &IpcResponse, error_code: Option<&str>) {
    let env = CtlJsonEnvelope {
        schema_version: CLI_JSON_SCHEMA_VERSION,
        ok: resp.ok,
        error_code: if resp.ok {
            None
        } else {
            Some(error_code.unwrap_or("runtime_error").to_string())
        },
        message: scrub_pii(&resp.message),
        data: resp.data.clone(),
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&env).unwrap_or_default()
    );
}

fn emit_ctl_client_error(json_out: bool, err: CliError) -> Result<(), CliError> {
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&err.to_json_envelope()).unwrap_or_default()
        );
        Err(err.with_json_emitted())
    } else {
        Err(err)
    }
}

pub struct CtlInvokeParams {
    pub json_out: bool,
    pub soft_fail: bool,
    pub timeout_ms: u64,
    pub pipe_name: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub action: CtlAction,
}

pub fn run_ctl(params: CtlInvokeParams) -> Result<(), CliError> {
    let CtlInvokeParams {
        json_out,
        soft_fail,
        timeout_ms,
        pipe_name,
        host,
        port,
        action,
    } = params;

    if let Err(e) = validate_loopback_host(&host) {
        return emit_ctl_client_error(json_out, CliError::invalid_arg(e.to_string()));
    }
    if !(100..=120_000).contains(&timeout_ms) {
        return emit_ctl_client_error(
            json_out,
            CliError::invalid_arg("--timeout-ms must be in 100..=120000"),
        );
    }
    if let Some(p) = port
        && let Err(err) = validate_cli_port(p, true)
    {
        return emit_ctl_client_error(json_out, err);
    }

    // SEC-024: reject invalid `--pipe-name` client-side instead of silently dialing production pipe!
    let pipe_path = match resolve_pipe_path(pipe_name.as_deref()) {
        Ok(p) => p,
        Err(msg) => return emit_ctl_client_error(json_out, CliError::invalid_arg(msg)),
    };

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
                    emit_ctl_json_response(&resp, None);
                } else {
                    println!("Ready: {}", scrub_pii(&resp.message));
                }
                return Ok(());
            }
            if Instant::now() >= deadline {
                if soft_fail {
                    if json_out {
                        let soft = IpcResponse::ok_val(
                            "Daemon unreachable (soft-fail ignored)",
                            json!({"soft_failed": true, "daemon_running": false}),
                        );
                        emit_ctl_json_response(&soft, None);
                    }
                    return Ok(());
                }
                return emit_ctl_client_error(
                    json_out,
                    CliError::daemon_unreachable("timed out waiting for DS5SenseLink runtime"),
                );
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    let mut export_dest_file: Option<String> = None;

    let req_res: Result<IpcRequest, CliError> = (|| {
        Ok(match action {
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
                ProfileCtl::SaveCurrent { id } => {
                    let trimmed = id.trim();
                    if trimmed.is_empty() {
                        return Err(CliError::invalid_arg("profile ID must not be empty"));
                    }
                    IpcRequest {
                        op: "profile_save_current".into(),
                        args: json!({"id": trimmed}),
                    }
                }
            },
            CtlAction::Trigger { sub } => match sub {
                TriggerCtl::Apply {
                    preset,
                    preset_flag,
                    side,
                } => {
                    let chosen = preset.or(preset_flag).unwrap_or_default();
                    if trigger_preset(&chosen).is_none() {
                        return Err(CliError::invalid_arg(format!(
                            "Unknown trigger preset '{chosen}'. Valid presets: {}",
                            trigger_preset_names().join(", ")
                        )));
                    }
                    IpcRequest {
                        op: "trigger_apply".into(),
                        args: json!({
                            "preset": chosen,
                            "side": match side { cli::SideArg::Left => "left", cli::SideArg::Right => "right" }
                        }),
                    }
                }
                TriggerCtl::Disarm => IpcRequest {
                    op: "trigger_disarm".into(),
                    args: Value::Null,
                },
            },
            CtlAction::Easy { sub } => match sub {
                EasyCtl::Preset { name } => {
                    let parsed = parse_easy_preset_alias(&name).map_err(CliError::invalid_arg)?;
                    IpcRequest {
                        op: "easy_preset".into(),
                        args: json!({"name": parsed.as_str()}),
                    }
                }
                EasyCtl::Cycle => IpcRequest {
                    op: "easy_cycle".into(),
                    args: Value::Null,
                },
                EasyCtl::Mode { mode } => {
                    let low = mode.trim().to_ascii_lowercase();
                    if !matches!(low.as_str(), "simple" | "easy" | "pro" | "advanced" | "studio") {
                        return Err(CliError::invalid_arg(format!(
                            "Unsupported UI mode '{mode}' (expected 'simple' or 'pro')"
                        )));
                    }
                    IpcRequest {
                        op: "easy_mode".into(),
                        args: json!({"mode": low}),
                    }
                }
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
            } => {
                let show_vec: Option<Vec<String>> = show.as_ref().map(|s| {
                    s.split(',')
                        .map(|p| p.trim().to_string())
                        .filter(|p| !p.is_empty())
                        .collect()
                });
                let show_refs: Option<Vec<&str>> = show_vec
                    .as_ref()
                    .map(|v| v.iter().map(String::as_str).collect());
                build_overlay_url(
                    DEFAULT_OVERLAY_PORT,
                    &theme,
                    &layout,
                    &lang,
                    show_refs.as_deref(),
                    show_exe,
                )
                .map_err(|e| CliError::invalid_arg(e.to_string()))?;
                IpcRequest {
                    op: "overlay_url".into(),
                    args: json!({
                        "theme": theme,
                        "layout": layout,
                        "lang": lang,
                        "show": show,
                        "show_exe": show_exe,
                    }),
                }
            }
            CtlAction::Overlay { sub } => match sub {
                OverlayCtl::On { overlay_port } => {
                    if let Some(op) = overlay_port {
                        validate_cli_port(op, true)?;
                    }
                    let eff_port = overlay_port.or(port);
                    if let Some(p) = eff_port {
                        validate_cli_port(p, true)?;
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
                args: json!({
                    "mode": match sub {
                        ToggleCtl::Start => "start",
                        ToggleCtl::Stop => "stop",
                        ToggleCtl::Toggle => "toggle",
                    }
                }),
            },
            CtlAction::Yield { sub } => IpcRequest {
                op: "yield".into(),
                args: json!({"enabled": matches!(sub, OnOffCtl::On)}),
            },
            // QW-FEAT-02 & CONCURRENCY-015: enforce client-side port-3240 check on `dsu start` & `dsx start`!
            CtlAction::Dsu { sub } => match sub {
                StartStopCtl::Start { bind_port } => {
                    if let Some(bp) = bind_port {
                        validate_cli_port(bp, true)?;
                    }
                    let eff = bind_port.or(port);
                    if let Some(p) = eff {
                        validate_cli_port(p, true)?;
                    }
                    IpcRequest {
                        op: "dsu_start".into(),
                        args: json!({"port": eff}),
                    }
                }
                StartStopCtl::Stop => IpcRequest {
                    op: "dsu_stop".into(),
                    args: Value::Null,
                },
            },
            CtlAction::Dsx { sub } => match sub {
                StartStopCtl::Start { bind_port } => {
                    if let Some(bp) = bind_port {
                        validate_cli_port(bp, true)?;
                    }
                    let eff = bind_port.or(port);
                    if let Some(p) = eff {
                        validate_cli_port(p, true)?;
                    }
                    IpcRequest {
                        op: "dsx_start".into(),
                        args: json!({"port": eff}),
                    }
                }
                StartStopCtl::Stop => IpcRequest {
                    op: "dsx_stop".into(),
                    args: Value::Null,
                },
            },
            CtlAction::BtDisconnect => IpcRequest {
                op: "bt_disconnect".into(),
                args: Value::Null,
            },
            CtlAction::ChannelTest { target } => IpcRequest {
                op: "channel_test".into(),
                args: json!({"target": target.as_kebab()}),
            },
            CtlAction::Autostart { sub } => IpcRequest {
                op: "autostart".into(),
                args: json!({
                    "action": match sub {
                        CtlAutostartSub::Status => "status",
                        CtlAutostartSub::On => "on",
                        CtlAutostartSub::Off => "off",
                    }
                }),
            },
            CtlAction::Hotkeys { sub } => match sub {
                HotkeysCtl::Status => IpcRequest {
                    op: "hotkeys_status".into(),
                    args: Value::Null,
                },
                HotkeysCtl::Set {
                    enabled,
                    cycle,
                    pause,
                } => {
                    if enabled.is_none() && cycle.is_none() && pause.is_none() {
                        return Err(CliError::invalid_arg(
                            "specify at least one of --enabled, --cycle, or --pause",
                        ));
                    }
                    let parsed_cycle = cycle
                        .as_deref()
                        .map(|c| {
                            tray_power::parse_hotkey_binding(c)
                                .map_err(|e| CliError::invalid_arg(format!("invalid --cycle: {e}")))
                        })
                        .transpose()?;
                    let parsed_pause = pause
                        .as_deref()
                        .map(|p| {
                            tray_power::parse_hotkey_binding(p)
                                .map_err(|e| CliError::invalid_arg(format!("invalid --pause: {e}")))
                        })
                        .transpose()?;
                    if let (Some(c), Some(p)) = (parsed_cycle, parsed_pause)
                        && c == p
                    {
                        return Err(CliError::invalid_arg(
                            "hotkey --cycle and --pause must not use the same key combination",
                        ));
                    }
                    IpcRequest {
                        op: "hotkeys_set".into(),
                        args: json!({
                            "enabled": enabled,
                            "cycle": cycle,
                            "pause": pause,
                        }),
                    }
                }
            },
            CtlAction::HapticLpf { sub } => IpcRequest {
                op: "haptic_lpf".into(),
                args: json!({"enabled": matches!(sub, OnOffCtl::On)}),
            },
            CtlAction::Mod { sub } => match sub {
                ModCtl::Plan { mod_id } => {
                    let trimmed = mod_id.trim();
                    if trimmed.is_empty() {
                        return Err(CliError::invalid_arg("mod_id must not be empty"));
                    }
                    IpcRequest {
                        op: "mod_plan".into(),
                        args: json!({"mod_id": trimmed}),
                    }
                }
                ModCtl::InstallBundle {
                    mod_id,
                    game_id,
                    game_dir,
                } => {
                    let mid = mod_id.trim();
                    let gid = game_id.trim();
                    let gdir = game_dir.trim();
                    if mid.is_empty() || gid.is_empty() || gdir.is_empty() {
                        return Err(CliError::invalid_arg(
                            "mod_id, --game-id, and --game-dir must all be non-empty",
                        ));
                    }
                    if gdir.contains('\0') || has_invalid_windows_path_syntax(gdir) {
                        return Err(CliError::invalid_arg(
                            "invalid or reserved Windows --game-dir path",
                        ));
                    }
                    IpcRequest {
                        op: "mod_install_bundle".into(),
                        args: json!({
                            "mod_id": mid,
                            "game_id": gid,
                            "game_dir": gdir,
                        }),
                    }
                }
            },
            CtlAction::Slot {
                sub: SlotCtl::Select { index },
            } => {
                if index > 3 {
                    return Err(CliError::invalid_arg(format!(
                        "slot index {index} out of range (expected 0..=3 for P1..P4)"
                    )));
                }
                IpcRequest {
                    op: "slot_select".into(),
                    args: json!({"index": index}),
                }
            }
            CtlAction::Backup { sub } => match sub {
                BackupCtl::Export { file } => {
                    export_dest_file = file;
                    IpcRequest {
                        op: "backup_export".into(),
                        args: Value::Null,
                    }
                }
                BackupCtl::Import {
                    payload_json,
                    file,
                    mode,
                } => {
                    let raw_payload = match (payload_json, file) {
                        (Some(inline), None) => inline,
                        (None, Some(path_or_dash)) => {
                            read_bounded_safe_input(Some(&path_or_dash), ds5_core::config::MAX_BACKUP_BYTES)
                                .map_err(CliError::invalid_arg)?
                        }
                        _ => {
                            return Err(CliError::invalid_arg(
                                "specify either positional BACKUP_JSON or --file <PATH|->",
                            ));
                        }
                    };
                    let mode_enum: BackupImportMode = mode.into();
                    IpcRequest {
                        op: "backup_import".into(),
                        args: json!({
                            "json": raw_payload,
                            "mode": match mode_enum {
                                BackupImportMode::Merge => "merge",
                                BackupImportMode::Replace => "replace",
                            }
                        }),
                    }
                }
            },
            CtlAction::Show => IpcRequest {
                op: "show".into(),
                args: Value::Null,
            },
            CtlAction::WaitReady { .. } => IpcRequest {
                op: "status".into(),
                args: Value::Null,
            },
        })
    })();

    let req = match req_res {
        Ok(r) => r,
        Err(err) => return emit_ctl_client_error(json_out, err),
    };

    let is_overlay_url = req.op == "overlay_url";
    let is_backup_export = req.op == "backup_export";

    let resp = match send_pipe_request(&pipe_path, &req, Duration::from_millis(timeout_ms)) {
        Ok(r) => r,
        Err(err_msg) => {
            if is_pipe_unreachable_error(&err_msg) {
                if soft_fail {
                    if json_out {
                        let soft = IpcResponse::ok_val(
                            "Daemon unreachable (soft-fail ignored)",
                            json!({"soft_failed": true, "daemon_running": false}),
                        );
                        emit_ctl_json_response(&soft, None);
                    }
                    return Ok(());
                }
                return emit_ctl_client_error(json_out, CliError::daemon_unreachable(err_msg));
            }
            return emit_ctl_client_error(json_out, CliError::runtime(err_msg));
        }
    };

    if is_backup_export
        && resp.ok
        && let Some(ref out_file) = export_dest_file
        && let Some(backup_txt) = resp.data.get("backup").and_then(Value::as_str)
        && let Err(write_err) = atomic_write_backup_export_file(out_file, backup_txt)
    {
        return emit_ctl_client_error(json_out, write_err);
    }

    let is_invalid_arg_resp = !resp.ok && resp.error_code.as_deref() == Some("invalid_argument");
    if json_out {
        let code = if is_invalid_arg_resp {
            Some("invalid_argument")
        } else {
            (!resp.ok).then_some("ipc_error")
        };
        emit_ctl_json_response(&resp, code);
    } else if resp.ok {
        if is_overlay_url && resp.data.get("overlay_running") == Some(&Value::Bool(false)) {
            eprintln!(
                "NOTE: OBS overlay server is currently stopped (start via `ctl overlay on`)."
            );
        }
        if is_backup_export && export_dest_file.is_none() {
            if let Some(backup_txt) = resp.data.get("backup").and_then(Value::as_str) {
                println!("{backup_txt}");
            } else {
                println!("{}", scrub_pii(&resp.message));
            }
        } else {
            println!("{}", scrub_pii(&resp.message));
        }
    }

    if resp.ok {
        Ok(())
    } else if is_invalid_arg_resp {
        let err = CliError::invalid_arg(resp.message);
        Err(if json_out {
            err.with_json_emitted()
        } else {
            err
        })
    } else if json_out {
        // CONCURRENCY-015: JSON error already emitted on stdout; avoid double-printing on stderr!
        Err(CliError::runtime(resp.message).with_json_emitted())
    } else {
        Err(CliError::runtime(resp.message))
    }
}

pub fn execute_cli(cli: Cli) -> Result<(), CliError> {
    if cli.licenses {
        print_offline_licenses();
        return Ok(());
    }
    let env_mock = env_flag("DUALSENSE_MOCK");
    let top_mock = cli.mock;
    let debug_log = cli.debug_log;

    match cli.command {
        Some(Commands::Licenses) => {
            print_offline_licenses();
            Ok(())
        }
        Some(Commands::Oracle { input }) => {
            oracle::run_oracle(input.as_deref()).map_err(CliError::runtime)
        }
        Some(Commands::ProbeHid) => run_probe_hid(),
        Some(Commands::Doctor {
            json,
            markdown,
            bundle,
        }) => {
            let report = run_diagnostics(None);
            let data_dir_opt = resolve_user_data_dir(bundle).ok();
            if let Some(ref d) = data_dir_opt
                && let Ok(log) = RotatingDiagLog::open(d.join("diag_tail.log"))
            {
                let _ = log.append_rate_limited(
                    "INFO",
                    "cli_doctor_run",
                    Duration::from_secs(1),
                    &format!(
                        "CLI System Doctor executed: {} OK, {} Warn, {} Fail (bundle={bundle})",
                        report.ok_count, report.warn_count, report.fail_count
                    ),
                );
            }
            if bundle {
                let data_dir = resolve_user_data_dir(true)
                    .map_err(|e| CliError::runtime(e.to_string()))?;
                let dest = data_dir.join("support_bundle.zip");
                let diag_tail = RotatingDiagLog::open(data_dir.join("diag_tail.log"))
                    .map(|log| log.read_tail(64 * 1024))
                    .unwrap_or_default();
                export_support_bundle_with_passport(&report, &diag_tail, None, &dest)
                    .map_err(CliError::runtime)?;
                if json {
                    println!(
                        "{}",
                        json!({
                            "schema_version": CLI_JSON_SCHEMA_VERSION,
                            "ok": report.fail_count == 0,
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
                let out = export_doctor_json(&report).map_err(CliError::runtime)?;
                println!("{out}");
            } else if markdown {
                println!("{}", export_doctor_md(&report));
            } else {
                println!(
                    "DS5SenseLink System Doctor (Win build {}): {} OK, {} Warn, {} Fail",
                    report.windows_build, report.ok_count, report.warn_count, report.fail_count
                );
                for c in &report.checks {
                    println!(
                        "  [{:?}] {}: {}",
                        c.status,
                        scrub_pii(&c.title),
                        scrub_pii(&c.summary)
                    );
                }
            }
            if report.fail_count > 0 && !bundle {
                return Err(
                    CliError::runtime(format!(
                        "System Doctor detected {} failing check(s)",
                        report.fail_count
                    ))
                    .with_json_emitted(),
                );
            }
            Ok(())
        }
        Some(Commands::SyncCatalogs) => {
            let data_dir =
                resolve_user_data_dir(true).map_err(|e| CliError::runtime(e.to_string()))?;
            let fetcher = SafeRustlsFetcher::new().map_err(|e| CliError::runtime(e.to_string()))?;
            let report = sync_catalogs_from_github(&fetcher, &data_dir.join("catalogs"))
                .map_err(|e| CliError::runtime(e.to_string()))?;
            if let Ok(log) = RotatingDiagLog::open(data_dir.join("diag_tail.log")) {
                let _ = log.append_line(
                    "INFO",
                    &format!(
                        "Catalogs synced: {} games, {} mods",
                        report.games_count, report.mods_count
                    ),
                );
            }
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
                validate_cli_port(overlay_port, false)?;
                let cmd = autostart::set_autostart(true, overlay, overlay_port)
                    .map_err(CliError::runtime)?;
                println!("Autostart enabled: {}", scrub_pii(&cmd));
                Ok(())
            }
            AutostartAction::Off => {
                let msg =
                    autostart::set_autostart(false, false, 8765).map_err(CliError::runtime)?;
                println!("{}", scrub_pii(&msg));
                Ok(())
            }
            AutostartAction::Status => {
                match autostart::read_autostart_status_with_backend(
                    &autostart::Win32AutostartRegistry::production(),
                )
                .map_err(CliError::runtime)?
                {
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
        }) => run_trigger_test(
            &preset,
            side.into(),
            mock || top_mock || env_mock,
            wire_mode.into(),
        ),
        Some(Commands::Ctl {
            json,
            soft_fail,
            timeout_ms,
            pipe_name,
            host,
            port,
            action,
        }) => run_ctl(CtlInvokeParams {
            json_out: json,
            soft_fail,
            timeout_ms,
            pipe_name,
            host,
            port,
            action,
        }),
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
            prefer_mock: mock || top_mock || env_mock,
            wire_mode: wire_mode.into(),
            headless,
            minimized,
            enable_tray: tray,
            enable_hotkeys: hotkeys,
            renderer: renderer.into(),
            pipe_name,
            debug_log,
            data_dir_override: None,
        }),
        // QW-FEAT-02: top-level `DS5SenseLink.exe --mock` forwards `top_mock || env_mock` cleanly into `run_serve`!
        None => run_serve(ServeOptions {
            host: "127.0.0.1".to_string(),
            port_override: None,
            overlay_flag: false,
            overlay_port: None,
            prefer_mock: top_mock || env_mock,
            wire_mode: ConnectionMode::Usb,
            headless: false,
            minimized: false,
            enable_tray: true,
            enable_hotkeys: false,
            renderer: RendererChoice::Auto,
            pipe_name: None,
            debug_log,
            data_dir_override: None,
        }),
    }
}

/// Builds the Zero-PII tracing `EnvFilter` string excluding noisy 400 KB `naga`/`wgpu` shader spans (`CONCURRENCY-015`).
pub fn build_tracing_filter_directive(debug_log: bool) -> &'static str {
    if debug_log {
        "debug,naga=warn,wgpu=warn,wgpu_core=warn,wgpu_hal=warn,eframe=info,egui_wgpu=warn,hyper=warn,h2=warn,rustls=warn"
    } else {
        "warn,naga=error,wgpu=error,wgpu_core=error,wgpu_hal=error"
    }
}

fn init_tracing_once(debug_log: bool) {
    TRACING_INIT.call_once(|| {
        let filter = if debug_log {
            tracing_subscriber::EnvFilter::new(build_tracing_filter_directive(true))
        } else {
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new(build_tracing_filter_directive(false))
            })
        };
        let use_ansi = win32_shell::stderr_is_interactive_console();
        // CONCURRENCY-015: route `--debug-log` strictly to `stderr` (never polluting piped JSON stdout!)
        // and disable ANSI escape sequences when `stderr` is redirected/non-TTY.
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_ansi(use_ansi)
            .with_target(false)
            .try_init();
    });
}

fn raw_args_request_ctl_json(args: &[OsString]) -> bool {
    let mut saw_ctl = false;
    let mut saw_json = false;
    for a in args.iter().skip(1) {
        let s = a.to_string_lossy();
        if s == "--" {
            break;
        }
        if s == "ctl" {
            saw_ctl = true;
        } else if s == "--json" {
            saw_json = true;
        }
    }
    saw_ctl && saw_json
}

/// Top-level testable CLI entrypoint accepting arbitrary argv (`TEST-012`, `QW-FEAT-02`).
pub fn run_from_args<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let collected: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let wants_ctl_json = raw_args_request_ctl_json(&collected);

    let cli = match Cli::try_parse_from(&collected) {
        Ok(parsed) => parsed,
        Err(clap_err) => {
            use clap::error::ErrorKind;
            if matches!(
                clap_err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) {
                let _ = clap_err.print();
                return ExitCode::SUCCESS;
            }
            if wants_ctl_json {
                let err = CliError::invalid_arg(clap_err.to_string());
                println!(
                    "{}",
                    serde_json::to_string_pretty(&err.to_json_envelope()).unwrap_or_default()
                );
                return ExitCode::from(2);
            }
            let _ = clap_err.print();
            return ExitCode::from(2);
        }
    };

    init_tracing_once(cli.debug_log);

    match execute_cli(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if !err.json_already_emitted {
                eprintln!("ERROR: {}", scrub_pii(&err.message));
            }
            err.kind.exit_code()
        }
    }
}

/// Production binary entrypoint invoked by `main.rs` (`SEC-022`, `TEST-012`).
pub fn run_main() -> ExitCode {
    win32_shell::harden_process_dll_search_order();
    win32_shell::attach_parent_console_if_cli();
    run_from_args(std::env::args_os())
}
