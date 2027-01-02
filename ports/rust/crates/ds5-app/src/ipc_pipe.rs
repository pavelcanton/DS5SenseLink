//! Current-user SID DACL Windows Named Pipe IPC (`PIPE_REJECT_REMOTE_CLIENTS`) for sub-ms `ctl`
//! remote control and second-instance `ShowWindow` handoff (`ARCH-002`, `CONCURRENCY-013`,
//! `HW-009`, `PROTO-026`, `SEC-024`, `TEST-001`, `TEST-012`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ds5_audio::{ChannelTestTarget, LiveSinkMode};
use ds5_core::automation::YieldReason;
use ds5_core::{BackupImportMode, EasyPresetId, EngineCommand, EngineHandle, PadSlotId};
use ds5_doctor::{
    DiagnosticOptions, RuntimeDiagnosticContext, Win32ProcessWindowProbe,
    export_json as export_doctor_json, run_diagnostics_with_runtime,
};
use ds5_gui::{AutostartController, HotkeyStatus};
use ds5_overlay::{OverlayServerHandle, build_overlay_url};
use ds5_protocol::triggers::{TriggerSide, trigger_preset};
use ds5_safety::net::validate_port;
use ds5_safety::paths::has_invalid_windows_path_syntax;
use ds5_safety::pii::scrub_pii;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::autostart::Win32AutostartController;
use crate::tray_power::parse_hotkey_binding;

/// Raised bounded IPC frame ceiling (`16 MiB`) so valid `<= 512 KiB`..`16 MiB` `ConfigBackup`
/// JSON exports and imports round-trip cleanly without double-copying or pipe drops (`PROTO-026`).
pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PIPE_SUFFIX_LEN: usize = 48;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRequest {
    pub op: String,
    #[serde(default)]
    pub args: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcResponse {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub data: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

impl IpcResponse {
    pub fn ok_val(message: impl Into<String>, data: Value) -> Self {
        Self {
            ok: true,
            message: message.into(),
            data,
            error_code: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: scrub_pii(&message.into()),
            data: Value::Null,
            error_code: None,
        }
    }

    pub fn invalid_arg(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: scrub_pii(&message.into()),
            data: Value::Null,
            error_code: Some("invalid_argument".into()),
        }
    }
}

/// Deferred post-reply action executed by the Named Pipe server loop ONLY AFTER the client
/// response frame has been transmitted and boundedly drained (`CONCURRENCY-013`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcPostReplyAction {
    None,
    InitiateShutdown,
}

/// Context passed into `dispatch_ipc_request` (narrow parameter object — `ARCH-002`).
pub struct IpcDispatchContext<'a> {
    pub engine: &'a EngineHandle,
    pub overlay: &'a OverlayServerHandle,
    pub show_request: &'a Arc<AtomicBool>,
    pub wakeup: Option<&'a Arc<(Mutex<()>, Condvar)>>,
    pub headless: bool,
}

/// Optional OS integration hooks passed into `NamedPipeServer::start_with_hooks` and
/// `dispatch_ipc_request_with_hooks` (preserves 100% backwards-compatibility on existing configs).
#[derive(Clone, Default)]
pub struct IpcRuntimeHooks {
    pub hotkey_status: Option<Arc<RwLock<HotkeyStatus>>>,
    pub hotkey_reload: Option<Arc<dyn Fn(bool) -> HotkeyStatus + Send + Sync>>,
    pub autostart_controller: Option<Arc<dyn AutostartController>>,
}

fn notify_wakeup(wakeup: Option<&Arc<(Mutex<()>, Condvar)>>) {
    if let Some(pair) = wakeup {
        let _g = pair.0.lock().unwrap_or_else(|p| p.into_inner());
        pair.1.notify_all();
    }
}

/// Returns the deterministic user-SID hash used for both Named Pipe & `SingleInstanceGuard`.
pub fn current_user_sid_and_hash() -> (Option<String>, String) {
    #[cfg(windows)]
    {
        if let Some(sid) = win32_pipe::query_current_user_sid() {
            let mut h = Sha256::new();
            h.update(sid.as_bytes());
            let hex: String = h
                .finalize()
                .iter()
                .take(8)
                .map(|b| format!("{b:02x}"))
                .collect();
            return (Some(sid), hex);
        }
    }
    let fallback = std::env::var("USERNAME").unwrap_or_else(|_| "local".to_string());
    let mut h = Sha256::new();
    h.update(fallback.as_bytes());
    let hex: String = h
        .finalize()
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect();
    (None, hex)
}

/// Strictly validates an explicit `--pipe-name` suffix (`SEC-024`):
/// rejects empty strings, `> 48` chars, path traversal/backslashes, NULs, and non-ASCII characters.
pub fn validate_pipe_suffix(raw: &str) -> Result<&str, String> {
    if raw.is_empty() || raw.len() > MAX_PIPE_SUFFIX_LEN {
        return Err("invalid --pipe-name length (expected 1..=48 ASCII chars)".into());
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(
            "invalid --pipe-name characters (only ASCII alphanumeric, '_', and '-' allowed)"
                .into(),
        );
    }
    Ok(raw)
}

/// Resolves the Named Pipe path and corresponding per-user session mutex key (`SEC-024`).
/// Never falls back silently to the production pipe when an invalid `--pipe-name` is supplied,
/// and scopes custom pipe names with the current user's SID hash (`{hash}_{suffix}`).
pub fn resolve_pipe_and_mutex_for_sid_hash(
    sid_hash: &str,
    custom_suffix: Option<&str>,
) -> Result<(String, String), String> {
    match custom_suffix {
        None => Ok((
            format!(r"\\.\pipe\DS5SenseLink_ctl_{sid_hash}"),
            sid_hash.to_string(),
        )),
        Some(raw) => {
            let clean = validate_pipe_suffix(raw)?;
            let scoped_key = format!("{sid_hash}_{clean}");
            Ok((
                format!(r"\\.\pipe\DS5SenseLink_ctl_{scoped_key}"),
                scoped_key,
            ))
        }
    }
}

pub fn resolve_pipe_path(custom_suffix: Option<&str>) -> Result<String, String> {
    let (_, hash) = current_user_sid_and_hash();
    resolve_pipe_and_mutex_for_sid_hash(&hash, custom_suffix).map(|(p, _)| p)
}

pub struct NamedPipeServerConfig {
    pub pipe_path: String,
    pub engine: EngineHandle,
    pub overlay: OverlayServerHandle,
    pub show_request: Arc<AtomicBool>,
    pub shutdown_request: Arc<AtomicBool>,
    pub wakeup: Option<Arc<(Mutex<()>, Condvar)>>,
    pub headless: bool,
}

pub struct NamedPipeServer {
    stop_flag: Arc<AtomicBool>,
    #[cfg(windows)]
    stop_event: Arc<win32_pipe::PipeEvent>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl NamedPipeServer {
    pub fn start(cfg: NamedPipeServerConfig) -> Result<Self, String> {
        Self::start_with_hooks(cfg, IpcRuntimeHooks::default())
    }

    pub fn start_with_hooks(
        cfg: NamedPipeServerConfig,
        hooks: IpcRuntimeHooks,
    ) -> Result<Self, String> {
        let NamedPipeServerConfig {
            pipe_path,
            engine,
            overlay,
            show_request,
            shutdown_request,
            wakeup,
            headless,
        } = cfg;
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop_flag);
        let (sid_opt, _) = current_user_sid_and_hash();

        #[cfg(windows)]
        let (stop_event, pipe_handle) = {
            let sid = sid_opt.ok_or_else(|| {
                "failed to query current-user SID; refusing to create Named Pipe without strict DACL"
                    .to_string()
            })?;
            let pipe_handle = win32_pipe::create_user_dacl_pipe(&pipe_path, &sid)?;
            let stop_event = Arc::new(win32_pipe::PipeEvent::new_manual_reset()?);
            (stop_event, pipe_handle)
        };
        #[cfg(windows)]
        let stop_event_bg = Arc::clone(&stop_event);

        let jh = thread::Builder::new()
            .name("ds5-ipc-pipe".to_string())
            .spawn(move || {
                #[cfg(windows)]
                win32_pipe::serve_pipe_loop(
                    pipe_handle,
                    stop_bg,
                    stop_event_bg,
                    |req| {
                        let ctx = IpcDispatchContext {
                            engine: &engine,
                            overlay: &overlay,
                            show_request: &show_request,
                            wakeup: wakeup.as_ref(),
                            headless,
                        };
                        dispatch_ipc_request_with_hooks(req, &ctx, &hooks)
                    },
                    || {
                        // CONCURRENCY-013: perform shutdown teardown AFTER the client has received
                        // and read the `stop` acknowledgement frame!
                        let _ = engine.query(|reply| EngineCommand::DisarmTriggers {
                            reply: Some(reply),
                        });
                        shutdown_request.store(true, Ordering::SeqCst);
                        notify_wakeup(wakeup.as_ref());
                        overlay.stop();
                        engine.shutdown();
                    },
                );
                #[cfg(not(windows))]
                {
                    let _ = (
                        pipe_path,
                        sid_opt,
                        stop_bg,
                        engine,
                        overlay,
                        show_request,
                        shutdown_request,
                        wakeup,
                        headless,
                        hooks,
                    );
                }
            })
            .map_err(|e| format!("spawn IPC pipe thread: {e}"))?;

        Ok(Self {
            stop_flag,
            #[cfg(windows)]
            stop_event,
            join: Mutex::new(Some(jh)),
        })
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        self.stop_event.signal();
        if let Some(jh) = self.join.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = jh.join();
        }
    }
}

impl Drop for NamedPipeServer {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn send_pipe_request(
    pipe_path: &str,
    req: &IpcRequest,
    timeout: Duration,
) -> Result<IpcResponse, String> {
    #[cfg(windows)]
    {
        win32_pipe::send_request_win32(pipe_path, req, timeout)
    }
    #[cfg(not(windows))]
    {
        let _ = (pipe_path, req, timeout);
        Err("Named Pipe IPC is only supported on Windows".into())
    }
}

/// Returns `true` when a client-side `send_pipe_request` error indicates the daemon is not running
/// or timed out connecting (`QW-FEAT-02`: exit code `3` / `--soft-fail` eligibility).
pub fn is_pipe_unreachable_error(err: &str) -> bool {
    err.contains("could not connect to running DS5SenseLink IPC pipe")
        || err.contains("timed out waiting for DS5SenseLink runtime")
}

/// Normalizes Simple Mode Easy preset aliases (`racing -> race`, `silent -> eco`) and lists valid names on error (`CONCURRENCY-015`).
pub fn parse_easy_preset_alias(raw: &str) -> Result<EasyPresetId, String> {
    let low = raw.trim().to_ascii_lowercase();
    let canonical = match low.as_str() {
        "racing" => "race",
        "silent" => "eco",
        other => other,
    };
    EasyPresetId::parse(canonical).map_err(|_| {
        format!(
            "Unsupported easy preset '{}'. Valid presets: auto, fps, race (racing), story, eco (silent)",
            scrub_pii(raw)
        )
    })
}

fn parse_required_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing or empty '{key}' string argument"))
}

fn parse_ipc_opt_port(args: &Value, key: &str, default_port: u16) -> Result<u16, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default_port),
        Some(v) => v
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| format!("invalid port value for '{key}' (expected 0..=65535)")),
    }
}

fn parse_trigger_side_strict(args: &Value) -> Result<TriggerSide, String> {
    match args.get("side") {
        None | Some(Value::Null) => Ok(TriggerSide::Right),
        Some(val) => match val.as_str().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("left") => Ok(TriggerSide::Left),
            Some("right") => Ok(TriggerSide::Right),
            Some(other) => Err(format!(
                "invalid trigger side '{}' (expected 'left' or 'right')",
                scrub_pii(other)
            )),
            None => Err("trigger 'side' must be 'left' or 'right'".into()),
        },
    }
}

fn parse_backup_import_mode_strict(args: &Value) -> Result<BackupImportMode, String> {
    match args.get("mode") {
        None | Some(Value::Null) => Ok(BackupImportMode::Merge),
        Some(val) => match val.as_str().map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("merge") => Ok(BackupImportMode::Merge),
            Some("replace") => Ok(BackupImportMode::Replace),
            Some(other) => Err(format!(
                "invalid backup import mode '{}' (expected 'merge' or 'replace')",
                scrub_pii(other)
            )),
            None => Err("backup import 'mode' must be 'merge' or 'replace'".into()),
        },
    }
}

fn dispatch_query_and_window_op(
    op: &str,
    args: &Value,
    ctx: &IpcDispatchContext<'_>,
) -> Option<IpcResponse> {
    match op {
        "ping" => Some(IpcResponse::ok_val("pong", json!({"pong": true}))),
        "show" => {
            // CONCURRENCY-015: in headless daemon mode there is no GUI window to focus (`shown = false`).
            if ctx.headless {
                Some(IpcResponse::ok_val(
                    "Running in headless mode (no Studio window to show)",
                    json!({"shown": false, "headless": true}),
                ))
            } else {
                ctx.show_request.store(true, Ordering::Release);
                notify_wakeup(ctx.wakeup);
                Some(IpcResponse::ok_val(
                    "Studio window focused",
                    json!({"shown": true}),
                ))
            }
        }
        "status" => {
            let snap = ctx.engine.snapshot();
            let ov = ctx.overlay.status();
            let mode_str = if snap.device.connection_mode == ds5_transport::ConnectionMode::Mock {
                "mock"
            } else {
                snap.device.connection_mode.as_str()
            };
            Some(IpcResponse::ok_val(
                format!(
                    "Running={} Connected={} Mode={} Battery={}% Profile={} Overlay={}",
                    snap.running,
                    snap.connected,
                    mode_str,
                    snap.input.battery_percent,
                    snap.selected_profile_id,
                    ov.running
                ),
                json!({
                    "running": snap.running,
                    "connected": snap.connected,
                    "mode": mode_str,
                    "product_name": snap.device.product_name,
                    "battery_percent": snap.input.battery_percent,
                    "selected_profile_id": snap.selected_profile_id,
                    "active_source": snap.active_source.as_str(),
                    "active_label": snap.active_label,
                    "paused": snap.yield_state.paused,
                    "manual_paused": snap.yield_state.reason == YieldReason::ManualPause,
                    "yield_reason": snap.yield_state.reason,
                    "haptics_running": snap.haptics_status.running,
                    "dsu_running": snap.dsu_running,
                    "dsx_running": snap.dsx_running,
                    "overlay_running": ov.running,
                    "overlay_port": ov.port,
                    "tx_count": snap.tx_count,
                }),
            ))
        }
        "battery" => {
            let snap = ctx.engine.snapshot();
            Some(IpcResponse::ok_val(
                format!(
                    "{}% ({:?})",
                    snap.input.battery_percent, snap.input.battery_status
                ),
                json!({
                    "battery_percent": snap.input.battery_percent,
                    "battery_status": format!("{:?}", snap.input.battery_status).to_ascii_lowercase(),
                    "usb_power": snap.input.usb_power,
                }),
            ))
        }
        "doctor" => {
            let snap = ctx.engine.snapshot();
            let rt_ctx = RuntimeDiagnosticContext::from_snapshot(&snap);
            let report = run_diagnostics_with_runtime(
                &Win32ProcessWindowProbe,
                DiagnosticOptions {
                    data_dir_override: None,
                    hid_open_blocked: snap.hid_open_blocked,
                },
                Some(&rt_ctx),
            );
            Some(
                match export_doctor_json(&report)
                    .and_then(|s| serde_json::from_str::<Value>(&s).map_err(|e| e.to_string()))
                {
                    Ok(v) => IpcResponse::ok_val(
                        format!(
                            "Doctor: {} OK, {} Warn, {} Fail",
                            report.ok_count, report.warn_count, report.fail_count
                        ),
                        v,
                    ),
                    Err(e) => IpcResponse::err(e),
                },
            )
        }
        "overlay_on" => {
            let default_port = ctx.engine.snapshot().settings.overlay_port;
            let port = match parse_ipc_opt_port(args, "port", default_port) {
                Ok(p) => p,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            if port != 0
                && let Err(e) = validate_port(port, true)
            {
                return Some(IpcResponse::err(e.to_string()));
            }
            Some(match ctx.overlay.start(port, ctx.engine.clone()) {
                Ok(bound) => IpcResponse::ok_val(
                    format!("OBS overlay running on http://127.0.0.1:{bound}/overlay"),
                    json!({"running": true, "port": bound}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            })
        }
        "overlay_off" => {
            ctx.overlay.stop();
            Some(IpcResponse::ok_val(
                "OBS overlay stopped (0 sockets)",
                json!({"running": false}),
            ))
        }
        "overlay_status" => {
            let st = ctx.overlay.status();
            Some(IpcResponse::ok_val(
                if st.running {
                    format!("Overlay running on port {}", st.port)
                } else {
                    "Overlay stopped (0 sockets)".into()
                },
                json!(st),
            ))
        }
        "overlay_url" => {
            let st = ctx.overlay.status();
            let port = if st.running {
                st.port
            } else {
                ctx.engine.snapshot().settings.overlay_port
            };
            let theme = args.get("theme").and_then(Value::as_str).unwrap_or("dark");
            let layout = args.get("layout").and_then(Value::as_str).unwrap_or("full");
            let lang = args.get("lang").and_then(Value::as_str).unwrap_or("ru");
            let show_owned: Result<Option<Vec<String>>, String> = match args.get("show") {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(s)) => Ok(Some(
                    s.split(',')
                        .map(|p| p.trim().to_string())
                        .filter(|p| !p.is_empty())
                        .collect(),
                )),
                Some(Value::Array(arr)) => {
                    let mut list = Vec::with_capacity(arr.len());
                    for item in arr {
                        let Some(s) = item.as_str() else {
                            return Some(IpcResponse::err(
                                "overlay_url 'show' array elements must be strings",
                            ));
                        };
                        list.push(s.to_string());
                    }
                    Ok(Some(list))
                }
                Some(_) => Err("overlay_url 'show' must be a string or array of strings".into()),
            };
            let show_vec = match show_owned {
                Ok(v) => v,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            let show_refs: Option<Vec<&str>> = show_vec
                .as_ref()
                .map(|v| v.iter().map(String::as_str).collect());
            let show_exe = match args.get("show_exe") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Some(IpcResponse::err("overlay_url 'show_exe' must be a boolean"));
                }
            };
            Some(
                match build_overlay_url(port, theme, layout, lang, show_refs.as_deref(), show_exe) {
                    Ok(url) => IpcResponse::ok_val(
                        url.clone(),
                        json!({"url": url, "overlay_running": st.running, "port": port}),
                    ),
                    Err(e) => IpcResponse::err(e.to_string()),
                },
            )
        }
        _ => None,
    }
}

fn dispatch_profile_and_trigger_op(
    op: &str,
    args: &Value,
    engine: &EngineHandle,
) -> Option<IpcResponse> {
    match op {
        "profile_list" => {
            let snap = engine.snapshot();
            Some(IpcResponse::ok_val(
                snap.profile_ids.join(", "),
                json!({ "profiles": snap.profile_ids, "selected": snap.selected_profile_id }),
            ))
        }
        "profile_select" => {
            let id = match parse_required_str(args, "id") {
                Ok(s) => s,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            Some(
                match engine.request(|reply| EngineCommand::SelectProfile {
                    profile_id: id.into(),
                    reply: Some(reply),
                }) {
                    Ok(()) => IpcResponse::ok_val(
                        format!("Selected profile '{id}'"),
                        json!({"profile": id}),
                    ),
                    Err(e) => IpcResponse::err(e.to_string()),
                },
            )
        }
        "profile_save_current" => {
            let id = match parse_required_str(args, "id") {
                Ok(s) => s,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            Some(match engine.save_current_to_profile(id) {
                Ok(()) => IpcResponse::ok_val(
                    format!("Saved current state to profile '{id}'"),
                    json!({"profile": id, "saved": true}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            })
        }
        "trigger_apply" => {
            let preset = match parse_required_str(args, "preset") {
                Ok(p) => p,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            let side = match parse_trigger_side_strict(args) {
                Ok(s) => s,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            let Some(eff) = trigger_preset(preset) else {
                return Some(IpcResponse::err(format!("Unknown preset '{preset}'")));
            };
            Some(
                match engine.request(|reply| EngineCommand::ApplyManualTrigger {
                    side,
                    effect: eff,
                    label: preset.into(),
                    ttl_s: None,
                    reply: Some(reply),
                }) {
                    Ok(()) => IpcResponse::ok_val(
                        format!("Applied '{preset}' on {side:?}"),
                        json!({"preset": preset, "side": match side { TriggerSide::Left => "left", TriggerSide::Right => "right" }}),
                    ),
                    Err(e) => IpcResponse::err(e.to_string()),
                },
            )
        }
        // HW-009: NEVER swallow DisarmTriggers failures on safety-critical Panic Reset!
        "trigger_disarm" => Some(
            match engine.query(|reply| EngineCommand::DisarmTriggers { reply: Some(reply) }) {
                Ok(()) => IpcResponse::ok_val("Triggers disarmed", json!({"disarmed": true})),
                Err(e) => IpcResponse::err(e.to_string()),
            },
        ),
        "easy_preset" => {
            let raw_name = match parse_required_str(args, "name") {
                Ok(n) => n,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            let preset = match parse_easy_preset_alias(raw_name) {
                Ok(p) => p,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            Some(
                match engine.request(|reply| EngineCommand::SetEasyPreset {
                    preset,
                    reply: Some(reply),
                }) {
                    Ok(()) => IpcResponse::ok_val(
                        format!("Easy preset '{}' active", preset.as_str()),
                        json!({"preset": preset.as_str()}),
                    ),
                    Err(e) => IpcResponse::err(e.to_string()),
                },
            )
        }
        "easy_cycle" => Some(
            match engine.request(|reply| EngineCommand::CycleEasyPreset { reply: Some(reply) }) {
                Ok(p) => IpcResponse::ok_val(
                    format!("Easy preset cycled to '{}'", p.as_str()),
                    json!({"preset": p.as_str()}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            },
        ),
        "easy_mode" => {
            static EASY_MODE_LOCK: Mutex<()> = Mutex::new(());
            let raw_mode = args
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let normalized = match raw_mode.as_str() {
                "simple" | "easy" => "simple",
                "pro" | "advanced" | "studio" => "pro",
                other => {
                    return Some(IpcResponse::err(format!(
                        "Unsupported UI mode '{other}' (expected 'simple' or 'pro')"
                    )));
                }
            };
            let _rmw_guard = EASY_MODE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            let cur = engine.snapshot().settings.clone();
            if cur.ui_mode == normalized {
                return Some(IpcResponse::ok_val(
                    format!("UI mode set to '{normalized}'"),
                    json!({"ui_mode": normalized}),
                ));
            }
            let mut next = cur;
            next.ui_mode = normalized.to_string();
            Some(
                match engine.request(|reply| EngineCommand::UpdateSettings {
                    settings: Box::new(next),
                    reply: Some(reply),
                }) {
                    Ok(()) => IpcResponse::ok_val(
                        format!("UI mode set to '{normalized}'"),
                        json!({"ui_mode": normalized}),
                    ),
                    Err(e) => IpcResponse::err(e.to_string()),
                },
            )
        }
        "recipe_apply" => {
            let code = match parse_required_str(args, "code") {
                Ok(c) => c,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            Some(
                match engine.request(|reply| EngineCommand::ApplyRecipeCode {
                    code: code.into(),
                    reply: Some(reply),
                }) {
                    Ok(()) => IpcResponse::ok_val("Recipe applied", json!({"applied": true})),
                    Err(e) => IpcResponse::err(e.to_string()),
                },
            )
        }
        _ => None,
    }
}

fn dispatch_service_and_state_op(
    op: &str,
    args: &Value,
    engine: &EngineHandle,
) -> Option<IpcResponse> {
    match op {
        // HW-009: propagate EngineHandle::send failures across pause/resume/toggle_pause/yield/services!
        "pause" => Some(match engine.send(EngineCommand::SetManualPause { paused: true }) {
            Ok(()) => IpcResponse::ok_val("Paused", json!({"paused": true})),
            Err(e) => IpcResponse::err(e.to_string()),
        }),
        "resume" => Some(match engine.send(EngineCommand::SetManualPause { paused: false }) {
            Ok(()) => IpcResponse::ok_val("Resumed", json!({"paused": false})),
            Err(e) => IpcResponse::err(e.to_string()),
        }),
        // CONCURRENCY-013: distinguish `YieldReason::ManualPause` from auto-yield (`NativeUsbGame` / `DirectHidModGame`)!
        "toggle_pause" => {
            let ys = engine.snapshot().yield_state.clone();
            let currently_manual = ys.paused && ys.reason == YieldReason::ManualPause;
            let next = !currently_manual;
            Some(match engine.send(EngineCommand::SetManualPause { paused: next }) {
                Ok(()) => IpcResponse::ok_val(
                    if next { "Paused" } else { "Resumed" },
                    json!({"paused": next}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            })
        }
        "haptics" => {
            let mode = match args.get("mode") {
                None | Some(Value::Null) => "toggle",
                Some(v) => match v.as_str() {
                    Some(s) => s.trim(),
                    None => {
                        return Some(IpcResponse::err(
                            "haptics 'mode' must be 'start', 'stop', or 'toggle'",
                        ));
                    }
                },
            };
            let running = engine.snapshot().haptics_status.running;
            let start = match mode {
                "start" => true,
                "stop" => false,
                "toggle" => !running,
                other => {
                    return Some(IpcResponse::err(format!(
                        "invalid haptics mode '{}' (expected 'start', 'stop', or 'toggle')",
                        scrub_pii(other)
                    )));
                }
            };
            Some(if start {
                match engine.request(|reply| EngineCommand::StartHaptics {
                    mode: LiveSinkMode::Auto,
                    reply: Some(reply),
                }) {
                    Ok(()) => IpcResponse::ok_val("Haptics started", json!({"running": true})),
                    Err(e) => IpcResponse::err(e.to_string()),
                }
            } else {
                match engine.send(EngineCommand::StopHaptics) {
                    Ok(()) => IpcResponse::ok_val("Haptics stopped", json!({"running": false})),
                    Err(e) => IpcResponse::err(e.to_string()),
                }
            })
        }
        "yield" => {
            let Some(enabled) = args.get("enabled").and_then(Value::as_bool) else {
                return Some(IpcResponse::err(
                    "yield requires boolean 'enabled' argument",
                ));
            };
            Some(match engine.send(EngineCommand::SetAutoYield { enabled }) {
                Ok(()) => IpcResponse::ok_val(
                    format!("Auto-yield={enabled}"),
                    json!({"auto_yield": enabled}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            })
        }
        "dsu_start" => {
            let port = match parse_ipc_opt_port(args, "port", 26760) {
                Ok(p) => p,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            if port != 0
                && let Err(e) = validate_port(port, true)
            {
                return Some(IpcResponse::err(e.to_string()));
            }
            Some(
                match engine.request(|reply| EngineCommand::StartDsu {
                    port,
                    reply: Some(reply),
                }) {
                    Ok(p) => IpcResponse::ok_val(
                        format!("DSU running on 127.0.0.1:{p}"),
                        json!({"running": true, "port": p}),
                    ),
                    Err(e) => IpcResponse::err(e.to_string()),
                },
            )
        }
        "dsu_stop" => Some(match engine.send(EngineCommand::StopDsu) {
            Ok(()) => IpcResponse::ok_val("DSU stopped", json!({"running": false})),
            Err(e) => IpcResponse::err(e.to_string()),
        }),
        "dsx_start" => {
            let port = match parse_ipc_opt_port(args, "port", 6969) {
                Ok(p) => p,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            if port != 0
                && let Err(e) = validate_port(port, true)
            {
                return Some(IpcResponse::err(e.to_string()));
            }
            Some(
                match engine.request(|reply| EngineCommand::StartDsx {
                    port,
                    reply: Some(reply),
                }) {
                    Ok(p) => IpcResponse::ok_val(
                        format!("DSX UDP running on 127.0.0.1:{p}"),
                        json!({"running": true, "port": p}),
                    ),
                    Err(e) => IpcResponse::err(e.to_string()),
                },
            )
        }
        "dsx_stop" => Some(match engine.send(EngineCommand::StopDsx) {
            Ok(()) => IpcResponse::ok_val("DSX UDP stopped", json!({"running": false})),
            Err(e) => IpcResponse::err(e.to_string()),
        }),
        // Wave 3B: real programmatic Bluetooth ACL disconnect (never unpairs, strictly Zero-PII).
        "bt_disconnect" => Some(match engine.disconnect_bluetooth() {
            Ok(status) => {
                let clean = scrub_pii(&status);
                IpcResponse::ok_val(
                    clean.clone(),
                    json!({"disconnected": true, "status": clean}),
                )
            }
            Err(e) => IpcResponse::err(e.to_string()),
        }),
        "slot_select" => {
            let Some(raw_idx) = args.get("index").and_then(Value::as_u64) else {
                return Some(IpcResponse::err(
                    "slot_select requires integer 'index' in 0..=3",
                ));
            };
            let Ok(idx) = usize::try_from(raw_idx) else {
                return Some(IpcResponse::err("slot_select 'index' out of range"));
            };
            Some(
                match PadSlotId::from_index(idx)
                    .and_then(|slot| engine.send(EngineCommand::SelectPadSlot { slot }))
                {
                    Ok(()) => IpcResponse::ok_val(
                        format!("Selected slot P{}", idx + 1),
                        json!({"slot": idx}),
                    ),
                    Err(e) => IpcResponse::err(e.to_string()),
                },
            )
        }
        // PROTO-026 & CONCURRENCY-013: store backup JSON strictly once in `data.backup` (no 2x duplication in `message`)!
        "backup_export" => Some(
            match engine.request(|reply| EngineCommand::ExportConfigBackup { reply }) {
                Ok(txt) => IpcResponse::ok_val(
                    format!("Config backup exported ({} bytes)", txt.len()),
                    json!({"backup": txt}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            },
        ),
        "backup_import" => {
            let Some(raw) = args.get("json").and_then(Value::as_str) else {
                return Some(IpcResponse::err(
                    "backup_import requires string 'json' argument",
                ));
            };
            let mode = match parse_backup_import_mode_strict(args) {
                Ok(m) => m,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            Some(
                match engine.request(|reply| EngineCommand::ImportConfigBackup {
                    json: raw.into(),
                    mode,
                    reply,
                }) {
                    Ok(()) => IpcResponse::ok_val(
                        "Config backup imported",
                        json!({
                            "imported": true,
                            "mode": match mode {
                                BackupImportMode::Merge => "merge",
                                BackupImportMode::Replace => "replace",
                            }
                        }),
                    ),
                    Err(e) => IpcResponse::err(e.to_string()),
                },
            )
        }
        _ => None,
    }
}

fn parse_channel_test_target_strict(args: &Value) -> Result<(ChannelTestTarget, &'static str), String> {
    let raw = parse_required_str(args, "target")?;
    match raw.to_ascii_lowercase().as_str() {
        "front-left" | "front_left" => Ok((ChannelTestTarget::FrontLeft, "front-left")),
        "front-right" | "front_right" => Ok((ChannelTestTarget::FrontRight, "front-right")),
        "haptic-left" | "haptic_left" => Ok((ChannelTestTarget::HapticLeft, "haptic-left")),
        "haptic-right" | "haptic_right" => Ok((ChannelTestTarget::HapticRight, "haptic-right")),
        "all" => Ok((ChannelTestTarget::All, "all")),
        other => Err(format!(
            "invalid channel-test target '{}' (expected front-left, front-right, haptic-left, haptic-right, or all)",
            scrub_pii(other)
        )),
    }
}

fn read_live_hotkey_status(hooks: &IpcRuntimeHooks, fallback_enabled: bool) -> HotkeyStatus {
    if let Some(ref shared) = hooks.hotkey_status {
        shared.read().unwrap_or_else(|p| p.into_inner()).clone()
    } else {
        HotkeyStatus {
            enabled: fallback_enabled,
            cycle_preset_registered: false,
            toggle_pause_registered: false,
        }
    }
}

fn hotkey_status_json(settings: &ds5_core::AppSettings, hk: &HotkeyStatus) -> Value {
    json!({
        "enabled": hk.enabled,
        "settings_enabled": settings.hotkeys_enabled,
        "cycle_preset": settings.hotkey_cycle_preset,
        "toggle_pause": settings.hotkey_toggle_pause,
        "cycle_preset_registered": hk.cycle_preset_registered,
        "toggle_pause_registered": hk.toggle_pause_registered,
    })
}

fn dispatch_wave3_op(
    op: &str,
    args: &Value,
    engine: &EngineHandle,
    hooks: &IpcRuntimeHooks,
) -> Option<IpcResponse> {
    match op {
        "channel_test" => {
            let (target, label) = match parse_channel_test_target_strict(args) {
                Ok(pair) => pair,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            Some(match engine.run_channel_test(target) {
                Ok(status) => {
                    let clean = scrub_pii(&status);
                    IpcResponse::ok_val(
                        clean.clone(),
                        json!({"target": label, "status": clean}),
                    )
                }
                Err(e) => IpcResponse::err(e.to_string()),
            })
        }
        "autostart" => {
            // Security invariant: ZERO arbitrary paths accepted over IPC (strictly HKCU Run + current_exe).
            if let Some(obj) = args.as_object() {
                for forbidden in ["path", "exe", "exe_path", "command", "cmd", "binary"] {
                    if obj.contains_key(forbidden) {
                        return Some(IpcResponse::err(
                            "autostart IPC refuses custom paths (strictly HKCU Run with current executable)",
                        ));
                    }
                }
            }
            let action = match parse_required_str(args, "action") {
                Ok(s) => s.to_ascii_lowercase(),
                Err(e) => return Some(IpcResponse::err(e)),
            };
            let prod_fallback;
            let ctrl: &dyn AutostartController = match hooks.autostart_controller.as_deref() {
                Some(c) => c,
                None => {
                    prod_fallback = Win32AutostartController::production();
                    &prod_fallback
                }
            };
            Some(match action.as_str() {
                "status" => match ctrl.is_enabled() {
                    Ok(enabled) => IpcResponse::ok_val(
                        if enabled {
                            "Autostart: ENABLED"
                        } else {
                            "Autostart: DISABLED"
                        },
                        json!({"enabled": enabled}),
                    ),
                    Err(e) => IpcResponse::err(e),
                },
                "on" => match ctrl.set_enabled(true) {
                    Ok(enabled) => {
                        IpcResponse::ok_val("Autostart enabled", json!({"enabled": enabled}))
                    }
                    Err(e) => IpcResponse::err(e),
                },
                "off" => match ctrl.set_enabled(false) {
                    Ok(enabled) => {
                        IpcResponse::ok_val("Autostart disabled", json!({"enabled": enabled}))
                    }
                    Err(e) => IpcResponse::err(e),
                },
                other => IpcResponse::err(format!(
                    "invalid autostart action '{}' (expected 'status', 'on', or 'off')",
                    scrub_pii(other)
                )),
            })
        }
        "hotkeys_status" => {
            let snap = engine.snapshot();
            let hk = read_live_hotkey_status(hooks, snap.settings.hotkeys_enabled);
            Some(IpcResponse::ok_val(
                format!(
                    "Hotkeys enabled={} (cycle='{}' reg={}, pause='{}' reg={})",
                    hk.enabled,
                    snap.settings.hotkey_cycle_preset,
                    hk.cycle_preset_registered,
                    snap.settings.hotkey_toggle_pause,
                    hk.toggle_pause_registered
                ),
                hotkey_status_json(&snap.settings, &hk),
            ))
        }
        "hotkeys_set" => {
            static HOTKEYS_RMW_LOCK: Mutex<()> = Mutex::new(());
            let enabled_opt = match args.get("enabled") {
                None | Some(Value::Null) => None,
                Some(Value::Bool(b)) => Some(*b),
                Some(_) => {
                    return Some(IpcResponse::invalid_arg(
                        "hotkeys_set 'enabled' must be a boolean",
                    ));
                }
            };
            let cycle_opt = match args.get("cycle") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => {
                    let trimmed = s.trim();
                    if let Err(e) = parse_hotkey_binding(trimmed) {
                        return Some(IpcResponse::invalid_arg(format!(
                            "invalid 'cycle' hotkey: {e}"
                        )));
                    }
                    Some(trimmed.to_string())
                }
                Some(_) => {
                    return Some(IpcResponse::invalid_arg(
                        "hotkeys_set 'cycle' must be a string",
                    ));
                }
            };
            let pause_opt = match args.get("pause") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => {
                    let trimmed = s.trim();
                    if let Err(e) = parse_hotkey_binding(trimmed) {
                        return Some(IpcResponse::invalid_arg(format!(
                            "invalid 'pause' hotkey: {e}"
                        )));
                    }
                    Some(trimmed.to_string())
                }
                Some(_) => {
                    return Some(IpcResponse::invalid_arg(
                        "hotkeys_set 'pause' must be a string",
                    ));
                }
            };
            if enabled_opt.is_none() && cycle_opt.is_none() && pause_opt.is_none() {
                return Some(IpcResponse::invalid_arg(
                    "hotkeys_set requires at least one of 'enabled', 'cycle', or 'pause'",
                ));
            }

            let _guard = HOTKEYS_RMW_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            let mut next = engine.snapshot().settings.clone();
            if let Some(en) = enabled_opt {
                next.hotkeys_enabled = en;
            }
            if let Some(c) = cycle_opt {
                next.hotkey_cycle_preset = c;
            }
            if let Some(p) = pause_opt {
                next.hotkey_toggle_pause = p;
            }
            match (
                parse_hotkey_binding(&next.hotkey_cycle_preset),
                parse_hotkey_binding(&next.hotkey_toggle_pause),
            ) {
                (Ok(cyc), Ok(pau)) if cyc == pau => {
                    return Some(IpcResponse::invalid_arg(
                        "hotkey 'cycle' and 'pause' must not use the same key combination",
                    ));
                }
                (Err(e), _) => {
                    return Some(IpcResponse::invalid_arg(format!(
                        "invalid 'cycle' hotkey: {e}"
                    )));
                }
                (_, Err(e)) => {
                    return Some(IpcResponse::invalid_arg(format!(
                        "invalid 'pause' hotkey: {e}"
                    )));
                }
                _ => {}
            }
            if let Err(e) = next.validate() {
                return Some(IpcResponse::invalid_arg(e.to_string()));
            }
            if let Err(e) = engine.request(|reply| EngineCommand::UpdateSettings {
                settings: Box::new(next.clone()),
                reply: Some(reply),
            }) {
                return Some(IpcResponse::err(e.to_string()));
            }
            let hk = if let Some(ref reload) = hooks.hotkey_reload {
                reload(enabled_opt.is_some())
            } else {
                read_live_hotkey_status(hooks, next.hotkeys_enabled)
            };
            Some(IpcResponse::ok_val(
                format!(
                    "Hotkeys updated: enabled={} (cycle='{}' reg={}, pause='{}' reg={})",
                    hk.enabled,
                    next.hotkey_cycle_preset,
                    hk.cycle_preset_registered,
                    next.hotkey_toggle_pause,
                    hk.toggle_pause_registered
                ),
                hotkey_status_json(&next, &hk),
            ))
        }
        "haptic_lpf" => {
            let Some(enabled) = args.get("enabled").and_then(Value::as_bool) else {
                return Some(IpcResponse::err(
                    "haptic_lpf requires boolean 'enabled' argument",
                ));
            };
            Some(match engine.set_haptic_lpf(enabled) {
                Ok(()) => IpcResponse::ok_val(
                    format!("Haptic LPF={enabled}"),
                    json!({"haptic_lpf": enabled}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            })
        }
        "mod_plan" => {
            let mod_id = match parse_required_str(args, "mod_id") {
                Ok(s) => s,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            Some(match engine.preview_mod_bundle(mod_id) {
                Ok(plan) => {
                    let msg = format!(
                        "Mod plan '{}': {} step(s), {} already installed, can_auto_install_all={}",
                        plan.target_mod_id,
                        plan.steps.len(),
                        plan.already_installed_deps.len(),
                        plan.can_auto_install_all
                    );
                    match serde_json::to_value(&plan) {
                        Ok(val) => IpcResponse::ok_val(msg, val),
                        Err(e) => IpcResponse::err(e.to_string()),
                    }
                }
                Err(e) => IpcResponse::err(e.to_string()),
            })
        }
        "mod_install_bundle" => {
            let mod_id = match parse_required_str(args, "mod_id") {
                Ok(s) => s,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            let game_id = match parse_required_str(args, "game_id") {
                Ok(s) => s,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            let game_dir_raw = match parse_required_str(args, "game_dir") {
                Ok(s) => s,
                Err(e) => return Some(IpcResponse::err(e)),
            };
            if game_dir_raw.contains('\0') || has_invalid_windows_path_syntax(game_dir_raw) {
                return Some(IpcResponse::err(
                    "invalid or malformed Windows 'game_dir' path",
                ));
            }
            Some(
                match engine.install_mod_bundle(mod_id, game_id, PathBuf::from(game_dir_raw)) {
                    Ok(report) => {
                        let installed_summary: Vec<Value> = report
                            .installed
                            .iter()
                            .map(|s| {
                                json!({
                                    "mod_id": s.mod_id,
                                    "tx_id": s.tx_id,
                                    "version": s.manifest.version,
                                    "game_id": s.manifest.game_id,
                                    "game_leaf": s.manifest.game_leaf,
                                    "installed_files_count": s.manifest.installed_files.len(),
                                })
                            })
                            .collect();
                        let msg = scrub_pii(&format!(
                            "Installed mod bundle '{}' ({} installed, {} already installed)",
                            report.target_mod_id,
                            report.installed.len(),
                            report.skipped_already_installed.len()
                        ));
                        IpcResponse::ok_val(
                            msg,
                            json!({
                                "target_mod_id": report.target_mod_id,
                                "installed_count": report.installed.len(),
                                "installed": installed_summary,
                                "skipped_already_installed": report.skipped_already_installed,
                            }),
                        )
                    }
                    Err(e) => IpcResponse::err(e.to_string()),
                },
            )
        }
        _ => None,
    }
}

/// Pure, testable IPC request dispatcher decomposed into focused sub-handlers (`ARCH-002`, `TEST-012`).
/// Returns `(IpcResponse, IpcPostReplyAction)` so `stop`/`shutdown` never disconnects before replying (`CONCURRENCY-013`).
pub fn dispatch_ipc_request(
    req: IpcRequest,
    ctx: &IpcDispatchContext<'_>,
) -> (IpcResponse, IpcPostReplyAction) {
    dispatch_ipc_request_with_hooks(req, ctx, &IpcRuntimeHooks::default())
}

/// Extended IPC request dispatcher with injectable runtime OS hooks (live hotkeys & autostart).
pub fn dispatch_ipc_request_with_hooks(
    req: IpcRequest,
    ctx: &IpcDispatchContext<'_>,
    hooks: &IpcRuntimeHooks,
) -> (IpcResponse, IpcPostReplyAction) {
    let op = req.op.as_str();
    if matches!(op, "stop" | "shutdown") {
        return (
            IpcResponse::ok_val("Shutdown initiated", json!({"stopping": true})),
            IpcPostReplyAction::InitiateShutdown,
        );
    }
    if let Some(resp) = dispatch_query_and_window_op(op, &req.args, ctx) {
        return (resp, IpcPostReplyAction::None);
    }
    if let Some(resp) = dispatch_profile_and_trigger_op(op, &req.args, ctx.engine) {
        return (resp, IpcPostReplyAction::None);
    }
    if let Some(resp) = dispatch_service_and_state_op(op, &req.args, ctx.engine) {
        return (resp, IpcPostReplyAction::None);
    }
    if let Some(resp) = dispatch_wave3_op(op, &req.args, ctx.engine, hooks) {
        return (resp, IpcPostReplyAction::None);
    }
    (
        IpcResponse::err(format!("Unknown IPC op: {op}")),
        IpcPostReplyAction::None,
    )
}

#[cfg(windows)]
mod win32_pipe {
    use std::mem::size_of;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use windows::Win32::Foundation::{
        CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
        GetLastError, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0, WIN32_ERROR,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    };
    use windows::Win32::Security::{
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE,
        FILE_TYPE_PIPE, GetFileType, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile,
        SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, WriteFile,
    };
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
    };
    use windows::Win32::System::Threading::{
        CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
    };
    use windows::core::{HSTRING, PWSTR};

    use super::{IpcPostReplyAction, IpcRequest, IpcResponse, MAX_IPC_FRAME_BYTES};

    const SERVER_REQUEST_DEADLINE: Duration = Duration::from_secs(5);
    const SERVER_RESPONSE_DEADLINE: Duration = Duration::from_secs(5);

    pub(crate) struct PipeEvent(HANDLE);

    // SAFETY: Win32 Event kernel handles are safe to signal/wait from any thread (WAIVER-006).
    unsafe impl Send for PipeEvent {}
    // SAFETY: Win32 Event kernel handles are kernel-synchronized across threads (WAIVER-006).
    unsafe impl Sync for PipeEvent {}

    impl PipeEvent {
        pub(crate) fn new_manual_reset() -> Result<Self, String> {
            // SAFETY: Creating unnamed manual-reset Win32 event (WAIVER-006).
            let h = unsafe { CreateEventW(None, true, false, None) }
                .map_err(|e| format!("CreateEventW failed: {e}"))?;
            Ok(Self(h))
        }

        pub(crate) fn signal(&self) {
            // SAFETY: Valid owned Win32 event handle (WAIVER-006).
            let _ = unsafe { SetEvent(self.0) };
        }

        fn reset(&self) {
            // SAFETY: Valid owned Win32 event handle (WAIVER-006).
            let _ = unsafe { ResetEvent(self.0) };
        }

        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for PipeEvent {
        fn drop(&mut self) {
            // SAFETY: Closing owned Win32 event handle (WAIVER-006).
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    pub(crate) struct OwnedPipeHandle(HANDLE);

    // SAFETY: Owned Named Pipe kernel handle transferred cleanly to single owner (WAIVER-006).
    unsafe impl Send for OwnedPipeHandle {}

    impl Drop for OwnedPipeHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0.0.is_null() {
                // SAFETY: Closing owned Named Pipe handle once (WAIVER-006).
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    pub(crate) fn query_current_user_sid() -> Option<String> {
        ds5_safety::reparse::query_current_user_sid().ok()
    }

    pub(crate) fn create_user_dacl_pipe(
        pipe_path: &str,
        user_sid: &str,
    ) -> Result<OwnedPipeHandle, String> {
        if user_sid.trim().is_empty() {
            return Err("empty user SID; refusing to create Named Pipe".into());
        }
        let wide_name = HSTRING::from(pipe_path);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SEC-024: Explicit TokenUser owner (`O:<UserSID>`) + protected owner-only DACL
        // (`D:P(A;;GA;;;<UserSID>)`) + Medium Mandatory Integrity Label (`S:(ML;;NW;;;ME)`).
        // Explicit `O:` ensures elevated Administrator processes (whose default `TokenOwner`
        // is `BUILTIN\Administrators` / `S-1-5-32-544`) still stamp the pipe with `TokenUser`
        // so `verify_client_pipe_handle_and_owner` matches identically across standard & elevated tokens.
        let sddl = HSTRING::from(format!(
            "O:{user_sid}D:P(A;;GA;;;{user_sid})S:(ML;;NW;;;ME)"
        ));
        // SAFETY: Fail-closed SDDL conversion; `sd` freed via `LocalFree` after `GetLastError` capture below (WAIVER-006).
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &sddl,
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(|e| format!("SDDL DACL build failed (fail-closed): {e}"))?;

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };

        // SAFETY: Creating exclusive overlapped local-only (`PIPE_REJECT_REMOTE_CLIENTS`) Named Pipe with strict user DACL (WAIVER-006).
        let handle = unsafe {
            CreateNamedPipeW(
                &wide_name,
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                65_536,
                65_536,
                1_000,
                Some(&raw const sa),
            )
        };
        // SEC-024: strictly capture `GetLastError()` BEFORE `LocalFree` can clobber thread-local Win32 error!
        // SAFETY: Querying thread-local last error immediately after `CreateNamedPipeW` before `LocalFree` (WAIVER-006).
        let create_err = unsafe { GetLastError() };
        // SAFETY: Freeing descriptor allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW` once (WAIVER-006).
        let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };

        if handle == INVALID_HANDLE_VALUE {
            Err(format!(
                "CreateNamedPipeW failed (pipe may already be held): {create_err:?}"
            ))
        } else {
            Ok(OwnedPipeHandle(handle))
        }
    }

    fn verify_client_pipe_handle_and_owner(
        handle: HANDLE,
        expected_sid: &str,
    ) -> Result<(), String> {
        // SEC-024: verify `GetFileType(handle) == FILE_TYPE_PIPE` so symlinks/device tricks never fool client.
        // SAFETY: Read-only kernel handle type inspection on opened client handle (WAIVER-006).
        let ftype = unsafe { GetFileType(handle) };
        if ftype != FILE_TYPE_PIPE {
            return Err("refused IPC target: opened handle is not a Windows Named Pipe".into());
        }

        let mut owner_sid = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: Querying kernel pipe owner SID; `sd` freed via `LocalFree` below (WAIVER-006).
        let rc = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(&raw mut owner_sid),
                None,
                None,
                None,
                Some(&raw mut sd),
            )
        };
        if rc != WIN32_ERROR(0) || owner_sid.0.is_null() {
            if !sd.0.is_null() {
                // SAFETY: Freeing security descriptor buffer if allocated (WAIVER-006).
                let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
            }
            return Err(format!(
                "failed to verify Named Pipe owner SID (Win32 error {})",
                rc.0
            ));
        }

        let mut sid_pwstr = PWSTR::null();
        // SAFETY: `owner_sid` points inside live `sd`; `sid_pwstr` freed via `LocalFree` below (WAIVER-006).
        let conv_res = unsafe { ConvertSidToStringSidW(owner_sid, &mut sid_pwstr) };
        let owner_str = if conv_res.is_ok() && !sid_pwstr.is_null() {
            // SAFETY: `sid_pwstr` is valid NUL-terminated UTF-16 from `ConvertSidToStringSidW` (WAIVER-006).
            let s = unsafe { sid_pwstr.to_string() }.ok();
            // SAFETY: Freeing string buffer allocated by `ConvertSidToStringSidW` once (WAIVER-006).
            let _ = unsafe { LocalFree(Some(HLOCAL(sid_pwstr.0.cast()))) };
            s
        } else {
            None
        };
        // SAFETY: Freeing security descriptor allocated by `GetSecurityInfo` once (WAIVER-006).
        let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };

        let Some(actual_sid) = owner_str else {
            return Err("failed decoding Named Pipe server owner SID".into());
        };
        if !actual_sid.eq_ignore_ascii_case(expected_sid) {
            return Err("refused Named Pipe connection: pipe owner SID mismatch".into());
        }
        Ok(())
    }

    fn remaining_timeout_ms(deadline: Instant) -> Result<u32, String> {
        let now = Instant::now();
        if now >= deadline {
            return Err("IPC pipe operation timed out".into());
        }
        let ms = deadline.duration_since(now).as_millis();
        Ok(u32::try_from(ms.clamp(1, u128::from(u32::MAX) - 1)).unwrap_or(u32::MAX - 1))
    }

    fn wait_overlapped_bounded(
        pipe: HANDLE,
        io_event: &PipeEvent,
        stop_event: Option<&PipeEvent>,
        ov: &mut OVERLAPPED,
        timeout_ms: u32,
    ) -> Result<u32, String> {
        // SAFETY: Waiting on valid owned event handle(s) until I/O completes, stop fires, or timeout (WAIVER-006).
        let wait = unsafe {
            match stop_event {
                Some(stop) => {
                    let handles = [io_event.raw(), stop.raw()];
                    WaitForMultipleObjects(&handles, false, timeout_ms)
                }
                None => WaitForSingleObject(io_event.raw(), timeout_ms),
            }
        };
        if wait == WAIT_OBJECT_0 {
            let mut xfer = 0u32;
            // SAFETY: Overlapped I/O completed; `ov` is pinned on caller stack (WAIVER-006).
            unsafe { GetOverlappedResult(pipe, ov, &mut xfer, false) }
                .map_err(|e| format!("GetOverlappedResult failed: {e}"))?;
            return Ok(xfer);
        }
        // SAFETY: Cancel AND reap (`bWait=true`) pending IRP before stack `ov`/buffer unwinds (WAIVER-006).
        unsafe {
            let _ = CancelIoEx(pipe, Some(ov));
            let mut xfer = 0u32;
            let _ = GetOverlappedResult(pipe, ov, &mut xfer, true);
        }
        if stop_event.is_some() && wait.0 == WAIT_OBJECT_0.0 + 1 {
            Err("IPC server stopping".into())
        } else {
            Err("IPC pipe operation timed out".into())
        }
    }

    /// Unified overlapped exact-byte reader shared by both Named Pipe server and client (`ARCH-002`,
    /// `CONCURRENCY-013`, `SEC-024`): passes `None` for `lpNumberOfBytesRead` per Win32 overlapped
    /// contract and enforces a single total `Instant` deadline (defeating 1-byte Slowloris tricklers).
    fn read_exact_overlapped(
        pipe: HANDLE,
        io_event: &PipeEvent,
        stop_event: Option<&PipeEvent>,
        buf: &mut [u8],
        deadline: Instant,
    ) -> Result<(), String> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let timeout_ms = remaining_timeout_ms(deadline)?;
            io_event.reset();
            let mut ov = OVERLAPPED {
                hEvent: io_event.raw(),
                ..Default::default()
            };
            // CONCURRENCY-013: pass `None` for `lpnumberofbytesread` on `FILE_FLAG_OVERLAPPED` handles!
            // SAFETY: `buf[offset..]` and `ov` stay pinned until `GetOverlappedResult` completes/reaps (WAIVER-006).
            let res = unsafe { ReadFile(pipe, Some(&mut buf[offset..]), None, Some(&mut ov)) };
            let n = match res {
                Ok(()) => {
                    let mut xfer = 0u32;
                    // SAFETY: Immediate completion; retrieving byte count via `GetOverlappedResult` (WAIVER-006).
                    unsafe { GetOverlappedResult(pipe, &ov, &mut xfer, false) }
                        .map_err(|e| format!("GetOverlappedResult read failed: {e}"))?;
                    xfer
                }
                Err(e) => {
                    // SAFETY: Querying thread-local error immediately after overlapped ReadFile (WAIVER-006).
                    let last = unsafe { GetLastError() };
                    if last == ERROR_IO_PENDING || e.code() == ERROR_IO_PENDING.to_hresult() {
                        wait_overlapped_bounded(pipe, io_event, stop_event, &mut ov, timeout_ms)?
                    } else {
                        return Err(format!("ReadFile pipe failed: {e}"));
                    }
                }
            };
            if n == 0 {
                return Err("pipe EOF before frame complete".into());
            }
            offset += n as usize;
        }
        Ok(())
    }

    /// Unified overlapped exact-byte writer shared by both Named Pipe server and client (`ARCH-002`,
    /// `CONCURRENCY-013`, `SEC-024`): passes `None` for `lpNumberOfBytesWritten` and enforces total deadline.
    fn write_exact_overlapped(
        pipe: HANDLE,
        io_event: &PipeEvent,
        stop_event: Option<&PipeEvent>,
        mut data: &[u8],
        deadline: Instant,
    ) -> Result<(), String> {
        const CHUNK_CAP: usize = 65_536;
        while !data.is_empty() {
            let timeout_ms = remaining_timeout_ms(deadline)?;
            let slice = &data[..data.len().min(CHUNK_CAP)];
            io_event.reset();
            let mut ov = OVERLAPPED {
                hEvent: io_event.raw(),
                ..Default::default()
            };
            // CONCURRENCY-013: pass `None` for `lpnumberofbyteswritten` on `FILE_FLAG_OVERLAPPED` handles!
            // SAFETY: `slice` and `ov` stay pinned until `GetOverlappedResult` completes/reaps (WAIVER-006).
            let res = unsafe { WriteFile(pipe, Some(slice), None, Some(&mut ov)) };
            let n = match res {
                Ok(()) => {
                    let mut xfer = 0u32;
                    // SAFETY: Immediate completion; retrieving byte count via `GetOverlappedResult` (WAIVER-006).
                    unsafe { GetOverlappedResult(pipe, &ov, &mut xfer, false) }
                        .map_err(|e| format!("GetOverlappedResult write failed: {e}"))?;
                    xfer
                }
                Err(e) => {
                    // SAFETY: Querying thread-local error immediately after overlapped WriteFile (WAIVER-006).
                    let last = unsafe { GetLastError() };
                    if last == ERROR_IO_PENDING || e.code() == ERROR_IO_PENDING.to_hresult() {
                        wait_overlapped_bounded(pipe, io_event, stop_event, &mut ov, timeout_ms)?
                    } else {
                        return Err(format!("WriteFile pipe failed: {e}"));
                    }
                }
            };
            if n == 0 {
                return Err("pipe write returned 0 bytes".into());
            }
            data = &data[n as usize..];
        }
        Ok(())
    }

    fn read_frame_overlapped(
        pipe: HANDLE,
        io_event: &PipeEvent,
        stop_event: Option<&PipeEvent>,
        deadline: Instant,
    ) -> Result<Vec<u8>, String> {
        let mut len_buf = [0u8; 4];
        read_exact_overlapped(pipe, io_event, stop_event, &mut len_buf, deadline)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > MAX_IPC_FRAME_BYTES {
            return Err(format!(
                "IPC frame length {len} out of bounds (max {MAX_IPC_FRAME_BYTES} bytes)"
            ));
        }
        let mut data = vec![0u8; len];
        read_exact_overlapped(pipe, io_event, stop_event, &mut data, deadline)?;
        Ok(data)
    }

    fn write_frame_overlapped(
        pipe: HANDLE,
        io_event: &PipeEvent,
        stop_event: Option<&PipeEvent>,
        payload: &[u8],
        deadline: Instant,
    ) -> Result<(), String> {
        if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
            return Err(format!(
                "IPC frame length {} exceeds safety bound ({MAX_IPC_FRAME_BYTES} bytes)",
                payload.len()
            ));
        }
        let len_prefix = (payload.len() as u32).to_le_bytes();
        write_exact_overlapped(pipe, io_event, stop_event, &len_prefix, deadline)?;
        write_exact_overlapped(pipe, io_event, stop_event, payload, deadline)?;
        Ok(())
    }

    pub(crate) fn serve_pipe_loop<F, S>(
        pipe_guard: OwnedPipeHandle,
        stop_flag: Arc<AtomicBool>,
        stop_event: Arc<PipeEvent>,
        handler: F,
        on_shutdown: S,
    ) where
        F: Fn(IpcRequest) -> (IpcResponse, IpcPostReplyAction),
        S: Fn(),
    {
        let Ok(io_event) = PipeEvent::new_manual_reset() else {
            return;
        };
        let handle = pipe_guard.0;

        while !stop_flag.load(Ordering::Relaxed) {
            io_event.reset();
            let mut ov = OVERLAPPED {
                hEvent: io_event.raw(),
                ..Default::default()
            };
            // SAFETY: Overlapped ConnectNamedPipe; `ov` is reaped before leaving scope (WAIVER-006).
            let conn = unsafe { ConnectNamedPipe(handle, Some(&mut ov)) };
            let connected = match conn {
                Ok(()) => true,
                Err(e) => {
                    // SAFETY: Querying thread-local error immediately after ConnectNamedPipe (WAIVER-006).
                    let err = unsafe { GetLastError() };
                    if err == ERROR_PIPE_CONNECTED || e.code() == ERROR_PIPE_CONNECTED.to_hresult()
                    {
                        true
                    } else if err == ERROR_IO_PENDING || e.code() == ERROR_IO_PENDING.to_hresult() {
                        wait_overlapped_bounded(
                            handle,
                            &io_event,
                            Some(&stop_event),
                            &mut ov,
                            INFINITE,
                        )
                        .is_ok()
                    } else {
                        // SEC-024: bounded backoff on unexpected `ConnectNamedPipe` failure to prevent 100% CPU spin.
                        std::thread::sleep(Duration::from_millis(25));
                        false
                    }
                }
            };
            if stop_flag.load(Ordering::Relaxed) {
                // SAFETY: Disconnecting pipe handle cleanly during shutdown (WAIVER-006).
                let _ = unsafe { DisconnectNamedPipe(handle) };
                break;
            }
            let mut trigger_shutdown = false;
            if connected {
                let req_deadline = Instant::now() + SERVER_REQUEST_DEADLINE;
                let (resp, post_action) = match read_frame_overlapped(
                    handle,
                    &io_event,
                    Some(&stop_event),
                    req_deadline,
                )
                .and_then(|bytes| {
                    serde_json::from_slice::<IpcRequest>(&bytes).map_err(|e| e.to_string())
                }) {
                    Ok(req) => handler(req),
                    Err(e) => (IpcResponse::err(e), IpcPostReplyAction::None),
                };

                // PROTO-026: if response exceeds `MAX_IPC_FRAME_BYTES`, emit a structured error frame
                // rather than silently dropping the pipe with `ERROR_PIPE_NOT_CONNECTED`.
                let mut wire_bytes = serde_json::to_vec(&resp).unwrap_or_else(|_| {
                    br#"{"ok":false,"message":"IPC response serialization failed","data":null}"#
                        .to_vec()
                });
                if wire_bytes.len() > MAX_IPC_FRAME_BYTES {
                    let fallback = IpcResponse::err(format!(
                        "IPC response payload ({} bytes) exceeds {} MiB limit",
                        wire_bytes.len(),
                        MAX_IPC_FRAME_BYTES / (1024 * 1024)
                    ));
                    wire_bytes = serde_json::to_vec(&fallback).unwrap_or_default();
                }

                let resp_deadline = Instant::now() + SERVER_RESPONSE_DEADLINE;
                if write_frame_overlapped(
                    handle,
                    &io_event,
                    Some(&stop_event),
                    &wire_bytes,
                    resp_deadline,
                )
                .is_ok()
                {
                    // Wait boundedly (<= 400ms) for the client to read & close its handle BEFORE
                    // DisconnectNamedPipe or shutdown teardown (`CONCURRENCY-013`).
                    wait_client_close_bounded(handle, &io_event, &stop_event, 400);
                }
                if post_action == IpcPostReplyAction::InitiateShutdown {
                    trigger_shutdown = true;
                }
            }
            // SAFETY: Disconnecting client before accepting next connection or exiting (WAIVER-006).
            let _ = unsafe { DisconnectNamedPipe(handle) };

            if trigger_shutdown {
                stop_flag.store(true, Ordering::SeqCst);
                on_shutdown();
                break;
            }
        }
    }

    fn wait_client_close_bounded(
        pipe: HANDLE,
        io_event: &PipeEvent,
        stop_event: &PipeEvent,
        timeout_ms: u32,
    ) {
        io_event.reset();
        let mut dummy = [0u8; 1];
        let mut ov = OVERLAPPED {
            hEvent: io_event.raw(),
            ..Default::default()
        };
        // SAFETY: `dummy` and `ov` stay pinned until `wait_overlapped_bounded` completes/reaps (WAIVER-006).
        let res = unsafe { ReadFile(pipe, Some(&mut dummy), None, Some(&mut ov)) };
        if let Err(e) = res {
            // SAFETY: Querying thread-local error immediately after overlapped ReadFile (WAIVER-006).
            let last = unsafe { GetLastError() };
            if last == ERROR_IO_PENDING || e.code() == ERROR_IO_PENDING.to_hresult() {
                let _ =
                    wait_overlapped_bounded(pipe, io_event, Some(stop_event), &mut ov, timeout_ms);
            }
        }
    }

    pub(crate) fn send_request_win32(
        pipe_path: &str,
        req: &IpcRequest,
        timeout: Duration,
    ) -> Result<IpcResponse, String> {
        let expected_sid = query_current_user_sid().ok_or_else(|| {
            "failed to query current-user SID for Named Pipe server verification".to_string()
        })?;
        let bounded_timeout = timeout.clamp(Duration::from_millis(50), Duration::from_secs(120));
        let deadline = Instant::now() + bounded_timeout;
        let wide = HSTRING::from(pipe_path);

        let pipe_guard = loop {
            // SEC-024 & CONCURRENCY-013: connect with `FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS`
            // so the server can NEVER impersonate our client token!
            // SAFETY: Connecting to local Named Pipe with anonymous SQOS and overlapped flags (WAIVER-006).
            let res = unsafe {
                CreateFileW(
                    &wide,
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                    None,
                )
            };
            match res {
                Ok(h) if h != INVALID_HANDLE_VALUE => break OwnedPipeHandle(h),
                _ => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(
                            "could not connect to running DS5SenseLink IPC pipe".to_string()
                        );
                    }
                    let rem_ms = deadline
                        .duration_since(now)
                        .as_millis()
                        .clamp(1, 100) as u32;
                    // SAFETY: Waiting boundedly for pipe instance availability (WAIVER-006).
                    let _ = unsafe { WaitNamedPipeW(&wide, rem_ms) };
                    std::thread::sleep(Duration::from_millis(15));
                }
            }
        };

        verify_client_pipe_handle_and_owner(pipe_guard.0, &expected_sid)?;

        let io_event = PipeEvent::new_manual_reset()?;
        let req_bytes = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        write_frame_overlapped(pipe_guard.0, &io_event, None, &req_bytes, deadline)?;
        let resp_bytes = read_frame_overlapped(pipe_guard.0, &io_event, None, deadline)?;
        serde_json::from_slice(&resp_bytes).map_err(|e| e.to_string())
    }
}
