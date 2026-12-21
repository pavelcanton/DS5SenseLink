//! Current-user SID DACL Windows Named Pipe IPC (`PIPE_REJECT_REMOTE_CLIENTS`) for sub-ms `ctl`
//! remote control and second-instance `ShowWindow` handoff.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ds5_audio::LiveSinkMode;
use ds5_core::{BackupImportMode, EasyPresetId, EngineCommand, EngineHandle, PadSlotId};
use ds5_doctor::{
    DiagnosticOptions, Win32ProcessWindowProbe, export_json as export_doctor_json,
    run_diagnostics_with_options,
};
use ds5_overlay::{OverlayServerHandle, build_overlay_url};
use ds5_protocol::triggers::{TriggerSide, trigger_preset};
use ds5_safety::net::validate_port;
use ds5_safety::pii::scrub_pii;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const MAX_IPC_FRAME_BYTES: usize = 256 * 1024;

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
}

impl IpcResponse {
    fn ok_val(message: impl Into<String>, data: Value) -> Self {
        Self {
            ok: true,
            message: message.into(),
            data,
        }
    }

    fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: scrub_pii(&message.into()),
            data: Value::Null,
        }
    }
}

/// Returns the deterministic user-SID hash used for both Named Pipe & SingleInstanceMutex.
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

pub fn default_pipe_path(custom_suffix: Option<&str>) -> String {
    if let Some(raw) = custom_suffix {
        let s = raw.trim();
        if !s.is_empty()
            && s.len() <= 48
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return format!(r"\\.\pipe\DS5SenseLink_ctl_{s}");
        }
    }
    let (_, hash) = current_user_sid_and_hash();
    format!(r"\\.\pipe\DS5SenseLink_ctl_{hash}")
}

pub struct NamedPipeServer {
    stop_flag: Arc<AtomicBool>,
    #[cfg(windows)]
    stop_event: Arc<win32_pipe::PipeEvent>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl NamedPipeServer {
    pub fn start(
        pipe_path: String,
        engine: EngineHandle,
        overlay: OverlayServerHandle,
        show_request: Arc<AtomicBool>,
        shutdown_request: Arc<AtomicBool>,
    ) -> Result<Self, String> {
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
                win32_pipe::serve_pipe_loop(pipe_handle, stop_bg, stop_event_bg, move |req| {
                    dispatch_ipc_request(req, &engine, &overlay, &show_request, &shutdown_request)
                });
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

fn dispatch_ipc_request(
    req: IpcRequest,
    engine: &EngineHandle,
    overlay: &OverlayServerHandle,
    show_request: &Arc<AtomicBool>,
    shutdown_request: &Arc<AtomicBool>,
) -> IpcResponse {
    match req.op.as_str() {
        "ping" => IpcResponse::ok_val("pong", json!({"pong": true})),
        "show" => {
            show_request.store(true, Ordering::Release);
            IpcResponse::ok_val("Studio window focused", json!({"shown": true}))
        }
        "status" => {
            let snap = engine.snapshot();
            let ov = overlay.status();
            IpcResponse::ok_val(
                format!(
                    "Running={} Connected={} Mode={} Battery={}% Profile={} Overlay={}",
                    snap.running,
                    snap.connected,
                    snap.device.connection_mode.as_str(),
                    snap.input.battery_percent,
                    snap.selected_profile_id,
                    ov.running
                ),
                json!({
                    "running": snap.running,
                    "connected": snap.connected,
                    "mode": snap.device.connection_mode.as_str(),
                    "product_name": snap.device.product_name,
                    "battery_percent": snap.input.battery_percent,
                    "selected_profile_id": snap.selected_profile_id,
                    "active_source": snap.active_source.as_str(),
                    "active_label": snap.active_label,
                    "paused": snap.yield_state.paused,
                    "haptics_running": snap.haptics_status.running,
                    "dsu_running": snap.dsu_running,
                    "dsx_running": snap.dsx_running,
                    "overlay_running": ov.running,
                    "overlay_port": ov.port,
                    "tx_count": snap.tx_count,
                }),
            )
        }
        "battery" => {
            let snap = engine.snapshot();
            IpcResponse::ok_val(
                format!(
                    "{}% ({:?})",
                    snap.input.battery_percent, snap.input.battery_status
                ),
                json!({
                    "battery_percent": snap.input.battery_percent,
                    "battery_status": format!("{:?}", snap.input.battery_status).to_ascii_lowercase(),
                    "usb_power": snap.input.usb_power,
                }),
            )
        }
        "profile_list" => {
            let snap = engine.snapshot();
            IpcResponse::ok_val(
                snap.profile_ids.join(", "),
                json!({ "profiles": snap.profile_ids, "selected": snap.selected_profile_id }),
            )
        }
        "profile_select" => {
            let id = req.args.get("id").and_then(Value::as_str).unwrap_or("");
            match engine.request(|reply| EngineCommand::SelectProfile {
                profile_id: id.into(),
                reply: Some(reply),
            }) {
                Ok(()) => {
                    IpcResponse::ok_val(format!("Selected profile '{id}'"), json!({"profile": id}))
                }
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        "trigger_apply" => {
            let preset = req.args.get("preset").and_then(Value::as_str).unwrap_or("");
            let side = match req
                .args
                .get("side")
                .and_then(Value::as_str)
                .unwrap_or("right")
            {
                "left" => TriggerSide::Left,
                _ => TriggerSide::Right,
            };
            let Some(eff) = trigger_preset(preset) else {
                return IpcResponse::err(format!("Unknown preset '{preset}'"));
            };
            match engine.request(|reply| EngineCommand::ApplyManualTrigger {
                side,
                effect: eff,
                label: preset.into(),
                ttl_s: None,
                reply: Some(reply),
            }) {
                Ok(()) => IpcResponse::ok_val(
                    format!("Applied '{preset}' on {side:?}"),
                    json!({"preset": preset}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        "trigger_disarm" => {
            let _ = engine.query(|reply| EngineCommand::DisarmTriggers { reply: Some(reply) });
            IpcResponse::ok_val("Triggers disarmed", json!({"disarmed": true}))
        }
        "easy_preset" => {
            let name = req
                .args
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("auto");
            match EasyPresetId::parse(name).and_then(|preset| {
                engine.request(|reply| EngineCommand::SetEasyPreset {
                    preset,
                    reply: Some(reply),
                })
            }) {
                Ok(()) => IpcResponse::ok_val(
                    format!("Easy preset '{name}' active"),
                    json!({"preset": name}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        "easy_cycle" => {
            match engine.request(|reply| EngineCommand::CycleEasyPreset { reply: Some(reply) }) {
                Ok(p) => IpcResponse::ok_val(
                    format!("Easy preset cycled to '{}'", p.as_str()),
                    json!({"preset": p.as_str()}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        "easy_mode" => {
            let raw_mode = req
                .args
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let normalized = match raw_mode.as_str() {
                "simple" | "easy" => "simple",
                "pro" | "advanced" => "pro",
                other => {
                    return IpcResponse::err(format!(
                        "Unsupported UI mode '{other}' (expected 'simple' or 'pro')"
                    ));
                }
            };
            let mut next = engine.snapshot().settings.clone();
            next.ui_mode = normalized.to_string();
            match engine.request(|reply| EngineCommand::UpdateSettings {
                settings: Box::new(next),
                reply: Some(reply),
            }) {
                Ok(()) => IpcResponse::ok_val(
                    format!("UI mode set to '{normalized}'"),
                    json!({"ui_mode": normalized}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        "pause" => {
            let _ = engine.send(EngineCommand::SetManualPause { paused: true });
            IpcResponse::ok_val("Paused", json!({"paused": true}))
        }
        "resume" => {
            let _ = engine.send(EngineCommand::SetManualPause { paused: false });
            IpcResponse::ok_val("Resumed", json!({"paused": false}))
        }
        "toggle_pause" => {
            let next = !engine.snapshot().yield_state.paused;
            let _ = engine.send(EngineCommand::SetManualPause { paused: next });
            IpcResponse::ok_val(
                if next { "Paused" } else { "Resumed" },
                json!({"paused": next}),
            )
        }
        "overlay_on" => {
            let port = match parse_ipc_opt_port(
                &req.args,
                "port",
                engine.snapshot().settings.overlay_port,
            ) {
                Ok(p) => p,
                Err(e) => return IpcResponse::err(e),
            };
            if port != 0
                && let Err(e) = validate_port(port, true)
            {
                return IpcResponse::err(e.to_string());
            }
            match overlay.start(port, engine.clone()) {
                Ok(bound) => IpcResponse::ok_val(
                    format!("OBS overlay running on http://127.0.0.1:{bound}/overlay"),
                    json!({"running": true, "port": bound}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        "overlay_off" => {
            overlay.stop();
            IpcResponse::ok_val("OBS overlay stopped (0 sockets)", json!({"running": false}))
        }
        "overlay_status" => {
            let st = overlay.status();
            IpcResponse::ok_val(
                if st.running {
                    format!("Overlay running on port {}", st.port)
                } else {
                    "Overlay stopped (0 sockets)".into()
                },
                json!(st),
            )
        }
        "overlay_url" => {
            let st = overlay.status();
            let port = if st.running {
                st.port
            } else {
                engine.snapshot().settings.overlay_port
            };
            let theme = req
                .args
                .get("theme")
                .and_then(Value::as_str)
                .unwrap_or("dark");
            let layout = req
                .args
                .get("layout")
                .and_then(Value::as_str)
                .unwrap_or("full");
            let lang = req.args.get("lang").and_then(Value::as_str).unwrap_or("ru");
            let show_owned: Option<Vec<String>> = match req.args.get("show") {
                Some(Value::String(s)) => Some(
                    s.split(',')
                        .map(|p| p.trim().to_string())
                        .filter(|p| !p.is_empty())
                        .collect(),
                ),
                Some(Value::Array(arr)) => Some(
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect(),
                ),
                _ => None,
            };
            let show_refs: Option<Vec<&str>> = show_owned
                .as_ref()
                .map(|v| v.iter().map(String::as_str).collect());
            let show_exe = req
                .args
                .get("show_exe")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            match build_overlay_url(port, theme, layout, lang, show_refs.as_deref(), show_exe) {
                Ok(url) => IpcResponse::ok_val(
                    url.clone(),
                    json!({"url": url, "overlay_running": st.running, "port": port}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        "doctor" => {
            let snap = engine.snapshot();
            let report = run_diagnostics_with_options(
                &Win32ProcessWindowProbe,
                DiagnosticOptions {
                    data_dir_override: None,
                    hid_open_blocked: snap.hid_open_blocked,
                },
            );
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
            }
        }
        "recipe_apply" => {
            let code = req.args.get("code").and_then(Value::as_str).unwrap_or("");
            match engine.request(|reply| EngineCommand::ApplyRecipeCode {
                code: code.into(),
                reply: Some(reply),
            }) {
                Ok(()) => IpcResponse::ok_val("Recipe applied", json!({"applied": true})),
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        "haptics" => {
            let mode = req
                .args
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("toggle");
            let running = engine.snapshot().haptics_status.running;
            let start = match mode {
                "start" => true,
                "stop" => false,
                _ => !running,
            };
            if start {
                match engine.request(|reply| EngineCommand::StartHaptics {
                    mode: LiveSinkMode::Auto,
                    reply: Some(reply),
                }) {
                    Ok(()) => IpcResponse::ok_val("Haptics started", json!({"running": true})),
                    Err(e) => IpcResponse::err(e.to_string()),
                }
            } else {
                let _ = engine.send(EngineCommand::StopHaptics);
                IpcResponse::ok_val("Haptics stopped", json!({"running": false}))
            }
        }
        "yield" => {
            let enabled = req
                .args
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let _ = engine.send(EngineCommand::SetAutoYield { enabled });
            IpcResponse::ok_val(
                format!("Auto-yield={enabled}"),
                json!({"auto_yield": enabled}),
            )
        }
        "dsu_start" => {
            let port = match parse_ipc_opt_port(&req.args, "port", 26760) {
                Ok(p) => p,
                Err(e) => return IpcResponse::err(e),
            };
            match engine.request(|reply| EngineCommand::StartDsu {
                port,
                reply: Some(reply),
            }) {
                Ok(p) => IpcResponse::ok_val(
                    format!("DSU running on 127.0.0.1:{p}"),
                    json!({"running": true, "port": p}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        "dsu_stop" => {
            let _ = engine.send(EngineCommand::StopDsu);
            IpcResponse::ok_val("DSU stopped", json!({"running": false}))
        }
        "dsx_start" => {
            let port = match parse_ipc_opt_port(&req.args, "port", 6969) {
                Ok(p) => p,
                Err(e) => return IpcResponse::err(e),
            };
            match engine.request(|reply| EngineCommand::StartDsx {
                port,
                reply: Some(reply),
            }) {
                Ok(p) => IpcResponse::ok_val(
                    format!("DSX UDP running on 127.0.0.1:{p}"),
                    json!({"running": true, "port": p}),
                ),
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        "dsx_stop" => {
            let _ = engine.send(EngineCommand::StopDsx);
            IpcResponse::ok_val("DSX UDP stopped", json!({"running": false}))
        }
        "bt_disconnect" => {
            // Safe hardware policy: never call BluetoothRemoveDevice; pause & disarm cleanly.
            let _ = engine.query(|reply| EngineCommand::DisarmTriggers { reply: Some(reply) });
            let _ = engine.send(EngineCommand::SetManualPause { paused: true });
            IpcResponse::ok_val(
                "Disarmed triggers and paused (use PS button hold 10s to power off BT pad without unpairing)",
                json!({"disarmed": true}),
            )
        }
        "slot_select" => {
            let idx = req.args.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
            match PadSlotId::from_index(idx)
                .and_then(|slot| engine.send(EngineCommand::SelectPadSlot { slot }))
            {
                Ok(()) => {
                    IpcResponse::ok_val(format!("Selected slot P{}", idx + 1), json!({"slot": idx}))
                }
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        "backup_export" => {
            match engine.request(|reply| EngineCommand::ExportConfigBackup { reply }) {
                Ok(txt) => IpcResponse::ok_val(txt.clone(), json!({"backup": txt})),
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        "backup_import" => {
            let raw = req.args.get("json").and_then(Value::as_str).unwrap_or("");
            match engine.request(|reply| EngineCommand::ImportConfigBackup {
                json: raw.into(),
                mode: BackupImportMode::Merge,
                reply,
            }) {
                Ok(()) => IpcResponse::ok_val("Config backup imported", json!({"imported": true})),
                Err(e) => IpcResponse::err(e.to_string()),
            }
        }
        "stop" | "shutdown" => {
            overlay.stop();
            shutdown_request.store(true, Ordering::SeqCst);
            engine.shutdown();
            IpcResponse::ok_val("Shutdown initiated", json!({"stopping": true}))
        }
        other => IpcResponse::err(format!("Unknown IPC op: {other}")),
    }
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

#[cfg(windows)]
mod win32_pipe {
    use std::mem::size_of;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use windows::Win32::Foundation::{
        CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
        GetLastError, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
        TokenUser,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
        FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_NONE, FlushFileBuffers, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
    };
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
    };
    use windows::Win32::System::Threading::{
        CreateEventW, GetCurrentProcess, INFINITE, OpenProcessToken, ResetEvent, SetEvent,
        WaitForMultipleObjects,
    };
    use windows::core::{HSTRING, PWSTR};

    use super::{IpcRequest, IpcResponse, MAX_IPC_FRAME_BYTES};

    const SERVER_IO_TIMEOUT_MS: u32 = 2_000;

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

    // SAFETY: Owned single-instance Named Pipe kernel handle transferred into the server thread (WAIVER-006).
    unsafe impl Send for OwnedPipeHandle {}

    impl Drop for OwnedPipeHandle {
        fn drop(&mut self) {
            // SAFETY: Closing owned Named Pipe handle once server loop exits (WAIVER-006).
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    pub(crate) fn query_current_user_sid() -> Option<String> {
        let mut token = HANDLE::default();
        // SAFETY: Querying own current process token (`GetCurrentProcess`, never another PID) (WAIVER-006).
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.ok()?;

        let mut needed = 0u32;
        // SAFETY: Querying required buffer size for TokenUser (WAIVER-006).
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
        if needed == 0 || needed > 4096 {
            // SAFETY: Closing owned process token handle on early exit (WAIVER-006).
            let _ = unsafe { CloseHandle(token) };
            return None;
        }
        // Allocate 8-byte-aligned backing storage for TOKEN_USER on x64.
        let qwords = (needed as usize).div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; qwords];
        let mut out_len = (buf.len() * size_of::<u64>()) as u32;
        // SAFETY: Reading TokenUser into 8-byte-aligned buffer (WAIVER-006).
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                out_len,
                &mut out_len,
            )
        }
        .is_ok();
        // SAFETY: Closing owned process token handle (WAIVER-006).
        let _ = unsafe { CloseHandle(token) };
        if !ok || (out_len as usize) < size_of::<TOKEN_USER>() {
            return None;
        }
        // SAFETY: `buf` is 8-byte aligned and starts with a valid TOKEN_USER struct (WAIVER-006).
        let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        let mut sid_pwstr = PWSTR::null();
        // SAFETY: Converting user SID to SDDL string; freed with LocalFree below (WAIVER-006).
        if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_pwstr) }.is_err() {
            return None;
        }
        // SAFETY: `sid_pwstr` is valid NUL-terminated UTF-16 returned by ConvertSidToStringSidW (WAIVER-006).
        let s = unsafe { sid_pwstr.to_string() }.ok();
        // SAFETY: Freeing string allocated by ConvertSidToStringSidW (WAIVER-006).
        let _ = unsafe { LocalFree(Some(HLOCAL(sid_pwstr.0.cast()))) };
        s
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
        // Protected DACL (`D:P`): denies inheritance and grants access strictly to current user SID.
        let sddl = HSTRING::from(format!("D:P(A;;GA;;;{user_sid})"));
        // SAFETY: Fail-closed SDDL conversion (never falls back to default DACL) (WAIVER-006).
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

        // SAFETY: Creating exclusive (`FILE_FLAG_FIRST_PIPE_INSTANCE`, nMaxInstances=1) overlapped
        // local-only (`PIPE_REJECT_REMOTE_CLIENTS`) Named Pipe with strict current-user DACL (WAIVER-006).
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
        // SAFETY: Freeing descriptor allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW (WAIVER-006).
        let _ = unsafe { LocalFree(Some(HLOCAL(sd.0))) };
        if handle == INVALID_HANDLE_VALUE {
            // SAFETY: Querying thread-local last error immediately after CreateNamedPipeW failure (WAIVER-006).
            let err = unsafe { GetLastError() };
            Err(format!(
                "CreateNamedPipeW failed (pipe may already be held): {err:?}"
            ))
        } else {
            Ok(OwnedPipeHandle(handle))
        }
    }

    fn wait_overlapped_or_stop(
        pipe: HANDLE,
        io_event: &PipeEvent,
        stop_event: &PipeEvent,
        ov: &mut OVERLAPPED,
        timeout_ms: u32,
    ) -> Result<u32, String> {
        let handles = [io_event.raw(), stop_event.raw()];
        // SAFETY: Waiting on valid owned event handles until I/O completes, stop fires, or timeout (WAIVER-006).
        let wait = unsafe { WaitForMultipleObjects(&handles, false, timeout_ms) };
        if wait == WAIT_OBJECT_0 {
            let mut xfer = 0u32;
            // SAFETY: Overlapped I/O completed; `ov` is pinned on caller stack (WAIVER-006).
            unsafe { GetOverlappedResult(pipe, ov, &mut xfer, false) }
                .map_err(|e| format!("GetOverlappedResult failed: {e}"))?;
            return Ok(xfer);
        }
        // SAFETY: Cancel AND reap (bWait=true) pending IRP before stack `ov`/buffer unwinds (WAIVER-006).
        unsafe {
            let _ = CancelIoEx(pipe, Some(ov));
            let mut xfer = 0u32;
            let _ = GetOverlappedResult(pipe, ov, &mut xfer, true);
        }
        if wait.0 == WAIT_OBJECT_0.0 + 1 {
            Err("IPC server stopping".into())
        } else {
            Err("IPC pipe operation timed out".into())
        }
    }

    fn read_exact_overlapped(
        pipe: HANDLE,
        io_event: &PipeEvent,
        stop_event: &PipeEvent,
        buf: &mut [u8],
    ) -> Result<(), String> {
        let mut offset = 0usize;
        while offset < buf.len() {
            io_event.reset();
            let mut ov = OVERLAPPED {
                hEvent: io_event.raw(),
                ..Default::default()
            };
            let mut read = 0u32;
            // SAFETY: `buf` and `ov` stay pinned until `wait_overlapped_or_stop` completes/reaps (WAIVER-006).
            let res = unsafe {
                ReadFile(
                    pipe,
                    Some(&mut buf[offset..]),
                    Some(&mut read),
                    Some(&mut ov),
                )
            };
            let n = match res {
                Ok(()) => read,
                Err(e) => {
                    // SAFETY: Querying thread-local error immediately after overlapped ReadFile (WAIVER-006).
                    if unsafe { GetLastError() } == ERROR_IO_PENDING {
                        wait_overlapped_or_stop(
                            pipe,
                            io_event,
                            stop_event,
                            &mut ov,
                            SERVER_IO_TIMEOUT_MS,
                        )?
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

    fn write_exact_overlapped(
        pipe: HANDLE,
        io_event: &PipeEvent,
        stop_event: &PipeEvent,
        mut data: &[u8],
    ) -> Result<(), String> {
        while !data.is_empty() {
            io_event.reset();
            let mut ov = OVERLAPPED {
                hEvent: io_event.raw(),
                ..Default::default()
            };
            let mut written = 0u32;
            // SAFETY: `data` and `ov` stay pinned until `wait_overlapped_or_stop` completes/reaps (WAIVER-006).
            let res = unsafe { WriteFile(pipe, Some(data), Some(&mut written), Some(&mut ov)) };
            let n = match res {
                Ok(()) => written,
                Err(e) => {
                    // SAFETY: Querying thread-local error immediately after overlapped WriteFile (WAIVER-006).
                    if unsafe { GetLastError() } == ERROR_IO_PENDING {
                        wait_overlapped_or_stop(
                            pipe,
                            io_event,
                            stop_event,
                            &mut ov,
                            SERVER_IO_TIMEOUT_MS,
                        )?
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
        stop_event: &PipeEvent,
    ) -> Result<Vec<u8>, String> {
        let mut len_buf = [0u8; 4];
        read_exact_overlapped(pipe, io_event, stop_event, &mut len_buf)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > MAX_IPC_FRAME_BYTES {
            return Err("IPC frame length out of bounds".into());
        }
        let mut data = vec![0u8; len];
        read_exact_overlapped(pipe, io_event, stop_event, &mut data)?;
        Ok(data)
    }

    fn write_frame_overlapped(
        pipe: HANDLE,
        io_event: &PipeEvent,
        stop_event: &PipeEvent,
        payload: &[u8],
    ) -> Result<(), String> {
        if payload.len() > MAX_IPC_FRAME_BYTES {
            return Err("IPC frame exceeds 256 KiB".into());
        }
        let len_prefix = (payload.len() as u32).to_le_bytes();
        write_exact_overlapped(pipe, io_event, stop_event, &len_prefix)?;
        write_exact_overlapped(pipe, io_event, stop_event, payload)?;
        // Note: intentionally omit synchronous `FlushFileBuffers(pipe)` on the server loop so a
        // stalled client that never reads the response cannot hang the pipe server past SERVER_IO_TIMEOUT_MS.
        Ok(())
    }

    fn write_exact(handle: HANDLE, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            let mut written = 0u32;
            // SAFETY: Valid handle and slice (WAIVER-006).
            unsafe { WriteFile(handle, Some(data), Some(&mut written), None) }
                .map_err(|e| format!("WriteFile pipe failed: {e}"))?;
            if written == 0 {
                return Err("pipe write returned 0 bytes".into());
            }
            data = &data[written as usize..];
        }
        Ok(())
    }

    fn read_exact(handle: HANDLE, buf: &mut [u8]) -> Result<(), String> {
        let mut offset = 0usize;
        while offset < buf.len() {
            let mut read = 0u32;
            // SAFETY: Valid handle and mutable slice (WAIVER-006).
            unsafe { ReadFile(handle, Some(&mut buf[offset..]), Some(&mut read), None) }
                .map_err(|e| format!("ReadFile pipe failed: {e}"))?;
            if read == 0 {
                return Err("pipe EOF before frame complete".into());
            }
            offset += read as usize;
        }
        Ok(())
    }

    fn write_frame(handle: HANDLE, payload: &[u8]) -> Result<(), String> {
        if payload.len() > MAX_IPC_FRAME_BYTES {
            return Err("IPC frame exceeds 256 KiB".into());
        }
        let len_prefix = (payload.len() as u32).to_le_bytes();
        write_exact(handle, &len_prefix)?;
        write_exact(handle, payload)?;
        // SAFETY: Flushing named pipe write buffer (WAIVER-006).
        let _ = unsafe { FlushFileBuffers(handle) };
        Ok(())
    }

    fn read_frame(handle: HANDLE) -> Result<Vec<u8>, String> {
        let mut len_buf = [0u8; 4];
        read_exact(handle, &mut len_buf)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 || len > MAX_IPC_FRAME_BYTES {
            return Err("IPC frame length out of bounds".into());
        }
        let mut data = vec![0u8; len];
        read_exact(handle, &mut data)?;
        Ok(data)
    }

    pub(crate) fn serve_pipe_loop<F>(
        pipe_guard: OwnedPipeHandle,
        stop_flag: Arc<AtomicBool>,
        stop_event: Arc<PipeEvent>,
        handler: F,
    ) where
        F: Fn(IpcRequest) -> IpcResponse,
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
                    } else if err == ERROR_IO_PENDING {
                        wait_overlapped_or_stop(handle, &io_event, &stop_event, &mut ov, INFINITE)
                            .is_ok()
                    } else {
                        false
                    }
                }
            };
            if stop_flag.load(Ordering::Relaxed) {
                // SAFETY: Disconnecting pipe handle cleanly during shutdown (WAIVER-006).
                let _ = unsafe { DisconnectNamedPipe(handle) };
                break;
            }
            if connected {
                let resp =
                    match read_frame_overlapped(handle, &io_event, &stop_event).and_then(|bytes| {
                        serde_json::from_slice::<IpcRequest>(&bytes).map_err(|e| e.to_string())
                    }) {
                        Ok(req) => handler(req),
                        Err(e) => IpcResponse::err(e),
                    };
                if let Ok(bytes) = serde_json::to_vec(&resp)
                    && write_frame_overlapped(handle, &io_event, &stop_event, &bytes).is_ok()
                {
                    // Wait boundedly (<= 250ms) for the client to read & close the pipe before
                    // DisconnectNamedPipe: avoids discarding unread bytes while preventing the
                    // unbounded blocking hang of synchronous FlushFileBuffers on a stalled client.
                    wait_client_close_bounded(handle, &io_event, &stop_event, 250);
                }
            }
            // SAFETY: Disconnecting client before accepting next connection on the same handle (WAIVER-006).
            let _ = unsafe { DisconnectNamedPipe(handle) };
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
        let mut read = 0u32;
        // SAFETY: `dummy` and `ov` stay pinned until `wait_overlapped_or_stop` completes/reaps (WAIVER-006).
        let res = unsafe { ReadFile(pipe, Some(&mut dummy), Some(&mut read), Some(&mut ov)) };
        if res.is_err() {
            // SAFETY: Querying thread-local error immediately after overlapped ReadFile (WAIVER-006).
            if unsafe { GetLastError() } == ERROR_IO_PENDING {
                let _ = wait_overlapped_or_stop(pipe, io_event, stop_event, &mut ov, timeout_ms);
            }
        }
    }

    pub(crate) fn send_request_win32(
        pipe_path: &str,
        req: &IpcRequest,
        timeout: Duration,
    ) -> Result<IpcResponse, String> {
        let wide = HSTRING::from(pipe_path);
        let deadline = Instant::now() + timeout;
        let handle = loop {
            // SAFETY: Connecting to local user-owned Named Pipe (WAIVER-006).
            let res = unsafe {
                CreateFileW(
                    &wide,
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(0),
                    None,
                )
            };
            match res {
                Ok(h) if h != INVALID_HANDLE_VALUE => break h,
                _ => {
                    if Instant::now() >= deadline {
                        return Err(
                            "could not connect to running DS5SenseLink IPC pipe".to_string()
                        );
                    }
                    // SAFETY: Wait briefly for pipe instance availability (WAIVER-006).
                    let _ = unsafe { WaitNamedPipeW(&wide, 100) };
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        };

        let result = (|| -> Result<IpcResponse, String> {
            let req_bytes = serde_json::to_vec(req).map_err(|e| e.to_string())?;
            write_frame(handle, &req_bytes)?;
            let resp_bytes = read_frame(handle)?;
            serde_json::from_slice(&resp_bytes).map_err(|e| e.to_string())
        })();
        // SAFETY: Closing client pipe handle (WAIVER-006).
        let _ = unsafe { CloseHandle(handle) };
        result
    }
}
