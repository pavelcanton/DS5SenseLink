//! Optional loopback-only `axum` OBS Browser Source overlay server.
//! Off by default (0 open sockets), hot-startable/stoppable at runtime, port 3240 hard-blocked.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use ds5_core::{EngineCommand, EngineHandle, EngineSnapshot};
use ds5_safety::net::validate_port;
use ds5_safety::pii::scrub_pii;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch};

use crate::assets::{FAVICON_SVG, OVERLAY_CSS, OVERLAY_HTML, OVERLAY_JS};

pub const DEFAULT_OVERLAY_PORT: u16 = 8765;
/// Maximum concurrent `/ws` telemetry clients (`SEC-021`, `PERF-001`).
pub const MAX_WS_CLIENTS: usize = 16;

const MAX_WS_FRAME_BYTES: usize = 16 * 1024;
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(2);
const WS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const MIN_BROADCAST_INTERVAL: Duration = Duration::from_millis(16);
const KEEPALIVE_JSON: &str = r#"{"type":"keepalive"}"#;

const STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
    img-src 'self' data:; connect-src 'self' ws://127.0.0.1:* ws://localhost:* ws://[::1]:*; \
    object-src 'none'; frame-ancestors 'none'; base-uri 'none'";

#[derive(Debug, Error)]
pub enum OverlayError {
    #[error("safety guard rejected overlay configuration: {0}")]
    Safety(#[from] ds5_safety::SafetyError),

    #[error("overlay bind or runtime error: {0}")]
    Runtime(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OverlayStatus {
    pub running: bool,
    pub port: u16,
    pub url: String,
}

pub const VALID_OVERLAY_THEMES: &[&str] =
    &["dark", "light", "glass", "minimal", "esports", "chroma"];
pub const VALID_OVERLAY_LAYOUTS: &[&str] = &["full", "compact", "minimal", "bar", "strip"];
pub const VALID_OVERLAY_LANGS: &[&str] = &["ru", "en"];
pub const VALID_OVERLAY_SECTIONS: &[&str] = &["triggers", "haptics", "gyro", "battery", "pad"];

fn sanitize_echo_token(raw: &str) -> String {
    let clipped: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(32)
        .collect();
    scrub_pii(&clipped)
}

pub fn format_overlay_url(port: u16, theme: &str, layout: &str, lang: &str) -> String {
    let safe_port = if validate_port(port, false).is_ok() {
        port
    } else {
        DEFAULT_OVERLAY_PORT
    };
    let t = if VALID_OVERLAY_THEMES.contains(&theme) {
        theme
    } else {
        "dark"
    };
    let l = if VALID_OVERLAY_LAYOUTS.contains(&layout) {
        layout
    } else {
        "full"
    };
    let lg = if VALID_OVERLAY_LANGS.contains(&lang) {
        lang
    } else {
        "ru"
    };
    format!("http://127.0.0.1:{safe_port}/overlay?theme={t}&layout={l}&lang={lg}")
}

/// Strictly validated OBS Browser Source URL builder supporting allowlisted `?show=<sections>`
/// and `?show_exe=1` (`BUG-031`, `SEC-021`, rejecting port 0, port 3240, and arbitrary query injection).
pub fn build_overlay_url(
    port: u16,
    theme: &str,
    layout: &str,
    lang: &str,
    show_sections: Option<&[&str]>,
    show_exe: bool,
) -> Result<String, OverlayError> {
    validate_port(port, false)?;
    let t = theme.trim().to_ascii_lowercase();
    if !VALID_OVERLAY_THEMES.contains(&t.as_str()) {
        return Err(OverlayError::Runtime(format!(
            "unsupported overlay theme: '{}'",
            sanitize_echo_token(theme)
        )));
    }
    let l = layout.trim().to_ascii_lowercase();
    if !VALID_OVERLAY_LAYOUTS.contains(&l.as_str()) {
        return Err(OverlayError::Runtime(format!(
            "unsupported overlay layout: '{}'",
            sanitize_echo_token(layout)
        )));
    }
    let lg = lang.trim().to_ascii_lowercase();
    if !VALID_OVERLAY_LANGS.contains(&lg.as_str()) {
        return Err(OverlayError::Runtime(format!(
            "unsupported overlay lang: '{}'",
            sanitize_echo_token(lang)
        )));
    }
    let mut url = format!("http://127.0.0.1:{port}/overlay?theme={t}&layout={l}&lang={lg}");
    if let Some(sections) = show_sections {
        if sections.is_empty() {
            return Err(OverlayError::Runtime(
                "overlay show section list must not be empty".into(),
            ));
        }
        let mut clean = Vec::with_capacity(sections.len());
        for raw in sections {
            let tok = raw.trim().to_ascii_lowercase();
            if !VALID_OVERLAY_SECTIONS.contains(&tok.as_str()) {
                return Err(OverlayError::Runtime(format!(
                    "unsupported overlay show section: '{}'",
                    sanitize_echo_token(raw)
                )));
            }
            if !clean.contains(&tok) {
                clean.push(tok);
            }
        }
        url.push_str("&show=");
        url.push_str(&clean.join(","));
    }
    if show_exe {
        url.push_str("&show_exe=1");
    }
    Ok(url)
}

#[inline]
fn sanitize_unit_f32(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

struct StackTag<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackTag<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> std::fmt::Write for StackTag<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let avail = N.saturating_sub(self.len);
        let take = s.len().min(avail);
        self.buf[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
        self.len += take;
        Ok(())
    }
}

/// Exact parity with `ds5_protocol::triggers::decode_trigger_feedback` (`PROTO-025`):
/// clamps `stop_location` to `0..=9` and decodes mode-aware `motor_active` & `motor_status`.
fn decode_overlay_trigger_feedback(raw_byte: u8, active_mode: &str) -> (u8, bool, String) {
    let hi = (raw_byte >> 4) & 0x0F;
    let stop_location = (raw_byte & 0x0F).min(9);

    let (motor_active, motor_status) = match active_mode {
        "feedback" => match hi {
            0 => (
                false,
                if raw_byte == 0 {
                    "idle".to_string()
                } else {
                    "standby".to_string()
                },
            ),
            1 => (true, "resisting".to_string()),
            _ => (false, format!("state_0x{hi:X}")),
        },
        "weapon" => match hi {
            0 => (false, "weapon_ready".to_string()),
            1 => (true, "weapon_wall".to_string()),
            2 => (false, "weapon_fired".to_string()),
            _ => (false, format!("state_0x{hi:X}")),
        },
        "vibration" => match hi {
            0 => (false, "standby".to_string()),
            1 => (true, "vibrating".to_string()),
            _ => (false, format!("state_0x{hi:X}")),
        },
        "bow" | "galloping" | "machine" => match hi {
            0 => (
                false,
                if raw_byte == 0 {
                    "idle".to_string()
                } else {
                    "standby".to_string()
                },
            ),
            1 => (true, "active".to_string()),
            _ => (false, format!("state_0x{hi:X}")),
        },
        _ => match hi {
            0 => (false, "idle".to_string()),
            _ => (false, format!("state_0x{hi:X}")),
        },
    };
    (stop_location, motor_active, motor_status)
}

/// Convert `EngineSnapshot` into the exact JSON object expected by `overlay.js`
/// with finite float sanitization (`MATH-022`) and protocol-accurate trigger decoding (`PROTO-025`).
pub fn snapshot_to_overlay_json(snap: &EngineSnapshot) -> Value {
    let mode_str = snap.device.connection_mode.as_str();
    let is_mock = mode_str == "mock";
    let active_game = snap.detected_game.as_ref().map(|g| g.title.as_str());
    let fg_exe = snap.detected_game.as_ref().map(|g| g.exe_name.as_str());

    let mut sink_tag = StackTag::<16>::new();
    let _ = write!(&mut sink_tag, "{:?}", snap.haptics_status.sink_mode);
    let sink_mode = match sink_tag.as_str() {
        "Usb4Ch" => "usb_4ch",
        "Bt0x32" => "bt_0x32",
        "Mock" => "mock",
        _ => "live",
    };

    let left_curve = snap.left_trigger.sample_force_curve().map(sanitize_unit_f32);
    let right_curve = snap
        .right_trigger
        .sample_force_curve()
        .map(sanitize_unit_f32);
    let rms_left = sanitize_unit_f32(snap.haptics_status.vcm_rms_left);
    let rms_right = sanitize_unit_f32(snap.haptics_status.vcm_rms_right);

    let norm_label = if let Some(rest) = snap.active_label.strip_prefix("easy_") {
        format!("easy:{rest}")
    } else {
        snap.active_label.clone()
    };

    let (l2_stop, l2_act, l2_status) = decode_overlay_trigger_feedback(
        snap.input.l2_feedback_status,
        snap.left_trigger.mode.as_str(),
    );
    let (r2_stop, r2_act, r2_status) = decode_overlay_trigger_feedback(
        snap.input.r2_feedback_status,
        snap.right_trigger.mode.as_str(),
    );

    json!({
        "connected": snap.connected,
        "is_mock": is_mock,
        "explicit_mock": is_mock,
        "device": {
            "product_name": snap.device.product_name,
            "connection_mode": mode_str,
            "is_edge": snap.device.is_edge,
        },
        "input": {
            "lx": snap.input.lx,
            "ly": snap.input.ly,
            "rx": snap.input.rx,
            "ry": snap.input.ry,
            "l2": snap.input.l2,
            "r2": snap.input.r2,
            "dpad": snap.input.dpad,
            "buttons_0": snap.input.buttons_0,
            "buttons_1": snap.input.buttons_1,
            "buttons_2": snap.input.buttons_2,
            "gyro": snap.input.gyro,
            "accel": snap.input.accel,
            "battery_percent": snap.input.battery_percent.min(100),
            "battery_status": snap.input.battery_status,
            "l2_feedback_status": snap.input.l2_feedback_status,
            "r2_feedback_status": snap.input.r2_feedback_status,
        },
        "trigger_feedback": {
            "left": {
                "stop_location": l2_stop,
                "motor_active": l2_act,
                "motor_status": l2_status,
            },
            "right": {
                "stop_location": r2_stop,
                "motor_active": r2_act,
                "motor_status": r2_status,
            },
        },
        "output": {
            "lightbar_rgb": snap.lightbar_rgb,
            "left_curve": left_curve,
            "right_curve": right_curve,
        },
        "arbitration": {
            "active_source": snap.active_source.as_str(),
            "label": norm_label,
            "connection_mode": mode_str,
            "yield_active": snap.yield_state.paused,
            "active_game": active_game,
            "active_game_title": active_game,
            "foreground_exe": fg_exe,
        },
        "audio": {
            "live_haptics": {
                "running": snap.haptics_status.running,
                "paused": snap.haptics_status.paused,
                "sink_mode": sink_mode,
                "rms_left": rms_left,
                "rms_right": rms_right,
            }
        }
    })
}

fn serialize_telemetry_frame(snap: &EngineSnapshot) -> Arc<String> {
    Arc::new(
        json!({
            "type": "telemetry",
            "data": snapshot_to_overlay_json(snap),
        })
        .to_string(),
    )
}

async fn run_telemetry_broadcaster(
    engine: EngineHandle,
    payload_tx: watch::Sender<Arc<String>>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut engine_rx = engine.subscribe();
    let mut last_frame = (*payload_tx.borrow()).clone();
    let mut last_broadcast_at: Option<Instant> = None;

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            changed = engine_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                if let Some(prev) = last_broadcast_at {
                    let elapsed = prev.elapsed();
                    if elapsed < MIN_BROADCAST_INTERVAL {
                        tokio::select! {
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                            _ = tokio::time::sleep(MIN_BROADCAST_INTERVAL - elapsed) => {}
                        }
                    }
                }
                let next_frame = {
                    let snap = engine_rx.borrow_and_update();
                    serialize_telemetry_frame(&snap)
                };
                if *next_frame != *last_frame {
                    last_frame = Arc::clone(&next_frame);
                    last_broadcast_at = Some(Instant::now());
                    let _ = payload_tx.send(next_frame);
                }
            }
        }
    }
}

struct RunningOverlay {
    port: u16,
    shutdown_tx: watch::Sender<bool>,
    join: Option<JoinHandle<()>>,
    engine: EngineHandle,
}

impl Drop for RunningOverlay {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(jh) = self.join.take() {
            let _ = jh.join();
        }
        let _ = self.engine.send(EngineCommand::SetOverlayRuntimeState {
            running: false,
            port: self.port,
        });
    }
}

/// Thread-safe handle managing the opt-in loopback OBS overlay HTTP/WS server.
/// Sleeps with zero open sockets and zero background threads until `start()` is called.
#[derive(Clone, Default)]
pub struct OverlayServerHandle {
    inner: Arc<Mutex<Option<RunningOverlay>>>,
    lifecycle_lock: Arc<Mutex<()>>,
}

impl OverlayServerHandle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn status(&self) -> OverlayStatus {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        match g.as_ref() {
            Some(r) => OverlayStatus {
                running: true,
                port: r.port,
                url: format_overlay_url(r.port, "dark", "full", "ru"),
            },
            None => OverlayStatus {
                running: false,
                port: 0,
                url: String::new(),
            },
        }
    }

    pub fn start(&self, port: u16, engine: EngineHandle) -> Result<u16, OverlayError> {
        if port != 0 {
            validate_port(port, false)?;
        }
        let _lifecycle = self.lifecycle_lock.lock().unwrap_or_else(|p| p.into_inner());
        let prev = self.inner.lock().unwrap_or_else(|p| p.into_inner()).take();
        drop(prev);

        let (ready_tx, ready_rx) = oneshot::channel::<Result<u16, OverlayError>>();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let ws_shutdown = shutdown_rx.clone();
        let eng_clone = engine.clone();

        let join = thread::Builder::new()
            .name("ds5-obs-overlay".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(r) => r,
                    Err(e) => {
                        let _ = ready_tx.send(Err(OverlayError::Runtime(scrub_pii(&e.to_string()))));
                        return;
                    }
                };
                rt.block_on(async move {
                    let addr = SocketAddr::from(([127, 0, 0, 1], port));
                    let listener = match TcpListener::bind(addr).await {
                        Ok(l) => l,
                        Err(e) => {
                            let _ = ready_tx.send(Err(OverlayError::Runtime(scrub_pii(&format!(
                                "bind 127.0.0.1:{port} failed: {e}"
                            )))));
                            return;
                        }
                    };
                    let actual_port = match listener.local_addr() {
                        Ok(a) if a.ip().is_loopback() && validate_port(a.port(), false).is_ok() => {
                            a.port()
                        }
                        _ => {
                            let _ = ready_tx.send(Err(OverlayError::Runtime(
                                "overlay bound to forbidden port 3240 or non-loopback".into(),
                            )));
                            return;
                        }
                    };

                    let initial_frame = serialize_telemetry_frame(&eng_clone.snapshot());
                    let (payload_tx, payload_rx) = watch::channel(initial_frame);
                    let bcast_handle = tokio::spawn(run_telemetry_broadcaster(
                        eng_clone.clone(),
                        payload_tx,
                        ws_shutdown.clone(),
                    ));

                    let state = Arc::new(AppState {
                        engine: eng_clone,
                        port: actual_port,
                        shutdown_rx: ws_shutdown,
                        payload_rx,
                        ws_semaphore: Arc::new(Semaphore::new(MAX_WS_CLIENTS)),
                    });
                    let app = Router::new()
                        .route("/overlay", get(serve_overlay_html))
                        .route("/api/state", get(serve_api_state))
                        .route("/ws", get(serve_ws))
                        .route("/static/{file}", get(serve_static))
                        .layer(middleware::from_fn_with_state(
                            Arc::clone(&state),
                            security_headers_and_host_guard,
                        ))
                        .with_state(state);

                    let _ = ready_tx.send(Ok(actual_port));

                    let mut srv_shutdown_rx = shutdown_rx.clone();
                    let mut srv_handle = tokio::spawn(async move {
                        let _ = axum::serve(listener, app)
                            .with_graceful_shutdown(async move {
                                while !*srv_shutdown_rx.borrow() {
                                    if srv_shutdown_rx.changed().await.is_err() {
                                        break;
                                    }
                                }
                            })
                            .await;
                    });

                    while !*shutdown_rx.borrow() {
                        if shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                    bcast_handle.abort();
                    // Bounded graceful drain (W5-2-F01): forcibly drop half-open slowloris TCP sockets
                    // so `overlay.stop()` and `ctl shutdown` never hang past 1.2s.
                    if tokio::time::timeout(Duration::from_millis(1200), &mut srv_handle)
                        .await
                        .is_err()
                    {
                        srv_handle.abort();
                    }
                });
            })
            .map_err(|e| OverlayError::Runtime(scrub_pii(&format!("spawn overlay thread: {e}"))))?;

        // SEC-021: Always join worker thread on startup/bind errors so no live thread is ever detached.
        let startup_res = ready_rx
            .blocking_recv()
            .map_err(|_| OverlayError::Runtime("overlay startup channel closed".into()));
        let actual_port = match startup_res {
            Ok(Ok(bound_port)) => bound_port,
            Ok(Err(err)) | Err(err) => {
                let _ = shutdown_tx.send(true);
                let _ = join.join();
                return Err(err);
            }
        };

        let _ = engine.send(EngineCommand::SetOverlayRuntimeState {
            running: true,
            port: actual_port,
        });
        let replaced = self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .replace(RunningOverlay {
                port: actual_port,
                shutdown_tx,
                join: Some(join),
                engine,
            });
        drop(replaced);
        Ok(actual_port)
    }

    pub fn stop(&self) {
        let _lifecycle = self.lifecycle_lock.lock().unwrap_or_else(|p| p.into_inner());
        let running = self.inner.lock().unwrap_or_else(|p| p.into_inner()).take();
        drop(running);
    }
}

struct AppState {
    engine: EngineHandle,
    port: u16,
    shutdown_rx: watch::Receiver<bool>,
    payload_rx: watch::Receiver<Arc<String>>,
    ws_semaphore: Arc<Semaphore>,
}

fn is_loopback_host_header(host: &str, expected_port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h == format!("127.0.0.1:{expected_port}")
        || h == format!("localhost:{expected_port}")
        || h == format!("[::1]:{expected_port}")
    {
        return true;
    }
    expected_port == 80 && matches!(h.as_str(), "127.0.0.1" | "localhost" | "[::1]")
}

fn is_loopback_origin(origin: &str, expected_port: u16) -> bool {
    let o = origin.trim();
    if o.bytes().any(|b| b.is_ascii_whitespace() || b == b',') {
        return false;
    }
    let Some(rest) = o.strip_prefix("http://") else {
        return false;
    };
    if rest.contains('/') || rest.contains('@') || rest.contains('?') || rest.contains('#') {
        return false;
    }
    if let Some(after_v6) = rest.strip_prefix("[::1]") {
        return if after_v6.is_empty() {
            expected_port == 80
        } else {
            after_v6.strip_prefix(':').is_some_and(|p| {
                !p.is_empty()
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && p.parse::<u16>().ok() == Some(expected_port)
            })
        };
    }
    let (host, port_opt) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if !host.eq_ignore_ascii_case("127.0.0.1") && !host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    match port_opt {
        Some(p) => {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().ok() == Some(expected_port)
        }
        None => expected_port == 80,
    }
}

fn is_loopback_referer(referer: &str, expected_port: u16) -> bool {
    let trimmed = referer.trim();
    let Some(after_scheme) = trimmed.strip_prefix("http://") else {
        return false;
    };
    let end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let origin_candidate = &trimmed[..("http://".len() + end)];
    is_loopback_origin(origin_candidate, expected_port)
}

fn attach_security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(STRICT_CSP),
    );
    h.insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn forbidden_with_headers(msg: &'static str) -> Response {
    attach_security_headers((StatusCode::FORBIDDEN, msg).into_response())
}

async fn security_headers_and_host_guard(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: axum::http::Request<axum::body::Body>,
    next: Next,
) -> Response {
    // 1. Strict single Host:port validation (DNS rebinding & port-confusion guard).
    let hosts: Vec<_> = headers.get_all(header::HOST).iter().collect();
    if hosts.len() != 1 {
        return forbidden_with_headers("Forbidden Host");
    }
    match hosts[0].to_str() {
        Ok(host_val) if is_loopback_host_header(host_val, state.port) => {}
        _ => return forbidden_with_headers("Forbidden Host"),
    }

    // 2. Inspect ALL Origin headers via get_all (rejecting duplicate Origin smuggling).
    let origins: Vec<_> = headers.get_all(header::ORIGIN).iter().collect();
    if origins.len() > 1 {
        return forbidden_with_headers("Forbidden Origin");
    }
    if let Some(origin_hdr) = origins.first() {
        match origin_hdr.to_str() {
            Ok(origin_val) if is_loopback_origin(origin_val, state.port) => {}
            _ => return forbidden_with_headers("Forbidden Origin"),
        }
    }

    // 3. Validate Sec-Fetch-Site when supplied by modern browsers / CEF.
    let fetch_sites: Vec<_> = headers.get_all("sec-fetch-site").iter().collect();
    if fetch_sites.len() > 1 {
        return forbidden_with_headers("Forbidden Sec-Fetch-Site");
    }
    if let Some(sfs_hdr) = fetch_sites.first() {
        match sfs_hdr.to_str().map(|s| s.trim().to_ascii_lowercase()) {
            Ok(val) if matches!(val.as_str(), "same-origin" | "none") => {}
            _ => return forbidden_with_headers("Forbidden Sec-Fetch-Site"),
        }
    }

    // 4. Validate Referer when supplied.
    let referers: Vec<_> = headers.get_all(header::REFERER).iter().collect();
    if referers.len() > 1 {
        return forbidden_with_headers("Forbidden Referer");
    }
    if let Some(ref_hdr) = referers.first() {
        match ref_hdr.to_str() {
            Ok(ref_val) if is_loopback_referer(ref_val, state.port) => {}
            _ => return forbidden_with_headers("Forbidden Referer"),
        }
    }

    attach_security_headers(next.run(request).await)
}

async fn serve_overlay_html() -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        OVERLAY_HTML,
    )
        .into_response()
}

async fn serve_api_state(State(state): State<Arc<AppState>>) -> Response {
    let snap = state.engine.snapshot();
    let payload = json!({
        "ok": true,
        "data": snapshot_to_overlay_json(&snap),
    });
    (
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        payload.to_string(),
    )
        .into_response()
}

async fn serve_static(AxumPath(file): AxumPath<String>) -> Response {
    match file.as_str() {
        "overlay.css" => (
            [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
            OVERLAY_CSS,
        )
            .into_response(),
        "overlay.js" => (
            [(
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            )],
            OVERLAY_JS,
        )
            .into_response(),
        "favicon.svg" => ([(header::CONTENT_TYPE, "image/svg+xml")], FAVICON_SVG).into_response(),
        _ => (StatusCode::NOT_FOUND, "Not Found").into_response(),
    }
}

async fn serve_ws(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> Response {
    let Ok(permit) = Arc::clone(&state.ws_semaphore).try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Overlay WebSocket client limit reached",
        )
            .into_response();
    };
    let payload_rx = state.payload_rx.clone();
    let shutdown_rx = state.shutdown_rx.clone();
    ws.max_message_size(MAX_WS_FRAME_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .write_buffer_size(32 * 1024)
        .on_upgrade(move |socket| handle_ws_client(socket, payload_rx, shutdown_rx, permit))
}

async fn send_ws_bounded(socket: &mut WebSocket, msg: Message) -> bool {
    matches!(
        tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn handle_ws_client(
    mut socket: WebSocket,
    mut payload_rx: watch::Receiver<Arc<String>>,
    mut shutdown_rx: watch::Receiver<bool>,
    _permit: OwnedSemaphorePermit,
) {
    if *shutdown_rx.borrow() {
        let _ = send_ws_bounded(&mut socket, Message::Close(None)).await;
        return;
    }

    let initial = payload_rx.borrow_and_update().clone();
    if !send_ws_bounded(&mut socket, Message::Text(initial.as_str().into())).await {
        return;
    }
    let mut last_sent = initial;

    let mut keepalive = tokio::time::interval_at(
        tokio::time::Instant::now() + WS_KEEPALIVE_INTERVAL,
        WS_KEEPALIVE_INTERVAL,
    );
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    let _ = send_ws_bounded(&mut socket, Message::Close(None)).await;
                    break;
                }
            }
            changed = payload_rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let next = payload_rx.borrow_and_update().clone();
                if !Arc::ptr_eq(&next, &last_sent) && *next != *last_sent {
                    if !send_ws_bounded(&mut socket, Message::Text(next.as_str().into())).await {
                        break;
                    }
                    last_sent = next;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(data))) => {
                        if !send_ws_bounded(&mut socket, Message::Pong(data)).await {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(frame))) => {
                        let _ = send_ws_bounded(&mut socket, Message::Close(frame)).await;
                        break;
                    }
                    Some(Ok(Message::Text(_)))
                    | Some(Ok(Message::Binary(_)))
                    | Some(Ok(Message::Pong(_))) => {}
                    Some(Err(_)) | None => break,
                }
            }
            _ = keepalive.tick() => {
                if !send_ws_bounded(&mut socket, Message::Text(KEEPALIVE_JSON.into())).await {
                    break;
                }
            }
        }
    }
}
