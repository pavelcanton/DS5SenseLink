//! Optional loopback-only `axum` OBS Browser Source overlay server.
//! Off by default (0 open sockets), hot-startable/stoppable at runtime, port 3240 hard-blocked.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use ds5_core::{EngineCommand, EngineHandle, EngineSnapshot};
use ds5_safety::net::validate_port;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};

use crate::assets::{FAVICON_SVG, OVERLAY_CSS, OVERLAY_HTML, OVERLAY_JS};

pub const DEFAULT_OVERLAY_PORT: u16 = 8765;

const STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
    img-src 'self' data:; connect-src 'self' ws://127.0.0.1:* ws://localhost:*; \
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

pub fn format_overlay_url(port: u16, theme: &str, layout: &str, lang: &str) -> String {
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
    format!("http://127.0.0.1:{port}/overlay?theme={t}&layout={l}&lang={lg}")
}

/// Strictly validated OBS Browser Source URL builder supporting allowlisted `?show=<sections>`
/// and `?show_exe=1` (BUG-031, rejecting arbitrary query injection and port 3240).
pub fn build_overlay_url(
    port: u16,
    theme: &str,
    layout: &str,
    lang: &str,
    show_sections: Option<&[&str]>,
    show_exe: bool,
) -> Result<String, OverlayError> {
    validate_port(port, true)?;
    let t = theme.trim().to_ascii_lowercase();
    if !VALID_OVERLAY_THEMES.contains(&t.as_str()) {
        return Err(OverlayError::Runtime(format!(
            "unsupported overlay theme: '{theme}'"
        )));
    }
    let l = layout.trim().to_ascii_lowercase();
    if !VALID_OVERLAY_LAYOUTS.contains(&l.as_str()) {
        return Err(OverlayError::Runtime(format!(
            "unsupported overlay layout: '{layout}'"
        )));
    }
    let lg = lang.trim().to_ascii_lowercase();
    if !VALID_OVERLAY_LANGS.contains(&lg.as_str()) {
        return Err(OverlayError::Runtime(format!(
            "unsupported overlay lang: '{lang}'"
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
                    "unsupported overlay show section: '{raw}'"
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

/// Convert `EngineSnapshot` into the exact JSON object expected by `overlay.js`.
pub fn snapshot_to_overlay_json(snap: &EngineSnapshot) -> Value {
    let is_mock = snap.device.connection_mode.as_str() == "mock";
    let mode_str = snap.device.connection_mode.as_str();
    let active_game = snap.detected_game.as_ref().map(|g| g.title.clone());
    let fg_exe = snap.detected_game.as_ref().map(|g| g.exe_name.clone());
    let sink_mode = match format!("{:?}", snap.haptics_status.sink_mode).as_str() {
        "Usb4Ch" => "usb_4ch",
        "Bt0x32" => "bt_0x32",
        "Mock" => "mock",
        _ => "live",
    };
    let left_curve: Vec<f32> = snap.left_trigger.sample_force_curve().to_vec();
    let right_curve: Vec<f32> = snap.right_trigger.sample_force_curve().to_vec();
    let norm_label = if let Some(rest) = snap.active_label.strip_prefix("easy_") {
        format!("easy:{rest}")
    } else {
        snap.active_label.clone()
    };

    let l2_stop = snap.input.l2_feedback_status & 0x0F;
    let l2_act = (snap.input.l2_feedback_status >> 4) != 0;
    let r2_stop = snap.input.r2_feedback_status & 0x0F;
    let r2_act = (snap.input.r2_feedback_status >> 4) != 0;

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
            "battery_percent": snap.input.battery_percent,
            "battery_status": format!("{:?}", snap.input.battery_status).to_ascii_lowercase(),
            "l2_feedback_status": snap.input.l2_feedback_status,
            "r2_feedback_status": snap.input.r2_feedback_status,
        },
        "trigger_feedback": {
            "left": {
                "stop_location": l2_stop,
                "motor_active": l2_act,
                "motor_status": if l2_act { "active" } else { "idle" },
            },
            "right": {
                "stop_location": r2_stop,
                "motor_active": r2_act,
                "motor_status": if r2_act { "active" } else { "idle" },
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
                "rms_left": snap.haptics_status.vcm_rms_left,
                "rms_right": snap.haptics_status.vcm_rms_right,
            }
        }
    })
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
            validate_port(port, true)?;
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
                        let _ = ready_tx.send(Err(OverlayError::Runtime(e.to_string())));
                        return;
                    }
                };
                rt.block_on(async move {
                    let addr = SocketAddr::from(([127, 0, 0, 1], port));
                    let listener = match TcpListener::bind(addr).await {
                        Ok(l) => l,
                        Err(e) => {
                            let _ = ready_tx.send(Err(OverlayError::Runtime(format!(
                                "bind 127.0.0.1:{port} failed: {e}"
                            ))));
                            return;
                        }
                    };
                    let actual_port = match listener.local_addr() {
                        Ok(a) if a.ip().is_loopback() && a.port() != 3240 => a.port(),
                        _ => {
                            let _ = ready_tx.send(Err(OverlayError::Runtime(
                                "overlay bound to forbidden port 3240 or non-loopback".into(),
                            )));
                            return;
                        }
                    };

                    let state = Arc::new(AppState {
                        engine: eng_clone,
                        port: actual_port,
                        shutdown_rx: ws_shutdown,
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
            .map_err(|e| OverlayError::Runtime(format!("spawn overlay thread: {e}")))?;

        let actual_port = ready_rx
            .blocking_recv()
            .map_err(|_| OverlayError::Runtime("overlay startup channel closed".into()))??;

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
}

fn is_loopback_host_header(host: &str, expected_port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == format!("127.0.0.1:{expected_port}")
        || h == format!("localhost:{expected_port}")
        || h == format!("[::1]:{expected_port}")
        || h == "127.0.0.1"
        || h == "localhost"
        || h == "[::1]"
}

fn is_loopback_origin(origin: &str, expected_port: u16) -> bool {
    let o = origin.trim();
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

async fn security_headers_and_host_guard(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: axum::http::Request<axum::body::Body>,
    next: Next,
) -> Response {
    match headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        Some(host_val) if is_loopback_host_header(host_val, state.port) => {}
        _ => return (StatusCode::FORBIDDEN, "Forbidden Host").into_response(),
    }
    if let Some(origin_hdr) = headers.get(header::ORIGIN) {
        match origin_hdr.to_str() {
            Ok(origin_val) if is_loopback_origin(origin_val, state.port) => {}
            _ => return (StatusCode::FORBIDDEN, "Forbidden Origin").into_response(),
        }
    }

    let mut resp = next.run(request).await;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(STRICT_CSP),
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
    let engine = state.engine.clone();
    let shutdown_rx = state.shutdown_rx.clone();
    ws.on_upgrade(move |socket| handle_ws_client(socket, engine, shutdown_rx))
}

async fn handle_ws_client(
    mut socket: WebSocket,
    engine: EngineHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut rx = engine.subscribe();
    loop {
        if *shutdown_rx.borrow() {
            let _ = socket.send(Message::Close(None)).await;
            break;
        }
        let msg_text = {
            let snap = rx.borrow_and_update();
            json!({
                "type": "telemetry",
                "data": snapshot_to_overlay_json(&snap),
            })
            .to_string()
        };
        if socket.send(Message::Text(msg_text.into())).await.is_err() {
            break;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                }
            }
            changed = rx.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}
