use std::collections::BTreeMap;
use std::error::Error;
use std::io::{Read, Write};
use std::net::{TcpListener as StdTcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ds5_core::{EngineCommand, EngineConfig, EngineRuntime};
use ds5_overlay::{
    DEFAULT_OVERLAY_PORT, MAX_WS_CLIENTS, OverlayServerHandle, build_overlay_url,
    format_overlay_url, snapshot_to_overlay_json,
};
use ds5_transport::{ConnectionMode, MockTransport, SimulatedInputPatch};

type TestResult = Result<(), Box<dyn Error>>;

struct RawHttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

fn raw_http_get_multi(
    port: u16,
    path: &str,
    headers_list: &[(&str, &str)],
) -> Result<RawHttpResp, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    let mut req = format!("GET {path} HTTP/1.1\r\n");
    let has_host = headers_list
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"));
    if !has_host {
        req.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
    }
    for (k, v) in headers_list {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "missing HTTP header separator".to_string())?;
    let mut lines = head.lines();
    let status_line = lines.next().ok_or_else(|| "empty HTTP response".to_string())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed status line: {status_line}"))?
        .parse()
        .map_err(|e| format!("bad status code: {e}"))?;
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Ok(RawHttpResp {
        status,
        headers,
        body: body.to_string(),
    })
}

type WsHandshakeOutcome = Result<(TcpStream, Vec<u8>), (u16, String)>;

fn try_open_raw_ws(port: u16) -> Result<WsHandshakeOutcome, String> {
    let mut ws = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    ws.set_read_timeout(Some(Duration::from_millis(800)))
        .map_err(|e| e.to_string())?;
    let req = format!(
        "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    ws.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 512];
    loop {
        let n = ws.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("unexpected EOF during WS handshake".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
            let status_code = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            if status_code == 101 {
                let leftover = buf[pos + 4..].to_vec();
                return Ok(Ok((ws, leftover)));
            }
            return Ok(Err((status_code, head)));
        }
    }
}

fn open_raw_ws(port: u16) -> Result<(TcpStream, Vec<u8>), String> {
    match try_open_raw_ws(port)? {
        Ok(pair) => Ok(pair),
        Err((code, head)) => Err(format!("expected 101 Switching Protocols, got {code}: {head}")),
    }
}

fn read_ws_frame(ws: &mut TcpStream, carry: &mut Vec<u8>) -> Result<(u8, Vec<u8>), std::io::Error> {
    let fill_to =
        |ws: &mut TcpStream, buf: &mut Vec<u8>, need: usize| -> Result<(), std::io::Error> {
            let mut tmp = [0u8; 1024];
            while buf.len() < need {
                let n = ws.read(&mut tmp)?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "WS EOF",
                    ));
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Ok(())
        };
    fill_to(ws, carry, 2)?;
    let opcode = carry[0] & 0x0F;
    let len_code = (carry[1] & 0x7F) as usize;
    let (hdr_len, payload_len) = if len_code <= 125 {
        (2, len_code)
    } else if len_code == 126 {
        fill_to(ws, carry, 4)?;
        let len = u16::from_be_bytes([carry[2], carry[3]]) as usize;
        (4, len)
    } else {
        fill_to(ws, carry, 10)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&carry[2..10]);
        (10, u64::from_be_bytes(arr) as usize)
    };
    fill_to(ws, carry, hdr_len + payload_len)?;
    let payload = carry[hdr_len..hdr_len + payload_len].to_vec();
    carry.drain(..hdr_len + payload_len);
    Ok((opcode, payload))
}

fn build_masked_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x12u8, 0x34, 0x56, 0x78];
    let mut out = Vec::with_capacity(6 + payload.len());
    out.push(0x80 | (opcode & 0x0F));
    assert!(payload.len() <= 125);
    out.push(0x80 | (payload.len() as u8));
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i % 4]);
    }
    out
}

#[test]
fn sec_021_port_0_3240_rejection_duplicate_origin_strict_host_xfo_ipv6_csp_and_bind_error_join()
-> TestResult {
    // URL builders: port 0 & 3240 rejection + fallback/validation branches
    assert!(build_overlay_url(0, "dark", "full", "ru", None, false).is_err());
    assert!(build_overlay_url(3240, "dark", "full", "ru", None, false).is_err());
    assert!(build_overlay_url(8765, "neon", "full", "ru", None, false).is_err());
    assert!(build_overlay_url(8765, "dark", "grid", "ru", None, false).is_err());
    assert!(build_overlay_url(8765, "dark", "full", "fr", None, false).is_err());
    assert!(build_overlay_url(8765, "dark", "full", "ru", Some(&[]), false).is_err());
    assert!(
        build_overlay_url(
            8765,
            "dark",
            "full",
            "ru",
            Some(&["triggers", "triggers"]),
            true
        )?
        .ends_with("&show=triggers&show_exe=1")
    );

    let fmt_0 = format_overlay_url(0, "unknown_theme", "unknown_layout", "unknown_lang");
    let fmt_3240 = format_overlay_url(3240, "light", "bar", "en");
    assert_eq!(
        fmt_0,
        format!("http://127.0.0.1:{DEFAULT_OVERLAY_PORT}/overlay?theme=dark&layout=full&lang=ru")
    );
    assert_eq!(
        fmt_3240,
        format!("http://127.0.0.1:{DEFAULT_OVERLAY_PORT}/overlay?theme=light&layout=bar&lang=en")
    );

    let transport = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(transport, EngineConfig::default(), None, None)?;
    let overlay = OverlayServerHandle::new();

    // SEC-021: Bind collision error must join worker thread cleanly and leave status.running == false!
    {
        let occupied = StdTcpListener::bind(("127.0.0.1", 0))?;
        let occupied_port = occupied.local_addr()?.port();
        let bind_err = overlay.start(occupied_port, rt.handle());
        assert!(
            bind_err.is_err(),
            "binding already-occupied port must return Err and join thread cleanly"
        );
        assert!(!overlay.status().running);
    }

    let port = overlay.start(0, rt.handle())?;
    assert!(overlay.status().url.contains(&format!("127.0.0.1:{port}")));

    // 1. X-Frame-Options: DENY and IPv6 ws://[::1]:* in CSP on 200 & static assets
    let ok_resp = raw_http_get_multi(port, "/overlay", &[])?;
    assert_eq!(ok_resp.status, 200);
    assert!(ok_resp.body.contains("overlay.js"));
    assert_eq!(
        ok_resp.headers.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );
    let csp = ok_resp
        .headers
        .get("content-security-policy")
        .ok_or("missing CSP")?;
    assert!(csp.contains("ws://[::1]:*"));

    assert_eq!(raw_http_get_multi(port, "/static/overlay.css", &[])?.status, 200);
    assert_eq!(raw_http_get_multi(port, "/static/favicon.svg", &[])?.status, 200);
    let nf = raw_http_get_multi(port, "/static/missing.png", &[])?;
    assert_eq!(nf.status, 404);
    assert_eq!(
        nf.headers.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );

    // 2. Valid IPv6 / localhost Host & Origin & Sec-Fetch-Site & Referer accepted
    let v6_host = format!("[::1]:{port}");
    let v6_origin = format!("http://[::1]:{port}");
    let good_ref = format!("http://127.0.0.1:{port}/overlay?theme=dark");
    let v6_ok = raw_http_get_multi(
        port,
        "/api/state",
        &[
            ("Host", v6_host.as_str()),
            ("Origin", v6_origin.as_str()),
            ("Sec-Fetch-Site", "same-origin"),
            ("Referer", good_ref.as_str()),
        ],
    )?;
    assert_eq!(v6_ok.status, 200);

    // 3. Duplicate Host, duplicate Origin, comma-folded Origin, duplicate Sec-Fetch-Site, duplicate Referer rejected
    let good_origin = format!("http://127.0.0.1:{port}");
    let dup_origin = raw_http_get_multi(
        port,
        "/api/state",
        &[
            ("Origin", good_origin.as_str()),
            ("Origin", "https://evil.attacker.example"),
        ],
    )?;
    assert_eq!(dup_origin.status, 403);
    assert_eq!(
        dup_origin.headers.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );

    let comma_origin = format!("{good_origin}, https://evil.attacker.example");
    assert_eq!(
        raw_http_get_multi(port, "/api/state", &[("Origin", comma_origin.as_str())])?.status,
        403
    );
    assert_eq!(
        raw_http_get_multi(port, "/api/state", &[("Origin", "http://[::1]")])?.status,
        403
    );
    let wrong_v6 = format!("http://[::1]:{}", if port == 65535 { port - 1 } else { port + 1 });
    assert_eq!(
        raw_http_get_multi(port, "/api/state", &[("Origin", wrong_v6.as_str())])?.status,
        403
    );
    assert_eq!(
        raw_http_get_multi(
            port,
            "/api/state",
            &[
                ("Host", &format!("127.0.0.1:{port}")),
                ("Host", "evil.example")
            ]
        )?
        .status,
        403
    );
    assert_eq!(
        raw_http_get_multi(port, "/api/state", &[("Host", "localhost")])?.status,
        403
    );
    assert_eq!(
        raw_http_get_multi(port, "/api/state", &[("Sec-Fetch-Site", "cross-site")])?.status,
        403
    );
    assert_eq!(
        raw_http_get_multi(
            port,
            "/api/state",
            &[
                ("Sec-Fetch-Site", "same-origin"),
                ("Sec-Fetch-Site", "cross-site")
            ]
        )?
        .status,
        403
    );
    assert_eq!(
        raw_http_get_multi(
            port,
            "/api/state",
            &[("Referer", "https://evil.attacker.example/page")]
        )?
        .status,
        403
    );
    assert_eq!(
        raw_http_get_multi(
            port,
            "/api/state",
            &[("Referer", good_ref.as_str()), ("Referer", "http://evil")]
        )?
        .status,
        403
    );

    overlay.stop();
    rt.stop();
    Ok(())
}

#[test]
fn perf_001_and_sec_021_ws_no_idle_spam_ping_pong_close_broadcast_and_semaphore_cap() -> TestResult {
    let transport = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(transport, EngineConfig::default(), None, None)?;
    let settle_deadline = Instant::now() + Duration::from_secs(1);
    while !rt.handle().snapshot().connected && Instant::now() < settle_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(25));
    let overlay = OverlayServerHandle::new();
    let port = overlay.start(0, rt.handle())?;

    // Open MAX_WS_CLIENTS concurrent WS connections (including >= 10 idle clients for PERF-001!)
    let mut clients: Vec<(TcpStream, Vec<u8>)> = Vec::with_capacity(MAX_WS_CLIENTS);
    for _ in 0..MAX_WS_CLIENTS {
        let (mut ws, mut carry) = open_raw_ws(port)?;
        let (op0, payload0) = read_ws_frame(&mut ws, &mut carry)?;
        assert_eq!(op0, 0x1);
        assert!(String::from_utf8_lossy(&payload0).contains("\"telemetry\""));
        clients.push((ws, carry));
    }

    // Client MAX_WS_CLIENTS + 1 MUST be rejected with 503 Service Unavailable (SEC-021 / PERF-001)!
    match try_open_raw_ws(port)? {
        Ok(_) => return Err("expected 503 rejection above MAX_WS_CLIENTS".into()),
        Err((code, head)) => {
            assert_eq!(code, 503, "expected 503 above WS cap, got {code}: {head}");
            assert!(head.to_ascii_lowercase().contains("x-frame-options: deny"));
        }
    }

    // Test Ping -> Pong and ignored client Text frame on client[0]
    {
        let (ws0, carry0) = &mut clients[0];
        ws0.write_all(&build_masked_client_frame(0x1, b"ignored-client-text"))?;
        ws0.write_all(&build_masked_client_frame(0x9, b"ds5p"))?;
        let (op_pong, pong_payload) = read_ws_frame(ws0, carry0)?;
        assert_eq!(op_pong, 0xA);
        assert_eq!(pong_payload, b"ds5p");
    }

    // Verify 0 duplicate idle telemetry pushes across 300ms idle window
    {
        let (ws0, carry0) = &mut clients[0];
        ws0.set_read_timeout(Some(Duration::from_millis(300)))?;
        let mut idle_telemetry_frames = 0usize;
        let deadline = Instant::now() + Duration::from_millis(300);
        while Instant::now() < deadline {
            match read_ws_frame(ws0, carry0) {
                Ok((0x1, data)) if String::from_utf8_lossy(&data).contains("\"telemetry\"") => {
                    idle_telemetry_frames += 1;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        assert_eq!(idle_telemetry_frames, 0);
    }

    // Mutate simulated input (L2 = 212) -> shared broadcaster pushes updated telemetry frame to all clients!
    let _ = rt.handle().send(EngineCommand::SimulateMockInput {
        patch: SimulatedInputPatch {
            l2: Some(212),
            ..SimulatedInputPatch::default()
        },
    });
    for (ws_c, carry_c) in clients.iter_mut().take(3) {
        ws_c.set_read_timeout(Some(Duration::from_secs(1)))?;
        let (op, data) = read_ws_frame(ws_c, carry_c)?;
        assert_eq!(op, 0x1);
        let txt = String::from_utf8_lossy(&data);
        assert!(txt.contains("\"l2\":212"), "expected l2:212 push, got: {txt}");
    }

    // Close client[0] cleanly via RFC 6455 Close frame (0x8) -> permit released so a new client can connect!
    if let Some((mut ws0, mut carry0)) = clients.pop() {
        ws0.write_all(&build_masked_client_frame(0x8, &[0x03, 0xE8]))?;
        let _ = read_ws_frame(&mut ws0, &mut carry0);
        drop(ws0);
    }
    std::thread::sleep(Duration::from_millis(50));
    let (reopened, _) = open_raw_ws(port)?;
    drop(reopened);
    drop(clients);

    overlay.stop();
    rt.stop();
    Ok(())
}

#[test]
fn proto_025_and_math_022_trigger_feedback_all_modes_and_nan_inf_sanitization() -> TestResult {
    let transport = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(transport, EngineConfig::default(), None, None)?;
    let mut snap = (*rt.handle().snapshot()).clone();

    let set_mode = |eff: &mut _, mode: &str| -> Result<(), Box<dyn Error>> {
        let mut v = serde_json::to_value(&*eff)?;
        v["mode"] = serde_json::Value::String(mode.into());
        if mode == "weapon" {
            v["position"] = serde_json::json!(2);
            v["end_position"] = serde_json::json!(6);
            v["strength"] = serde_json::json!(6);
        }
        *eff = serde_json::from_value(v)?;
        Ok(())
    };

    // 1. Feedback + Weapon (0x25 -> weapon_fired, motor_active=false; 0x1F -> clamped stop_location=9, resisting)
    set_mode(&mut snap.left_trigger, "feedback")?;
    set_mode(&mut snap.right_trigger, "weapon")?;
    snap.input.l2_feedback_status = 0x1F;
    snap.input.r2_feedback_status = 0x25;
    snap.haptics_status.vcm_rms_left = f32::NAN;
    snap.haptics_status.vcm_rms_right = f32::INFINITY;
    snap.active_label = "easy_fps".into();

    let out = snapshot_to_overlay_json(&snap);
    assert_eq!(out["arbitration"]["label"], "easy:fps");
    assert_eq!(out["trigger_feedback"]["left"]["stop_location"], 9);
    assert_eq!(out["trigger_feedback"]["left"]["motor_active"], true);
    assert_eq!(out["trigger_feedback"]["left"]["motor_status"], "resisting");
    assert_eq!(out["trigger_feedback"]["right"]["stop_location"], 5);
    assert_eq!(out["trigger_feedback"]["right"]["motor_active"], false);
    assert_eq!(
        out["trigger_feedback"]["right"]["motor_status"],
        "weapon_fired"
    );
    assert!(out["audio"]["live_haptics"]["rms_left"].is_number());
    assert!(out["audio"]["live_haptics"]["rms_right"].is_number());

    // 2. Vibration & Bow/Machine modes + weapon_wall (0x13) & weapon_ready (0x02) & unknown hi nibble (0x34)
    set_mode(&mut snap.left_trigger, "vibration")?;
    set_mode(&mut snap.right_trigger, "weapon")?;
    snap.input.l2_feedback_status = 0x14;
    snap.input.r2_feedback_status = 0x13;
    let out2 = snapshot_to_overlay_json(&snap);
    assert_eq!(
        out2["trigger_feedback"]["left"]["motor_status"],
        "vibrating"
    );
    assert_eq!(
        out2["trigger_feedback"]["right"]["motor_status"],
        "weapon_wall"
    );

    set_mode(&mut snap.left_trigger, "bow")?;
    set_mode(&mut snap.right_trigger, "off")?;
    snap.input.l2_feedback_status = 0x12;
    snap.input.r2_feedback_status = 0x34;
    let out3 = snapshot_to_overlay_json(&snap);
    assert_eq!(out3["trigger_feedback"]["left"]["motor_status"], "active");
    assert_eq!(
        out3["trigger_feedback"]["right"]["motor_status"],
        "state_0x3"
    );

    rt.stop();
    Ok(())
}

fn srgb_luminance(hex: &str) -> f64 {
    let raw = hex.trim_start_matches('#');
    assert_eq!(raw.len(), 6, "expected 6-digit hex color, got {hex}");
    let chan = |i: usize| -> f64 {
        let v = u8::from_str_radix(&raw[i..i + 2], 16).unwrap_or(0) as f64 / 255.0;
        if v <= 0.03928 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * chan(0) + 0.7152 * chan(2) + 0.0722 * chan(4)
}

fn contrast_ratio(a: &str, b: &str) -> f64 {
    let la = srgb_luminance(a);
    let lb = srgb_luminance(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

#[test]
fn qw_ui_01_overlay_css_light_progress_contrast_and_chroma_key_safety() {
    let css = include_str!("../../../assets/overlay/overlay.css");

    // 1. Light theme progress bar overrides present for both Chromium/OBS CEF and Firefox
    for rule in [
        "html[data-ov-theme=\"light\"] progress.bar-l2::-webkit-progress-value",
        "html[data-ov-theme=\"light\"] progress.bar-r2::-webkit-progress-value",
        "html[data-ov-theme=\"light\"] progress.bar-vcm::-webkit-progress-value",
        "html[data-ov-theme=\"light\"] progress.bar-l2::-moz-progress-bar",
        "html[data-ov-theme=\"light\"] progress.bar-r2::-moz-progress-bar",
        "html[data-ov-theme=\"light\"] progress.bar-vcm::-moz-progress-bar",
    ] {
        assert!(css.contains(rule), "missing QW-UI-01 CSS rule: {rule}");
    }

    // WCAG 2.2 SC 1.4.11 >= 3.0:1 non-text contrast for every Light progress fill stop against #dce5f2 track
    for stop in ["#004bb5", "#0369a1", "#9f1239", "#be123c", "#047857", "#b45309"] {
        let ratio = contrast_ratio(stop, "#dce5f2");
        assert!(
            ratio >= 3.0,
            "Light progress fill {stop} on #dce5f2 must meet WCAG 2.2 SC 1.4.11 >= 3.0:1 (got {ratio:.2}:1)"
        );
    }

    // 2. Bar/strip lightbar vertical geometry preserved
    assert!(css.contains("html[data-ov-layout=\"bar\"] .ov-lb-bar"));
    assert!(css.contains("width: 7px; height: 32px;"));

    // 3. Chroma theme replaces green status/VCM accents to prevent #00b140 chroma-key bleed
    assert!(css.contains("html[data-ov-theme=\"chroma\"] .dot-ok"));
    assert!(css.contains("html[data-ov-theme=\"chroma\"] #ov-conn[data-conn=\"usb\"]"));
    assert!(css.contains("html[data-ov-theme=\"chroma\"] progress.bar-vcm::-webkit-progress-value"));
    assert!(css.contains("--ov-ok: #38bdf8;"));
}
