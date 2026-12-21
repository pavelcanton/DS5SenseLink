use std::collections::BTreeMap;
use std::error::Error;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ds5_core::{EngineConfig, EngineRuntime};
use ds5_overlay::{OverlayServerHandle, build_overlay_url};
use ds5_transport::{ConnectionMode, MockTransport};

type TestResult = Result<(), Box<dyn Error>>;

struct RawHttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

fn raw_http_get(
    port: u16,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> Result<RawHttpResp, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    let mut req = format!("GET {path} HTTP/1.1\r\n");
    let has_host = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"));
    if !has_host {
        req.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
    }
    for (k, v) in extra_headers {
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
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP response".to_string())?;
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

#[test]
fn overlay_server_lifecycle_csp_origin_host_port_3240_and_url_builder() -> TestResult {
    let transport = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(transport, EngineConfig::default(), None, None)?;
    let handle = rt.handle();

    let overlay = OverlayServerHandle::new();
    assert!(!overlay.status().running);

    // Port 3240 strictly rejected
    assert!(overlay.start(3240, handle.clone()).is_err());
    assert!(!overlay.status().running);

    // BUG-031: validated build_overlay_url supports ?show=<sections>,pad and ?show_exe=1
    let ok_url = build_overlay_url(
        8765,
        "dark",
        "compact",
        "ru",
        Some(&["triggers", "haptics", "pad"]),
        true,
    )?;
    assert_eq!(
        ok_url,
        "http://127.0.0.1:8765/overlay?theme=dark&layout=compact&lang=ru&show=triggers,haptics,pad&show_exe=1"
    );
    assert!(build_overlay_url(3240, "dark", "full", "ru", None, false).is_err());
    assert!(
        build_overlay_url(
            8765,
            "dark",
            "full",
            "ru",
            Some(&["triggers", "evil&x=1"]),
            false
        )
        .is_err()
    );

    let port = overlay.start(0, handle.clone())?;
    assert!(overlay.status().running);
    assert_eq!(overlay.status().port, port);

    // 1. /overlay serves HTML with strict CSP + nosniff
    let resp = raw_http_get(port, "/overlay", &[]).map_err(|e| e.to_string())?;
    assert_eq!(resp.status, 200);
    let csp = resp
        .headers
        .get("content-security-policy")
        .ok_or("missing CSP header")?;
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(resp.body.contains("overlay.js"));

    // 2. /api/state serves read-only JSON matching overlay.js schema
    let st_resp = raw_http_get(port, "/api/state", &[]).map_err(|e| e.to_string())?;
    assert_eq!(st_resp.status, 200);
    let body: serde_json::Value = serde_json::from_str(&st_resp.body)?;
    assert_eq!(body["ok"], serde_json::Value::Bool(true));
    assert!(body["data"]["input"]["l2"].is_number());
    assert!(body["data"]["arbitration"]["active_source"].is_string());

    // 3. Static allowlist serves overlay.js (with UX-005 canonical RU keys) and blocks arbitrary paths
    let js_resp = raw_http_get(port, "/static/overlay.js", &[]).map_err(|e| e.to_string())?;
    assert_eq!(js_resp.status, 200);
    assert!(js_resp.body.contains("GAME_PROFILE:"));
    assert!(js_resp.body.contains("MOD_UDP:"));
    let bad_static = raw_http_get(port, "/static/secret.txt", &[]).map_err(|e| e.to_string())?;
    assert_eq!(bad_static.status, 404);

    // 4. Non-loopback, spoofed-prefix, and cross-port loopback Origins rejected with 403
    let wrong_port = if port == 65535 { port - 1 } else { port + 1 };
    let wrong_port_v4 = format!("http://127.0.0.1:{wrong_port}");
    let wrong_port_lh = format!("http://localhost:{wrong_port}");
    for bad_origin in [
        "https://evil.attacker.example",
        "http://localhost:1234@evil.com",
        "http://127.0.0.1:80.evil.com",
        "http://localhost.evil.com",
        "http://127.0.0.1",
        wrong_port_v4.as_str(),
        wrong_port_lh.as_str(),
    ] {
        let evil_origin = raw_http_get(port, "/api/state", &[("Origin", bad_origin)])
            .map_err(|e| e.to_string())?;
        assert_eq!(
            evil_origin.status, 403,
            "spoofed or cross-port origin must be rejected: {bad_origin}"
        );
    }
    let exact_origin = format!("http://127.0.0.1:{port}");
    let good_origin = raw_http_get(port, "/api/state", &[("Origin", exact_origin.as_str())])
        .map_err(|e| e.to_string())?;
    assert_eq!(good_origin.status, 200);

    // 5. Non-loopback Host header rejected with 403 (DNS rebinding guard)
    let evil_host = raw_http_get(
        port,
        "/api/state",
        &[("Host", "evil.attacker.example:8765")],
    )
    .map_err(|e| e.to_string())?;
    assert_eq!(evil_host.status, 403);

    // 6. Active WebSocket client must NOT deadlock `overlay.stop()`
    {
        let mut ws = TcpStream::connect(("127.0.0.1", port))?;
        ws.set_read_timeout(Some(Duration::from_secs(2)))?;
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        ws.write_all(req.as_bytes())?;
        let mut buf = [0u8; 512];
        let n = ws.read(&mut buf)?;
        let head = String::from_utf8_lossy(&buf[..n]);
        assert!(head.contains("101"), "expected WS 101 upgrade, got: {head}");

        let t0 = Instant::now();
        overlay.stop();
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "overlay.stop() stalled with active WS client"
        );
        drop(ws);
    }

    // 7. Hot-stop releases socket immediately
    assert!(!overlay.status().running);
    assert!(raw_http_get(port, "/api/state", &[]).is_err());

    rt.stop();
    Ok(())
}
