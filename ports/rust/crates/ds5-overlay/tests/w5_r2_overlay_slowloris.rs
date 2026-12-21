use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ds5_core::{EngineConfig, EngineRuntime};
use ds5_overlay::OverlayServerHandle;
use ds5_transport::{ConnectionMode, MockTransport};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn w5_r2_overlay_stop_is_bounded_under_half_open_slowloris_http_client() -> TestResult {
    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(mock, EngineConfig::default(), None, None)?;
    let overlay = OverlayServerHandle::new();
    let port = overlay.start(0, rt.handle())?;

    // Hold a single half-open HTTP request open for 5 seconds so an unbounded graceful shutdown hangs.
    let mut sock = TcpStream::connect(("127.0.0.1", port))?;
    let partial = format!("GET /overlay HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    sock.write_all(partial.as_bytes())?;
    sock.flush()?;

    let holder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(5));
        drop(sock);
    });

    std::thread::sleep(Duration::from_millis(80));
    let t0 = Instant::now();
    overlay.stop();
    let stop_elapsed = t0.elapsed();

    let _ = holder.join();
    rt.stop();

    assert!(
        stop_elapsed < Duration::from_millis(2_500),
        "overlay.stop() must complete with bounded drain timeout (<2.5s) even under a half-open HTTP request, took {stop_elapsed:?}"
    );
    Ok(())
}
