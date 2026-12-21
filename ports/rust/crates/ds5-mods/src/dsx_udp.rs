//! Loopback-only DSX Legacy UDP server (`127.0.0.1:6969`) with token-bucket rate limiting,
//! Trigger Opcode Firewall, and Read-Only Wiretap diagnostics callback.

use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ds5_protocol::reports::OutputCommand;
use ds5_safety::net::{validate_loopback_host, validate_port};
use ds5_safety::pii::scrub_pii;
use serde::{Deserialize, Serialize};

use crate::dsx_codec::{
    DsxDecodedPacket, MAX_UDP_PACKET_BYTES, build_dsx_status_reply, decode_dsx_packet,
};
use crate::error::ModsError;

pub const DEFAULT_DSX_UDP_PORT: u16 = 6969;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsxWiretapEvent {
    pub instruction_count: usize,
    pub blocked_opcodes: usize,
    pub reset_to_user: bool,
    pub status_requested: bool,
    pub has_wav_audio: bool,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct DsxUdpStatus {
    pub running: bool,
    pub bound_port: u16,
    pub ttl_seconds: f64,
    pub packets_received: u64,
    pub packets_rejected: u64,
    pub blocked_opcodes: u64,
    pub rate_limited: u64,
}

pub type DsxCommandSink = Arc<dyn Fn(OutputCommand, Option<f64>) + Send + Sync>;
pub type DsxResetSink = Arc<dyn Fn() + Send + Sync>;
pub type DsxStatusProvider = Arc<dyn Fn() -> (bool, u8, bool) + Send + Sync>;
pub type DsxWiretapCallback = Arc<dyn Fn(DsxWiretapEvent) + Send + Sync>;

pub struct DsxServerCallbacks {
    pub on_command: DsxCommandSink,
    pub on_reset: DsxResetSink,
    pub status_provider: DsxStatusProvider,
    pub wiretap: Option<DsxWiretapCallback>,
}

struct SharedDsxState {
    status: DsxUdpStatus,
    ttl_seconds: f64,
}

pub struct DsxUdpServer {
    shared: Arc<Mutex<SharedDsxState>>,
    stop_flag: Arc<AtomicBool>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl Default for DsxUdpServer {
    fn default() -> Self {
        Self::new(5.0)
    }
}

impl DsxUdpServer {
    pub fn new(ttl_seconds: f64) -> Self {
        let ttl = if ttl_seconds.is_finite() && (0.0..=86_400.0).contains(&ttl_seconds) {
            ttl_seconds
        } else {
            5.0
        };
        Self {
            shared: Arc::new(Mutex::new(SharedDsxState {
                status: DsxUdpStatus {
                    ttl_seconds: ttl,
                    ..DsxUdpStatus::default()
                },
                ttl_seconds: ttl,
            })),
            stop_flag: Arc::new(AtomicBool::new(false)),
            join: Mutex::new(None),
        }
    }

    pub fn set_ttl_seconds(&self, ttl_seconds: f64) -> Result<(), ModsError> {
        if !ttl_seconds.is_finite() || !(0.0..=86_400.0).contains(&ttl_seconds) {
            return Err(ModsError::InvalidDsxPacket(
                "ttl_seconds must be in 0..=86400".into(),
            ));
        }
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.ttl_seconds = ttl_seconds;
        g.status.ttl_seconds = ttl_seconds;
        Ok(())
    }

    pub fn status(&self) -> DsxUdpStatus {
        self.shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .status
            .clone()
    }

    fn stop_locked(&self, guard: &mut Option<JoinHandle<()>>) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = guard.take() {
            let _ = h.join();
        }
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.status.running = false;
        g.status.bound_port = 0;
    }

    pub fn start(
        &self,
        host: &str,
        port: u16,
        callbacks: DsxServerCallbacks,
    ) -> Result<u16, ModsError> {
        validate_loopback_host(host)?;
        if port != 0 {
            validate_port(port, true)?;
        }
        let mut lifecycle = self.join.lock().unwrap_or_else(|p| p.into_inner());
        self.stop_locked(&mut lifecycle);

        let bind_addr = if host.trim() == "::1" {
            format!("[::1]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let sock = UdpSocket::bind(&bind_addr)
            .map_err(|e| ModsError::Io(format!("DSX bind {bind_addr} failed: {e}")))?;
        let local = sock
            .local_addr()
            .map_err(|e| ModsError::Io(e.to_string()))?;
        if !local.ip().is_loopback() || local.port() == 3240 {
            return Err(ModsError::InvalidDsxPacket(
                "DSX server refused non-loopback or port 3240".into(),
            ));
        }
        sock.set_read_timeout(Some(Duration::from_millis(15)))
            .map_err(|e| ModsError::Io(e.to_string()))?;

        let bound_port = local.port();
        self.stop_flag.store(false, Ordering::SeqCst);

        let shared = Arc::clone(&self.shared);
        let stop_flag = Arc::clone(&self.stop_flag);
        let jh = thread::Builder::new()
            .name("ds5-dsx-udp".to_string())
            .spawn(move || run_dsx_loop(sock, shared, stop_flag, callbacks))
            .map_err(|e| ModsError::Io(format!("spawn DSX thread: {e}")))?;

        {
            let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            g.status.running = true;
            g.status.bound_port = bound_port;
        }
        *lifecycle = Some(jh);
        Ok(bound_port)
    }

    pub fn stop(&self) {
        let mut lifecycle = self.join.lock().unwrap_or_else(|p| p.into_inner());
        self.stop_locked(&mut lifecycle);
    }
}

impl Drop for DsxUdpServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_dsx_loop(
    sock: UdpSocket,
    shared: Arc<Mutex<SharedDsxState>>,
    stop_flag: Arc<AtomicBool>,
    callbacks: DsxServerCallbacks,
) {
    let mut buf = vec![0u8; MAX_UDP_PACKET_BYTES + 1];
    let mut tokens = 200.0_f64;
    let mut last_refill = Instant::now();

    while !stop_flag.load(Ordering::Relaxed) {
        let Ok((len, peer)) = sock.recv_from(&mut buf) else {
            continue;
        };
        if !peer.ip().is_loopback() || peer.port() == 3240 {
            let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
            g.status.packets_rejected = g.status.packets_rejected.saturating_add(1);
            continue;
        }

        let now = Instant::now();
        let dt = now.duration_since(last_refill).as_secs_f64();
        last_refill = now;
        tokens = (tokens + dt * 500.0).min(200.0);
        if tokens < 1.0 {
            let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
            g.status.rate_limited = g.status.rate_limited.saturating_add(1);
            continue;
        }
        tokens -= 1.0;

        if len > MAX_UDP_PACKET_BYTES {
            let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
            g.status.packets_rejected = g.status.packets_rejected.saturating_add(1);
            continue;
        }

        match decode_dsx_packet(&buf[..len]) {
            Ok(decoded) => handle_decoded(decoded, peer, &sock, &shared, &callbacks),
            Err(e) => {
                {
                    let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                    g.status.packets_rejected = g.status.packets_rejected.saturating_add(1);
                }
                if let Some(ref tap) = callbacks.wiretap {
                    tap(DsxWiretapEvent {
                        instruction_count: 0,
                        blocked_opcodes: 0,
                        reset_to_user: false,
                        status_requested: false,
                        has_wav_audio: false,
                        errors: vec![scrub_pii(&e.to_string())],
                    });
                }
            }
        }
    }
}

fn handle_decoded(
    decoded: DsxDecodedPacket,
    peer: std::net::SocketAddr,
    sock: &UdpSocket,
    shared: &Arc<Mutex<SharedDsxState>>,
    callbacks: &DsxServerCallbacks,
) {
    let ttl_opt = {
        let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
        g.status.packets_received = g.status.packets_received.saturating_add(1);
        g.status.blocked_opcodes = g
            .status
            .blocked_opcodes
            .saturating_add(decoded.blocked_opcodes as u64);
        if g.ttl_seconds > 0.0 {
            Some(g.ttl_seconds)
        } else {
            None
        }
    };

    if decoded.reset_to_user {
        (callbacks.on_reset)();
    }
    if let Some(cmd) = decoded.command {
        (callbacks.on_command)(cmd, ttl_opt);
    }
    if decoded.status_requested {
        let (conn, bat, is_bt) = (callbacks.status_provider)();
        let reply = build_dsx_status_reply(conn, bat, is_bt);
        let _ = sock.send_to(&reply, peer);
    }
    if let Some(ref tap) = callbacks.wiretap {
        tap(DsxWiretapEvent {
            instruction_count: decoded.instruction_count,
            blocked_opcodes: decoded.blocked_opcodes,
            reset_to_user: decoded.reset_to_user,
            status_requested: decoded.status_requested,
            has_wav_audio: decoded.wav_audio.is_some(),
            errors: decoded.errors,
        });
    }
}
