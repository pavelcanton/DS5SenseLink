//! Loopback-only DSX Legacy UDP server (`127.0.0.1:6969`) with token-bucket rate limiting,
//! Trigger Opcode Firewall, bounded Type 10 WAV audio callback, reflection guard, and Read-Only Wiretap.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ds5_protocol::reports::OutputCommand;
use ds5_safety::net::{FORBIDDEN_USBIP_PORT, validate_loopback_host, validate_port};
use ds5_safety::pii::scrub_pii;
use serde::{Deserialize, Serialize};

use crate::dsx_codec::{
    DsxDecodedPacket, MAX_BASE64_AUDIO_CHARS, MAX_UDP_PACKET_BYTES, build_dsx_status_reply,
    decode_dsx_packet,
};
use crate::error::ModsError;

pub const DEFAULT_DSX_UDP_PORT: u16 = 6969;
const MAX_CONSECUTIVE_RECV_ERRORS: u32 = 32;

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
    #[serde(default)]
    pub send_errors: u64,
}

pub type DsxCommandSink = Arc<dyn Fn(OutputCommand, Option<f64>) + Send + Sync>;
pub type DsxResetSink = Arc<dyn Fn() + Send + Sync>;
pub type DsxStatusProvider = Arc<dyn Fn() -> (bool, u8, bool) + Send + Sync>;
pub type DsxWiretapCallback = Arc<dyn Fn(DsxWiretapEvent) + Send + Sync>;
/// Bounded Type 10 (`AudioPlayBase64`) WAV/PCM playback callback (`PROTO-017`).
pub type DsxAudioSink = Arc<dyn Fn(Vec<u8>) -> Result<(), String> + Send + Sync>;

pub struct DsxServerCallbacks {
    pub on_command: DsxCommandSink,
    pub on_reset: DsxResetSink,
    pub status_provider: DsxStatusProvider,
    pub wiretap: Option<DsxWiretapCallback>,
}

struct SharedDsxState {
    status: DsxUdpStatus,
    ttl_seconds: f64,
    audio_sink: Option<DsxAudioSink>,
}

struct WorkerExitGuard {
    shared: Arc<Mutex<SharedDsxState>>,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.status.running = false;
        g.status.bound_port = 0;
    }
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

fn sanitize_ttl(ttl_seconds: f64) -> Option<f64> {
    if !ttl_seconds.is_finite() || !(0.0..=86_400.0).contains(&ttl_seconds) {
        return None;
    }
    Some(if ttl_seconds == 0.0 { 0.0 } else { ttl_seconds })
}

impl DsxUdpServer {
    pub fn new(ttl_seconds: f64) -> Self {
        let ttl = sanitize_ttl(ttl_seconds).unwrap_or(5.0);
        Self {
            shared: Arc::new(Mutex::new(SharedDsxState {
                status: DsxUdpStatus {
                    ttl_seconds: ttl,
                    ..DsxUdpStatus::default()
                },
                ttl_seconds: ttl,
                audio_sink: None,
            })),
            stop_flag: Arc::new(AtomicBool::new(false)),
            join: Mutex::new(None),
        }
    }

    pub fn set_ttl_seconds(&self, ttl_seconds: f64) -> Result<(), ModsError> {
        let Some(ttl) = sanitize_ttl(ttl_seconds) else {
            return Err(ModsError::InvalidDsxPacket(
                "ttl_seconds must be finite and in 0..=86400".into(),
            ));
        };
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.ttl_seconds = ttl;
        g.status.ttl_seconds = ttl;
        Ok(())
    }

    /// Configure or clear the bounded Type 10 WAV/PCM audio playback sink (`PROTO-017`).
    pub fn set_audio_sink(&self, audio_sink: Option<DsxAudioSink>) {
        let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        g.audio_sink = audio_sink;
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
        let trimmed = host.trim();
        validate_loopback_host(trimmed)?;
        if port != 0 {
            validate_port(port, true)?;
        }
        let mut lifecycle = self.join.lock().unwrap_or_else(|p| p.into_inner());
        self.stop_locked(&mut lifecycle);

        let bind_addr = if matches!(trimmed, "::1" | "[::1]") {
            format!("[::1]:{port}")
        } else {
            format!("{trimmed}:{port}")
        };
        let sock = UdpSocket::bind(&bind_addr)
            .map_err(|e| ModsError::Io(format!("DSX bind {bind_addr} failed: {e}")))?;
        let local = sock
            .local_addr()
            .map_err(|e| ModsError::Io(e.to_string()))?;
        if !local.ip().is_loopback() || local.port() == FORBIDDEN_USBIP_PORT {
            return Err(ModsError::InvalidDsxPacket(
                "DSX server refused non-loopback or port 3240".into(),
            ));
        }
        sock.set_read_timeout(Some(Duration::from_millis(15)))
            .map_err(|e| ModsError::Io(e.to_string()))?;

        let bound_port = local.port();
        self.stop_flag.store(false, Ordering::SeqCst);
        {
            let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            g.status.running = true;
            g.status.bound_port = bound_port;
        }

        let shared = Arc::clone(&self.shared);
        let stop_flag = Arc::clone(&self.stop_flag);
        let jh = match thread::Builder::new()
            .name("ds5-dsx-udp".to_string())
            .spawn(move || run_dsx_loop(sock, bound_port, shared, stop_flag, callbacks))
        {
            Ok(h) => h,
            Err(e) => {
                let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
                g.status.running = false;
                g.status.bound_port = 0;
                return Err(ModsError::Io(format!("spawn DSX thread: {e}")));
            }
        };

        *lifecycle = Some(jh);
        Ok(bound_port)
    }

    pub fn start_with_audio(
        &self,
        host: &str,
        port: u16,
        callbacks: DsxServerCallbacks,
        audio_sink: Option<DsxAudioSink>,
    ) -> Result<u16, ModsError> {
        self.set_audio_sink(audio_sink);
        self.start(host, port, callbacks)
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

#[doc(hidden)]
pub trait DatagramIo: Send + Sync {
    fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)>;
    fn send_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize>;
}

impl DatagramIo for UdpSocket {
    fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, buf)
    }

    fn send_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        UdpSocket::send_to(self, buf, addr)
    }
}

fn is_safe_loopback_peer(peer: &SocketAddr, bound_port: u16) -> bool {
    let ip_ok = match peer.ip() {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    };
    let p = peer.port();
    ip_ok && p != 0 && p != FORBIDDEN_USBIP_PORT && p != bound_port
}

fn run_dsx_loop(
    sock: UdpSocket,
    bound_port: u16,
    shared: Arc<Mutex<SharedDsxState>>,
    stop_flag: Arc<AtomicBool>,
    callbacks: DsxServerCallbacks,
) {
    run_dsx_loop_inner(&sock, bound_port, shared, stop_flag, callbacks, 50);
}

fn run_dsx_loop_inner(
    sock: &dyn DatagramIo,
    bound_port: u16,
    shared: Arc<Mutex<SharedDsxState>>,
    stop_flag: Arc<AtomicBool>,
    callbacks: DsxServerCallbacks,
    max_backoff_ms: u64,
) {
    let _exit_guard = WorkerExitGuard {
        shared: Arc::clone(&shared),
    };
    let mut buf = vec![0u8; MAX_UDP_PACKET_BYTES];
    let mut tokens = 200.0_f64;
    let mut last_refill = Instant::now();
    let mut consecutive_errors: u32 = 0;

    while !stop_flag.load(Ordering::Relaxed) {
        let (len, peer) = match sock.recv_from(&mut buf) {
            Ok(pair) => {
                consecutive_errors = 0;
                pair
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) || e.raw_os_error() == Some(10054) =>
            {
                consecutive_errors = 0;
                continue;
            }
            Err(e) if e.raw_os_error() == Some(10040) => {
                consecutive_errors = 0;
                let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                g.status.packets_rejected = g.status.packets_rejected.saturating_add(1);
                continue;
            }
            Err(_) => {
                consecutive_errors = consecutive_errors.saturating_add(1);
                if consecutive_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                    break;
                }
                if max_backoff_ms > 0 {
                    let backoff_ms = (2u64 << consecutive_errors.min(5)).min(max_backoff_ms);
                    thread::sleep(Duration::from_millis(backoff_ms));
                }
                continue;
            }
        };

        if !is_safe_loopback_peer(&peer, bound_port) {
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

        match decode_dsx_packet(&buf[..len]) {
            Ok(decoded) => handle_decoded(decoded, peer, bound_port, sock, &shared, &callbacks),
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

impl DsxUdpServer {
    #[doc(hidden)]
    pub fn run_mock_io_for_test(
        &self,
        io: &dyn DatagramIo,
        bound_port: u16,
        callbacks: DsxServerCallbacks,
    ) {
        {
            let mut g = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            g.status.running = true;
            g.status.bound_port = bound_port;
        }
        self.stop_flag.store(false, Ordering::SeqCst);
        run_dsx_loop_inner(
            io,
            bound_port,
            Arc::clone(&self.shared),
            Arc::clone(&self.stop_flag),
            callbacks,
            0,
        );
    }
}

fn handle_decoded(
    decoded: DsxDecodedPacket,
    peer: SocketAddr,
    bound_port: u16,
    sock: &dyn DatagramIo,
    shared: &Arc<Mutex<SharedDsxState>>,
    callbacks: &DsxServerCallbacks,
) {
    let (ttl_opt, audio_sink) = {
        let g = shared.lock().unwrap_or_else(|p| p.into_inner());
        let ttl = if g.ttl_seconds.is_finite() && g.ttl_seconds > 0.0 {
            Some(g.ttl_seconds)
        } else {
            None
        };
        (ttl, g.audio_sink.clone())
    };

    let mut errors: Vec<String> = decoded.errors.iter().map(|e| scrub_pii(e)).collect();

    if decoded.reset_to_user {
        (callbacks.on_reset)();
    }
    if let Some(cmd) = decoded.command {
        (callbacks.on_command)(cmd, ttl_opt);
    }

    let mut wav_played = false;
    let mut unplayed_audio_only = false;
    if let Some(wav_bytes) = decoded.wav_audio {
        if wav_bytes.is_empty() || wav_bytes.len() > MAX_BASE64_AUDIO_CHARS {
            errors.push("AudioPlayBase64 payload rejected by server bounds guard".into());
        } else if let Some(sink) = audio_sink {
            match sink(wav_bytes) {
                Ok(()) => wav_played = true,
                Err(err) => {
                    errors.push(scrub_pii(&format!("AudioPlayBase64 playback error: {err}")));
                }
            }
        } else {
            errors.push("AudioPlayBase64 (Type 10) unplayed: no DSX audio sink configured".into());
        }
        if !wav_played && decoded.applied_count <= 1 {
            unplayed_audio_only = true;
        }
    }

    let mut send_failed = false;
    if decoded.status_requested && is_safe_loopback_peer(&peer, bound_port) {
        let (conn, bat, is_bt) = (callbacks.status_provider)();
        let reply = build_dsx_status_reply(conn, bat, is_bt);
        if let Err(e) = sock.send_to(&reply, peer) {
            send_failed = true;
            errors.push(scrub_pii(&format!("DSX status reply send_to failed: {e}")));
        }
    }

    {
        let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
        if unplayed_audio_only {
            g.status.packets_rejected = g.status.packets_rejected.saturating_add(1);
        } else {
            g.status.packets_received = g.status.packets_received.saturating_add(1);
        }
        g.status.blocked_opcodes = g
            .status
            .blocked_opcodes
            .saturating_add(decoded.blocked_opcodes as u64);
        if send_failed {
            g.status.send_errors = g.status.send_errors.saturating_add(1);
        }
    }

    if let Some(ref tap) = callbacks.wiretap {
        tap(DsxWiretapEvent {
            instruction_count: decoded.instruction_count,
            blocked_opcodes: decoded.blocked_opcodes,
            reset_to_user: decoded.reset_to_user,
            status_requested: decoded.status_requested,
            has_wav_audio: wav_played,
            errors,
        });
    }
}
