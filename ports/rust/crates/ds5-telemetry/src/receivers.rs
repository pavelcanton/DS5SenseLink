#![forbid(unsafe_code)]

//! Single-port active racing telemetry listener (Forza/F1/Codemasters/BeamNG UDP + AC/SCS SHM).

use std::io::ErrorKind;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ds5_safety::net::{validate_loopback_host, validate_port};
use serde::{Deserialize, Serialize};

use crate::error::TelemetryError;
use crate::models::{TelemetryFrame, TelemetrySource};
use crate::parsers::{
    AC_PHYSICS_FULL_LEN, AC_PHYSICS_MIN_LEN, F1TelemetryAssembler, SCS_SHM_MIN_LEN,
    SCS_SHM_READ_LEN, parse_ac_physics, parse_beamng_outgauge, parse_codemasters_udp,
    parse_forza_packet, parse_scs_telemetry,
};
use crate::shm_win32::{
    AC_EVO_SHM_NAME, AC_GRAPHICS_SHM_NAME, AC_SHM_NAME, SCS_SHM_NAME, ShmReader, Win32ShmReader,
};

pub type FrameCallback = Arc<dyn Fn(TelemetryFrame) + Send + Sync>;

const DEFAULT_SHM_POLL_INTERVAL: Duration = Duration::from_millis(16);
const DEFAULT_SHM_STALE_TIMEOUT: Duration = Duration::from_secs(2);
const MIN_UDP_DISPATCH_INTERVAL: Duration = Duration::from_millis(8); // <= 125 Hz coalescing
const UDP_READ_TIMEOUT: Duration = Duration::from_millis(8);
const MAX_PERSISTENT_UDP_ERRORS: u32 = 16;
const WSAEMSGSIZE_CODE: i32 = 10040;
const AC_GRAPHICS_MIN_LEN: usize = 8;
const AC_STATUS_LIVE: i32 = 2;

/// Acquires a `Mutex`, recovering cleanly if a prior holder panicked (`CONCURRENCY-005`).
pub fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpRecvErrorAction {
    Timeout,
    Backoff(Duration),
    ExitWorker,
}

/// Shared non-spinning UDP `recv_from` error classifier for `TelemetryManager` and `DsuServer` (`CONCURRENCY-005`).
pub fn classify_udp_recv_error(
    err: &std::io::Error,
    consecutive_errors: &mut u32,
) -> UdpRecvErrorAction {
    if matches!(
        err.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    ) {
        *consecutive_errors = 0;
        return UdpRecvErrorAction::Timeout;
    }
    if err.raw_os_error() == Some(WSAEMSGSIZE_CODE) {
        *consecutive_errors = 0;
        return UdpRecvErrorAction::Backoff(Duration::from_millis(1));
    }
    *consecutive_errors = consecutive_errors.saturating_add(1);
    if *consecutive_errors >= MAX_PERSISTENT_UDP_ERRORS {
        UdpRecvErrorAction::ExitWorker
    } else {
        let backoff_ms = (2u64 << (*consecutive_errors).min(4)).min(32);
        UdpRecvErrorAction::Backoff(Duration::from_millis(backoff_ms))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShmKind {
    AcAcc,
    AcEvo,
    Scs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpKind {
    Forza,
    F1,
    Beamng,
    Codemasters,
}

enum WorkerKind {
    Shm(ShmKind),
    Udp(UdpKind, u16),
}

impl WorkerKind {
    fn from_source(source: TelemetrySource, port_override: Option<u16>) -> Self {
        match source {
            TelemetrySource::AcAcc => Self::Shm(ShmKind::AcAcc),
            TelemetrySource::AcEvo => Self::Shm(ShmKind::AcEvo),
            TelemetrySource::Scs => Self::Shm(ShmKind::Scs),
            TelemetrySource::Forza => {
                Self::Udp(UdpKind::Forza, port_override.unwrap_or(5300))
            }
            TelemetrySource::F1 => Self::Udp(UdpKind::F1, port_override.unwrap_or(20777)),
            TelemetrySource::Beamng => {
                Self::Udp(UdpKind::Beamng, port_override.unwrap_or(4444))
            }
            TelemetrySource::Codemasters => {
                Self::Udp(UdpKind::Codemasters, port_override.unwrap_or(20778))
            }
        }
    }
}

/// Injectable monotonic clock seam for deterministic stale-timeout & TTL unit testing (`TEST-005`).
pub trait TelemetryClock: Send + Sync {
    fn now(&self) -> Instant;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemTelemetryClock;

impl TelemetryClock for SystemTelemetryClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct TelemetryStatus {
    pub running: bool,
    pub source: Option<TelemetrySource>,
    pub bound_port: Option<u16>,
    pub packets_received: u64,
    pub last_frame: Option<TelemetryFrame>,
}

/// Clears `status.running` and `bound_port` if a worker thread exits on error or panics (`CONCURRENCY-005`).
struct WorkerExitGuard {
    status: Arc<Mutex<TelemetryStatus>>,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        let mut g = lock_unpoisoned(&self.status);
        g.running = false;
        g.bound_port = None;
    }
}

pub struct TelemetryManager {
    status: Arc<Mutex<TelemetryStatus>>,
    stop_flag: Arc<AtomicBool>,
    join: Mutex<Option<JoinHandle<()>>>,
    shm_reader: Arc<dyn ShmReader>,
    clock: Arc<dyn TelemetryClock>,
    shm_poll_interval: Duration,
    shm_stale_timeout: Duration,
}

impl Default for TelemetryManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryManager {
    pub fn new() -> Self {
        Self::with_backends(
            Arc::new(Win32ShmReader),
            Arc::new(SystemTelemetryClock),
            DEFAULT_SHM_POLL_INTERVAL,
            DEFAULT_SHM_STALE_TIMEOUT,
        )
    }

    pub fn with_backends(
        shm_reader: Arc<dyn ShmReader>,
        clock: Arc<dyn TelemetryClock>,
        shm_poll_interval: Duration,
        shm_stale_timeout: Duration,
    ) -> Self {
        Self {
            status: Arc::new(Mutex::new(TelemetryStatus::default())),
            stop_flag: Arc::new(AtomicBool::new(false)),
            join: Mutex::new(None),
            shm_reader,
            clock,
            shm_poll_interval: shm_poll_interval.max(Duration::from_millis(1)),
            shm_stale_timeout: shm_stale_timeout.max(Duration::from_millis(5)),
        }
    }

    pub fn status(&self) -> TelemetryStatus {
        lock_unpoisoned(&self.status).clone()
    }

    fn stop_locked(&self, join_slot: &mut Option<JoinHandle<()>>) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = join_slot.take() {
            let _ = h.join();
        }
        let mut g = lock_unpoisoned(&self.status);
        g.running = false;
        g.source = None;
        g.bound_port = None;
        g.packets_received = 0;
        g.last_frame = None;
    }

    pub fn start(
        &self,
        source: TelemetrySource,
        port_override: Option<u16>,
        on_frame: FrameCallback,
    ) -> Result<(), TelemetryError> {
        let plan = WorkerKind::from_source(source, port_override);
        if let WorkerKind::Udp(_, port) = plan {
            validate_loopback_host("127.0.0.1")?;
            if port != 0 {
                validate_port(port, true)?;
            }
        }

        let mut join_slot = lock_unpoisoned(&self.join);
        self.stop_locked(&mut join_slot);
        self.stop_flag.store(false, Ordering::SeqCst);

        let status = Arc::clone(&self.status);
        let stop_flag = Arc::clone(&self.stop_flag);
        let clock = Arc::clone(&self.clock);

        let (bound_port, thread_name, task): (Option<u16>, &'static str, Box<dyn FnOnce() + Send>) =
            match plan {
                WorkerKind::Shm(shm_kind) => {
                    let reader = Arc::clone(&self.shm_reader);
                    let poll_iv = self.shm_poll_interval;
                    let stale_to = self.shm_stale_timeout;
                    (
                        None,
                        "ds5-telem-shm",
                        Box::new(move || {
                            run_shm_loop(
                                shm_kind, status, stop_flag, reader, clock, poll_iv, stale_to,
                                on_frame,
                            )
                        }),
                    )
                }
                WorkerKind::Udp(udp_kind, port) => {
                    let sock = UdpSocket::bind(("127.0.0.1", port)).map_err(|e| {
                        TelemetryError::Io(format!("telemetry UDP bind :{port}: {e}"))
                    })?;
                    let actual_port = sock
                        .local_addr()
                        .map_err(|e| TelemetryError::Io(e.to_string()))?
                        .port();
                    sock.set_read_timeout(Some(UDP_READ_TIMEOUT))
                        .map_err(|e| TelemetryError::Io(e.to_string()))?;
                    (
                        Some(actual_port),
                        "ds5-telem-udp",
                        Box::new(move || {
                            run_udp_loop(udp_kind, sock, status, stop_flag, clock, on_frame)
                        }),
                    )
                }
            };

        {
            let mut g = lock_unpoisoned(&self.status);
            g.running = true;
            g.source = Some(source);
            g.bound_port = bound_port;
            g.packets_received = 0;
            g.last_frame = None;
        }
        match thread::Builder::new().name(thread_name.to_string()).spawn(task) {
            Ok(jh) => {
                *join_slot = Some(jh);
                Ok(())
            }
            Err(e) => {
                *lock_unpoisoned(&self.status) = TelemetryStatus::default();
                Err(TelemetryError::Io(format!("spawn {thread_name}: {e}")))
            }
        }
    }

    pub fn stop(&self) {
        let mut join_slot = lock_unpoisoned(&self.join);
        self.stop_locked(&mut join_slot);
    }
}

impl Drop for TelemetryManager {
    fn drop(&mut self) {
        self.stop();
    }
}

fn dispatch_frame(
    status: &Arc<Mutex<TelemetryStatus>>,
    on_frame: &FrameCallback,
    frame: TelemetryFrame,
    pkt_delta: u64,
) {
    {
        let mut g = lock_unpoisoned(status);
        g.packets_received = g.packets_received.saturating_add(pkt_delta.max(1));
        g.last_frame = Some(frame.clone());
    }
    on_frame(frame);
}

fn run_udp_loop(
    kind: UdpKind,
    sock: UdpSocket,
    status: Arc<Mutex<TelemetryStatus>>,
    stop_flag: Arc<AtomicBool>,
    clock: Arc<dyn TelemetryClock>,
    on_frame: FrameCallback,
) {
    let _exit_guard = WorkerExitGuard {
        status: Arc::clone(&status),
    };
    let mut buf = [0u8; 2048];
    let mut f1 = F1TelemetryAssembler::default();
    let mut consecutive_errors = 0u32;
    let mut next_dispatch_at: Option<Instant> = None;
    let mut coalesced: Option<(TelemetryFrame, u64)> = None;

    while !stop_flag.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf) {
            Ok((len, peer)) => {
                consecutive_errors = 0;
                if !peer.ip().is_loopback() || peer.port() == 3240 {
                    continue;
                }
                let slice = &buf[..len];
                let parsed = match kind {
                    UdpKind::Forza => parse_forza_packet(slice),
                    UdpKind::F1 => f1.ingest(slice),
                    UdpKind::Beamng => parse_beamng_outgauge(slice),
                    UdpKind::Codemasters => parse_codemasters_udp(slice),
                };
                if let Some(frame) = parsed {
                    let now = clock.now();
                    let can_send_now = next_dispatch_at.is_none_or(|t| now >= t);
                    if can_send_now {
                        let extra = coalesced.take().map_or(0, |(_, c)| c);
                        next_dispatch_at = Some(now + MIN_UDP_DISPATCH_INTERVAL);
                        dispatch_frame(&status, &on_frame, frame, extra + 1);
                    } else {
                        let prev_cnt = coalesced.as_ref().map_or(0, |(_, c)| *c);
                        coalesced = Some((frame, prev_cnt + 1));
                    }
                }
            }
            Err(err) => match classify_udp_recv_error(&err, &mut consecutive_errors) {
                UdpRecvErrorAction::Timeout => {
                    if let Some((frame, cnt)) = coalesced.take() {
                        next_dispatch_at = Some(clock.now() + MIN_UDP_DISPATCH_INTERVAL);
                        dispatch_frame(&status, &on_frame, frame, cnt);
                    }
                }
                UdpRecvErrorAction::Backoff(delay) => thread::sleep(delay),
                UdpRecvErrorAction::ExitWorker => break,
            },
        }
    }
}

fn is_ac_graphics_paused(reader: &dyn ShmReader, source: TelemetrySource) -> bool {
    if source != TelemetrySource::AcAcc {
        return false;
    }
    let Some(g_bytes) = reader.read_shm(AC_GRAPHICS_SHM_NAME, AC_GRAPHICS_MIN_LEN) else {
        return false;
    };
    if g_bytes.len() < AC_GRAPHICS_MIN_LEN {
        return false;
    }
    let st = i32::from_le_bytes([g_bytes[4], g_bytes[5], g_bytes[6], g_bytes[7]]);
    st != AC_STATUS_LIVE
}

struct ShmPollTracker {
    active: bool,
    last_ac_pkt_id: Option<i32>,
    last_scs_time: Option<u64>,
    last_advance: Option<Instant>,
}

impl ShmPollTracker {
    fn new() -> Self {
        Self {
            active: false,
            last_ac_pkt_id: None,
            last_scs_time: None,
            last_advance: None,
        }
    }

    fn is_stale(&self, now: Instant, stale_timeout: Duration) -> bool {
        self.last_advance
            .is_some_and(|t| now.saturating_duration_since(t) >= stale_timeout)
    }

    fn step_ac(
        &mut self,
        source: TelemetrySource,
        shm_name: &str,
        reader: &dyn ShmReader,
        now: Instant,
        stale_timeout: Duration,
    ) -> Option<TelemetryFrame> {
        let fmt_tag = if source == TelemetrySource::AcEvo {
            "ac_evo_shm"
        } else {
            "ac_acc_800b"
        };
        let Some(bytes) = reader.read_shm(shm_name, AC_PHYSICS_FULL_LEN) else {
            if self.active {
                self.active = false;
                self.last_ac_pkt_id = None;
                self.last_advance = None;
                return Some(TelemetryFrame::inactive(source, fmt_tag));
            }
            self.last_ac_pkt_id = None;
            return None;
        };
        if bytes.len() < AC_PHYSICS_MIN_LEN {
            if self.active {
                self.active = false;
                self.last_ac_pkt_id = None;
                self.last_advance = None;
                return Some(TelemetryFrame::inactive(source, fmt_tag));
            }
            return None;
        }
        let pkt_id = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if pkt_id <= 0 || is_ac_graphics_paused(reader, source) {
            if self.active {
                self.active = false;
                self.last_ac_pkt_id = None;
                self.last_advance = None;
                return Some(TelemetryFrame::inactive(source, fmt_tag));
            }
            self.last_ac_pkt_id = None;
            return None;
        }
        if self.last_ac_pkt_id == Some(pkt_id) {
            if self.active && self.is_stale(now, stale_timeout) {
                // Keep `last_ac_pkt_id` anchored so a frozen SHM emits ONE inactive frame and sleeps silent!
                self.active = false;
                self.last_advance = None;
                return Some(TelemetryFrame::inactive(source, fmt_tag));
            }
            return None;
        }
        let frame = parse_ac_physics(&bytes, source)?;
        self.last_ac_pkt_id = Some(pkt_id);
        self.last_advance = Some(now);
        self.active = frame.is_race_on;
        Some(frame)
    }

    fn step_scs(
        &mut self,
        reader: &dyn ShmReader,
        now: Instant,
        stale_timeout: Duration,
    ) -> Option<TelemetryFrame> {
        let Some(bytes) = reader.read_shm(SCS_SHM_NAME, SCS_SHM_READ_LEN) else {
            if self.active {
                self.active = false;
                self.last_scs_time = None;
                self.last_advance = None;
                return Some(TelemetryFrame::inactive(TelemetrySource::Scs, "scs_shm"));
            }
            self.last_scs_time = None;
            return None;
        };
        if bytes.len() < SCS_SHM_MIN_LEN {
            if self.active {
                self.active = false;
                self.last_scs_time = None;
                self.last_advance = None;
                return Some(TelemetryFrame::inactive(TelemetrySource::Scs, "scs_shm"));
            }
            return None;
        }
        if bytes[0] == 0 || bytes[4] != 0 {
            if self.active {
                self.active = false;
                self.last_scs_time = None;
                self.last_advance = None;
                return parse_scs_telemetry(&bytes);
            }
            self.last_scs_time = None;
            return None;
        }
        let scs_time = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        if self.last_scs_time == Some(scs_time) {
            if self.active && self.is_stale(now, stale_timeout) {
                self.active = false;
                self.last_advance = None;
                return Some(TelemetryFrame::inactive(TelemetrySource::Scs, "scs_shm"));
            }
            return None;
        }
        let frame = parse_scs_telemetry(&bytes)?;
        self.last_scs_time = Some(scs_time);
        self.last_advance = Some(now);
        self.active = frame.is_race_on;
        Some(frame)
    }
}

#[allow(clippy::too_many_arguments)]
fn run_shm_loop(
    kind: ShmKind,
    status: Arc<Mutex<TelemetryStatus>>,
    stop_flag: Arc<AtomicBool>,
    reader: Arc<dyn ShmReader>,
    clock: Arc<dyn TelemetryClock>,
    poll_interval: Duration,
    stale_timeout: Duration,
    on_frame: FrameCallback,
) {
    let _exit_guard = WorkerExitGuard {
        status: Arc::clone(&status),
    };
    let mut tracker = ShmPollTracker::new();

    while !stop_flag.load(Ordering::Relaxed) {
        let now = clock.now();
        let next = match kind {
            ShmKind::AcAcc => tracker.step_ac(
                TelemetrySource::AcAcc,
                AC_SHM_NAME,
                reader.as_ref(),
                now,
                stale_timeout,
            ),
            ShmKind::AcEvo => tracker.step_ac(
                TelemetrySource::AcEvo,
                AC_EVO_SHM_NAME,
                reader.as_ref(),
                now,
                stale_timeout,
            ),
            ShmKind::Scs => tracker.step_scs(reader.as_ref(), now, stale_timeout),
        };
        if let Some(frame) = next {
            dispatch_frame(&status, &on_frame, frame, 1);
        }
        thread::sleep(poll_interval);
    }
}
