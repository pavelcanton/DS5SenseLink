#![deny(unsafe_code)]

//! Single-port active racing telemetry listener (Forza/F1/Codemasters/BeamNG UDP + AC/SCS SHM).

use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ds5_safety::net::{validate_loopback_host, validate_port};
use serde::{Deserialize, Serialize};

use crate::error::TelemetryError;
use crate::models::{TelemetryFrame, TelemetrySource};
use crate::parsers::{
    AC_PHYSICS_FULL_LEN, F1TelemetryAssembler, SCS_SHM_READ_LEN, parse_ac_physics,
    parse_beamng_outgauge, parse_codemasters_udp, parse_forza_packet, parse_scs_telemetry,
};
use crate::shm_win32::{AC_EVO_SHM_NAME, AC_SHM_NAME, SCS_SHM_NAME, read_named_shm};

pub type FrameCallback = Arc<dyn Fn(TelemetryFrame) + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct TelemetryStatus {
    pub running: bool,
    pub source: Option<TelemetrySource>,
    pub bound_port: Option<u16>,
    pub packets_received: u64,
    pub last_frame: Option<TelemetryFrame>,
}

pub struct TelemetryManager {
    status: Arc<Mutex<TelemetryStatus>>,
    stop_flag: Arc<AtomicBool>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl Default for TelemetryManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryManager {
    pub fn new() -> Self {
        Self {
            status: Arc::new(Mutex::new(TelemetryStatus::default())),
            stop_flag: Arc::new(AtomicBool::new(false)),
            join: Mutex::new(None),
        }
    }

    pub fn status(&self) -> TelemetryStatus {
        self.status
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn stop_locked(&self, join_slot: &mut Option<JoinHandle<()>>) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = join_slot.take() {
            let _ = h.join();
        }
        let mut g = self.status.lock().unwrap_or_else(|p| p.into_inner());
        g.running = false;
        g.source = None;
        g.bound_port = None;
    }

    pub fn start(
        &self,
        source: TelemetrySource,
        port_override: Option<u16>,
        on_frame: FrameCallback,
    ) -> Result<(), TelemetryError> {
        // Validate UDP port BEFORE stopping any active worker so invalid parameters never tear down state.
        let planned_udp_port = match source {
            TelemetrySource::AcAcc | TelemetrySource::AcEvo | TelemetrySource::Scs => None,
            udp_src => {
                let port = port_override
                    .or_else(|| udp_src.default_udp_port())
                    .unwrap_or(5300);
                validate_loopback_host("127.0.0.1")?;
                if port != 0 {
                    validate_port(port, true)?;
                }
                Some(port)
            }
        };

        let mut join_slot = self.join.lock().unwrap_or_else(|p| p.into_inner());
        self.stop_locked(&mut join_slot);
        self.stop_flag.store(false, Ordering::SeqCst);

        let status = Arc::clone(&self.status);
        let stop_flag = Arc::clone(&self.stop_flag);

        let (jh, bound_port) = match source {
            TelemetrySource::AcAcc | TelemetrySource::AcEvo | TelemetrySource::Scs => {
                let handle = thread::Builder::new()
                    .name("ds5-telem-shm".to_string())
                    .spawn(move || run_shm_loop(source, status, stop_flag, on_frame))
                    .map_err(|e| TelemetryError::Io(format!("spawn SHM thread: {e}")))?;
                (handle, None)
            }
            udp_src => {
                let port = planned_udp_port.unwrap_or(5300);
                let sock = UdpSocket::bind(("127.0.0.1", port))
                    .map_err(|e| TelemetryError::Io(format!("telemetry UDP bind :{port}: {e}")))?;
                let actual_port = sock
                    .local_addr()
                    .map_err(|e| TelemetryError::Io(e.to_string()))?
                    .port();
                if actual_port == 3240 {
                    return Err(TelemetryError::InvalidPacket(
                        "telemetry UDP bound to forbidden port 3240".into(),
                    ));
                }
                sock.set_read_timeout(Some(Duration::from_millis(20)))
                    .map_err(|e| TelemetryError::Io(e.to_string()))?;
                let handle = thread::Builder::new()
                    .name("ds5-telem-udp".to_string())
                    .spawn(move || run_udp_loop(udp_src, sock, status, stop_flag, on_frame))
                    .map_err(|e| TelemetryError::Io(format!("spawn telemetry UDP thread: {e}")))?;
                (handle, Some(actual_port))
            }
        };

        {
            let mut g = self.status.lock().unwrap_or_else(|p| p.into_inner());
            g.running = true;
            g.source = Some(source);
            g.bound_port = bound_port;
        }
        *join_slot = Some(jh);
        Ok(())
    }

    pub fn stop(&self) {
        let mut join_slot = self.join.lock().unwrap_or_else(|p| p.into_inner());
        self.stop_locked(&mut join_slot);
    }
}

impl Drop for TelemetryManager {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_udp_loop(
    source: TelemetrySource,
    sock: UdpSocket,
    status: Arc<Mutex<TelemetryStatus>>,
    stop_flag: Arc<AtomicBool>,
    on_frame: FrameCallback,
) {
    let mut buf = [0u8; 2048];
    let mut f1 = F1TelemetryAssembler::default();

    while !stop_flag.load(Ordering::Relaxed) {
        let Ok((len, peer)) = sock.recv_from(&mut buf) else {
            continue;
        };
        if !peer.ip().is_loopback() || peer.port() == 3240 {
            continue;
        }
        let slice = &buf[..len];
        let parsed = match source {
            TelemetrySource::Forza => parse_forza_packet(slice),
            TelemetrySource::F1 => f1.ingest(slice),
            TelemetrySource::Beamng => parse_beamng_outgauge(slice),
            TelemetrySource::Codemasters => parse_codemasters_udp(slice),
            _ => None,
        };
        if let Some(frame) = parsed {
            {
                let mut g = status.lock().unwrap_or_else(|p| p.into_inner());
                g.packets_received = g.packets_received.saturating_add(1);
                g.last_frame = Some(frame.clone());
            }
            on_frame(frame);
        }
    }
}

fn run_shm_loop(
    source: TelemetrySource,
    status: Arc<Mutex<TelemetryStatus>>,
    stop_flag: Arc<AtomicBool>,
    on_frame: FrameCallback,
) {
    let (shm_name, read_len) = match source {
        TelemetrySource::AcAcc => (AC_SHM_NAME, AC_PHYSICS_FULL_LEN),
        TelemetrySource::AcEvo => (AC_EVO_SHM_NAME, AC_PHYSICS_FULL_LEN),
        TelemetrySource::Scs => (SCS_SHM_NAME, SCS_SHM_READ_LEN),
        _ => return,
    };

    while !stop_flag.load(Ordering::Relaxed) {
        if let Some(bytes) = read_named_shm(shm_name, read_len) {
            let parsed = match source {
                TelemetrySource::AcAcc => parse_ac_physics(&bytes, TelemetrySource::AcAcc),
                TelemetrySource::AcEvo => parse_ac_physics(&bytes, TelemetrySource::AcEvo),
                TelemetrySource::Scs => parse_scs_telemetry(&bytes),
                _ => None,
            };
            if let Some(frame) = parsed {
                {
                    let mut g = status.lock().unwrap_or_else(|p| p.into_inner());
                    g.packets_received = g.packets_received.saturating_add(1);
                    g.last_frame = Some(frame.clone());
                }
                on_frame(frame);
            }
        }
        thread::sleep(Duration::from_millis(16));
    }
}
