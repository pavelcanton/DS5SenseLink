//! Deep application Engine facade uniting 3-lane priority bounded-channel command dispatch
//! (`CONCURRENCY-010`), lock-free `watch<Arc<EngineSnapshot>>` broadcasting (`PERF-003`),
//! injectable OS hardware platform boundaries (`ARCH-001`, `TEST-007`), and clean
//! `CancellationToken` lifecycle teardown.

mod actor;
mod backup_tx;
mod core_state;
mod device_link;
mod gyro_tare;
mod helpers;
mod platform;
mod services;

use std::path::PathBuf;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ds5_audio::AudioEndpointController;
use ds5_transport::ControllerTransport;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use crate::automation::{GameCatalogEntry, ProcessWindowProbe};
use crate::engine::actor::EngineActor;
use crate::error::CoreError;
use crate::snapshot::{EngineCommand, EngineSnapshot};

pub use platform::{EnginePlatform, Win32EnginePlatform};

const ENGINE_PRIORITY_CHANNEL_CAPACITY: usize = 64;
const ENGINE_CMD_CHANNEL_CAPACITY: usize = 256;
const ENGINE_BG_CHANNEL_CAPACITY: usize = 64;

pub struct EngineConfig {
    pub data_dir: Option<PathBuf>,
    pub override_no_pause: bool,
    pub release_safe_gate: bool,
    pub game_catalog: Vec<GameCatalogEntry>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            data_dir: None,
            override_no_pause: false,
            release_safe_gate: true,
            game_catalog: Vec::new(),
        }
    }
}

/// Narrow, lock-free facade for GUI, OBS overlay, Win32 tray, and Named Pipe IPC.
/// Exposes 6 orthogonal primitives (`snapshot`, `subscribe`, `send`, `request`, `query`, `shutdown`)
/// over the typed `EngineCommand` protocol while routing safety-critical commands (`DisarmTriggers`,
/// `NotifyPowerEvent`, `Shutdown`) onto a dedicated preemptive lane (`CONCURRENCY-010`).
#[derive(Clone)]
pub struct EngineHandle {
    priority_tx: mpsc::Sender<EngineCommand>,
    cmd_tx: mpsc::Sender<EngineCommand>,
    snap_rx: watch::Receiver<Arc<EngineSnapshot>>,
    shutdown_token: CancellationToken,
    actor_thread: thread::Thread,
}

impl EngineHandle {
    pub fn snapshot(&self) -> Arc<EngineSnapshot> {
        Arc::clone(&self.snap_rx.borrow())
    }

    pub fn subscribe(&self) -> watch::Receiver<Arc<EngineSnapshot>> {
        self.snap_rx.clone()
    }

    /// Sends a command across the bounded priority or user channel with short backpressure retries,
    /// aborting immediately with `CoreError::EngineClosed` once shutdown is initiated (`CONCURRENCY-010`).
    pub fn send(&self, mut cmd: EngineCommand) -> Result<(), CoreError> {
        let is_shutdown_cmd = matches!(cmd, EngineCommand::Shutdown);
        if !is_shutdown_cmd && self.shutdown_token.is_cancelled() {
            return Err(CoreError::EngineClosed);
        }
        let target_tx = if cmd.is_safety_priority() {
            &self.priority_tx
        } else {
            &self.cmd_tx
        };

        for _ in 0..64 {
            if !is_shutdown_cmd && self.shutdown_token.is_cancelled() {
                return Err(CoreError::EngineClosed);
            }
            match target_tx.try_send(cmd) {
                Ok(()) => {
                    self.actor_thread.unpark();
                    return Ok(());
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return Err(CoreError::EngineClosed),
                Err(mpsc::error::TrySendError::Full(returned)) => {
                    self.actor_thread.unpark();
                    cmd = returned;
                    thread::sleep(Duration::from_millis(2));
                }
            }
        }
        Err(CoreError::Storage(
            "engine command channel full (backpressure limit reached)".into(),
        ))
    }

    /// Dispatches a fallible command and awaits its typed `Result<T, CoreError>` reply.
    pub fn request<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<T, CoreError>>) -> EngineCommand,
    ) -> Result<T, CoreError> {
        let (tx, rx) = oneshot::channel();
        self.send(build(tx))?;
        rx.blocking_recv().map_err(|_| CoreError::EngineClosed)?
    }

    /// Dispatches an infallible query or ack-barrier command and awaits its reply `T`.
    pub fn query<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<T>) -> EngineCommand,
    ) -> Result<T, CoreError> {
        let (tx, rx) = oneshot::channel();
        self.send(build(tx))?;
        rx.blocking_recv().map_err(|_| CoreError::EngineClosed)
    }

    pub fn shutdown(&self) {
        self.shutdown_token.cancel();
        let _ = self.priority_tx.try_send(EngineCommand::Shutdown);
        self.actor_thread.unpark();
    }
}

pub struct EngineRuntime {
    handle: EngineHandle,
    join: Option<JoinHandle<()>>,
}

impl EngineRuntime {
    pub fn start(
        transport: Arc<dyn ControllerTransport>,
        cfg: EngineConfig,
        probe: Option<Box<dyn ProcessWindowProbe>>,
        endpoint_ctrl: Option<Arc<dyn AudioEndpointController>>,
    ) -> Result<Self, CoreError> {
        Self::start_with_platform(
            transport,
            cfg,
            probe,
            endpoint_ctrl,
            Arc::new(Win32EnginePlatform),
        )
    }

    /// Starts the Engine runtime with a custom `EnginePlatform` (for deterministic hotplug,
    /// Multi-Pad P2..P4, and mock/custom audio stream tests, `ARCH-001`, `HW-003`, `TEST-007`).
    pub fn start_with_platform(
        transport: Arc<dyn ControllerTransport>,
        cfg: EngineConfig,
        probe: Option<Box<dyn ProcessWindowProbe>>,
        endpoint_ctrl: Option<Arc<dyn AudioEndpointController>>,
        platform: Arc<dyn EnginePlatform>,
    ) -> Result<Self, CoreError> {
        transport.open()?;

        let (priority_tx, priority_rx) = mpsc::channel(ENGINE_PRIORITY_CHANNEL_CAPACITY);
        let (cmd_tx, cmd_rx) = mpsc::channel(ENGINE_CMD_CHANNEL_CAPACITY);
        let (bg_tx, bg_rx) = mpsc::channel(ENGINE_BG_CHANNEL_CAPACITY);
        let shutdown_token = CancellationToken::new();

        let (actor, snap_rx) = EngineActor::build(
            platform,
            Arc::clone(&transport),
            cfg,
            probe,
            endpoint_ctrl,
            bg_tx,
            shutdown_token.clone(),
        )
        .inspect_err(|_| {
            // CONCURRENCY-007: guarantee zero leaked HID transport handle on failed start.
            let _ = transport.close();
        })?;

        let join = thread::Builder::new()
            .name("ds5-core-engine".to_string())
            .spawn(move || actor.run(priority_rx, cmd_rx, bg_rx))
            .inspect_err(|_| {
                let _ = transport.close();
            })
            .map_err(|e| CoreError::Storage(format!("spawn engine thread: {e}")))?;
        let actor_thread = join.thread().clone();

        Ok(Self {
            handle: EngineHandle {
                priority_tx,
                cmd_tx,
                snap_rx,
                shutdown_token,
                actor_thread,
            },
            join: Some(join),
        })
    }

    pub fn handle(&self) -> EngineHandle {
        self.handle.clone()
    }

    pub fn stop(&mut self) {
        self.handle.shutdown();
        if let Some(jh) = self.join.take() {
            let _ = jh.join();
        }
    }
}

impl Drop for EngineRuntime {
    fn drop(&mut self) {
        self.stop();
    }
}
