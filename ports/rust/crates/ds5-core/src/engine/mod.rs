//! Deep application Engine facade uniting 3-lane priority bounded-channel command dispatch
//! (`CONCURRENCY-010`), lock-free `watch<Arc<EngineSnapshot>>` broadcasting (`PERF-003`),
//! injectable OS hardware platform boundaries (`ARCH-001`, `TEST-007`), and clean
//! `CancellationToken` lifecycle teardown.

mod actor;
mod backup_tx;
mod bt_disconnect;
mod core_state;
mod device_link;
mod gyro_tare;
mod helpers;
mod mod_bundles;
mod platform;
mod services;
mod vcm_jobs;

use std::path::PathBuf;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ds5_audio::{AudioEndpointController, ChannelTestTarget};
use ds5_mods::{BundleInstallReport, ModInstallPlan};
use ds5_transport::{BtDisconnectBackend, ConnectionMode, ControllerTransport};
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

    /// Runs a 4-channel USB or Bluetooth `0x32` channel test off-tick and returns its status summary.
    pub fn run_channel_test(&self, target: ChannelTestTarget) -> Result<String, CoreError> {
        self.request(|reply| EngineCommand::RunChannelTest {
            target,
            reply: Some(reply),
        })
    }

    /// Disarms triggers/rumble, closes HID, and runs programmatic Bluetooth ACL disconnect off-tick.
    pub fn disconnect_bluetooth(&self) -> Result<String, CoreError> {
        self.request(|reply| EngineCommand::DisconnectBluetooth { reply: Some(reply) })
    }

    /// Toggles the hardware haptic low-pass filter (`OutputCommand.haptic_lpf`).
    pub fn set_haptic_lpf(&self, enabled: bool) -> Result<(), CoreError> {
        self.send(EngineCommand::SetHapticLpf(enabled))
    }

    /// Snapshots current manual L2/R2 trigger configs, LED settings, and `haptic_lpf` into an
    /// existing user-editable profile and saves atomically.
    pub fn save_current_to_profile(&self, profile_id: impl Into<String>) -> Result<(), CoreError> {
        let profile_id = profile_id.into();
        self.request(|reply| EngineCommand::SaveCurrentToProfile {
            profile_id,
            reply: Some(reply),
        })
    }

    /// Computes a cycle-safe topological Mod Hub dependency install plan off-tick.
    pub fn preview_mod_bundle(
        &self,
        mod_id: impl Into<String>,
    ) -> Result<ModInstallPlan, CoreError> {
        let mod_id = mod_id.into();
        self.request(|reply| EngineCommand::PreviewModBundle { mod_id, reply })
    }

    /// Executes a transactional Mod Hub dependency bundle install with automatic reverse rollback off-tick.
    pub fn install_mod_bundle(
        &self,
        mod_id: impl Into<String>,
        game_id: impl Into<String>,
        game_dir: PathBuf,
    ) -> Result<BundleInstallReport, CoreError> {
        let mod_id = mod_id.into();
        let game_id = game_id.into();
        self.request(|reply| EngineCommand::InstallModBundle {
            mod_id,
            game_id,
            game_dir,
            reply: Some(reply),
        })
    }
}

struct PlatformWithBtBackend {
    inner: Win32EnginePlatform,
    bt_backend: Arc<dyn BtDisconnectBackend>,
}

impl EnginePlatform for PlatformWithBtBackend {
    fn open_primary_transport(
        &self,
        prefer_mock: bool,
        wire_mode: ConnectionMode,
    ) -> Arc<dyn ControllerTransport> {
        self.inner.open_primary_transport(prefer_mock, wire_mode)
    }

    fn enumerate_secondary_transports(&self) -> Vec<Arc<dyn ControllerTransport>> {
        self.inner.enumerate_secondary_transports()
    }

    fn bt_disconnect_backend(&self) -> Arc<dyn BtDisconnectBackend> {
        Arc::clone(&self.bt_backend)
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

    /// Starts the Engine runtime with an injectable `BtDisconnectBackend` while keeping
    /// `EngineConfig` and `EngineRuntime::start` 100% backwards-compatible.
    pub fn start_with_bt_backend(
        transport: Arc<dyn ControllerTransport>,
        cfg: EngineConfig,
        probe: Option<Box<dyn ProcessWindowProbe>>,
        endpoint_ctrl: Option<Arc<dyn AudioEndpointController>>,
        bt_disconnect_backend: Arc<dyn BtDisconnectBackend>,
    ) -> Result<Self, CoreError> {
        Self::start_with_platform(
            transport,
            cfg,
            probe,
            endpoint_ctrl,
            Arc::new(PlatformWithBtBackend {
                inner: Win32EnginePlatform,
                bt_backend: bt_disconnect_backend,
            }),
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
