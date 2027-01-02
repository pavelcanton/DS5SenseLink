//! Off-tick 4-channel USB + Bluetooth `0x32` Channel Test worker and bounded single-slot
//! replace-latest standalone VCM burst player for DSX Type 10 WAV playback.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ds5_audio::{
    BT_0X32_PACKET_CADENCE, ChannelTestTarget, DEFAULT_CHANNEL_TEST_DURATION_MS,
    MAX_VCM_BURST_FRAMES, encode_stereo_48k_to_bt_tlv_chunks, render_channel_test_bt_tlv_chunks,
};
use ds5_mods::BundleInstallReport;
use ds5_safety::pii::scrub_pii;
use ds5_transport::{ConnectionMode, ControllerTransport, TransportError};
use tokio::sync::{mpsc, oneshot};

use crate::error::CoreError;
use crate::pnp_runtime::WiretapBuffer;

use super::platform::EnginePlatform;

const USB_HAPTICS_PAUSE_SETTLE_MS: u64 = 25;
const CANCEL_POLL_SLICE: Duration = Duration::from_millis(5);

/// Internal off-tick completion and dispatch events delivered to `EngineActor` without
/// polluting the public `EngineCommand` protocol.
pub(super) enum InternalBgEvent {
    ChannelTestFinished {
        status: String,
        res: Result<String, CoreError>,
        reply: Option<oneshot::Sender<Result<String, CoreError>>>,
    },
    BtDisconnectFinished {
        status: String,
        wiretap_detail: String,
        res: Result<String, CoreError>,
        reply: Option<oneshot::Sender<Result<String, CoreError>>>,
    },
    ModBundleFinished {
        mod_id: String,
        status: String,
        wiretap_detail: String,
        res: Result<BundleInstallReport, CoreError>,
        reply: Option<oneshot::Sender<Result<BundleInstallReport, CoreError>>>,
    },
    DispatchStandaloneVcmBurst {
        frames: Vec<(f32, f32)>,
    },
}

pub(super) fn channel_test_label(target: ChannelTestTarget) -> &'static str {
    match target {
        ChannelTestTarget::FrontLeft => "FrontLeft",
        ChannelTestTarget::FrontRight => "FrontRight",
        ChannelTestTarget::HapticLeft => "HapticLeft",
        ChannelTestTarget::HapticRight => "HapticRight",
        ChannelTestTarget::All => "All",
    }
}

pub(super) fn unpark_actor(actor_thread: &OnceLock<thread::Thread>) {
    if let Some(t) = actor_thread.get() {
        t.unpark();
    }
}

fn sleep_cancellable(dur: Duration, cancel: &AtomicBool) -> bool {
    let mut rem = dur;
    while !rem.is_zero() {
        if cancel.load(Ordering::Acquire) {
            return true;
        }
        let step = rem.min(CANCEL_POLL_SLICE);
        thread::sleep(step);
        rem = rem.saturating_sub(step);
    }
    cancel.load(Ordering::Acquire)
}

pub(super) struct ChannelTestLaunch {
    pub(super) target: ChannelTestTarget,
    pub(super) is_mock: bool,
    pub(super) wire_mode: ConnectionMode,
    pub(super) haptics_was_running: bool,
    pub(super) transport: Arc<dyn ControllerTransport>,
    pub(super) platform: Arc<dyn EnginePlatform>,
    pub(super) cancel: Arc<AtomicBool>,
    pub(super) internal_tx: mpsc::Sender<InternalBgEvent>,
    pub(super) actor_thread: Arc<OnceLock<thread::Thread>>,
    pub(super) reply: Option<oneshot::Sender<Result<String, CoreError>>>,
}

fn run_bt_channel_test(
    target: ChannelTestTarget,
    haptics_was_running: bool,
    is_mock: bool,
    transport: &dyn ControllerTransport,
    cancel: &AtomicBool,
) -> (String, Result<String, CoreError>) {
    let label = channel_test_label(target);
    let chunks = render_channel_test_bt_tlv_chunks(target);
    if chunks.is_empty() {
        let notice = format!(
            "Channel test ({label}) notice: FrontLeft/FrontRight audio channels are USB-only; Bluetooth 0x32 supports HapticLeft, HapticRight, and All VCM channels."
        );
        return (notice.clone(), Ok(notice));
    }

    if haptics_was_running
        && !is_mock
        && sleep_cancellable(Duration::from_millis(USB_HAPTICS_PAUSE_SETTLE_MS), cancel)
    {
        let msg = format!("Channel test ({label}) aborted");
        return (msg.clone(), Err(CoreError::InvalidInput(msg)));
    }

    if cancel.load(Ordering::Acquire) {
        let msg = format!("Channel test ({label}) aborted");
        return (msg.clone(), Err(CoreError::InvalidInput(msg)));
    }
    if !transport.is_connected() {
        let msg = format!("Channel test ({label}) aborted: controller disconnected");
        return (msg, Err(CoreError::Transport(TransportError::NotConnected)));
    }

    let _ = transport.prime_bt_audio();
    let total = chunks.len();
    for (idx, tlv) in chunks.iter().enumerate() {
        if cancel.load(Ordering::Acquire) {
            let msg = format!("Channel test ({label}) aborted");
            return (msg.clone(), Err(CoreError::InvalidInput(msg)));
        }
        if !transport.is_connected() {
            let msg = format!("Channel test ({label}) aborted: controller disconnected");
            return (msg, Err(CoreError::Transport(TransportError::NotConnected)));
        }
        if let Err(err) = transport.send_bt_haptics(tlv) {
            let clean = scrub_pii(&err.to_string());
            let msg = format!("Channel test ({label}) failed on Bluetooth 0x32: {clean}");
            return (msg, Err(CoreError::Transport(err)));
        }
        if idx + 1 < total && sleep_cancellable(BT_0X32_PACKET_CADENCE, cancel) {
            let msg = format!("Channel test ({label}) aborted");
            return (msg.clone(), Err(CoreError::InvalidInput(msg)));
        }
    }

    let ok = format!("Channel test completed (Bluetooth 0x32): {label} ({total} packets)");
    (ok.clone(), Ok(ok))
}

fn execute_channel_test(job: &ChannelTestLaunch) -> (String, Result<String, CoreError>) {
    let label = channel_test_label(job.target);
    if job.wire_mode == ConnectionMode::Bluetooth {
        return run_bt_channel_test(
            job.target,
            job.haptics_was_running,
            job.is_mock,
            job.transport.as_ref(),
            &job.cancel,
        );
    }

    if job.is_mock {
        if job.cancel.load(Ordering::Acquire) {
            let msg = format!("Channel test ({label}) aborted");
            return (msg.clone(), Err(CoreError::InvalidInput(msg)));
        }
        let ok = format!("Channel test completed (mock): {label}");
        return (ok.clone(), Ok(ok));
    }

    // Real USB / Dongle path: give LiveHapticsWorker brief window to drop its WASAPI render sink.
    if job.haptics_was_running
        && sleep_cancellable(Duration::from_millis(USB_HAPTICS_PAUSE_SETTLE_MS), &job.cancel)
    {
        let msg = format!("Channel test ({label}) aborted");
        return (msg.clone(), Err(CoreError::InvalidInput(msg)));
    }

    if job.cancel.load(Ordering::Acquire) {
        let msg = format!("Channel test ({label}) aborted");
        return (msg.clone(), Err(CoreError::InvalidInput(msg)));
    }
    if !job.transport.is_connected() {
        let msg = format!("Channel test ({label}) aborted: controller disconnected");
        return (msg, Err(CoreError::Transport(TransportError::NotConnected)));
    }

    match job.platform.run_usb_channel_test(
        job.target,
        DEFAULT_CHANNEL_TEST_DURATION_MS,
        &job.cancel,
    ) {
        Ok(()) => {
            if job.cancel.load(Ordering::Acquire) {
                let msg = format!("Channel test ({label}) aborted");
                (msg.clone(), Err(CoreError::InvalidInput(msg)))
            } else {
                let ok = format!("Channel test completed (USB 4-ch): {label}");
                (ok.clone(), Ok(ok))
            }
        }
        Err(err) => {
            let clean = scrub_pii(&err.to_string());
            let msg = format!("Channel test ({label}) failed: {clean}");
            (msg, Err(CoreError::Audio(err)))
        }
    }
}

/// Spawns an off-tick channel test worker thread; returns `Err` only if thread spawn fails so
/// the caller can immediately clear `channel_test_busy` without wedging.
pub(super) fn spawn_channel_test_job(mut job: ChannelTestLaunch) -> Result<(), CoreError> {
    let reply = job.reply.take();
    let tx = job.internal_tx.clone();
    let actor_thread = Arc::clone(&job.actor_thread);
    thread::Builder::new()
        .name("ds5-channel-test".to_string())
        .spawn(move || {
            let (status, res) = execute_channel_test(&job);
            let _ = tx.blocking_send(InternalBgEvent::ChannelTestFinished { status, res, reply });
            unpark_actor(&actor_thread);
        })
        .map(|_| ())
        .map_err(|e| CoreError::Storage(format!("spawn channel test thread: {e}")))
}

/// One standalone off-tick DSX Type 10 VCM burst request (USB 4-ch or BT `0x32`).
pub(super) struct StandaloneBurstJob {
    pub(super) frames: Vec<(f32, f32)>,
    pub(super) gain: f32,
    pub(super) is_mock: bool,
    pub(super) wire_mode: ConnectionMode,
    pub(super) transport: Arc<dyn ControllerTransport>,
    pub(super) platform: Arc<dyn EnginePlatform>,
    pub(super) wiretap: WiretapBuffer,
    pub(super) now_ms: u64,
}

struct BurstSlotState {
    pending: Option<StandaloneBurstJob>,
    active_cancel: Arc<AtomicBool>,
    shutdown: bool,
}

/// Single reusable off-tick worker with bounded 1-slot replace-latest semantics and immediate
/// `Arc<AtomicBool>` cancellation for standalone DSX Type 10 WAV -> VCM playback.
pub(super) struct StandaloneVcmBurstRunner {
    shared: Arc<(Mutex<BurstSlotState>, Condvar)>,
    worker: Option<JoinHandle<()>>,
}

impl Default for StandaloneVcmBurstRunner {
    fn default() -> Self {
        Self {
            shared: Arc::new((
                Mutex::new(BurstSlotState {
                    pending: None,
                    active_cancel: Arc::new(AtomicBool::new(false)),
                    shutdown: false,
                }),
                Condvar::new(),
            )),
            worker: None,
        }
    }
}

fn run_standalone_burst(job: StandaloneBurstJob, cancel: &AtomicBool) {
    let cap_len = job.frames.len().min(MAX_VCM_BURST_FRAMES);
    if cap_len == 0 || cancel.load(Ordering::Acquire) {
        return;
    }
    let frames = &job.frames[..cap_len];

    if job.wire_mode == ConnectionMode::Bluetooth {
        let chunks = encode_stereo_48k_to_bt_tlv_chunks(frames, job.gain);
        if chunks.is_empty() || cancel.load(Ordering::Acquire) || !job.transport.is_connected() {
            return;
        }
        let _ = job.transport.prime_bt_audio();
        let total = chunks.len();
        let mut sent = 0usize;
        for (idx, tlv) in chunks.iter().enumerate() {
            if cancel.load(Ordering::Acquire) || !job.transport.is_connected() {
                break;
            }
            if job.transport.send_bt_haptics(tlv).is_err() {
                break;
            }
            sent += 1;
            if idx + 1 < total && sleep_cancellable(BT_0X32_PACKET_CADENCE, cancel) {
                break;
            }
        }
        job.wiretap.push(
            job.now_ms,
            "dsx_audio",
            if cancel.load(Ordering::Acquire) {
                "DSX VCM burst (BT 0x32) cancelled"
            } else {
                "DSX VCM burst (BT 0x32) completed"
            },
            &format!("packets={sent}/{total} frames_48k={cap_len}"),
        );
        return;
    }

    if job.is_mock {
        // Never open real Win32 WASAPI in Mock USB mode; still honor cancel token cleanly.
        let dur_ms = ((cap_len as u64) * 1_000 / 48_000).clamp(5, 80);
        let cancelled = sleep_cancellable(Duration::from_millis(dur_ms), cancel);
        job.wiretap.push(
            job.now_ms,
            "dsx_audio",
            if cancelled {
                "DSX VCM burst (mock USB) cancelled"
            } else {
                "DSX VCM burst (mock USB) completed"
            },
            &format!("frames_48k={cap_len}"),
        );
        return;
    }

    if let Err(err) = job.platform.play_usb_vcm_burst(frames, cancel) {
        let clean = scrub_pii(&err.to_string());
        job.wiretap.push(
            job.now_ms,
            "dsx_audio",
            "DSX VCM burst (USB 4-ch) failed",
            &clean,
        );
    }
}

impl StandaloneVcmBurstRunner {
    fn ensure_worker_started(&mut self) {
        if self.worker.is_some() {
            return;
        }
        let shared = Arc::clone(&self.shared);
        if let Ok(jh) = thread::Builder::new()
            .name("ds5-vcm-burst".to_string())
            .spawn(move || {
                let (lock, cv) = &*shared;
                loop {
                    let (job, cancel) = {
                        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
                        while st.pending.is_none() && !st.shutdown {
                            st = cv.wait(st).unwrap_or_else(|p| p.into_inner());
                        }
                        if st.shutdown {
                            break;
                        }
                        let Some(next_job) = st.pending.take() else {
                            continue;
                        };
                        let fresh_cancel = Arc::new(AtomicBool::new(false));
                        st.active_cancel = Arc::clone(&fresh_cancel);
                        (next_job, fresh_cancel)
                    };
                    run_standalone_burst(job, &cancel);
                }
            })
        {
            self.worker = Some(jh);
        }
    }

    /// Replace-latest bounded dispatch: immediately cancels any active burst, overwrites any
    /// unstarted pending burst, and wakes the single reusable off-tick worker.
    pub(super) fn dispatch_replace_latest(&mut self, job: StandaloneBurstJob) {
        self.ensure_worker_started();
        let (lock, cv) = &*self.shared;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        if st.shutdown {
            return;
        }
        st.active_cancel.store(true, Ordering::Release);
        st.pending = Some(job);
        cv.notify_one();
    }

    /// Immediately cancels any active standalone burst and clears any pending queued burst.
    pub(super) fn cancel_active(&self) {
        let (lock, cv) = &*self.shared;
        let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
        st.pending = None;
        st.active_cancel.store(true, Ordering::Release);
        cv.notify_one();
    }

    pub(super) fn shutdown(&mut self) {
        {
            let (lock, cv) = &*self.shared;
            let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
            st.shutdown = true;
            st.pending = None;
            st.active_cancel.store(true, Ordering::Release);
            cv.notify_all();
        }
        if let Some(jh) = self.worker.take() {
            let _ = jh.join();
        }
    }
}

impl Drop for StandaloneVcmBurstRunner {
    fn drop(&mut self) {
        self.shutdown();
    }
}
