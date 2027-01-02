//! Off-tick programmatic Bluetooth ACL disconnect runner (`IOCTL_BTH_DISCONNECT_DEVICE`,
//! strictly Zero-Unpair & Zero-PII).

use std::sync::{Arc, OnceLock};
use std::thread;

use ds5_safety::pii::scrub_pii;
use ds5_transport::{
    BtDisconnectBackend, BtDisconnectError, BtDisconnectOutcome, TransportError,
};
use tokio::sync::{mpsc, oneshot};

use crate::error::CoreError;

use super::vcm_jobs::{InternalBgEvent, unpark_actor};

/// Formats a strictly Zero-PII status line for a successful Bluetooth ACL disconnect.
pub(super) fn format_bt_disconnect_outcome(outcome: &BtDisconnectOutcome) -> String {
    scrub_pii(&format!(
        "Bluetooth disconnected ({}) via {} radio(s)",
        outcome.masked_mac, outcome.radios_tried
    ))
}

/// Formats a strictly Zero-PII fallback status line for every `BtDisconnectError` variant
/// (never leaks raw Bluetooth MAC addresses).
pub(super) fn format_bt_disconnect_error(err: &BtDisconnectError) -> String {
    let raw = match err {
        BtDisconnectError::InvalidAddress => {
            "Controller disarmed and HID closed; Bluetooth address unavailable (hold PS button 10s to power off)."
                .to_string()
        }
        BtDisconnectError::NoBluetoothRadio => {
            "Controller disarmed and HID closed; no local Bluetooth radio found (hold PS button 10s to power off)."
                .to_string()
        }
        BtDisconnectError::AccessDenied { masked_mac, .. } => format!(
            "Controller disarmed and HID closed; Bluetooth radio denied ACL disconnect for {masked_mac} (run elevated or hold PS button 10s to power off)."
        ),
        BtDisconnectError::NotConnected { masked_mac, .. } => format!(
            "Controller disarmed and HID closed; Bluetooth device {masked_mac} is already disconnected."
        ),
        BtDisconnectError::UnsupportedPlatform => {
            "Controller disarmed and HID closed; programmatic Bluetooth disconnect requires Windows (hold PS button 10s to power off)."
                .to_string()
        }
        BtDisconnectError::Io {
            masked_mac,
            os_error,
            ..
        } => format!(
            "Controller disarmed and HID closed; Bluetooth disconnect for {masked_mac} failed (OS error {os_error}; hold PS button 10s to power off)."
        ),
    };
    scrub_pii(&raw)
}

/// Executes `backend.disconnect_bt_device(bth_addr)` off the 125 Hz actor thread and posts a
/// strictly Zero-PII completion event back to `EngineActor`.
pub(super) fn spawn_bt_disconnect_job(
    backend: Arc<dyn BtDisconnectBackend>,
    bth_addr: u64,
    internal_tx: mpsc::Sender<InternalBgEvent>,
    actor_thread: Arc<OnceLock<thread::Thread>>,
    reply: Option<oneshot::Sender<Result<String, CoreError>>>,
) -> Result<(), CoreError> {
    thread::Builder::new()
        .name("ds5-bt-disconnect".to_string())
        .spawn(move || {
            let (status, wiretap_detail, res) = match backend.disconnect_bt_device(bth_addr) {
                Ok(outcome) => {
                    let msg = format_bt_disconnect_outcome(&outcome);
                    let detail = scrub_pii(&format!(
                        "{} (radios_tried={})",
                        outcome.masked_mac, outcome.radios_tried
                    ));
                    (msg.clone(), detail, Ok(msg))
                }
                Err(err) => {
                    let msg = format_bt_disconnect_error(&err);
                    let detail = msg.clone();
                    (msg.clone(), detail, Err(CoreError::Transport(TransportError::Io(msg))))
                }
            };
            let _ = internal_tx.blocking_send(InternalBgEvent::BtDisconnectFinished {
                status,
                wiretap_detail,
                res,
                reply,
            });
            unpark_actor(&actor_thread);
        })
        .map(|_| ())
        .map_err(|e| CoreError::Storage(format!("spawn bt disconnect thread: {e}")))
}
