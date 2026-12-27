#![forbid(unsafe_code)]

//! Strictly allowlisted guided repair actions (ZERO shell execution, ZERO `steam://` auto-launch).

use ds5_safety::pii::scrub_pii;

use crate::models::{DoctorActionId, DoctorActionResult};
use crate::win32_probe::{
    DoctorActionBackend, Win32DoctorActionBackend, is_allowlisted_ms_settings_uri,
};

const RECOMMENDED_MIC_GAIN_SCALAR: f32 = 0.75; // 48 / 64

pub fn run_doctor_action(
    action: DoctorActionId,
    steam_app_id: Option<u32>,
    dry_run: bool,
) -> DoctorActionResult {
    run_doctor_action_with_backend(&Win32DoctorActionBackend, action, steam_app_id, dry_run)
}

pub fn run_doctor_action_with_backend(
    backend: &dyn DoctorActionBackend,
    action: DoctorActionId,
    steam_app_id: Option<u32>,
    dry_run: bool,
) -> DoctorActionResult {
    match action {
        DoctorActionId::OpenWindowsSound => open_uri_action(
            backend,
            action,
            "ms-settings:sound",
            "Opened Windows Sound Settings.",
            dry_run,
        ),
        DoctorActionId::OpenWindowsBluetooth => open_uri_action(
            backend,
            action,
            "ms-settings:bluetooth",
            "Opened Windows Bluetooth & Devices Settings.",
            dry_run,
        ),
        DoctorActionId::OpenWindowsStartup => open_uri_action(
            backend,
            action,
            "ms-settings:startupapps",
            "Opened Windows Startup Apps Settings.",
            dry_run,
        ),
        // QW-UI-02 / R-05: NEVER auto-launch `steam://` URIs; provide actionable global & per-game guidance!
        DoctorActionId::OpenSteamGameProperties => match steam_app_id {
            None => DoctorActionResult {
                ok: true,
                action,
                changed: false,
                message: "Steam Global Controller Guidance: Open Steam -> Settings -> Controller -> \
                          PlayStation Controller Support -> set to 'Enabled in Games w/o Support' or 'Not Enabled' \
                          so native DualSense titles receive direct USB/BT haptics."
                    .into(),
            },
            Some(id) if (1..=999_999_999).contains(&id) => DoctorActionResult {
                ok: true,
                action,
                changed: false,
                message: format!(
                    "Steam Per-Game Guidance (AppID {id}): Open Steam Library -> right-click the game -> \
                     Properties -> Controller -> Override -> 'Disable Steam Input' (zero steam:// auto-launch)."
                ),
            },
            Some(_) => DoctorActionResult {
                ok: false,
                action,
                changed: false,
                message:
                    "Valid numeric steam_app_id (1..=999999999) or None for global Steam guidance is required."
                        .into(),
            },
        },
        DoctorActionId::FixDualSenseHapticsVolume => {
            if dry_run {
                return DoctorActionResult {
                    ok: true,
                    action,
                    changed: false,
                    message:
                        "Dry-run: would unmute and set the DualSense USB audio endpoint volume to 100%."
                            .into(),
                };
            }
            match backend.fix_dualsense_haptics_volume(1.0) {
                Ok(name) => DoctorActionResult {
                    ok: true,
                    action,
                    changed: true,
                    message: scrub_pii(&format!(
                        "Unmuted DualSense audio endpoint ({name}) and set volume to 100%."
                    )),
                },
                Err(e) => DoctorActionResult {
                    ok: false,
                    action,
                    changed: false,
                    message: scrub_pii(&format!("DualSense audio volume update failed: {e}")),
                },
            }
        }
        DoctorActionId::FixDualSenseMicGain => {
            if dry_run {
                return DoctorActionResult {
                    ok: true,
                    action,
                    changed: false,
                    message:
                        "Dry-run: would unmute and set the DualSense USB microphone capture gain to 75% (48/64)."
                            .into(),
                };
            }
            match backend.fix_dualsense_mic_gain(RECOMMENDED_MIC_GAIN_SCALAR) {
                Ok(name) => DoctorActionResult {
                    ok: true,
                    action,
                    changed: true,
                    message: scrub_pii(&format!(
                        "Unmuted DualSense microphone ({name}) and set capture gain to 75% (48/64)."
                    )),
                },
                Err(e) => DoctorActionResult {
                    ok: false,
                    action,
                    changed: false,
                    message: scrub_pii(&format!(
                        "DualSense microphone gain update failed: {e} (also check Hardware Deck Mic Gain 48/64)."
                    )),
                },
            }
        }
    }
}

fn open_uri_action(
    backend: &dyn DoctorActionBackend,
    action: DoctorActionId,
    allowlisted_uri: &str,
    ok_msg: &str,
    dry_run: bool,
) -> DoctorActionResult {
    debug_assert!(is_allowlisted_ms_settings_uri(allowlisted_uri));
    if dry_run {
        return DoctorActionResult {
            ok: true,
            action,
            changed: false,
            message: format!("Dry-run: would open {allowlisted_uri}"),
        };
    }
    match backend.open_settings_uri(allowlisted_uri) {
        Ok(()) => DoctorActionResult {
            ok: true,
            action,
            changed: false,
            message: ok_msg.to_string(),
        },
        Err(e) => DoctorActionResult {
            ok: false,
            action,
            changed: false,
            message: scrub_pii(&e),
        },
    }
}
