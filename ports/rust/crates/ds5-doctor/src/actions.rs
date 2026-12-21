//! Strictly allowlisted guided repair actions (ZERO shell execution, ZERO `steam://` auto-launch).

use ds5_audio::unmute_and_set_dualsense_haptics_volume;
use ds5_safety::pii::scrub_pii;

use crate::models::{DoctorActionId, DoctorActionResult};
use crate::win32_probe::open_ms_settings_uri;

pub fn run_doctor_action(
    action: DoctorActionId,
    steam_app_id: Option<u32>,
    dry_run: bool,
) -> DoctorActionResult {
    match action {
        DoctorActionId::OpenWindowsSound => open_uri_action(
            action,
            "ms-settings:sound",
            "Opened Windows Sound Settings.",
            dry_run,
        ),
        DoctorActionId::OpenWindowsBluetooth => open_uri_action(
            action,
            "ms-settings:bluetooth",
            "Opened Windows Bluetooth & Devices Settings.",
            dry_run,
        ),
        DoctorActionId::OpenWindowsStartup => open_uri_action(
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
            match unmute_and_set_dualsense_haptics_volume(1.0) {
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
        DoctorActionId::FixDualSenseMicGain => DoctorActionResult {
            ok: true,
            action,
            changed: false,
            message: "Use Hardware Deck Mic Gain slider (recommended 48/64) and verify DualSense mic in Windows Sound Settings.".into(),
        },
    }
}

fn open_uri_action(
    action: DoctorActionId,
    allowlisted_uri: &str,
    ok_msg: &str,
    dry_run: bool,
) -> DoctorActionResult {
    if !matches!(
        allowlisted_uri,
        "ms-settings:sound" | "ms-settings:bluetooth" | "ms-settings:startupapps"
    ) {
        return DoctorActionResult {
            ok: false,
            action,
            changed: false,
            message: "Refused non-allowlisted URI.".into(),
        };
    }
    if dry_run {
        return DoctorActionResult {
            ok: true,
            action,
            changed: false,
            message: format!("Dry-run: would open {allowlisted_uri}"),
        };
    }
    match open_ms_settings_uri(allowlisted_uri) {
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
