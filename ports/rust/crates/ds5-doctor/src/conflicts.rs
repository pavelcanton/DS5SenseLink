#![forbid(unsafe_code)]

//! Read-only conflict detector for competing controller remappers, deduplicated virtual audio
//! mixers (QW-UI-05), virtual HID drivers, and Steam Input (QW-UI-02).

use std::collections::BTreeSet;

use ds5_core::ProcessWindowProbe;
use ds5_safety::pii::scrub_pii;

use crate::models::{CheckStatus, DiagnosticCheck, DoctorActionId};
use crate::win32_probe::is_service_registered_ro;

const VIRTUAL_AUDIO_MIXER_PREFIXES: &[&str] = &[
    "voicemeeter",
    "steelseriesgg",
    "steelseriessonar",
    "vbmatrix",
    "elgatowavelink",
    "wavelink",
];

fn is_virtual_audio_mixer(exe_lower: &str) -> bool {
    VIRTUAL_AUDIO_MIXER_PREFIXES
        .iter()
        .any(|prefix| exe_lower.starts_with(prefix))
}

fn sanitize_exe_basename(raw: &str) -> String {
    let base = raw
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(raw)
        .chars()
        .filter(|c| !c.is_control())
        .take(96)
        .collect::<String>();
    scrub_pii(base.trim())
}

pub fn run_conflict_checks(probe: &dyn ProcessWindowProbe) -> Vec<DiagnosticCheck> {
    let procs = probe.list_running_exes();
    run_conflict_checks_from_snapshot(&procs, is_service_registered_ro)
}

pub(crate) fn run_conflict_checks_from_snapshot<F>(
    raw_exes: &[(u32, String)],
    is_service_registered: F,
) -> Vec<DiagnosticCheck>
where
    F: Fn(&str) -> bool,
{
    let mut lower_to_exact: Vec<(String, String)> = raw_exes
        .iter()
        .map(|(_, exe)| {
            let clean = sanitize_exe_basename(exe);
            (clean.to_ascii_lowercase(), clean)
        })
        .filter(|(low, _)| !low.is_empty())
        .collect();
    lower_to_exact.sort();
    lower_to_exact.dedup_by(|a, b| a.0 == b.0);

    let find_exact = |targets: &[&str]| -> Vec<String> {
        lower_to_exact
            .iter()
            .filter(|(low, _)| targets.contains(&low.as_str()))
            .map(|(_, exact)| exact.clone())
            .collect()
    };

    let mut checks = Vec::with_capacity(6);

    let ds4 = find_exact(&["ds4windows.exe"]);
    checks.push(DiagnosticCheck {
        id: "conflict_ds4windows".into(),
        title: "DS4Windows Conflict".into(),
        status: if !ds4.is_empty() {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        summary: if !ds4.is_empty() {
            scrub_pii(&format!(
                "{} is running and may compete for DualSense HID reports.",
                ds4.join(", ")
            ))
        } else {
            "DS4Windows is not running.".into()
        },
        recommendation: if !ds4.is_empty() {
            "Close DS4Windows (and disable it in Windows Startup Apps if unneeded) or exclude the DualSense.".into()
        } else {
            String::new()
        },
        suggested_action: (!ds4.is_empty()).then_some(DoctorActionId::OpenWindowsStartup),
    });

    let dsx = find_exact(&["dsx.exe", "dualsensex.exe"]);
    checks.push(DiagnosticCheck {
        id: "conflict_dsx".into(),
        title: "DSX / DualSenseX Conflict".into(),
        status: if !dsx.is_empty() {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        summary: if !dsx.is_empty() {
            scrub_pii(&format!(
                "{} is running and may lock UDP port 6969 or DualSense triggers.",
                dsx.join(", ")
            ))
        } else {
            "DSX / DualSenseX is not running.".into()
        },
        recommendation: if !dsx.is_empty() {
            "Close DSX (or disable DSX auto-start in Windows Startup Apps) before enabling DS5SenseLink's DSX UDP bridge.".into()
        } else {
            String::new()
        },
        suggested_action: (!dsx.is_empty()).then_some(DoctorActionId::OpenWindowsStartup),
    });

    let rewasd = find_exact(&["rewasd.exe", "rewasdengine.exe"]);
    checks.push(DiagnosticCheck {
        id: "conflict_rewasd".into(),
        title: "reWASD Conflict".into(),
        status: if !rewasd.is_empty() {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        summary: if !rewasd.is_empty() {
            scrub_pii(&format!(
                "{} is active and can intercept DualSense HID input.",
                rewasd.join(", ")
            ))
        } else {
            "reWASD is not running.".into()
        },
        recommendation: if !rewasd.is_empty() {
            "Disable remap for the DualSense slot in reWASD or disable reWASD in Windows Startup Apps.".into()
        } else {
            String::new()
        },
        suggested_action: (!rewasd.is_empty()).then_some(DoctorActionId::OpenWindowsStartup),
    });

    // QW-UI-05 / SEC-011: Virtual audio mixers reported ONCE here with scrubbed exact basenames.
    let mixers: BTreeSet<String> = lower_to_exact
        .iter()
        .filter(|(low, _)| is_virtual_audio_mixer(low))
        .map(|(_, exact)| exact.clone())
        .collect();
    if !mixers.is_empty() {
        let names: Vec<String> = mixers.into_iter().collect();
        checks.push(DiagnosticCheck {
            id: "virtual_audio_mixer".into(),
            title: "Virtual Audio Mixer Detected".into(),
            status: CheckStatus::Info,
            summary: scrub_pii(&format!(
                "Virtual audio mixer active ({}); route game audio to main output or use Per-Process Loopback.",
                names.join(", ")
            )),
            recommendation: "In Audio-Haptics tab, select Per-Process Loopback for clean isolated VCM haptics.".into(),
            suggested_action: Some(DoctorActionId::OpenWindowsSound),
        });
    }

    let hidhide = is_service_registered("HidHide");
    let vigem = is_service_registered("ViGEmBus");
    checks.push(DiagnosticCheck {
        id: "conflict_hidhide_vigem".into(),
        title: "Virtual Drivers (HidHide / ViGEmBus)".into(),
        status: if hidhide {
            CheckStatus::Info
        } else {
            CheckStatus::Ok
        },
        summary: format!(
            "HidHide registered: {}, ViGEmBus registered: {} (DS5SenseLink uses 0 kernel drivers).",
            hidhide, vigem
        ),
        recommendation: if hidhide {
            "Ensure DS5SenseLink.exe is allowlisted in HidHide if your DualSense is hidden.".into()
        } else {
            String::new()
        },
        suggested_action: None,
    });

    let steam = find_exact(&["steam.exe"]);
    checks.push(DiagnosticCheck {
        id: "conflict_steam_running".into(),
        title: "Steam Input Check".into(),
        status: if !steam.is_empty() {
            CheckStatus::Info
        } else {
            CheckStatus::Ok
        },
        summary: if !steam.is_empty() {
            "steam.exe is running; disable Steam Input per-game or globally for native DualSense titles.".into()
        } else {
            "Steam is not currently running.".into()
        },
        recommendation: if !steam.is_empty() {
            "Right-click game -> Properties -> Controller -> Disable Steam Input, or Steam -> Settings -> Controller.".into()
        } else {
            String::new()
        },
        suggested_action: (!steam.is_empty()).then_some(DoctorActionId::OpenSteamGameProperties),
    });

    checks
}
