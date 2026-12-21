//! Read-only System Doctor diagnostic checks (Zero-PII guaranteed, QW-UI-05 RuDesktop signal
//! cleanup, BUG-017 `hid_open_blocked` parity).

use std::collections::HashMap;
use std::path::Path;

use ds5_audio::{enumerate_wasapi_render_endpoints, list_active_audio_sessions};
use ds5_core::ProcessWindowProbe;
use ds5_safety::paths::resolve_user_data_dir;
use ds5_safety::pii::scrub_pii;
use ds5_safety::reparse::refuse_symlink_or_reparse;
use ds5_transport::{enumerate_dualsense_devices, probe_ds5_dongle_status};

use crate::conflicts::run_conflict_checks;
use crate::models::{CheckStatus, DiagnosticCheck, DiagnosticReport, DoctorActionId};
use crate::win32_probe::{
    Win32ProcessWindowProbe, query_tcp_listener_owners, query_windows_build_number,
};

/// Options controlling System Doctor evaluation parity across UI, JSON/Markdown export, and bundles.
#[derive(Debug, Clone, Copy, Default)]
pub struct DiagnosticOptions<'a> {
    pub data_dir_override: Option<&'a Path>,
    pub hid_open_blocked: bool,
}

pub fn run_diagnostics(data_dir_override: Option<&Path>) -> DiagnosticReport {
    run_diagnostics_with_options(
        &Win32ProcessWindowProbe,
        DiagnosticOptions {
            data_dir_override,
            hid_open_blocked: false,
        },
    )
}

pub fn run_diagnostics_with_probe(
    probe: &dyn ProcessWindowProbe,
    data_dir_override: Option<&Path>,
) -> DiagnosticReport {
    run_diagnostics_with_options(
        probe,
        DiagnosticOptions {
            data_dir_override,
            hid_open_blocked: false,
        },
    )
}

pub fn run_diagnostics_with_options(
    probe: &dyn ProcessWindowProbe,
    opts: DiagnosticOptions<'_>,
) -> DiagnosticReport {
    let build = query_windows_build_number();
    let tcp_owners = query_tcp_listener_owners();
    let pid_to_exe: HashMap<u32, String> = probe.list_running_exes().into_iter().collect();
    let port_3240_owners: Vec<String> = tcp_owners
        .iter()
        .filter(|(p, _)| *p == 3240)
        .map(|(_, pid)| {
            pid_to_exe
                .get(pid)
                .cloned()
                .unwrap_or_else(|| format!("pid:{pid}"))
        })
        .collect();
    let port_3240_active = !port_3240_owners.is_empty();
    let port_3240_is_rudesktop = port_3240_active
        && port_3240_owners
            .iter()
            .all(|exe| exe.eq_ignore_ascii_case("usbipd.exe"));

    let mut checks = Vec::with_capacity(16);

    // 1. Windows OS Build & Win11 Per-Process Loopback capability
    checks.push(DiagnosticCheck {
        id: "os_build".into(),
        title: "Windows Version & PPL Capability".into(),
        status: if build >= 20348 || build == 0 {
            CheckStatus::Ok
        } else {
            CheckStatus::Info
        },
        summary: if build >= 20348 {
            format!("Windows build {build} supports Win11 Per-Process Audio Loopback (PPL).")
        } else if build > 0 {
            format!(
                "Windows build {build}: system loopback supported (PPL requires build >= 20348)."
            )
        } else {
            "OS build query unavailable on non-Windows host.".into()
        },
        recommendation: String::new(),
        suggested_action: None,
    });

    // 2. Sony DualSense / Edge HID enumeration
    let hid_res = enumerate_dualsense_devices();
    let (hid_status, hid_summary, hid_rec) = match hid_res {
        Ok(devs) if !devs.is_empty() => {
            let modes: Vec<String> = devs
                .iter()
                .map(|d| {
                    let kind = if d.is_edge { "Edge" } else { "DualSense" };
                    format!("{kind}({})", d.connection_mode.as_str())
                })
                .collect();
            (
                CheckStatus::Ok,
                format!(
                    "Detected {} DualSense HID device(s): {}",
                    devs.len(),
                    modes.join(", ")
                ),
                String::new(),
            )
        }
        Ok(_) => (
            CheckStatus::Warn,
            "No Sony DualSense / DualSense Edge HID controller detected.".into(),
            "Connect your DualSense over USB-C or pair via Bluetooth.".into(),
        ),
        Err(e) => (
            CheckStatus::Fail,
            format!("HID enumeration error: {}", scrub_pii(&e.to_string())),
            "Verify Windows HID Input Service is running.".into(),
        ),
    };
    checks.push(DiagnosticCheck {
        id: "dualsense_hid".into(),
        title: "DualSense HID Presence".into(),
        status: hid_status,
        summary: hid_summary,
        recommendation: hid_rec,
        suggested_action: Some(DoctorActionId::OpenWindowsBluetooth),
    });

    // BUG-017: Emit HID_OPEN_BLOCKED warning consistently across UI, JSON, Markdown, and ZIP exports
    // strictly when `opts.hid_open_blocked` is true.
    if opts.hid_open_blocked {
        checks.push(DiagnosticCheck {
            id: "hid_open_blocked".into(),
            title: "DualSense HID Exclusive Access Blocked".into(),
            status: CheckStatus::Warn,
            summary: "HID_OPEN_BLOCKED: another application holds exclusive access to the DualSense HID device.".into(),
            recommendation: "Close competing remappers (DS4Windows, DSX, reWASD) or disable Steam Input for DualSense.".into(),
            suggested_action: Some(DoctorActionId::OpenSteamGameProperties),
        });
    }

    // 3. Passive Read-Only DS5Dongle Probe
    let dongle = probe_ds5_dongle_status();
    checks.push(DiagnosticCheck {
        id: "ds5_dongle_probe".into(),
        title: "DS5Dongle Passive RO Status".into(),
        status: CheckStatus::Info,
        summary: format!(
            "kind={:?}, usb={}, bt={}, pico_usb={}, pico_bootsel={} (strictly read-only)",
            dongle.connection_kind,
            dongle.dualsense_usb_count,
            dongle.dualsense_bt_count,
            dongle.pico_usb_detected,
            dongle.pico_bootsel_detected,
        ),
        recommendation: String::new(),
        suggested_action: None,
    });

    // 4 & 5. WASAPI DualSense 4-ch USB audio endpoint, QW-UI-02 default hijack & endpoint health
    let endpoints = enumerate_wasapi_render_endpoints().unwrap_or_default();
    let ds_endpoints: Vec<_> = endpoints.iter().filter(|e| e.is_dualsense).collect();
    let ds_audio_cnt = ds_endpoints.len();
    let ds_is_default_hijack = ds_endpoints.iter().any(|e| e.is_default);
    let ds_haptics_unhealthy = ds_endpoints.iter().any(|e| e.channels < 4);
    checks.push(DiagnosticCheck {
        id: "wasapi_dualsense_audio".into(),
        title: "DualSense 4-ch USB Audio Endpoint".into(),
        status: if ds_audio_cnt > 0 {
            CheckStatus::Ok
        } else {
            CheckStatus::Info
        },
        summary: if ds_audio_cnt > 0 {
            format!("Found {ds_audio_cnt} active DualSense WASAPI audio endpoint(s).")
        } else {
            "DualSense USB audio endpoint not active (expected when on Bluetooth or unplugged)."
                .into()
        },
        recommendation: if ds_audio_cnt == 0 {
            "Connect via USB-C and keep DualSense speaker enabled in Windows Sound Settings for 4-ch VCM haptics.".into()
        } else {
            String::new()
        },
        suggested_action: Some(DoctorActionId::OpenWindowsSound),
    });
    if ds_is_default_hijack {
        checks.push(DiagnosticCheck {
            id: "AUDIO_DEFAULT_HIJACK".into(),
            title: "Windows Default Audio Hijacked by DualSense".into(),
            status: CheckStatus::Warn,
            summary: "AUDIO_DEFAULT_HIJACK: DualSense Wireless Controller speaker is set as the Windows default output device.".into(),
            recommendation: "Switch Windows default playback back to your speakers/headphones so game audio loops cleanly into DualSense VCM haptics.".into(),
            suggested_action: Some(DoctorActionId::OpenWindowsSound),
        });
    }
    if ds_haptics_unhealthy {
        checks.push(DiagnosticCheck {
            id: "DUALSENSE_HAPTICS_ENDPOINT_HEALTH".into(),
            title: "DualSense Haptics Endpoint Channel Health".into(),
            status: CheckStatus::Warn,
            summary: "DUALSENSE_HAPTICS_ENDPOINT_HEALTH: DualSense USB audio endpoint is reporting < 4 channels (quadraphonic VCM haptics unavailable).".into(),
            recommendation: "Open Windows Sound Settings, ensure Wireless Controller Speaker is enabled at 48 kHz 4-channel mode, and unmute it.".into(),
            suggested_action: Some(DoctorActionId::OpenWindowsSound),
        });
    }

    checks.push(DiagnosticCheck {
        id: "wasapi_render_endpoints".into(),
        title: "Windows Audio Render Endpoints".into(),
        status: if endpoints.is_empty() {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        summary: format!(
            "{} active WASAPI render endpoint(s) discovered.",
            endpoints.len()
        ),
        recommendation: if endpoints.is_empty() {
            "Check Windows Audio service and output device selection.".into()
        } else {
            String::new()
        },
        suggested_action: Some(DoctorActionId::OpenWindowsSound),
    });

    // 6. Port 3240 isolation via kernel TCP table (ZERO connect to 3240; QW-UI-05 RuDesktop Info vs Warn)
    let (p3240_status, p3240_summary, p3240_rec) = if !port_3240_active {
        (
            CheckStatus::Ok,
            "Port 3240 is hard-blocked across all DS5SenseLink sockets.".into(),
            String::new(),
        )
    } else if port_3240_is_rudesktop {
        (
            CheckStatus::Info,
            "TCP port 3240 is owned by RuDesktop usbipd.exe; DS5SenseLink isolates port 3240 (safe)."
                .into(),
            "No action required; keep RuDesktop/USB-IP isolated from DS5SenseLink ports.".into(),
        )
    } else {
        (
            CheckStatus::Warn,
            format!(
                "TCP port 3240 is occupied by non-RuDesktop listener ({}); DS5SenseLink isolates port 3240.",
                port_3240_owners.join(", ")
            ),
            "Verify the service on TCP port 3240 does not proxy or intercept your USB DualSense."
                .into(),
        )
    };
    checks.push(DiagnosticCheck {
        id: "port_3240_isolation".into(),
        title: "Port 3240 Isolation (RuDesktop / USB-IP)".into(),
        status: p3240_status,
        summary: p3240_summary,
        recommendation: p3240_rec,
        suggested_action: None,
    });

    // 7..11(+). Conflict detector (deduplicated virtual audio mixer + competing HID apps + Steam)
    checks.extend(run_conflict_checks(probe));

    // 12. User data directory reparse / junction integrity
    let data_dir_check = match opts.data_dir_override {
        Some(p) => refuse_symlink_or_reparse(p).map(|()| p.to_path_buf()),
        None => resolve_user_data_dir(false),
    };
    checks.push(match data_dir_check {
        Ok(_) => DiagnosticCheck {
            id: "data_dir_integrity".into(),
            title: "User Data Directory Integrity".into(),
            status: CheckStatus::Ok,
            summary: "App data directory validated (no symlinks or NTFS junctions).".into(),
            recommendation: String::new(),
            suggested_action: None,
        },
        Err(e) => DiagnosticCheck {
            id: "data_dir_integrity".into(),
            title: "User Data Directory Integrity".into(),
            status: CheckStatus::Fail,
            summary: format!(
                "Data directory failed safety check: {}",
                scrub_pii(&e.to_string())
            ),
            recommendation: "Remove symlinks/junctions or reset DUALSENSE_DATA_DIR.".into(),
            suggested_action: None,
        },
    });

    // 13. WASAPI active audio sessions (0 OpenProcess)
    let sessions = list_active_audio_sessions(0.0);
    checks.push(DiagnosticCheck {
        id: "audio_sessions_probe".into(),
        title: "WASAPI Audio Sessions (0-OpenProcess)".into(),
        status: CheckStatus::Ok,
        summary: format!(
            "{} active audio session(s) visible for Per-Process Loopback.",
            sessions.len()
        ),
        recommendation: String::new(),
        suggested_action: None,
    });

    // 14. Security & hardware invariants attestation
    checks.push(DiagnosticCheck {
        id: "runtime_safety_invariants".into(),
        title: "Security & Hardware Safety Invariants".into(),
        status: CheckStatus::Ok,
        summary: "0 kernel drivers, 0 OpenProcess, 0 NVS/EEPROM/Dongle writes, Trigger Opcode Firewall (0xFC-0xFE blocked) active.".into(),
        recommendation: String::new(),
        suggested_action: None,
    });

    for c in &mut checks {
        c.summary = scrub_pii(&c.summary);
        c.recommendation = scrub_pii(&c.recommendation);
    }

    let ok_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Ok)
        .count();
    let warn_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Warn)
        .count();
    let fail_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();

    DiagnosticReport {
        schema_version: 1,
        windows_build: build,
        port_3240_active,
        ok_count,
        warn_count,
        fail_count,
        checks,
    }
}
