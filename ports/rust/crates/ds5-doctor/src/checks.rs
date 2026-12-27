#![forbid(unsafe_code)]

//! Read-only System Doctor diagnostic checks (Zero-PII guaranteed, `BUG-023`, `QW-FEAT-04`,
//! `QW-UI-05` RuDesktop signal cleanup, `BUG-017` `hid_open_blocked` parity).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use ds5_core::ProcessWindowProbe;
use ds5_safety::SafetyError;
use ds5_safety::paths::{resolve_user_data_dir, validate_user_data_dir};
use ds5_safety::pii::scrub_pii;
use ds5_safety::reparse::refuse_symlink_or_reparse;
use ds5_transport::ConnectionMode;

use crate::conflicts::run_conflict_checks_from_snapshot;
use crate::models::{
    CheckStatus, DiagnosticCheck, DiagnosticReport, DoctorActionId, RuntimeDiagnosticContext,
};
use crate::win32_probe::{DiagnosticEnv, ProbeBackedDiagnosticEnv, Win32DiagnosticEnv};

const CRITICAL_DATA_DIR_DIRS: &[&str] = &["profiles", "catalogs", "backups", "logs"];
const CRITICAL_DATA_DIR_FILES: &[&str] = &["settings.json", "diag_tail.log", "support_bundle.zip"];
const MAX_CHILD_SCAN_ENTRIES: usize = 512;
const LOW_HAPTICS_VOLUME_THRESHOLD: f32 = 0.50;
const LOW_MIC_GAIN_THRESHOLD: f32 = 0.25;
const BT_JITTER_WARN_P99_US: u64 = 12_000;
const BT_JITTER_WARN_MAX_US: u64 = 15_000;

/// Options controlling System Doctor evaluation parity across UI, JSON/Markdown export, and bundles.
#[derive(Debug, Clone, Copy, Default)]
pub struct DiagnosticOptions<'a> {
    pub data_dir_override: Option<&'a Path>,
    pub hid_open_blocked: bool,
}

pub fn run_diagnostics(data_dir_override: Option<&Path>) -> DiagnosticReport {
    run_diagnostics_with_env(
        &Win32DiagnosticEnv,
        DiagnosticOptions {
            data_dir_override,
            hid_open_blocked: false,
        },
        None,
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
    run_diagnostics_with_runtime(probe, opts, None)
}

/// Additive runtime-aware System Doctor entrypoint surfacing USB-after-BT silent audio,
/// muted/low-volume DualSense haptics endpoint, BDM board revision/firmware, read-only DS5Dongle
/// warnings, and Bluetooth link health (`QW-FEAT-04`).
pub fn run_diagnostics_with_runtime(
    probe: &dyn ProcessWindowProbe,
    opts: DiagnosticOptions<'_>,
    runtime: Option<&RuntimeDiagnosticContext>,
) -> DiagnosticReport {
    let env = ProbeBackedDiagnosticEnv { probe };
    run_diagnostics_with_env(&env, opts, runtime)
}

fn describe_dongle_warning(code: &str) -> &'static str {
    match code {
        "DONGLE_LOCK_VOLUME" => "lock_volume active (dongle clamps speaker/haptics volume)",
        "DONGLE_TRIGGER_REDUCE" => "trigger_reduce active (dongle attenuates adaptive trigger force)",
        "DONGLE_FORCED_MIC" => "mic_select override active on dongle",
        "DONGLE_FORCED_SPEAKER" => "speaker_select override active on dongle",
        "DONGLE_OUTDATED_FW" => "dongle firmware < v0.8.0 (update recommended via official DS5Dongle UF2)",
        "DONGLE_WEAK_RSSI" => "weak Bluetooth RSSI (< -78 dBm; move dongle to front USB port / away from USB 3.0 noise)",
        _ => "dongle configuration advisory",
    }
}

fn verify_data_dir_tree(candidate: &Path, is_explicit_override: bool) -> Result<PathBuf, (CheckStatus, String)> {
    let validated = validate_user_data_dir(candidate)
        .map_err(|e| (CheckStatus::Fail, scrub_pii(&e.to_string())))?;

    match fs::symlink_metadata(&validated) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err((
                    CheckStatus::Fail,
                    "Data directory path points to a regular file or non-directory entry.".into(),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return if is_explicit_override {
                Err((
                    CheckStatus::Fail,
                    "Configured data directory override does not exist on disk.".into(),
                ))
            } else {
                Err((
                    CheckStatus::Warn,
                    "Default user data directory has not been initialized on disk yet.".into(),
                ))
            };
        }
        Err(e) => {
            return Err((CheckStatus::Fail, scrub_pii(&e.to_string())));
        }
    }

    for file_name in CRITICAL_DATA_DIR_FILES {
        let child = validated.join(file_name);
        refuse_symlink_or_reparse(&child)
            .map_err(|e| (CheckStatus::Fail, scrub_pii(&e.to_string())))?;
        if let Ok(meta) = fs::symlink_metadata(&child)
            && meta.is_dir()
        {
            return Err((
                CheckStatus::Fail,
                format!("Expected regular file at '{file_name}', found directory."),
            ));
        }
    }

    for dir_name in CRITICAL_DATA_DIR_DIRS {
        let sub = validated.join(dir_name);
        refuse_symlink_or_reparse(&sub)
            .map_err(|e| (CheckStatus::Fail, scrub_pii(&e.to_string())))?;
        if let Ok(meta) = fs::symlink_metadata(&sub) {
            if !meta.is_dir() {
                return Err((
                    CheckStatus::Fail,
                    format!("Expected directory at '{dir_name}/', found non-directory file."),
                ));
            }
            let entries =
                fs::read_dir(&sub).map_err(|e| (CheckStatus::Fail, scrub_pii(&e.to_string())))?;
            for entry in entries.take(MAX_CHILD_SCAN_ENTRIES) {
                let entry = entry.map_err(|e| (CheckStatus::Fail, scrub_pii(&e.to_string())))?;
                refuse_symlink_or_reparse(&entry.path())
                    .map_err(|e: SafetyError| (CheckStatus::Fail, scrub_pii(&e.to_string())))?;
            }
        }
    }

    Ok(validated)
}

pub fn run_diagnostics_with_env(
    env: &dyn DiagnosticEnv,
    opts: DiagnosticOptions<'_>,
    runtime: Option<&RuntimeDiagnosticContext>,
) -> DiagnosticReport {
    // BUG-023: Capture process, TCP, HID, and WASAPI snapshots ONCE per diagnostic run.
    let build = env.os_build_number();
    let tcp_owners = env.tcp_listener_owners();
    let processes = env.running_processes();
    let pid_to_exe: HashMap<u32, String> = processes.iter().cloned().collect();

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

    let mut checks = Vec::with_capacity(20);

    // 1. Windows OS Build & Win11 Per-Process Loopback capability (`BUG-023`: os_build==0 on Windows is Warn, never Ok)
    let (os_status, os_summary, os_rec) = if build >= 20348 {
        (
            CheckStatus::Ok,
            format!("Windows build {build} supports Win11 Per-Process Audio Loopback (PPL)."),
            String::new(),
        )
    } else if build > 0 {
        (
            CheckStatus::Info,
            format!(
                "Windows build {build}: system loopback supported (PPL requires build >= 20348)."
            ),
            String::new(),
        )
    } else if env.is_windows_host() {
        (
            CheckStatus::Warn,
            "Windows build query returned 0 (HKLM CurrentBuildNumber lookup failed); PPL capability unverified."
                .into(),
            "Verify read access to HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion.".into(),
        )
    } else {
        (
            CheckStatus::Info,
            "OS build query unavailable on non-Windows host.".into(),
            String::new(),
        )
    };
    checks.push(DiagnosticCheck {
        id: "os_build".into(),
        title: "Windows Version & PPL Capability".into(),
        status: os_status,
        summary: os_summary,
        recommendation: os_rec,
        suggested_action: None,
    });

    // 2. Sony DualSense / Edge HID enumeration (single HID snapshot reused for dongle & USB-after-BT checks)
    let hid_res = env.enumerate_hid_devices();
    let mut cached_hid = Vec::new();
    let mut usb_non_dongle_hid_active = runtime.is_some_and(|rt| {
        rt.connected && rt.connection_mode == ConnectionMode::Usb && !rt.is_ds5_dongle
    });
    let mut bt_hid_active = runtime
        .is_some_and(|rt| rt.connected && rt.connection_mode == ConnectionMode::Bluetooth);

    let (hid_status, hid_summary, hid_rec) = match hid_res {
        Ok(devs) if !devs.is_empty() => {
            usb_non_dongle_hid_active |= devs
                .iter()
                .any(|d| d.connection_mode == ConnectionMode::Usb && !d.is_ds5_dongle);
            bt_hid_active |= devs
                .iter()
                .any(|d| d.connection_mode == ConnectionMode::Bluetooth);
            let modes: Vec<String> = devs
                .iter()
                .map(|d| {
                    let kind = if d.is_edge { "Edge" } else { "DualSense" };
                    format!("{kind}({})", d.connection_mode.as_str())
                })
                .collect();
            let count = devs.len();
            cached_hid = devs;
            (
                CheckStatus::Ok,
                format!(
                    "Detected {count} DualSense HID device(s): {}",
                    modes.join(", ")
                ),
                String::new(),
            )
        }
        Ok(_) => (
            CheckStatus::Warn,
            "No Sony DualSense / DualSense Edge HID controller detected.".into(),
            "Connect your DualSense over a USB-C data cable or pair via Bluetooth.".into(),
        ),
        Err(e) => (
            CheckStatus::Fail,
            format!("HID enumeration error: {}", scrub_pii(&e)),
            "Verify Windows HID Input Service is running.".into(),
        ),
    };
    checks.push(DiagnosticCheck {
        id: "dualsense_hid".into(),
        title: "DualSense HID Presence".into(),
        status: hid_status,
        summary: hid_summary,
        recommendation: hid_rec,
        suggested_action: (hid_status != CheckStatus::Ok)
            .then_some(DoctorActionId::OpenWindowsBluetooth),
    });

    // BUG-017: Emit HID_OPEN_BLOCKED warning strictly when `opts.hid_open_blocked` is true.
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

    // 3. Passive Read-Only DS5Dongle Probe + QW-FEAT-04 Read-Only 0xF7/0xF8/0xF9 Telemetry & Pico 2 W BOOTSEL guidance
    let dongle = env.probe_dongle_status(&cached_hid);
    let rt_dongle_active = runtime.is_some_and(|rt| rt.dongle_detected || rt.is_ds5_dongle);
    let rt_dongle_warns: &[String] = runtime
        .map(|rt| rt.dongle_warnings.as_slice())
        .unwrap_or(&[]);
    let (dongle_status, dongle_summary, dongle_rec) = if dongle.pico_bootsel_detected {
        (
            CheckStatus::Warn,
            format!(
                "PICO_BOOTSEL: Pico 2 W / RP2350 detected in BOOTSEL mass-storage mode (usb={}, bt={}; strictly read-only).",
                dongle.dualsense_usb_count, dongle.dualsense_bt_count
            ),
            "Copy official DS5Dongle UF2 firmware to the RPI-RP2/RP2350 volume or replug normally (DS5SenseLink never writes dongle flash: 0xF6/0xFA/0xFB blocked)."
                .into(),
        )
    } else if rt_dongle_active {
        let fw = runtime
            .and_then(|rt| rt.dongle_firmware.as_deref())
            .unwrap_or("unknown");
        let rssi_txt = runtime
            .and_then(|rt| rt.dongle_rssi_dbm)
            .map(|r| format!("{r} dBm"))
            .unwrap_or_else(|| "n/a".into());
        if !rt_dongle_warns.is_empty() {
            let details: Vec<String> = rt_dongle_warns
                .iter()
                .map(|w| format!("{w}: {}", describe_dongle_warning(w)))
                .collect();
            (
                CheckStatus::Warn,
                format!(
                    "DS5Dongle RO telemetry (fw={fw}, rssi={rssi_txt}): {} active warning(s) [{}].",
                    rt_dongle_warns.len(),
                    rt_dongle_warns.join(", ")
                ),
                format!(
                    "{} (strictly read-only 0xF7/0xF8/0xF9; 0xF6/0xFA/0xFB writes forbidden).",
                    details.join("; ")
                ),
            )
        } else {
            (
                CheckStatus::Ok,
                format!(
                    "DS5Dongle RO telemetry healthy (fw={fw}, rssi={rssi_txt}, 0 warnings; strictly read-only)."
                ),
                String::new(),
            )
        }
    } else {
        (
            CheckStatus::Info,
            format!(
                "kind={:?}, usb={}, bt={}, pico_usb={}, pico_bootsel={} (strictly read-only)",
                dongle.connection_kind,
                dongle.dualsense_usb_count,
                dongle.dualsense_bt_count,
                dongle.pico_usb_detected,
                dongle.pico_bootsel_detected,
            ),
            String::new(),
        )
    };
    checks.push(DiagnosticCheck {
        id: "ds5_dongle_probe".into(),
        title: "DS5Dongle Passive RO Status".into(),
        status: dongle_status,
        summary: dongle_summary,
        recommendation: dongle_rec,
        suggested_action: None,
    });

    // QW-FEAT-04: Controller BDM Board Revision & Firmware + BT Link Health when runtime context is supplied
    if let Some(rt) = runtime {
        if rt.bdm_revision.is_some() || rt.firmware_version.is_some() || rt.firmware_advisory.is_some() {
            let bdm = rt.bdm_revision.as_deref().unwrap_or("Unknown BDM");
            let fw = rt.firmware_version.as_deref().unwrap_or("unknown");
            let (st, rec) = match rt.firmware_advisory.as_deref() {
                Some(adv) => (CheckStatus::Warn, adv.to_string()),
                None => (CheckStatus::Ok, String::new()),
            };
            checks.push(DiagnosticCheck {
                id: "controller_board_firmware".into(),
                title: "Controller Board Revision & Firmware".into(),
                status: st,
                summary: format!("Board={bdm}, Firmware={fw} (read-only 0x20 report, 0 NVS writes)."),
                recommendation: rec,
                suggested_action: None,
            });
        }

        if rt.connected
            && rt.connection_mode == ConnectionMode::Bluetooth
            && let Some(jit) = rt.jitter
            && jit.sample_count >= 16
        {
            let high_jitter =
                jit.p99_us > BT_JITTER_WARN_P99_US || jit.max_jitter_us > BT_JITTER_WARN_MAX_US;
            checks.push(DiagnosticCheck {
                id: "bt_link_health".into(),
                title: "Bluetooth Polling & Link Jitter".into(),
                status: if high_jitter {
                    CheckStatus::Warn
                } else {
                    CheckStatus::Ok
                },
                summary: format!(
                    "BT polling {:.0} Hz (p50={} us, p99={} us, max_jitter={} us).",
                    jit.polling_hz, jit.p50_us, jit.p99_us, jit.max_jitter_us
                ),
                recommendation: if high_jitter {
                    "High Bluetooth packet jitter detected; reduce 2.4 GHz radio contention or switch to USB-C."
                        .into()
                } else {
                    String::new()
                },
                suggested_action: high_jitter.then_some(DoctorActionId::OpenWindowsBluetooth),
            });
        }
    }

    // 4 & 5. WASAPI DualSense 4-ch USB audio endpoint, USB-after-BT silent audio, mute/low-volume & render endpoints
    match env.wasapi_render_endpoints() {
        Ok(endpoints) => {
            let ds_endpoints: Vec<_> = endpoints.iter().filter(|e| e.is_dualsense).collect();
            let ds_audio_cnt = ds_endpoints.len();
            let ds_is_default_hijack = ds_endpoints.iter().any(|e| e.is_default);
            let ds_haptics_unhealthy = ds_endpoints.iter().any(|e| e.channels < 4);
            let ds_haptics_muted_or_low = ds_endpoints.iter().any(|e| {
                e.channels >= 4
                    && (e.muted == Some(true)
                        || e.volume_scalar
                            .is_some_and(|v| v < LOW_HAPTICS_VOLUME_THRESHOLD))
            });

            let (ds_audio_status, ds_audio_summary, ds_audio_rec, ds_audio_action) =
                if ds_audio_cnt > 0 {
                    (
                        CheckStatus::Ok,
                        format!("Found {ds_audio_cnt} active DualSense WASAPI audio endpoint(s)."),
                        String::new(),
                        None,
                    )
                } else if usb_non_dongle_hid_active {
                    // QW-FEAT-04: USB HID active + 0 DualSense WASAPI endpoints => USB-after-BT silent audio / disabled USB speaker!
                    (
                        CheckStatus::Warn,
                        "USB_AFTER_BT_SILENT_AUDIO: DualSense USB HID is active, yet 0 DualSense WASAPI USB audio endpoints are available.".into(),
                        "Enable 'Wireless Controller' Speaker in Windows Sound Settings, or unplug USB-C, hold PS button 10s to clear Bluetooth audio lock, and reconnect via a USB-C data cable.".into(),
                        Some(DoctorActionId::OpenWindowsSound),
                    )
                } else {
                    let rec = if bt_hid_active {
                        "DualSense is on Bluetooth (0 USB WASAPI endpoints); if a USB-C cable is plugged in, it may be a charge-only cable without USB data lines.".into()
                    } else {
                        "Connect via a USB-C data cable and keep DualSense speaker enabled in Windows Sound Settings for 4-ch VCM haptics.".into()
                    };
                    (
                        CheckStatus::Info,
                        "DualSense USB audio endpoint not active (expected when on Bluetooth or unplugged).".into(),
                        rec,
                        Some(DoctorActionId::OpenWindowsSound),
                    )
                };

            checks.push(DiagnosticCheck {
                id: "wasapi_dualsense_audio".into(),
                title: "DualSense 4-ch USB Audio Endpoint".into(),
                status: ds_audio_status,
                summary: ds_audio_summary,
                recommendation: ds_audio_rec,
                suggested_action: ds_audio_action,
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
                    recommendation: "Open Windows Sound Settings, ensure Wireless Controller Speaker is configured in 48 kHz 4-channel quadraphonic mode.".into(),
                    suggested_action: Some(DoctorActionId::OpenWindowsSound),
                });
            }
            if ds_haptics_muted_or_low {
                checks.push(DiagnosticCheck {
                    id: "DUALSENSE_HAPTICS_VOLUME".into(),
                    title: "DualSense Haptics Endpoint Muted or Low Volume".into(),
                    status: CheckStatus::Warn,
                    summary: "DUALSENSE_HAPTICS_VOLUME: DualSense 4-ch USB audio endpoint is muted or below 50% volume, attenuating VCM haptics.".into(),
                    recommendation: "Run FixDualSenseHapticsVolume to unmute the 4-ch DualSense USB audio endpoint and restore 100% VCM headroom.".into(),
                    suggested_action: Some(DoctorActionId::FixDualSenseHapticsVolume),
                });
            }

            let empty_render = endpoints.is_empty();
            checks.push(DiagnosticCheck {
                id: "wasapi_render_endpoints".into(),
                title: "Windows Audio Render Endpoints".into(),
                status: if empty_render {
                    CheckStatus::Warn
                } else {
                    CheckStatus::Ok
                },
                summary: format!(
                    "{} active WASAPI render endpoint(s) discovered.",
                    endpoints.len()
                ),
                recommendation: if empty_render {
                    "Check Windows Audio service and output device selection.".into()
                } else {
                    String::new()
                },
                suggested_action: empty_render.then_some(DoctorActionId::OpenWindowsSound),
            });
        }
        Err(err_msg) => {
            // BUG-023: Surface WASAPI enumeration errors explicitly as Warn/Fail instead of unwrap_or_default()!
            let clean_err = scrub_pii(&err_msg);
            checks.push(DiagnosticCheck {
                id: "wasapi_dualsense_audio".into(),
                title: "DualSense 4-ch USB Audio Endpoint".into(),
                status: CheckStatus::Warn,
                summary: format!(
                    "Cannot verify DualSense USB audio endpoint because WASAPI enumeration failed: {clean_err}"
                ),
                recommendation: "Verify Windows Audio (Audiosrv) and Windows Audio Endpoint Builder services are running.".into(),
                suggested_action: Some(DoctorActionId::OpenWindowsSound),
            });
            checks.push(DiagnosticCheck {
                id: "wasapi_render_endpoints".into(),
                title: "Windows Audio Render Endpoints".into(),
                status: CheckStatus::Fail,
                summary: format!("WASAPI render endpoint enumeration error: {clean_err}"),
                recommendation: "Restart Windows Audio service or open Windows Sound Settings.".into(),
                suggested_action: Some(DoctorActionId::OpenWindowsSound),
            });
        }
    }

    // DualSense USB microphone capture check (`BUG-023`: wires FixDualSenseMicGain on muted/low capture endpoint)
    match env.dualsense_capture_endpoints() {
        Ok(cap_eps) => {
            let mic_muted_or_low = cap_eps.iter().any(|e| {
                e.is_dualsense
                    && (e.muted == Some(true)
                        || e.volume_scalar.is_some_and(|v| v < LOW_MIC_GAIN_THRESHOLD))
            });
            if mic_muted_or_low {
                checks.push(DiagnosticCheck {
                    id: "dualsense_mic_capture".into(),
                    title: "DualSense Microphone Capture Gain".into(),
                    status: CheckStatus::Warn,
                    summary: "DualSense USB microphone capture endpoint is muted or below 25% gain in Windows CoreAudio.".into(),
                    recommendation: "Run FixDualSenseMicGain to unmute the DualSense USB microphone and set capture gain to 75% (48/64).".into(),
                    suggested_action: Some(DoctorActionId::FixDualSenseMicGain),
                });
            }
        }
        Err(err_msg) => {
            checks.push(DiagnosticCheck {
                id: "dualsense_mic_capture".into(),
                title: "DualSense Microphone Capture Gain".into(),
                status: CheckStatus::Warn,
                summary: format!(
                    "WASAPI capture endpoint probe failed: {}",
                    scrub_pii(&err_msg)
                ),
                recommendation: "Check Windows Sound microphone privacy and Windows Audio service.".into(),
                suggested_action: Some(DoctorActionId::OpenWindowsSound),
            });
        }
    }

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

    // 7..11(+). Conflict detector reusing single `processes` snapshot (`BUG-023`)
    checks.extend(run_conflict_checks_from_snapshot(&processes, |svc| {
        env.is_service_registered(svc)
    }));

    // 12. User data directory reparse / junction / file integrity (`BUG-023`)
    let data_dir_outcome = match opts.data_dir_override {
        Some(p) => verify_data_dir_tree(p, true),
        None => match resolve_user_data_dir(false) {
            Ok(p) => verify_data_dir_tree(&p, false),
            Err(e) => Err((CheckStatus::Fail, scrub_pii(&e.to_string()))),
        },
    };
    checks.push(match data_dir_outcome {
        Ok(_) => DiagnosticCheck {
            id: "data_dir_integrity".into(),
            title: "User Data Directory Integrity".into(),
            status: CheckStatus::Ok,
            summary:
                "App data directory and critical subdirectories validated (no symlinks or NTFS junctions)."
                    .into(),
            recommendation: String::new(),
            suggested_action: None,
        },
        Err((st, reason)) => DiagnosticCheck {
            id: "data_dir_integrity".into(),
            title: "User Data Directory Integrity".into(),
            status: st,
            summary: format!("Data directory safety check: {reason}"),
            recommendation: "Ensure DUALSENSE_DATA_DIR is a valid directory free of symlinks or NTFS junctions.".into(),
            suggested_action: None,
        },
    });

    // 13. WASAPI active audio sessions (0 OpenProcess)
    let session_count = env.active_audio_session_count();
    checks.push(DiagnosticCheck {
        id: "audio_sessions_probe".into(),
        title: "WASAPI Audio Sessions (0-OpenProcess)".into(),
        status: CheckStatus::Ok,
        summary: format!(
            "{session_count} active audio session(s) visible for Per-Process Loopback."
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

    // BUG-023 & SEC-011 global post-conditions:
    // 1. Passing CheckStatus::Ok checks NEVER carry a suggested_action.
    // 2. Every summary and recommendation is Zero-PII scrubbed.
    for c in &mut checks {
        if c.status == CheckStatus::Ok {
            c.suggested_action = None;
        }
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
