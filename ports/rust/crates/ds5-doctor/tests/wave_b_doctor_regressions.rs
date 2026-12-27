use std::error::Error;
use std::fs;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ds5_core::{EngineConfig, EngineRuntime, ProcessWindowProbe};
use ds5_doctor::win32_probe::{
    fetch_tcp_table_words_with, is_allowlisted_ms_settings_uri, is_valid_service_query_name,
    query_dualsense_capture_endpoints_detailed, query_wasapi_render_endpoints_detailed,
    unmute_and_set_dualsense_mic_gain,
};
use ds5_doctor::{
    CheckStatus, DiagnosticCheck, DiagnosticEnv, DiagnosticOptions, DiagnosticReport,
    DoctorActionBackend, DoctorActionId, DoctorAudioEndpoint, RotatingDiagLog,
    RuntimeDiagnosticContext, Win32DiagnosticEnv, Win32DoctorActionBackend,
    Win32ProcessWindowProbe, export_json, export_markdown, export_support_bundle,
    is_service_registered_ro, open_ms_settings_uri, query_tcp_listener_ports,
    query_windows_build_number, run_diagnostics, run_diagnostics_with_env,
    run_diagnostics_with_options, run_diagnostics_with_runtime, run_doctor_action,
    run_doctor_action_with_backend,
};
use ds5_transport::{
    ConnectionMode, DeviceInfo, DongleConnectionKind, DongleProbeStatus, JitterSnapshot,
    MockTransport,
};

type TestResult = Result<(), Box<dyn Error>>;

struct CountingProcessProbe {
    calls: AtomicUsize,
    procs: Vec<(u32, String)>,
}

impl ProcessWindowProbe for CountingProcessProbe {
    fn list_running_exes(&self) -> Vec<(u32, String)> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.procs.clone()
    }

    fn foreground_pid(&self) -> Option<u32> {
        None
    }

    fn has_visible_window(&self, _pid: u32) -> bool {
        false
    }
}

struct MockDiagnosticEnv {
    windows_host: bool,
    os_build: u32,
    tcp_owners: Vec<(u16, u32)>,
    processes: Vec<(u32, String)>,
    hid_devices: Result<Vec<DeviceInfo>, String>,
    dongle_status: DongleProbeStatus,
    render_endpoints: Result<Vec<DoctorAudioEndpoint>, String>,
    capture_endpoints: Result<Vec<DoctorAudioEndpoint>, String>,
    audio_sessions: usize,
    services: Vec<String>,
}

impl Default for MockDiagnosticEnv {
    fn default() -> Self {
        Self {
            windows_host: true,
            os_build: 22631,
            tcp_owners: Vec::new(),
            processes: Vec::new(),
            hid_devices: Ok(Vec::new()),
            dongle_status: DongleProbeStatus {
                connection_kind: DongleConnectionKind::None,
                dualsense_usb_count: 0,
                dualsense_bt_count: 0,
                pico_bootsel_detected: false,
                pico_usb_detected: false,
            },
            render_endpoints: Ok(vec![DoctorAudioEndpoint {
                id: "ep-speakers".into(),
                friendly_name: "Speakers".into(),
                is_dualsense: false,
                is_default: true,
                channels: 2,
                sample_rate_hz: Some(48_000),
                muted: Some(false),
                volume_scalar: Some(0.8),
            }]),
            capture_endpoints: Ok(Vec::new()),
            audio_sessions: 2,
            services: Vec::new(),
        }
    }
}

impl DiagnosticEnv for MockDiagnosticEnv {
    fn is_windows_host(&self) -> bool {
        self.windows_host
    }

    fn os_build_number(&self) -> u32 {
        self.os_build
    }

    fn tcp_listener_owners(&self) -> Vec<(u16, u32)> {
        self.tcp_owners.clone()
    }

    fn running_processes(&self) -> Vec<(u32, String)> {
        self.processes.clone()
    }

    fn enumerate_hid_devices(&self) -> Result<Vec<DeviceInfo>, String> {
        self.hid_devices.clone()
    }

    fn probe_dongle_status(&self, _cached_hid: &[DeviceInfo]) -> DongleProbeStatus {
        self.dongle_status.clone()
    }

    fn wasapi_render_endpoints(&self) -> Result<Vec<DoctorAudioEndpoint>, String> {
        self.render_endpoints.clone()
    }

    fn dualsense_capture_endpoints(&self) -> Result<Vec<DoctorAudioEndpoint>, String> {
        self.capture_endpoints.clone()
    }

    fn active_audio_session_count(&self) -> usize {
        self.audio_sessions
    }

    fn is_service_registered(&self, service_name: &str) -> bool {
        self.services
            .iter()
            .any(|s| s.eq_ignore_ascii_case(service_name))
    }
}

struct MockActionBackend {
    should_succeed: bool,
}

impl DoctorActionBackend for MockActionBackend {
    fn open_settings_uri(&self, uri: &str) -> Result<(), String> {
        if self.should_succeed {
            Ok(())
        } else {
            Err(format!(
                "ShellExecuteW failed on {uri} at C:\\Users\\ActionLeak\\settings"
            ))
        }
    }

    fn fix_dualsense_haptics_volume(&self, scalar: f32) -> Result<String, String> {
        if self.should_succeed && (scalar - 1.0).abs() < 1e-6 {
            Ok("Speakers (Wireless Controller)".into())
        } else {
            Err("No DualSense endpoint at C:\\Users\\ActionLeak\\audio".into())
        }
    }

    fn fix_dualsense_mic_gain(&self, scalar: f32) -> Result<String, String> {
        if self.should_succeed && (scalar - 0.75).abs() < 1e-6 {
            Ok("Microphone (Wireless Controller)".into())
        } else {
            Err("No DualSense capture endpoint at C:\\Users\\ActionLeak\\mic".into())
        }
    }
}

fn sample_hid_device(mode: ConnectionMode, is_edge: bool, is_dongle: bool) -> DeviceInfo {
    DeviceInfo {
        path: r"\\?\hid#vid_054c&pid_0ce6#mock".into(),
        vid: 0x054C,
        pid: if is_edge { 0x0DF2 } else { 0x0CE6 },
        product_name: "DualSense Wireless Controller".into(),
        connection_mode: mode,
        serial: "SER123".into(),
        is_edge,
        is_ds5_dongle: is_dongle,
        firmware_version: Some("0x0400".into()),
        update_version: Some("0x0400".into()),
        hardware_info: Some("0x00000500".into()),
        build_date: None,
    }
}

#[test]
fn bug_023_data_dir_regular_file_rejected_single_scan_and_no_action_on_ok() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let regular_file = tmp.path().join("not_a_dir.json");
    fs::write(&regular_file, b"{}")?;

    // Negative criterion: Never report CheckStatus::Ok when data_dir is a regular file.
    let rep_file = run_diagnostics(Some(&regular_file));
    let dd_check = rep_file
        .checks
        .iter()
        .find(|c| c.id == "data_dir_integrity")
        .ok_or("missing data_dir_integrity check")?;
    assert_eq!(dd_check.status, CheckStatus::Fail);

    // Missing data_dir_override must fail.
    let missing_dir = tmp.path().join("does_not_exist_yet");
    let rep_missing = run_diagnostics(Some(&missing_dir));
    let dd_missing = rep_missing
        .checks
        .iter()
        .find(|c| c.id == "data_dir_integrity")
        .ok_or("missing data_dir_integrity check")?;
    assert_eq!(dd_missing.status, CheckStatus::Fail);

    // Directory where regular file expected (`settings.json/`), or regular file where directory expected (`profiles`)
    let bad_tree_a = tmp.path().join("bad_tree_a");
    fs::create_dir_all(bad_tree_a.join("settings.json"))?;
    let rep_bad_a = run_diagnostics(Some(&bad_tree_a));
    assert_eq!(
        rep_bad_a
            .checks
            .iter()
            .find(|c| c.id == "data_dir_integrity")
            .map(|c| c.status),
        Some(CheckStatus::Fail)
    );

    let bad_tree_b = tmp.path().join("bad_tree_b");
    fs::create_dir_all(&bad_tree_b)?;
    fs::write(bad_tree_b.join("profiles"), b"not a directory")?;
    let rep_bad_b = run_diagnostics(Some(&bad_tree_b));
    assert_eq!(
        rep_bad_b
            .checks
            .iter()
            .find(|c| c.id == "data_dir_integrity")
            .map(|c| c.status),
        Some(CheckStatus::Fail)
    );

    // Valid tree with subdirectories and regular files passes!
    let good_tree = tmp.path().join("good_tree");
    fs::create_dir_all(good_tree.join("profiles"))?;
    fs::create_dir_all(good_tree.join("catalogs"))?;
    fs::create_dir_all(good_tree.join("backups"))?;
    fs::write(good_tree.join("settings.json"), b"{}")?;
    fs::write(good_tree.join("profiles/default.json"), b"{}")?;
    let rep_good = run_diagnostics(Some(&good_tree));
    assert_eq!(
        rep_good
            .checks
            .iter()
            .find(|c| c.id == "data_dir_integrity")
            .map(|c| c.status),
        Some(CheckStatus::Ok)
    );

    #[cfg(windows)]
    {
        // Nested NTFS directory junction inside `profiles/` must fail data_dir_integrity!
        let junc_tree = tmp.path().join("junc_tree");
        let target_dir = tmp.path().join("junc_target");
        fs::create_dir_all(junc_tree.join("profiles"))?;
        fs::create_dir_all(&target_dir)?;
        let nested_junc = junc_tree.join("profiles/evil_junction");
        let st = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&nested_junc)
            .arg(&target_dir)
            .output()?;
        if st.status.success() {
            let rep_junc = run_diagnostics(Some(&junc_tree));
            assert_eq!(
                rep_junc
                    .checks
                    .iter()
                    .find(|c| c.id == "data_dir_integrity")
                    .map(|c| c.status),
                Some(CheckStatus::Fail),
                "nested NTFS junction inside profiles/ must fail data_dir_integrity"
            );
            let _ = fs::remove_dir(&nested_junc);
        }
    }

    // Single process snapshot reuse + no suggested_action on passing Ok checks + OpenWindowsStartup on remapper Warn.
    let probe = CountingProcessProbe {
        calls: AtomicUsize::new(0),
        procs: vec![(4242, "DS4Windows.exe".to_string())],
    };
    let rep = run_diagnostics_with_options(
        &probe,
        DiagnosticOptions {
            data_dir_override: Some(&good_tree),
            hid_open_blocked: false,
        },
    );
    assert_eq!(
        probe.calls.load(Ordering::SeqCst),
        1,
        "run_diagnostics_with_options must query list_running_exes once"
    );
    let direct_conflicts = ds5_doctor::conflicts::run_conflict_checks(&probe);
    assert!(!direct_conflicts.is_empty());
    assert_eq!(probe.calls.load(Ordering::SeqCst), 2);

    for chk in &rep.checks {
        if chk.status == CheckStatus::Ok {
            assert!(
                chk.suggested_action.is_none(),
                "passing Ok check '{}' must omit suggested_action",
                chk.id
            );
        }
    }

    let ds4 = rep
        .checks
        .iter()
        .find(|c| c.id == "conflict_ds4windows")
        .ok_or("missing conflict_ds4windows")?;
    assert_eq!(ds4.status, CheckStatus::Warn);
    assert_eq!(
        ds4.suggested_action,
        Some(DoctorActionId::OpenWindowsStartup)
    );

    let mic_dry = run_doctor_action(DoctorActionId::FixDualSenseMicGain, None, true);
    assert!(mic_dry.ok && !mic_dry.changed && mic_dry.message.starts_with("Dry-run:"));
    Ok(())
}

#[test]
fn bug_023_and_qw_feat_04_injected_env_covers_wasapi_errors_usb_after_bt_dongle_bdm_and_actions()
-> TestResult {
    let tmp = tempfile::tempdir()?;

    // Case 1: Windows os_build == 0 -> Warn (never Ok), WASAPI enumeration error -> Fail/Warn,
    // HID error -> Fail, non-RuDesktop port 3240 owner -> Warn, HidHide registered -> Info.
    let env_fail = MockDiagnosticEnv {
        windows_host: true,
        os_build: 0,
        tcp_owners: vec![(3240, 777), (3240, 9999)],
        processes: vec![(777, "custom_usbip_proxy.exe".into())],
        hid_devices: Err("SetupAPI failure C:\\Users\\HiddenUser\\dev".into()),
        render_endpoints: Err("WASAPI RPC_E_DISCONNECTED C:\\Users\\HiddenUser\\audio".into()),
        capture_endpoints: Err("WASAPI capture error C:\\Users\\HiddenUser\\mic".into()),
        services: vec!["HidHide".into(), "ViGEmBus".into()],
        ..MockDiagnosticEnv::default()
    };
    let rep_fail = run_diagnostics_with_env(
        &env_fail,
        DiagnosticOptions {
            data_dir_override: Some(tmp.path()),
            hid_open_blocked: true,
        },
        None,
    );
    assert!(rep_fail.port_3240_active);
    let get_chk = |rep: &DiagnosticReport, id: &str| -> DiagnosticCheck {
        rep.checks
            .iter()
            .find(|c| c.id == id)
            .cloned()
            .unwrap_or_else(|| DiagnosticCheck {
                id: String::new(),
                title: String::new(),
                status: CheckStatus::Info,
                summary: String::new(),
                recommendation: String::new(),
                suggested_action: None,
            })
    };
    assert_eq!(get_chk(&rep_fail, "os_build").status, CheckStatus::Warn);
    assert_eq!(get_chk(&rep_fail, "dualsense_hid").status, CheckStatus::Fail);
    assert_eq!(
        get_chk(&rep_fail, "wasapi_render_endpoints").status,
        CheckStatus::Fail
    );
    assert_eq!(
        get_chk(&rep_fail, "wasapi_dualsense_audio").status,
        CheckStatus::Warn
    );
    assert_eq!(
        get_chk(&rep_fail, "dualsense_mic_capture").status,
        CheckStatus::Warn
    );
    assert_eq!(
        get_chk(&rep_fail, "port_3240_isolation").status,
        CheckStatus::Warn
    );
    assert_eq!(
        get_chk(&rep_fail, "conflict_hidhide_vigem").status,
        CheckStatus::Info
    );
    let exported_fail_json = export_json(&rep_fail)?;
    assert!(!exported_fail_json.contains("HiddenUser"));

    // Case 2: USB-after-BT silent audio (USB DualSense HID active + 0 DualSense WASAPI endpoints),
    // RuDesktop usbipd.exe on port 3240 (Info), Win10 build 19045 (Info), Pico BOOTSEL (Warn).
    let env_usb_silent = MockDiagnosticEnv {
        windows_host: true,
        os_build: 19045,
        tcp_owners: vec![(3240, 888)],
        processes: vec![(888, "usbipd.exe".into())],
        hid_devices: Ok(vec![sample_hid_device(ConnectionMode::Usb, false, false)]),
        dongle_status: DongleProbeStatus {
            connection_kind: DongleConnectionKind::PicoBootsel,
            dualsense_usb_count: 1,
            dualsense_bt_count: 0,
            pico_bootsel_detected: true,
            pico_usb_detected: true,
        },
        render_endpoints: Ok(Vec::new()),
        ..MockDiagnosticEnv::default()
    };
    let rep_usb_silent = run_diagnostics_with_env(
        &env_usb_silent,
        DiagnosticOptions {
            data_dir_override: Some(tmp.path()),
            hid_open_blocked: false,
        },
        None,
    );
    assert_eq!(get_chk(&rep_usb_silent, "os_build").status, CheckStatus::Info);
    assert_eq!(
        get_chk(&rep_usb_silent, "port_3240_isolation").status,
        CheckStatus::Info
    );
    assert_eq!(
        get_chk(&rep_usb_silent, "ds5_dongle_probe").status,
        CheckStatus::Warn
    );
    let usb_audio_chk = get_chk(&rep_usb_silent, "wasapi_dualsense_audio");
    assert_eq!(usb_audio_chk.status, CheckStatus::Warn);
    assert!(usb_audio_chk.summary.contains("USB_AFTER_BT_SILENT_AUDIO"));
    assert_eq!(
        get_chk(&rep_usb_silent, "wasapi_render_endpoints").status,
        CheckStatus::Warn
    );

    // Case 3: Muted/low-volume 4-ch DualSense endpoint -> FixDualSenseHapticsVolume,
    // default hijack + <4ch endpoint health, muted DualSense mic -> FixDualSenseMicGain,
    // non-Windows os_build==0 -> Info, plus RuntimeDiagnosticContext with DS5Dongle warnings, BDM, and BT jitter!
    let env_audio_dongle = MockDiagnosticEnv {
        windows_host: false,
        os_build: 0,
        hid_devices: Ok(vec![sample_hid_device(
            ConnectionMode::Bluetooth,
            true,
            false,
        )]),
        render_endpoints: Ok(vec![
            DoctorAudioEndpoint {
                id: "ds-4ch".into(),
                friendly_name: "Speakers (Wireless Controller)".into(),
                is_dualsense: true,
                is_default: true,
                channels: 4,
                sample_rate_hz: Some(48_000),
                muted: Some(true),
                volume_scalar: Some(0.25),
            },
            DoctorAudioEndpoint {
                id: "ds-2ch".into(),
                friendly_name: "Speakers 2ch (Wireless Controller)".into(),
                is_dualsense: true,
                is_default: false,
                channels: 2,
                sample_rate_hz: Some(48_000),
                muted: Some(false),
                volume_scalar: Some(1.0),
            },
        ]),
        capture_endpoints: Ok(vec![DoctorAudioEndpoint {
            id: "ds-mic".into(),
            friendly_name: "Microphone (Wireless Controller)".into(),
            is_dualsense: true,
            is_default: false,
            channels: 2,
            sample_rate_hz: Some(48_000),
            muted: Some(true),
            volume_scalar: Some(0.10),
        }]),
        ..MockDiagnosticEnv::default()
    };
    let rt_ctx = RuntimeDiagnosticContext {
        connected: true,
        connection_mode: ConnectionMode::Bluetooth,
        is_edge: false,
        is_ds5_dongle: true,
        firmware_version: Some("0x0210".into()),
        bdm_revision: Some("BDM-020".into()),
        firmware_advisory: Some("Update DualSense firmware via PlayStation Accessories.".into()),
        dongle_detected: true,
        dongle_firmware: Some("0.7.2".into()),
        dongle_rssi_dbm: Some(-84),
        dongle_warnings: vec![
            "DONGLE_LOCK_VOLUME".into(),
            "DONGLE_TRIGGER_REDUCE".into(),
            "DONGLE_FORCED_MIC".into(),
            "DONGLE_FORCED_SPEAKER".into(),
            "DONGLE_OUTDATED_FW".into(),
            "DONGLE_WEAK_RSSI".into(),
        ],
        jitter: Some(JitterSnapshot {
            sample_count: 64,
            polling_hz: 250.0,
            avg_interval_us: 4000.0,
            p50_us: 3800,
            p95_us: 9000,
            p99_us: 16_500,
            max_jitter_us: 19_000,
            bt_acl_quantized_pct: 60.0,
        }),
    };
    let rep_rich = run_diagnostics_with_env(
        &env_audio_dongle,
        DiagnosticOptions {
            data_dir_override: Some(tmp.path()),
            hid_open_blocked: false,
        },
        Some(&rt_ctx),
    );
    assert_eq!(get_chk(&rep_rich, "os_build").status, CheckStatus::Info);
    assert_eq!(
        get_chk(&rep_rich, "AUDIO_DEFAULT_HIJACK").status,
        CheckStatus::Warn
    );
    assert_eq!(
        get_chk(&rep_rich, "DUALSENSE_HAPTICS_ENDPOINT_HEALTH").status,
        CheckStatus::Warn
    );
    let vol_chk = get_chk(&rep_rich, "DUALSENSE_HAPTICS_VOLUME");
    assert_eq!(vol_chk.status, CheckStatus::Warn);
    assert_eq!(
        vol_chk.suggested_action,
        Some(DoctorActionId::FixDualSenseHapticsVolume)
    );
    let mic_chk = get_chk(&rep_rich, "dualsense_mic_capture");
    assert_eq!(mic_chk.status, CheckStatus::Warn);
    assert_eq!(
        mic_chk.suggested_action,
        Some(DoctorActionId::FixDualSenseMicGain)
    );
    assert_eq!(
        get_chk(&rep_rich, "ds5_dongle_probe").status,
        CheckStatus::Warn
    );
    assert_eq!(
        get_chk(&rep_rich, "controller_board_firmware").status,
        CheckStatus::Warn
    );
    assert_eq!(
        get_chk(&rep_rich, "bt_link_health").status,
        CheckStatus::Warn
    );

    // Also test healthy RuntimeDiagnosticContext::from_snapshot + run_diagnostics_with_runtime
    let transport = Arc::new(MockTransport::new(ConnectionMode::Bluetooth));
    let mut engine_rt = EngineRuntime::start(transport, EngineConfig::default(), None, None)?;
    let snap = engine_rt.handle().snapshot();
    let mut snap_ctx = RuntimeDiagnosticContext::from_snapshot(&snap);
    snap_ctx.connected = true;
    snap_ctx.connection_mode = ConnectionMode::Bluetooth;
    snap_ctx.bdm_revision = Some("BDM-040".into());
    snap_ctx.dongle_detected = true;
    snap_ctx.dongle_firmware = Some("0.9.1".into());
    snap_ctx.dongle_rssi_dbm = Some(-54);
    snap_ctx.dongle_warnings.clear();
    snap_ctx.jitter = Some(JitterSnapshot {
        sample_count: 64,
        polling_hz: 800.0,
        avg_interval_us: 1250.0,
        p50_us: 1250,
        p95_us: 1400,
        p99_us: 1600,
        max_jitter_us: 500,
        bt_acl_quantized_pct: 98.0,
    });
    let probe = CountingProcessProbe {
        calls: AtomicUsize::new(0),
        procs: Vec::new(),
    };
    let rep_rt = run_diagnostics_with_runtime(
        &probe,
        DiagnosticOptions {
            data_dir_override: Some(tmp.path()),
            hid_open_blocked: false,
        },
        Some(&snap_ctx),
    );
    assert_eq!(get_chk(&rep_rt, "bt_link_health").status, CheckStatus::Ok);
    assert_eq!(
        get_chk(&rep_rt, "controller_board_firmware").status,
        CheckStatus::Ok
    );
    engine_rt.stop();

    // Non-dry-run action coverage via MockActionBackend (both success and PII-scrubbed failure paths!)
    let ok_backend = MockActionBackend {
        should_succeed: true,
    };
    let err_backend = MockActionBackend {
        should_succeed: false,
    };
    for act in [
        DoctorActionId::OpenWindowsSound,
        DoctorActionId::OpenWindowsBluetooth,
        DoctorActionId::OpenWindowsStartup,
    ] {
        let r_ok = run_doctor_action_with_backend(&ok_backend, act, None, false);
        assert!(r_ok.ok && !r_ok.changed);
        let r_err = run_doctor_action_with_backend(&err_backend, act, None, false);
        assert!(!r_err.ok && !r_err.message.contains("ActionLeak"));
    }
    let hap_ok = run_doctor_action_with_backend(
        &ok_backend,
        DoctorActionId::FixDualSenseHapticsVolume,
        None,
        false,
    );
    assert!(hap_ok.ok && hap_ok.changed);
    let hap_err = run_doctor_action_with_backend(
        &err_backend,
        DoctorActionId::FixDualSenseHapticsVolume,
        None,
        false,
    );
    assert!(!hap_err.ok && !hap_err.changed && !hap_err.message.contains("ActionLeak"));

    let mic_ok = run_doctor_action_with_backend(
        &ok_backend,
        DoctorActionId::FixDualSenseMicGain,
        None,
        false,
    );
    assert!(mic_ok.ok && mic_ok.changed);
    let mic_err = run_doctor_action_with_backend(
        &err_backend,
        DoctorActionId::FixDualSenseMicGain,
        None,
        false,
    );
    assert!(!mic_err.ok && !mic_err.changed && !mic_err.message.contains("ActionLeak"));

    Ok(())
}

#[test]
fn bug_024_and_perf_016_win32_probe_tcp_buffer_growth_retries_and_ro_probes() {
    assert!(!Win32ProcessWindowProbe.has_visible_window(0));
    let _ = Win32ProcessWindowProbe.foreground_pid();
    let _ = Win32ProcessWindowProbe.has_visible_window(std::process::id());
    assert!(!is_service_registered_ro(""));
    assert!(!is_service_registered_ro("bad\\name"));
    assert!(!is_service_registered_ro(&"A".repeat(300)));
    let _ = is_service_registered_ro("EventLog");
    let _ = is_service_registered_ro("DefinitelyMissingService_DS5_Test");
    assert!(is_valid_service_query_name("HidHide_01-svc"));
    assert!(is_allowlisted_ms_settings_uri("ms-settings:sound"));
    assert!(!is_allowlisted_ms_settings_uri("steam://open/main"));
    assert!(open_ms_settings_uri("ms-settings:evil").is_err());

    let _ = query_tcp_listener_ports();
    let _ = query_windows_build_number();
    let _ = query_wasapi_render_endpoints_detailed();
    if query_dualsense_capture_endpoints_detailed()
        .as_ref()
        .is_ok_and(Vec::is_empty)
    {
        assert!(unmute_and_set_dualsense_mic_gain(0.75).is_err());
    }
    assert!(unmute_and_set_dualsense_mic_gain(f32::NAN).is_err());
    assert!(Win32DoctorActionBackend.open_settings_uri("steam://run/1").is_err());
    assert!(
        Win32DoctorActionBackend
            .fix_dualsense_haptics_volume(f32::NAN)
            .is_err()
    );
    assert!(
        Win32DoctorActionBackend
            .fix_dualsense_mic_gain(f32::NAN)
            .is_err()
    );
    let _ = Win32DiagnosticEnv.is_windows_host();

    // Test bounded ERROR_INSUFFICIENT_BUFFER (122) retry loop succeeding on attempt 4
    let mut attempt = 0usize;
    let words = fetch_tcp_table_words_with(4, |buf_opt, size| match buf_opt {
        None => {
            *size = 16;
            122
        }
        Some(slice) => {
            attempt += 1;
            if attempt < 4 {
                *size = (slice.len() * 4 + 64) as u32;
                122
            } else {
                slice[0] = 0xABCD_1234;
                0
            }
        }
    });
    assert_eq!(attempt, 4);
    assert_eq!(words.as_ref().map(|v| v[0]), Some(0xABCD_1234));

    // Exhausting retries returns None cleanly
    let exhausted = fetch_tcp_table_words_with(4, |buf_opt, size| {
        *size = match buf_opt {
            None => 16,
            Some(s) => (s.len() * 4 + 64) as u32,
        };
        122
    });
    assert!(exhausted.is_none());

    // Oversized (> 4 MiB) or unexpected error code returns None immediately
    assert!(
        fetch_tcp_table_words_with(4, |_, size| {
            *size = 8 * 1024 * 1024;
            122
        })
        .is_none()
    );
    assert!(fetch_tcp_table_words_with(4, |_, _| 5).is_none());
}

#[test]
fn bug_025_and_sec_011_diag_log_rotation_rate_limit_lossy_utf8_line_boundary_and_atomic_export()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let log_path = tmp.path().join("logs/diag_tail.log");
    let log = RotatingDiagLog::open(&log_path)?;
    assert_eq!(log.path(), log_path.as_path());
    assert_eq!(log.read_tail(0), "");
    assert_eq!(log.read_tail(1024), "");

    // 1. SEC-011: level parameter CR/LF injection & PII must be stripped/scrubbed.
    log.append_line(
        "WARN]\r\n[FORGED C:\\Users\\SecretAlice\\key.pem",
        "normal lifecycle message",
    )?;
    log.append_line("   \r\n[]  ", "empty level fallback to INFO")?;
    let raw_bytes = fs::read(&log_path)?;
    let raw_str = String::from_utf8_lossy(&raw_bytes);
    assert_eq!(raw_str.lines().count(), 2);
    assert!(!raw_str.contains("SecretAlice"));
    assert!(raw_str.contains("[INFO] empty level fallback to INFO"));

    // 2. QW-FEAT-04: append_rate_limited suppresses burst duplicates and bounds key table.
    assert!(log.append_rate_limited(
        "INFO",
        "hid_reconnect",
        Duration::from_secs(60),
        "HID reconnect ok"
    )?);
    assert!(!log.append_rate_limited(
        "INFO",
        "hid_reconnect",
        Duration::from_secs(60),
        "HID reconnect duplicate suppressed"
    )?);
    for idx in 0..70 {
        let _ = log.append_rate_limited(
            "INFO",
            &format!("evt_{idx}"),
            Duration::from_millis(1),
            "bounded rate key",
        )?;
    }

    // 3. BUG-025: read_tail must survive invalid UTF-8 bytes without returning empty string.
    {
        let mut fh = fs::OpenOptions::new().append(true).open(&log_path)?;
        fh.write_all(b"[INFO] corrupt byte \xFF\xFE still readable\n")?;
    }
    let tail_utf8 = log.read_tail(4096);
    assert!(tail_utf8.contains("still readable"));

    // 4. BUG-025 / SEC-011: read_tail must not slice mid-token before scrubbing PII.
    let mid_log_path = tmp.path().join("logs/mid_token.log");
    fs::write(
        &mid_log_path,
        b"[INFO] Opening C:\\Users\\MidTokenUser\\secrets.json\n[INFO] Tailok\n",
    )?;
    let mid_log = RotatingDiagLog::open(&mid_log_path)?;
    let sliced_tail = mid_log.read_tail(44);
    assert!(!sliced_tail.contains("MidTokenUser"));
    assert!(sliced_tail.contains("Tailok"));

    // 5. BUG-025: Multi-generation rotation (.1, .2, .3) & rotation error propagation!
    let rot_path = tmp.path().join("logs/rot.log");
    let rot_log = RotatingDiagLog::open(&rot_path)?;
    let chunk = "X".repeat(6000);
    for i in 0..280 {
        rot_log.append_line("INFO", &format!("entry-{i} {chunk}"))?;
    }
    assert!(fs::metadata(&rot_path)?.len() <= 512 * 1024);
    assert!(tmp.path().join("logs/rot.log.1").is_file());
    assert!(tmp.path().join("logs/rot.log.2").is_file());
    assert!(tmp.path().join("logs/rot.log.3").is_file());
    let rot_tail = rot_log.read_tail(8192);
    assert!(rot_tail.len() <= 8192 && rot_tail.contains("entry-279"));

    // Force rotation failure by replacing `rot.log.1` with a non-empty directory and filling `rot.log` to 512 KiB
    fs::remove_file(tmp.path().join("logs/rot.log.1"))?;
    fs::create_dir_all(tmp.path().join("logs/rot.log.1/blocker"))?;
    fs::write(tmp.path().join("logs/rot.log.1/blocker/f"), b"x")?;
    let mut hit_rotation_err = false;
    for _ in 0..100 {
        if rot_log.append_line("WARN", &chunk).is_err() {
            hit_rotation_err = true;
            break;
        }
    }
    assert!(
        hit_rotation_err,
        "RotatingDiagLog must propagate rotation failure instead of growing unbounded"
    );

    // 6. BUG-025: export_markdown escapes pipes and CR/LF in BOTH title and summary.
    let report = DiagnosticReport {
        schema_version: 1,
        windows_build: 22631,
        port_3240_active: false,
        ok_count: 0,
        warn_count: 1,
        fail_count: 0,
        checks: vec![DiagnosticCheck {
            id: "md_escape".into(),
            title: "Title | With\r\nBreak".into(),
            status: CheckStatus::Warn,
            summary: "Summary | Col\r\nNext".into(),
            recommendation: String::new(),
            suggested_action: None,
        }],
    };
    let md = export_markdown(&report);
    assert!(!md.contains('\r'));
    let table_rows: Vec<&str> = md.lines().filter(|l| l.starts_with("| ")).collect();
    assert_eq!(table_rows.len(), 2);

    // Single long line without newline in read_tail & directory target rejection in append_line
    let single_line_path = tmp.path().join("logs/single_long.log");
    fs::write(&single_line_path, "Z".repeat(512))?;
    let single_log = RotatingDiagLog::open(&single_line_path)?;
    assert_eq!(single_log.read_tail(64).len(), 64);

    let dir_log_target = tmp.path().join("logs/dir_as_log");
    let dir_log = RotatingDiagLog::open(&dir_log_target)?;
    fs::create_dir_all(&dir_log_target)?;
    assert!(dir_log.append_line("INFO", "must reject dir").is_err());

    // 7. BUG-025: Atomic support_bundle.zip creation, replacement, bounded diag_tail, and dir rejection.
    let dest_zip = tmp.path().join("support_bundle.zip");
    let huge_tail = "[INFO] line\n".repeat(40_000);
    export_support_bundle(&report, &huge_tail, &dest_zip)?;
    // Also exercise single-line > 256 KiB tail bounding without newlines
    let huge_no_nl = "L".repeat(300_000);
    export_support_bundle(&report, &huge_no_nl, &dest_zip)?;
    // Overwrite existing support_bundle.zip atomically
    export_support_bundle(&report, "[INFO] second atomic export\n", &dest_zip)?;
    let fh = fs::File::open(&dest_zip)?;
    let mut zip_arc = zip::ZipArchive::new(fh)?;
    assert!(zip_arc.by_name("diag_tail.log")?.size() <= 256 * 1024);

    // Destination pointing to a directory or under a file-as-parent fails cleanly without leaving .tmp files
    let dir_dest = tmp.path().join("dir_as_zip");
    fs::create_dir_all(&dir_dest)?;
    assert!(export_support_bundle(&report, "x", &dir_dest).is_err());
    let file_parent = tmp.path().join("regular_parent.txt");
    fs::write(&file_parent, b"file")?;
    assert!(export_support_bundle(&report, "x", &file_parent.join("sub.zip")).is_err());
    // Scrub expansion past 256 KiB cap (1 short path `C:\a` -> `<path>` pushes 262143 -> 262145 bytes in <1ms)
    let expanding_tail = format!("{} C:\\a", "A".repeat(256 * 1024 - 2));
    export_support_bundle(&report, &expanding_tail, &dest_zip)?;

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let locked_zip = tmp.path().join("locked_bundle.zip");
        fs::write(&locked_zip, b"ORIGINAL_INTACT_ZIP_BYTES")?;
        // Hold exclusive share_mode(0) lock so rename fails with WinError 32 and TempZipGuard cleans .tmp!
        let _exclusive = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked_zip)?;
        assert!(export_support_bundle(&report, "locked test", &locked_zip).is_err());
        drop(_exclusive);
        assert_eq!(fs::read(&locked_zip)?, b"ORIGINAL_INTACT_ZIP_BYTES");
    }

    let leftover_tmps: Vec<_> = fs::read_dir(tmp.path())?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "atomic support bundle export must clean up all temp files"
    );

    Ok(())
}
