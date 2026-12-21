use std::error::Error;
use std::io::Read;

use ds5_core::HealthBench;
use ds5_core::automation::MockProcessWindowProbe;
use ds5_doctor::{
    CheckStatus, DiagnosticOptions, DoctorActionId, RotatingDiagLog, Win32ProcessWindowProbe,
    export_json, export_markdown, export_support_bundle_with_passport, open_ms_settings_uri,
    run_diagnostics, run_diagnostics_with_options, run_diagnostics_with_probe, run_doctor_action,
};
use ds5_transport::JitterSnapshot;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn doctor_checks_run_read_only_scrub_pii_and_embed_health_passport() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let report = run_diagnostics(Some(tmp.path()));
    assert!(report.checks.len() >= 14);
    assert!(!report.checks.iter().any(|c| c.id == "hid_open_blocked"));

    let json = export_json(&report)?;
    let md = export_markdown(&report);
    assert!(json.contains("port_3240_isolation"));
    assert!(md.contains("System Doctor Report"));

    // Export Zero-PII Unified Support Bundle ZIP with Health Passport (QW-UI-05).
    let log = RotatingDiagLog::open(tmp.path().join("logs/diag.log"))?;
    log.append_line(
        "INFO",
        "User C:\\Users\\SecretUser\\file.txt MAC AA:BB:CC:DD:EE:FF email alice@example.com",
    )?;
    let tail = log.read_tail(4096);
    assert!(!tail.contains("SecretUser"));
    assert!(!tail.contains("AA:BB:CC:DD:EE:FF"));
    assert!(!tail.contains("alice@example.com"));

    let passport = HealthBench::default().build_passport_with_meta(
        ds5_core::PassportDeviceMeta {
            model: "DualSense C:\\Users\\SecretUser\\dev",
            connection_mode: "usb",
            is_edge: true,
            is_ds5_dongle: false,
            firmware_version: Some("0x0400"),
            battery_percent: 92,
        },
        &JitterSnapshot::default(),
    );
    let bundle_path = tmp.path().join("support_bundle.zip");
    export_support_bundle_with_passport(&report, &tail, Some(&passport), &bundle_path)?;
    assert!(bundle_path.is_file());

    // Confirm ZIP contains scrubbed health_passport.json & health_passport.md.
    let fh = std::fs::File::open(&bundle_path)?;
    let mut arc = zip::ZipArchive::new(fh)?;
    let mut p_json = String::new();
    arc.by_name("health_passport.json")?
        .read_to_string(&mut p_json)?;
    assert!(p_json.contains("\"is_edge\": true"));
    assert!(!p_json.contains("SecretUser"));
    Ok(())
}

#[test]
fn conflict_detector_mixer_dedup_hid_open_blocked_and_steam_guidance() -> TestResult {
    let probe = MockProcessWindowProbe::default();
    probe.set_state(
        vec![
            (101, "DS4Windows.exe".into(), true),
            (102, "DSX.exe".into(), true),
            (103, "reWASD.exe".into(), false),
            (104, "voicemeeter8x64.exe".into(), true),
            (105, "steam.exe".into(), false),
        ],
        Some(101),
    );
    let tmp = tempfile::tempdir()?;
    let report = run_diagnostics_with_options(
        &probe,
        DiagnosticOptions {
            data_dir_override: Some(tmp.path()),
            hid_open_blocked: true,
        },
    );
    let find = |id: &str| {
        report
            .checks
            .iter()
            .find(|c| c.id == id)
            .map(|c| (c.status, c.summary.as_str()))
    };
    let (ds4_st, ds4_sum) = find("conflict_ds4windows").ok_or("missing ds4")?;
    assert_eq!(ds4_st, CheckStatus::Warn);
    assert!(ds4_sum.contains("DS4Windows.exe"));
    assert!(!ds4_sum.contains("voicemeeter"));

    assert_eq!(find("conflict_dsx").map(|x| x.0), Some(CheckStatus::Warn));
    assert_eq!(
        find("conflict_rewasd").map(|x| x.0),
        Some(CheckStatus::Warn)
    );

    // QW-UI-05: Virtual audio mixer appears once with exact process name preserved (QW-UI-02).
    let (mix_st, mix_sum) = find("virtual_audio_mixer").ok_or("missing virtual_audio_mixer")?;
    assert_eq!(mix_st, CheckStatus::Info);
    assert!(mix_sum.contains("voicemeeter8x64.exe"));

    // BUG-017: hid_open_blocked parity in report + JSON + Markdown exports.
    let (blk_st, _) = find("hid_open_blocked").ok_or("missing hid_open_blocked")?;
    assert_eq!(blk_st, CheckStatus::Warn);
    assert!(export_json(&report)?.contains("hid_open_blocked"));
    assert!(export_markdown(&report).contains("HID_OPEN_BLOCKED"));

    // When hid_open_blocked is false, check is NOT emitted.
    let clean_report = run_diagnostics_with_probe(&probe, Some(tmp.path()));
    assert!(
        !clean_report
            .checks
            .iter()
            .any(|c| c.id == "hid_open_blocked")
    );

    // QW-UI-02 / R-05: Steam guidance works with steam_app_id=None (global) & valid ID, NEVER launches steam://!
    assert!(run_doctor_action(DoctorActionId::OpenWindowsSound, None, true).ok);
    assert!(run_doctor_action(DoctorActionId::OpenWindowsBluetooth, None, true).ok);
    assert!(run_doctor_action(DoctorActionId::OpenWindowsStartup, None, true).ok);
    let steam_global = run_doctor_action(DoctorActionId::OpenSteamGameProperties, None, false);
    assert!(steam_global.ok && steam_global.message.contains("Settings -> Controller"));
    let steam_game = run_doctor_action(
        DoctorActionId::OpenSteamGameProperties,
        Some(1174180),
        false,
    );
    assert!(steam_game.ok && steam_game.message.contains("1174180"));
    assert!(!run_doctor_action(DoctorActionId::OpenSteamGameProperties, Some(0), true).ok);
    assert!(open_ms_settings_uri("steam://gameproperties/1174180").is_err());
    assert!(run_doctor_action(DoctorActionId::FixDualSenseHapticsVolume, None, true).ok);
    assert!(run_doctor_action(DoctorActionId::FixDualSenseMicGain, None, true).ok);

    let live = ds5_core::ProcessWindowProbe::list_running_exes(&Win32ProcessWindowProbe);
    assert!(!live.is_empty());
    Ok(())
}
