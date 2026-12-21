use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use ds5_core::config::{AppSettings, BackupImportMode, ConfigBackup, DesktopPrefs, EasyPresetId};
use ds5_core::easy_preset::EasyPresetController;
use ds5_core::{EngineCommand, EngineConfig, EngineRuntime};
use ds5_telemetry::{TelemetryFrame, TelemetrySource};
use ds5_transport::{ConnectionMode, MockTransport};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn w5_r1_bom_corrupt_vfuture_quarantine_and_v083_migration() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let data_dir = tmp.path().to_path_buf();

    // 1. UTF-8 BOM-prefixed settings.json must parse cleanly (not reset to defaults)
    let bom_settings = "\u{feff}{\"schema_version\":1,\"ui_theme\":\"light\",\"language\":\"en\",\"overlay_port\":18888}";
    let parsed_bom = AppSettings::parse_tolerant(bom_settings)?;
    assert_eq!(parsed_bom.ui_theme, "light");
    assert_eq!(parsed_bom.language, "en");
    assert_eq!(parsed_bom.overlay_port, 18888);

    // 2. UTF-8 BOM-prefixed ConfigBackup must parse cleanly, and schema_version > 1 must be rejected
    let sample_bak = ConfigBackup::new(
        parsed_bom.clone(),
        ds5_core::EasyModeState::default(),
        Vec::new(),
        Vec::new(),
    );
    let bom_bak_json = format!("\u{feff}{}", sample_bak.to_scrubbed_json()?);
    let reparsed_bak = ConfigBackup::from_json_str(&bom_bak_json)?;
    assert_eq!(reparsed_bak.settings.overlay_port, 18888);

    let future_bak_json = serde_json::json!({
        "kind": "dualsense_bridge_config_backup",
        "schema_version": 999,
        "settings": {},
        "easy_mode": {},
        "auto_chains": [],
        "profiles": []
    })
    .to_string();
    assert!(
        ConfigBackup::from_json_str(&future_bak_json).is_err(),
        "future backup schema_version 999 must be rejected"
    );

    // 3. Legacy Python v0.8.3 nested settings.json & easy_prefs.json migration
    let legacy_settings_json = r#"{
        "schema_version": 1,
        "theme": "light",
        "language": "en",
        "default_profile_id": "fps_shooter",
        "dsx_udp": { "enabled": true, "ttl_seconds": 15.0 },
        "power_guardian": { "enabled": false, "idle_dim_s": 60, "idle_disarm_s": 120 },
        "desktop_prefs": { "ui_open_mode": "app_window", "global_hotkeys_enabled": true }
    }"#;
    let migrated_settings = AppSettings::parse_tolerant(legacy_settings_json)?;
    assert_eq!(migrated_settings.ui_theme, "light");
    assert_eq!(migrated_settings.selected_profile_id, "fps_shooter");
    assert!(migrated_settings.dsx_udp_enabled);
    assert!((migrated_settings.dsx_ttl_seconds - 15.0).abs() < 1e-6);
    assert!(!migrated_settings.power_guardian_enabled);
    assert_eq!(migrated_settings.power_idle_dim_s, 60);
    assert_eq!(migrated_settings.power_idle_disarm_s, 120);
    assert!(migrated_settings.hotkeys_enabled);

    let legacy_dp = DesktopPrefs {
        ui_open_mode: "app_window".to_string(),
        ..DesktopPrefs::default()
    };
    legacy_dp.validate()?;

    let easy_dir = data_dir.join("catalogs");
    fs::create_dir_all(&easy_dir)?;
    let easy_path = easy_dir.join("easy_prefs.json");
    fs::write(
        &easy_path,
        r#"{
            "schema_version": 1,
            "easy_preset": "shooter",
            "trigger_strength_pct": 65,
            "desktop_prefs": { "ui_open_mode": "app_window", "global_hotkeys_enabled": true }
        }"#,
    )?;
    let easy_ctrl = EasyPresetController::load_with_legacy_migration(Some(easy_path.clone()), None);
    assert_eq!(easy_ctrl.snapshot().preset, EasyPresetId::Fps);
    assert_eq!(easy_ctrl.snapshot().trigger_strength_pct, 65);
    assert!(easy_ctrl.snapshot().desktop_prefs.global_hotkeys_enabled);

    // 4. Truncated / incompatible v_future settings.json & easy_prefs.json must be quarantined to .corrupt BEFORE defaults
    let q_dir = tempfile::tempdir()?;
    let q_settings = q_dir.path().join("settings.json");
    let q_easy_dir = q_dir.path().join("catalogs");
    fs::create_dir_all(&q_easy_dir)?;
    let q_easy = q_easy_dir.join("easy_prefs.json");
    fs::write(&q_settings, "{\"schema_version\": 999, \"overlay_port\": {\"bad\": 1}}")?;
    fs::write(&q_easy, "{\"preset\": \"fp")?;

    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        mock,
        EngineConfig {
            data_dir: Some(q_dir.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let settings_corrupts: Vec<PathBuf> = fs::read_dir(q_dir.path())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().contains("settings.json.corrupt"))
        .collect();
    let easy_corrupts: Vec<PathBuf> = fs::read_dir(&q_easy_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().contains("easy_prefs.json.corrupt"))
        .collect();
    rt.stop();
    assert!(
        !settings_corrupts.is_empty(),
        "corrupt/v_future settings.json must be quarantined to .corrupt"
    );
    assert!(
        !easy_corrupts.is_empty(),
        "truncated easy_prefs.json must be quarantined to .corrupt"
    );

    // 5. Raw non-UTF-8 bytes in settings.json & easy_prefs.json MUST also be quarantined
    let tmp_bin = tempfile::tempdir()?;
    let bin_cat = tmp_bin.path().join("catalogs");
    fs::create_dir_all(&bin_cat)?;
    fs::write(tmp_bin.path().join("settings.json"), [0xFFu8, 0xFE, 0x00, 0x80, 0x99])?;
    fs::write(bin_cat.join("easy_prefs.json"), [0xFFu8, 0xFE, 0x00, 0x80, 0x99])?;
    let mut rt_bin = EngineRuntime::start(
        Arc::new(MockTransport::new(ConnectionMode::Usb)),
        EngineConfig {
            data_dir: Some(tmp_bin.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    rt_bin.stop();
    let bin_settings_q: Vec<PathBuf> = fs::read_dir(tmp_bin.path())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().contains("settings.json.corrupt"))
        .collect();
    let bin_easy_q: Vec<PathBuf> = fs::read_dir(&bin_cat)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().contains("easy_prefs.json.corrupt"))
        .collect();
    assert!(!bin_settings_q.is_empty(), "non-UTF-8 settings.json must be quarantined");
    assert!(!bin_easy_q.is_empty(), "non-UTF-8 easy_prefs.json must be quarantined");
    Ok(())
}

#[test]
fn w5_r1_backup_import_syncs_selected_profile_and_telemetry_clears_panic_reset() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let mut rt = EngineRuntime::start(
        mock,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let h = rt.handle();

    // Export backup while `default` is selected
    let bak_json = h.request(|reply| EngineCommand::ExportConfigBackup { reply })?;

    // Switch to `action_rpg`
    h.request(|reply| EngineCommand::SelectProfile {
        profile_id: "action_rpg".into(),
        reply: Some(reply),
    })?;
    assert_eq!(h.snapshot().selected_profile_id, "action_rpg");

    // Import backup -> live selected_profile_id must immediately resync to `default`
    h.request(|reply| EngineCommand::ImportConfigBackup {
        json: bak_json,
        mode: BackupImportMode::Merge,
        reply,
    })?;
    assert_eq!(
        h.snapshot().selected_profile_id,
        "default",
        "backup import must sync live selected_profile_id immediately"
    );

    // Panic Reset -> then InjectTelemetryFrame must clear panic_reset and surface TELEMETRY
    h.query(|reply| EngineCommand::DisarmTriggers { reply: Some(reply) })?;
    let frame = TelemetryFrame {
        source: TelemetrySource::Forza,
        is_race_on: true,
        speed_kmh: 145.0,
        rpm: 6200.0,
        max_rpm: 8000.0,
        gear: 4,
        throttle: 0.7,
        brake: 0.85,
        abs_active: true,
        tc_active: false,
        ..TelemetryFrame::inactive(TelemetrySource::Forza, "forza_sim")
    };
    h.send(EngineCommand::InjectTelemetryFrame { frame })?;
    // Sync via a query barrier so actor processes the injected telemetry frame and flushes its snapshot
    let _ = h.request(|reply| EngineCommand::ExportConfigBackup { reply })?;
    let snap = h.snapshot();
    assert_eq!(
        snap.active_source.as_str(),
        "TELEMETRY",
        "InjectTelemetryFrame after Panic Reset must not stay masked by panic_reset"
    );
    rt.stop();
    Ok(())
}
