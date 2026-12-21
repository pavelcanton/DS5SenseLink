use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use ds5_core::{EngineConfig, EngineRuntime};
use ds5_transport::{ConnectionMode, MockTransport};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn w5_r2_startup_backup_journal_preserved_on_winerror32_and_auto_chains_quarantined() -> TestResult
{
    let tmp = tempfile::tempdir()?;
    let data_dir = tmp.path();
    let cat_dir = data_dir.join("catalogs");
    fs::create_dir_all(&cat_dir)?;

    // 1. Seed backup_tx_journal.json with pre-crash selected_profile_id="bow_adventure"
    //    alongside half-applied settings.json ("default"), and truncated auto_chains.json.
    let pre_crash_settings = r#"{"schema_version":1,"selected_profile_id":"bow_adventure"}"#;
    let journal = serde_json::json!({
        "settings_json": pre_crash_settings,
        "easy_mode_json": "{}",
        "auto_chains": [],
        "raw_profiles": {}
    });
    fs::write(
        data_dir.join("backup_tx_journal.json"),
        serde_json::to_string_pretty(&journal)?,
    )?;
    let settings_path = data_dir.join("settings.json");
    fs::write(
        &settings_path,
        r#"{"schema_version":1,"selected_profile_id":"default"}"#,
    )?;
    fs::write(data_dir.join("auto_chains.json"), r#"[{"id":"broken""#)?;

    // 2. Hold an exclusive Win32 share_mode(0) lock on settings.json during startup
    #[cfg(windows)]
    let lock_guard = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&settings_path)?
    };

    let mut rt1 = EngineRuntime::start(
        Arc::new(MockTransport::new(ConnectionMode::Usb)),
        EngineConfig {
            data_dir: Some(data_dir.to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    rt1.stop();

    #[cfg(windows)]
    drop(lock_guard);

    // W5-2-F02: journal MUST survive when settings.json restore failed under WinError 32!
    assert!(
        data_dir.join("backup_tx_journal.json").is_file(),
        "backup_tx_journal.json must NOT be deleted when startup atomic restore fails under WinError 32"
    );

    // 3. After releasing the lock, next boot must retry recovery, restore bow_adventure, and clear journal
    let mut rt2 = EngineRuntime::start(
        Arc::new(MockTransport::new(ConnectionMode::Usb)),
        EngineConfig {
            data_dir: Some(data_dir.to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let recovered_profile = rt2.handle().snapshot().selected_profile_id.clone();
    rt2.stop();

    assert_eq!(
        recovered_profile, "bow_adventure",
        "second boot after lock release must recover pre-crash selected_profile_id"
    );
    assert!(
        !data_dir.join("backup_tx_journal.json").exists(),
        "backup_tx_journal.json must be cleared once startup recovery fully succeeds"
    );
    Ok(())
}

#[test]
fn w5_r2_corrupt_auto_chains_quarantined_and_mic_dsp_persisted() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let data_dir = tmp.path();
    fs::write(data_dir.join("auto_chains.json"), r#"[{"id":"broken""#)?;

    let mut rt = EngineRuntime::start(
        Arc::new(MockTransport::new(ConnectionMode::Usb)),
        EngineConfig {
            data_dir: Some(data_dir.to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;

    let chain_corrupts: Vec<PathBuf> = fs::read_dir(data_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().contains("auto_chains.json.corrupt"))
        .collect();
    assert!(
        !chain_corrupts.is_empty(),
        "truncated auto_chains.json must be quarantined to .corrupt"
    );

    // W5-1-F01: UpdateMicDspConfig must run MicDspProcessor::process_in_place & persist to settings.json
    let cfg = ds5_audio::MicDspConfig {
        hpf_cutoff_hz: 140.0,
        open_threshold_db: -30.0,
        close_threshold_db: -38.0,
        boost_db: 3.0,
        ..Default::default()
    };
    let telem = rt.handle().request(|reply| {
        ds5_core::EngineCommand::UpdateMicDspConfig {
            config: cfg.clone(),
            reply: Some(reply),
        }
    })?;
    assert!(
        telem.input_rms_db.is_finite() && telem.output_rms_db.is_finite() && telem.peak_level > 0.0,
        "Mic DSP telemetry must come from real process_in_place execution: {telem:?}"
    );
    rt.stop();

    let raw = fs::read_to_string(data_dir.join("settings.json"))?;
    assert!(
        raw.contains("mic_dsp") && raw.contains("140.0"),
        "settings.json must persist mic_dsp config across restarts: {raw}"
    );
    Ok(())
}
