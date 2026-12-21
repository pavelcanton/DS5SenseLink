use std::fs;
use std::sync::Arc;

use ds5_core::{
    BackupImportMode, EngineCommand, EngineConfig, EngineRuntime, ProfileConfig,
};
use ds5_transport::{ConnectionMode, MockTransport};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn w5_2_f01_replace_backup_propagates_delete_error_and_preserves_journal_on_rollback_winerror32()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let data_dir = tmp.path();

    let mut rt = EngineRuntime::start(
        Arc::new(MockTransport::new(ConnectionMode::Usb)),
        EngineConfig {
            data_dir: Some(data_dir.to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let engine = rt.handle();

    // Seed two custom profiles on disk: custom_a (will be modified by backup) and custom_b (will be deleted by Replace).
    let base = engine
        .snapshot()
        .profiles
        .iter()
        .find(|p| p.id == "default")
        .cloned()
        .ok_or("default profile missing")?;

    let mut prof_a = base.clone();
    prof_a.id = "custom_a".into();
    prof_a.name = "Original Custom A".into();
    prof_a.lightbar_rgb = [10, 20, 30];
    engine.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(prof_a),
        reply: Some(reply),
    })?;

    let mut prof_b = base.clone();
    prof_b.id = "custom_b".into();
    prof_b.name = "Original Custom B".into();
    prof_b.lightbar_rgb = [40, 50, 60];
    engine.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(prof_b),
        reply: Some(reply),
    })?;

    let exported = engine.request(|reply| EngineCommand::ExportConfigBackup { reply })?;
    let mut backup_val: serde_json::Value = serde_json::from_str(&exported)?;

    // Build a Replace backup that drops custom_b and mutates custom_a, plus sets a distinct lightbar & selected_profile_id.
    let mut mutated_a = base;
    mutated_a.id = "custom_a".into();
    mutated_a.name = "Mutated Custom A".into();
    mutated_a.lightbar_rgb = [200, 100, 50];
    backup_val["profiles"] = serde_json::json!([serde_json::to_value(&mutated_a)?]);
    let replace_json = serde_json::to_string_pretty(&backup_val)?;

    // Part 1: Hold exclusive Win32 share_mode(0) lock on profiles/custom_b.json during Replace import.
    // apply_backup_profiles MUST NOT swallow profiles.delete("custom_b") errors!
    let prof_b_path = data_dir.join("profiles").join("custom_b.json");
    assert!(prof_b_path.is_file(), "custom_b.json must exist on disk");

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let lock_b = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&prof_b_path)?;

        let res = engine.request(|reply| EngineCommand::ImportConfigBackup {
            json: replace_json.clone(),
            mode: BackupImportMode::Replace,
            reply,
        });
        drop(lock_b);

        assert!(
            res.is_err(),
            "Replace import must fail (not silently succeed) when deleting old profile fails under WinError 32"
        );
    }

    // Part 2: Seed a real custom_z via SaveProfile, lock custom_z.json exclusively, then import
    // a Merge backup modifying custom_a AND custom_z. Saving custom_z hits WinError 32 AFTER
    // custom_a was written; in-process rollback then tries restore_profiles_verbatim which also
    // hits WinError 32 on custom_z.json and returns false -> backup_tx_journal.json MUST stay on disk!
    let mut prof_z = mutated_a.clone();
    prof_z.id = "custom_z".into();
    prof_z.name = "Mutated Profile Z".into();
    let prof_z_path = data_dir.join("profiles").join("custom_z.json");

    let mut two_prof_backup = backup_val;
    two_prof_backup["profiles"] = serde_json::json!([
        serde_json::to_value(&mutated_a)?,
        serde_json::to_value(&prof_z)?
    ]);
    let merge_fail_json = serde_json::to_string_pretty(&two_prof_backup)?;

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let mut orig_z = prof_z.clone();
        orig_z.name = "Original Custom Z".into();
        engine.request(|reply| EngineCommand::SaveProfile {
            profile: Box::new(orig_z),
            reply: Some(reply),
        })?;

        let lock_z = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&prof_z_path)?;

        let merge_res = engine.request(|reply| EngineCommand::ImportConfigBackup {
            json: merge_fail_json,
            mode: BackupImportMode::Merge,
            reply,
        });
        assert!(
            merge_res.is_err(),
            "Merge import must fail when custom_z.json is exclusively locked"
        );

        // W5-2-F01: Because restore_profiles_verbatim failed on locked custom_z.json (returned false),
        // backup_tx_journal.json MUST be preserved on disk so next startup can finish recovery!
        assert!(
            data_dir.join("backup_tx_journal.json").is_file(),
            "backup_tx_journal.json must NOT be cleared when in-process restore_profiles_verbatim returns false"
        );
        drop(lock_z);
    }

    rt.stop();

    // Reboot after releasing lock: startup journal recovery must restore Original Custom A, B & Z and clear journal.
    let mut rt2 = EngineRuntime::start(
        Arc::new(MockTransport::new(ConnectionMode::Usb)),
        EngineConfig {
            data_dir: Some(data_dir.to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let snap2 = rt2.handle().snapshot();
    let restored_a = snap2
        .profiles
        .iter()
        .find(|p| p.id == "custom_a")
        .ok_or("custom_a missing after journal recovery")?;
    assert_eq!(restored_a.name, "Original Custom A");
    let restored_b = snap2
        .profiles
        .iter()
        .find(|p| p.id == "custom_b")
        .ok_or("custom_b missing after failed Replace + reboot")?;
    assert_eq!(restored_b.name, "Original Custom B");
    #[cfg(windows)]
    {
        let restored_z = snap2
            .profiles
            .iter()
            .find(|p| p.id == "custom_z")
            .ok_or("custom_z missing after journal recovery")?;
        assert_eq!(restored_z.name, "Original Custom Z");
    }
    assert!(
        !data_dir.join("backup_tx_journal.json").exists(),
        "backup_tx_journal.json must be cleared after clean startup recovery"
    );
    rt2.stop();
    Ok(())
}

#[test]
fn w5_3_f04_profile_validate_counts_unicode_chars_not_utf8_bytes() -> TestResult {
    let mut prof: ProfileConfig = serde_json::from_value(serde_json::json!({
        "id": "ru_long_name",
        "name": "Кириллический профиль для шутеров и гонок на DualSense Edge",
        "description": "Длинное описание профиля на русском языке для проверки того, что лимит в 240 символов считается именно в символах Unicode, а не в байтах UTF-8, как в эталонном Python v0.8.3."
    }))?;
    // 59 Cyrillic/ASCII chars (> 100 UTF-8 bytes) and 178 chars (> 300 UTF-8 bytes) must be valid!
    assert!(prof.name.len() > 80 && prof.name.chars().count() <= 80);
    assert!(prof.description.len() > 240 && prof.description.chars().count() <= 240);
    prof.validate()?;

    // 81 Cyrillic chars must still be rejected.
    prof.name = "Я".repeat(81);
    assert!(
        prof.validate().is_err(),
        "81-character Cyrillic profile name must be rejected"
    );
    Ok(())
}

#[test]
fn court_r2_nit1_update_settings_refreshes_mic_dsp_telemetry() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let mut rt = EngineRuntime::start(
        Arc::new(MockTransport::new(ConnectionMode::Usb)),
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let engine = rt.handle();
    let before_telem = engine.snapshot().mic_dsp_telemetry;
    let mut settings = engine.snapshot().settings.clone();
    // Disabling Mic DSP via UpdateSettings must bypass boost and drop output_rms_db immediately
    settings.mic_dsp.enabled = false;

    engine.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(settings),
        reply: Some(reply),
    })?;
    std::thread::sleep(std::time::Duration::from_millis(60));
    let telem = engine.snapshot().mic_dsp_telemetry;
    rt.stop();

    assert!(
        (telem.output_rms_db - before_telem.output_rms_db).abs() > 2.0
            || (telem.peak_level - before_telem.peak_level).abs() > 0.05,
        "UpdateSettings disabling mic_dsp must refresh cached mic_dsp_telemetry (before={before_telem:?}, after={telem:?})"
    );
    Ok(())
}

#[test]
fn w5_3_f01_derive_unique_profile_slug_handles_cyrillic_unicode_reserved_and_collisions()
-> TestResult {
    use ds5_core::{derive_unique_profile_slug, sanitize_profile_id};

    let mut existing: Vec<String> = vec!["default".into(), "fps_shooter".into()];
    let s1 = derive_unique_profile_slug("Шутер", &existing);
    sanitize_profile_id(&s1)?;
    assert_eq!(s1, "shuter");
    existing.push(s1.clone());

    let s2 = derive_unique_profile_slug("Гонки", &existing);
    sanitize_profile_id(&s2)?;
    assert_eq!(s2, "gonki");
    assert_ne!(s1, s2);
    existing.push(s2.clone());

    // Duplicate same Russian name must disambiguate instead of overwriting!
    let s1_dup = derive_unique_profile_slug("Шутер", &existing);
    sanitize_profile_id(&s1_dup)?;
    assert_ne!(s1_dup, s1);
    existing.push(s1_dup);

    // Windows reserved names, non-Cyrillic CJK/emoji, and 80-char long names must all produce valid distinct IDs <= 48 chars!
    for sample in [
        "CON",
        "NUL",
        "射撃モード",
        "競走モード",
        "🎮🔥",
        "Очень Длинное Название Профиля Для DualSense Edge Которое Превышает Лимит В Сорок Восемь Байт",
    ] {
        let slug = derive_unique_profile_slug(sample, &existing);
        sanitize_profile_id(&slug)?;
        assert!(
            !existing.iter().any(|e| e.eq_ignore_ascii_case(&slug)),
            "Derived slug '{slug}' for '{sample}' collided with existing IDs"
        );
        existing.push(slug);
    }
    Ok(())
}
