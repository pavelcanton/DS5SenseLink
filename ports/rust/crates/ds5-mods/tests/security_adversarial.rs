use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;

use ds5_mods::{
    CatalogManager, HttpFetcher, HttpResponse, ModCatalogEntry, ModDownloader, ModInstaller,
    ModOpErrorCode, ModsError, PendingTxRecord, resolve_mod_page_url, scan_installed_games,
    sync_catalogs_from_github, validate_allowlisted_https_url, validate_redirect_chain,
};
use ds5_safety::net::validate_global_ip;
use ds5_safety::zip_guard::sha256_file_safe;
use serde_json::Value;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

type TestResult = Result<(), Box<dyn Error>>;

struct MockFetcher {
    responses: HashMap<String, (u16, Vec<u8>)>,
}

impl HttpFetcher for MockFetcher {
    fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<HttpResponse, ModsError> {
        validate_allowlisted_https_url(url)?;
        if let Some((status, body)) = self.responses.get(url) {
            if body.len() > max_bytes {
                return Err(ModsError::ModHub("exceeded max_bytes".into()));
            }
            return Ok(HttpResponse {
                status: *status,
                final_url: url.to_string(),
                body: body.clone(),
            });
        }
        Ok(HttpResponse {
            status: 404,
            final_url: url.to_string(),
            body: Vec::new(),
        })
    }
}

fn make_zip(path: &Path, entries: &[(&str, &[u8])]) -> TestResult {
    let f = File::create(path)?;
    let mut zw = ZipWriter::new(f);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for &(name, bytes) in entries {
        zw.start_file(name, opts)?;
        zw.write_all(bytes)?;
    }
    zw.finish()?;
    Ok(())
}

#[test]
fn ssrf_allowlist_redirects_and_global_ip_blocks() -> TestResult {
    assert!(validate_allowlisted_https_url("http://github.com/a/b").is_err());
    assert!(validate_allowlisted_https_url("https://user:pass@github.com/a/b").is_err());
    assert!(validate_allowlisted_https_url("https://evil.example.com/mod.zip").is_err());
    assert!(validate_allowlisted_https_url("https://github.com:3240/mod.zip").is_err());
    assert!(validate_allowlisted_https_url("https://github.com:8443/mod.zip").is_err());
    assert!(validate_allowlisted_https_url("https://github.com/OldKrab/rdr2-dualsense").is_ok());

    assert!(
        validate_redirect_chain(&[
            "https://github.com/org/repo/releases/download/v1/mod.zip",
            "https://evil.attacker.invalid/payload.zip"
        ])
        .is_err()
    );
    assert!(
        validate_redirect_chain(&[
            "https://github.com/a",
            "https://objects.githubusercontent.com/b",
        ])
        .is_ok()
    );

    for bad in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "100.64.0.1",
        "192.88.99.1",
        "10.0.0.5",
        "192.168.1.1",
        "169.254.169.254",
    ] {
        let ip: IpAddr = bad.parse()?;
        assert!(validate_global_ip(ip).is_err(), "IP {bad} must be blocked");
    }
    assert!(validate_global_ip("140.82.121.4".parse()?).is_ok());
    Ok(())
}

#[test]
fn embedded_catalogs_sec_001_sec_002_ux_003_and_custom_scanner() -> TestResult {
    let mgr = CatalogManager::load_bundled(None)?;
    let games = mgr.games_snapshot();
    let mods = mgr.mods_snapshot();
    assert!(
        games.len() >= 50,
        "expected >= 50 bundled games, got {}",
        games.len()
    );
    assert!(!mods.is_empty());

    // SEC-002 & BUG-032: ZERO bundled auto-install mods may use floating /releases/latest, lack pinned_sha256,
    // represent standalone companion .exe apps (games=[]), or belong to manual-only nexusmods tier!
    for m in &mods {
        if m.tier.eq_ignore_ascii_case("nexusmods") {
            assert!(
                m.requires_manual_exec,
                "BUG-032 violation: nexusmods entry {} must set requires_manual_exec=true",
                m.id
            );
            assert!(
                m.release_api_url.is_none(),
                "BUG-032 violation: nexusmods entry {} must have release_api_url=null",
                m.id
            );
        }
        if m.bridge_mode.eq_ignore_ascii_case("companion") && m.games.is_empty() {
            assert!(
                m.requires_manual_exec,
                "BUG-032 violation: standalone companion {} (games=[]) must set requires_manual_exec=true",
                m.id
            );
        }
        if let Some(api_url) = m.release_api_url.as_deref() {
            validate_allowlisted_https_url(api_url).map_err(|e| {
                format!(
                    "BUG-032 violation: bundled mod {} has non-allowlisted release_api_url `{api_url}`: {e}",
                    m.id
                )
            })?;
        }
        if m.tier.eq_ignore_ascii_case("github_release") && !m.requires_manual_exec {
            let url = m.release_api_url.as_deref().unwrap_or("");
            assert!(
                !url.to_ascii_lowercase().contains("/releases/latest"),
                "SEC-002 violation: {} uses floating /releases/latest",
                m.id
            );
            let pin = m.pinned_sha256.as_deref().unwrap_or("");
            assert_eq!(
                pin.len(),
                64,
                "SEC-002 violation: {} missing 64-hex pinned_sha256",
                m.id
            );
        }
    }

    // SEC-001: user_mods colliding case-insensitively with curated mod ID or forging trust='verified' MUST be rejected!
    let mut hijack = mods[0].clone();
    hijack.id = mods[0].id.to_ascii_uppercase();
    hijack.pinned_sha256 = None;
    let err = mgr.validate_user_mod_entry(&hijack);
    assert_eq!(
        err.err().and_then(|e| e.error_code()),
        Some(ModOpErrorCode::CuratedModCollision)
    );

    let mut forged = mods[0].clone();
    forged.id = "custom_user_mod_01".into();
    forged
        .extra
        .insert("trust".into(), Value::String("verified".into()));
    assert_eq!(
        mgr.validate_user_mod_entry(&forged)
            .err()
            .and_then(|e| e.error_code()),
        Some(ModOpErrorCode::CuratedModCollision)
    );

    // UX-003: `nexus:cyberpunk2077/4156` derives valid NexusMods HTTPS URL
    let nexus_entry = ModCatalogEntry {
        id: "user_nexus_cp".into(),
        name: "CP".into(),
        tier: "nexusmods".into(),
        category: String::new(),
        games: vec![],
        repo: Some("nexus:cyberpunk2077/4156".into()),
        version: String::new(),
        license: String::new(),
        bridge_mode: String::new(),
        asset_type: String::new(),
        release_api_url: None,
        page_url: None,
        pinned_sha256: None,
        requires_manual_exec: false,
        story_only: false,
        summary_ru: String::new(),
        notes: String::new(),
        requires: vec![],
        extra: BTreeMap::new(),
    };
    assert_eq!(
        resolve_mod_page_url(&nexus_entry).as_deref(),
        Some("https://www.nexusmods.com/cyberpunk2077/mods/4156")
    );

    // Upstream sync: primary assets/data returns 404 -> falls back cleanly to src/dualsense_bridge/data
    let tmp = tempfile::tempdir()?;
    let mut responses = HashMap::new();
    responses.insert(
        "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/src/dualsense_bridge/data/games_catalog.json".to_string(),
        (200, serde_json::to_vec(&games[..2])?),
    );
    responses.insert(
        "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/src/dualsense_bridge/data/mods_catalog.json".to_string(),
        (200, serde_json::to_vec(&mods[..1])?),
    );
    let fetcher = MockFetcher { responses };
    let rep = sync_catalogs_from_github(&fetcher, &tmp.path().join("catalogs"))?;
    assert!(rep.used_fallback_path);
    assert_eq!(rep.games_count, 2);
    assert_eq!(rep.mods_count, 1);

    // Custom dir scanner finds RDR2.exe within depth <= 3
    let fake_game_dir = tmp.path().join("MyGames").join("RDR2");
    fs::create_dir_all(&fake_game_dir)?;
    fs::write(fake_game_dir.join("RDR2.exe"), b"MZ")?;
    let scanned = scan_installed_games(&games, &[tmp.path().join("MyGames")]);
    assert!(scanned.iter().any(|g| g.game_id == "rdr2"));
    Ok(())
}

#[test]
fn atomic_installer_tx_sha256_drift_bug_003_004_011_012_and_zip_attacks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let game_dir = tmp.path().join("GameRoot");
    let staging_dir = tmp.path().join("staging");
    let backups_dir = tmp.path().join("backups");
    fs::create_dir_all(&game_dir)?;
    fs::write(game_dir.join("dinput8.dll"), b"ORIGINAL_DLL_CONTENT")?;

    let good_zip = tmp.path().join("good_mod.zip");
    make_zip(
        &good_zip,
        &[
            ("dinput8.dll", b"MODDED_DLL_V1"),
            ("scripts/ds5.asi", b"ASI_PLUGIN_DATA"),
            ("scripts/ds5.ini", b"[Trigger]\nStrength=6\n"),
        ],
    )?;
    let good_sha = sha256_file_safe(&good_zip, 10_000_000)?;
    let good_bytes = fs::read(&good_zip)?;

    let dl = ModDownloader::new(&staging_dir)?;
    let mut responses = HashMap::new();
    responses.insert(
        "https://github.com/OldKrab/rdr2-dualsense/releases/download/v1.4.0/mod.zip".to_string(),
        (200, good_bytes),
    );
    let fetcher = MockFetcher { responses };
    let mut entry = ModCatalogEntry {
        id: "oldkrab_test".into(),
        name: "Test Mod".into(),
        tier: "github_release".into(),
        category: "Game Mod".into(),
        games: vec!["RDR2".into()],
        repo: None,
        version: "v1.4.0".into(),
        license: "MIT".into(),
        bridge_mode: "direct_hid_yield".into(),
        asset_type: "zip".into(),
        release_api_url: Some(
            "https://github.com/OldKrab/rdr2-dualsense/releases/download/v1.4.0/mod.zip".into(),
        ),
        page_url: None,
        pinned_sha256: None,
        requires_manual_exec: false,
        story_only: true,
        summary_ru: String::new(),
        notes: String::new(),
        requires: vec![],
        extra: Default::default(),
    };
    // SEC-002: missing pinned_sha256 MUST be rejected with UnpinnedModDownload
    assert_eq!(
        dl.download_and_stage(&fetcher, &entry, 10_000_000)
            .err()
            .and_then(|e| e.error_code()),
        Some(ModOpErrorCode::UnpinnedModDownload)
    );
    // Mismatched pin rejected
    entry.pinned_sha256 = Some("0".repeat(64));
    assert!(dl.download_and_stage(&fetcher, &entry, 10_000_000).is_err());

    entry.pinned_sha256 = Some(good_sha);
    let staged = dl.download_and_stage(&fetcher, &entry, 10_000_000)?;
    assert!(staged.pinned_verified);

    // Atomic install + BUG-011/012 SHA-256 live drift & rollback guard
    let installer = ModInstaller::new(&backups_dir)?;
    let (tx_id, manifest) = installer.install_zip_atomic_for_game(
        "oldkrab_test",
        "RDR2",
        "v1.4.0",
        &staged.zip_path,
        &game_dir,
    )?;
    assert_eq!(manifest.installed_files.len(), 3);
    assert_eq!(manifest.installed_file_hashes.len(), 3);
    assert_eq!(manifest.backed_up_files, vec!["dinput8.dll"]);
    assert_eq!(manifest.backed_up_file_hashes.len(), 1);

    // BUG-004: mixed-case game_id matches lowercased active yield list
    assert!(ModInstaller::is_yield_ready_for_game(
        "RDR2",
        &["RDR2".into()],
        &["rdr2".into()]
    ));
    assert!(!ModInstaller::is_yield_ready_for_game(
        "RDR2",
        &["RDR2".into()],
        &[]
    ));

    let health = installer.inspect_health()?;
    assert_eq!(health.len(), 1);
    assert!(health[0].healthy);
    assert!(health[0].backup_intact);

    // BUG-011 & BUG-012: simulate Steam game patch overwriting modded dinput8.dll with V2 vanilla!
    fs::write(game_dir.join("dinput8.dll"), b"STEAM_PATCH_V2_VANILLA")?;
    let drifted_health = installer.inspect_health()?;
    assert!(!drifted_health[0].healthy);
    assert!(
        drifted_health[0]
            .drifted_installed_files
            .contains(&"dinput8.dll".to_string())
    );
    // Non-forced uninstall MUST refuse silent V2 -> V1 downgrade!
    assert_eq!(
        installer
            .uninstall_tx(&tx_id)
            .err()
            .and_then(|e| e.error_code()),
        Some(ModOpErrorCode::RollbackDriftDetected)
    );
    assert_eq!(
        fs::read(game_dir.join("dinput8.dll"))?,
        b"STEAM_PATCH_V2_VANILLA"
    );
    // Forced uninstall succeeds explicitly
    installer.uninstall_tx_with_options(&tx_id, true)?;
    assert_eq!(
        fs::read(game_dir.join("dinput8.dll"))?,
        b"ORIGINAL_DLL_CONTENT"
    );
    assert!(!game_dir.join("scripts/ds5.asi").exists());
    assert!(!game_dir.join("scripts").exists());

    // Adversarial ZIP payloads MUST fail without modifying game_dir!
    for (label, bad_entries) in [
        ("zip_slip", vec![("../escape.dll", b"evil".as_slice())]),
        ("banned_exe", vec![("dropper.exe", b"MZ".as_slice())]),
        ("banned_ps1", vec![("hook.ps1", b"calc".as_slice())]),
        ("banned_uf2", vec![("firmware.uf2", b"UF2".as_slice())]),
        (
            "anticheat",
            vec![("EasyAntiCheat/evil.dll", b"ac".as_slice())],
        ),
        ("reserved_con", vec![("CON.txt", b"dev".as_slice())]),
    ] {
        let bad_zip = tmp.path().join(format!("{label}.zip"));
        make_zip(&bad_zip, &bad_entries)?;
        assert!(
            installer
                .install_zip_atomic("evil_mod", "v0", &bad_zip, &game_dir)
                .is_err(),
            "adversarial ZIP '{label}' must be rejected"
        );
    }

    // BUG-003: Crash recovery restores backed-up vanilla files AND deletes orphaned planned_created_files!
    let orphan_tx = backups_dir.join("crashed_tx");
    fs::create_dir_all(orphan_tx.join("files"))?;
    fs::write(orphan_tx.join("files/dinput8.dll"), b"RESTORED_AFTER_CRASH")?;
    fs::write(game_dir.join("dinput8.dll"), b"PARTIAL_CORRUPT_WRITE")?;
    fs::create_dir_all(game_dir.join("scripts"))?;
    fs::write(game_dir.join("scripts/orphan_mod.asi"), b"ORPHAN_PARTIAL")?;
    let pending = PendingTxRecord {
        tx_id: "crashed_tx".into(),
        mod_id: "oldkrab_test".into(),
        game_dir: game_dir.to_string_lossy().into_owned(),
        backup_dir: orphan_tx.to_string_lossy().into_owned(),
        started_at: 1,
        planned_created_files: vec!["scripts/orphan_mod.asi".into()],
        planned_backed_up_files: vec!["dinput8.dll".into()],
    };
    fs::write(
        backups_dir.join("pending_install.json"),
        serde_json::to_string(&pending)?,
    )?;
    assert_eq!(installer.recover_pending_transactions()?, 1);
    assert_eq!(
        fs::read(game_dir.join("dinput8.dll"))?,
        b"RESTORED_AFTER_CRASH"
    );
    assert!(!game_dir.join("scripts/orphan_mod.asi").exists());
    assert!(!backups_dir.join("pending_install.json").exists());

    // Poisoned install_manifest.json with path-traversal must fail closed
    let victim = tmp.path().join("victim.txt");
    fs::write(&victim, b"DO_NOT_DELETE")?;
    let bad_tx = backups_dir.join("poisoned_tx");
    fs::create_dir_all(bad_tx.join("files"))?;
    let bad_manifest = serde_json::json!({
        "mod_id": "evil",
        "version": "1",
        "game_dir": game_dir.to_string_lossy(),
        "game_leaf": "game",
        "staged_zip_sha256": "0".repeat(64),
        "installed_files": ["../victim.txt"],
        "backed_up_files": [],
        "installed_at": 1,
        "install_seq": 99
    });
    fs::write(
        bad_tx.join("install_manifest.json"),
        bad_manifest.to_string(),
    )?;
    assert!(installer.uninstall_tx("poisoned_tx").is_err());
    assert_eq!(fs::read(&victim)?, b"DO_NOT_DELETE");

    // W4 regression: SafeRustlsFetcher::new() installs rustls ring provider cleanly (never panics!)
    let live_fetcher = ds5_mods::SafeRustlsFetcher::new()?;
    let _ = live_fetcher;

    // W4 regression: DSX Paliverse CustomTriggerValueMode 0..=16 parity & controllerIndex != 0 guard
    let pal1 = ds5_mods::decode_dsx_packet(
        br#"{"instructions":[{"type":1,"parameters":[0,2,12,1,2,6]}]}"#,
    )?;
    assert_eq!(pal1.applied_count, 1);
    assert_eq!(pal1.blocked_opcodes, 0);
    let pal12 = ds5_mods::decode_dsx_packet(
        br#"{"instructions":[{"type":1,"parameters":[0,2,12,12,1,6,25]}]}"#,
    )?;
    assert_eq!(pal12.applied_count, 1);
    assert_eq!(pal12.blocked_opcodes, 0);
    let bad_ctrl =
        ds5_mods::decode_dsx_packet(br#"{"instructions":[{"type":1,"parameters":[1,2,1,2,5]}]}"#)?;
    assert_eq!(bad_ctrl.applied_count, 0);
    assert_eq!(bad_ctrl.errors.len(), 1);

    // W4 regression: zero leftover `.ds5tmp` atomic-staging files in game_dir or backups_dir!
    for dir in [&game_dir, &backups_dir] {
        for entry in fs::read_dir(dir)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            assert!(!name.ends_with(".ds5tmp"), "stray atomic temp file: {name}");
        }
    }
    Ok(())
}
