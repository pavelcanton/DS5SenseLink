use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fs::{self, File};
use std::io::Write;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ds5_mods::{
    CatalogManager, DsxServerCallbacks, DsxUdpServer, DsxWiretapEvent, HttpFetcher, HttpResponse,
    ModCatalogEntry, ModDownloader, ModInstaller, ModOpErrorCode, ModsError, PendingTxRecord,
    StagedModRecord, build_dsx_status_reply, decode_dsx_packet, parse_steam_library_folders,
    scan_installed_games, validate_allowlisted_https_url,
};
use ds5_protocol::triggers::TriggerMode;
use ds5_safety::zip_guard::sha256_file_safe;
use serde_json::Value;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

type TestResult = Result<(), Box<dyn Error>>;

struct MapFetcher {
    responses: HashMap<String, (u16, Vec<u8>)>,
    calls: AtomicUsize,
}

impl MapFetcher {
    fn new(responses: HashMap<String, (u16, Vec<u8>)>) -> Self {
        Self {
            responses,
            calls: AtomicUsize::new(0),
        }
    }
}

impl HttpFetcher for MapFetcher {
    fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<HttpResponse, ModsError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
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

fn make_zip_file(path: &Path, entries: &[(&str, &[u8])]) -> TestResult {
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

fn make_zip_bytes(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for &(name, bytes) in entries {
            zw.start_file(name, opts)?;
            zw.write_all(bytes)?;
        }
        zw.finish()?;
    }
    Ok(cursor.into_inner())
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn sample_wav_b64() -> String {
    let mut wav = Vec::with_capacity(48);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&40u32.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&48_000u32.to_le_bytes());
    wav.extend_from_slice(&(48_000u32 * 4).to_le_bytes());
    wav.extend_from_slice(&4u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&4u32.to_le_bytes());
    wav.extend_from_slice(&[0u8; 4]);
    STANDARD.encode(&wav)
}

#[test]
fn bug_012_recovery_case_mismatch_never_deletes_journal_on_guard_fail_and_skips_ds5tmp()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let game_dir = tmp.path().join("GameRoot");
    let backups_dir = tmp.path().join("BackupsRoot");
    fs::create_dir_all(&game_dir)?;
    fs::create_dir_all(&backups_dir)?;

    // 1. Guard failure (invalid game_dir in pending_install.json) MUST fail closed AND preserve pending_install.json!
    let bad_pending = PendingTxRecord {
        tx_id: "crashed_bad_guard".into(),
        mod_id: "test_mod".into(),
        game_dir: r"\\192.0.2.1\unsafe_share\game".into(),
        backup_dir: backups_dir.join("crashed_bad_guard").to_string_lossy().into_owned(),
        started_at: 10,
        planned_created_files: vec!["orphan.asi".into()],
        planned_backed_up_files: vec![],
    };
    let pending_path = backups_dir.join("pending_install.json");
    fs::write(&pending_path, serde_json::to_string(&bad_pending)?)?;
    let installer = ModInstaller::new(&backups_dir)?;
    assert!(
        installer.recover_pending_transactions().is_err(),
        "recovery with unsafe game_dir must return Err rather than silently deleting journal"
    );
    assert!(
        pending_path.is_file(),
        "pending_install.json MUST NOT be deleted when recovery guards fail"
    );
    fs::remove_file(&pending_path)?;

    // 2. Case-mismatched backup_dir path + stray .ds5tmp file inside backup_dir/files
    let orphan_tx = backups_dir.join("crashed_case_tx");
    fs::create_dir_all(orphan_tx.join("files"))?;
    fs::write(orphan_tx.join("files/dinput8.dll"), b"VANILLA_RESTORED")?;
    fs::write(
        orphan_tx.join("files/.dinput8.dll.999.1.ds5tmp"),
        b"STRAY_TEMP_GARBAGE",
    )?;
    fs::write(game_dir.join("dinput8.dll"), b"CORRUPT_MOD_BYTES")?;
    fs::write(game_dir.join("created_orphan.asi"), b"ORPHAN_ASI")?;

    let flipped_backup_str = orphan_tx.to_string_lossy().to_ascii_uppercase();
    let case_pending = PendingTxRecord {
        tx_id: "crashed_case_tx".into(),
        mod_id: "test_mod".into(),
        game_dir: game_dir.to_string_lossy().into_owned(),
        backup_dir: flipped_backup_str,
        started_at: 20,
        planned_created_files: vec!["created_orphan.asi".into()],
        planned_backed_up_files: vec!["dinput8.dll".into()],
    };
    fs::write(&pending_path, serde_json::to_string(&case_pending)?)?;

    assert_eq!(installer.recover_pending_transactions()?, 1);
    assert_eq!(fs::read(game_dir.join("dinput8.dll"))?, b"VANILLA_RESTORED");
    assert!(!game_dir.join("created_orphan.asi").exists());
    assert!(
        !game_dir.join(".dinput8.dll.999.1.ds5tmp").exists(),
        "stray .ds5tmp inside backup/files must be skipped during restore_tree_into"
    );
    assert!(!pending_path.exists());
    Ok(())
}

#[test]
fn bug_012_duplicate_mod_block_non_lifo_overlap_handoff_readonly_and_u64_max_seq() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let game_dir = tmp.path().join("Game");
    let backups_dir = tmp.path().join("Backups");
    fs::create_dir_all(&game_dir)?;

    // Read-only vanilla target file
    let dll_path = game_dir.join("dinput8.dll");
    fs::write(&dll_path, b"VANILLA_READONLY_DLL")?;
    let mut perms = fs::metadata(&dll_path)?.permissions();
    perms.set_readonly(true);
    fs::set_permissions(&dll_path, perms)?;

    let zip_a = tmp.path().join("mod_a.zip");
    make_zip_file(
        &zip_a,
        &[
            ("dinput8.dll", b"MOD_A_DLL"),
            ("plugins/shared.asi", b"MOD_A_SHARED"),
            ("plugins/only_a.ini", b"ONLY_A"),
        ],
    )?;
    let zip_b = tmp.path().join("mod_b.zip");
    make_zip_file(
        &zip_b,
        &[
            ("dinput8.dll", b"MOD_B_DLL"),
            ("plugins/shared.asi", b"MOD_B_SHARED"),
            ("plugins/only_b.ini", b"ONLY_B"),
        ],
    )?;

    let installer = ModInstaller::new(&backups_dir)?;
    let (tx_a, _) = installer.install_zip_atomic("mod_a", "1.0", &zip_a, &game_dir)?;
    assert_eq!(fs::read(&dll_path)?, b"MOD_A_DLL");

    // Stacked duplicate mod_id install MUST be refused!
    assert!(
        installer
            .install_zip_atomic("MOD_A", "1.1", &zip_a, &game_dir)
            .is_err(),
        "stacked duplicate mod_id install must be rejected"
    );

    // Install overlapping Mod B (install_seq = 2)
    let (tx_b, _) = installer.install_zip_atomic("mod_b", "2.0", &zip_b, &game_dir)?;
    assert_eq!(fs::read(&dll_path)?, b"MOD_B_DLL");
    assert_eq!(fs::read(game_dir.join("plugins/shared.asi"))?, b"MOD_B_SHARED");

    // Non-LIFO uninstall: uninstall older Mod A FIRST while newer Mod B stays active!
    installer.uninstall_tx(&tx_a)?;
    assert!(
        !game_dir.join("plugins/only_a.ini").exists(),
        "Mod A exclusive file must be removed"
    );
    assert_eq!(
        fs::read(&dll_path)?,
        b"MOD_B_DLL",
        "Mod B live overlapping dinput8.dll must stay intact"
    );
    assert_eq!(
        fs::read(game_dir.join("plugins/shared.asi"))?,
        b"MOD_B_SHARED",
        "Mod B live overlapping shared.asi must stay intact"
    );

    // Now uninstall Mod B: handoff must restore dinput8.dll to VANILLA_READONLY_DLL and delete shared.asi!
    installer.uninstall_tx(&tx_b)?;
    assert_eq!(
        fs::read(&dll_path)?,
        b"VANILLA_READONLY_DLL",
        "non-LIFO backup handoff must preserve original vanilla dinput8.dll"
    );
    assert!(
        !game_dir.join("plugins/shared.asi").exists(),
        "shared.asi created by Mod A and handed off to Mod B must be removed when Mod B uninstalls"
    );
    assert!(!game_dir.join("plugins/only_b.ini").exists());

    // Clear readonly for cleanup / next check and test u64::MAX install_seq overflow protection
    #[cfg(not(unix))]
    #[allow(clippy::permissions_set_readonly_false)]
    {
        let mut p2 = fs::metadata(&dll_path)?.permissions();
        p2.set_readonly(false);
        let _ = fs::set_permissions(&dll_path, p2);
    }

    let max_tx_dir = backups_dir.join("max_seq_mod_1");
    fs::create_dir_all(max_tx_dir.join("files"))?;
    let max_manifest = serde_json::json!({
        "mod_id": "max_seq_mod",
        "version": "1.0",
        "game_dir": game_dir.to_string_lossy(),
        "installed_files": [],
        "backed_up_files": [],
        "installed_at": 100u64,
        "install_seq": u64::MAX
    });
    fs::write(
        max_tx_dir.join("install_manifest.json"),
        max_manifest.to_string(),
    )?;
    assert!(
        installer
            .install_zip_atomic("mod_a", "1.0", &zip_a, &game_dir)
            .is_err(),
        "u64::MAX install_seq must fail cleanly with checked_add(1), never panic or wrap"
    );
    Ok(())
}

#[test]
fn sec_018_disjoint_game_dir_and_strict_tx_id_validation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let backups_dir = tmp.path().join("app_backups");
    let sub_inside_backups = backups_dir.join("nested_game");
    fs::create_dir_all(&sub_inside_backups)?;

    let zip_ok = tmp.path().join("ok.zip");
    make_zip_file(&zip_ok, &[("plugin.asi", b"DATA")])?;

    let installer = ModInstaller::new(&backups_dir)?;

    // Reject game_dir == backups_root, inside backups_root, or parent containing backups_root!
    for bad_game_dir in [&backups_dir, &sub_inside_backups, &tmp.path().to_path_buf()] {
        assert!(
            installer
                .install_zip_atomic("safe_mod", "1.0", &zip_ok, bad_game_dir)
                .is_err(),
            "game_dir overlapping backups_root ({}) must be rejected",
            bad_game_dir.display()
        );
    }

    // Strict tx_id validation against reserved names, control chars, and trailing dots/spaces
    for bad_tx_id in ["CON", "NUL.json", "COM1", "trailing_dot.", "trailing_space ", "ctrl\x07id"]
    {
        let err = match installer.uninstall_tx(bad_tx_id) {
            Ok(()) => return Err(format!("bad tx_id '{bad_tx_id:?}' must fail").into()),
            Err(e) => e,
        };
        assert_ne!(
            err.error_code(),
            Some(ModOpErrorCode::ModNotInstalled),
            "unsafe tx_id '{bad_tx_id:?}' must be rejected before probing filesystem"
        );
    }
    Ok(())
}

#[test]
fn bug_013_v083_manifest_compat_corrupt_manifest_surfacing_and_scoped_direct_hid_yield()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let game_dir = tmp.path().join("RDR2");
    let backups_dir = tmp.path().join("backups");
    fs::create_dir_all(&game_dir)?;
    fs::write(game_dir.join("dinput8.dll"), b"MODDED_V083")?;
    fs::create_dir_all(game_dir.join("scripts"))?;
    fs::write(game_dir.join("scripts/v083.asi"), b"CREATED_V083")?;

    let v083_tx = backups_dir.join("oldkrab_rdr2");
    fs::create_dir_all(v083_tx.join("files"))?;
    fs::write(v083_tx.join("files/dinput8.dll"), b"VANILLA_V083")?;
    let v083_sha = sha256_file_safe(&game_dir.join("dinput8.dll"), 1024 * 1024)?;

    // Exact Python v0.8.3 install_manifest.json schema: target_dir, zip_sha256, created_files, float installed_at!
    let v083_manifest = serde_json::json!({
        "mod_id": "oldkrab_rdr2",
        "target_dir": game_dir.to_string_lossy(),
        "zip_sha256": v083_sha,
        "created_files": ["scripts\\v083.asi"],
        "backed_up_files": ["dinput8.dll"],
        "installed_at": 1_730_000_000.789_f64,
        "version": "v1.4.0",
        "game_id": "rdr2",
        "install_seq": 1
    });
    fs::write(
        v083_tx.join("install_manifest.json"),
        v083_manifest.to_string(),
    )?;

    let installer = ModInstaller::new(&backups_dir)?;
    let listed = installer.list_installed()?;
    assert_eq!(listed.len(), 1, "v0.8.3 migrated manifest must be listed");
    assert_eq!(listed[0].1.game_dir, game_dir.to_string_lossy());
    assert_eq!(listed[0].1.staged_zip_sha256, v083_sha);
    assert_eq!(listed[0].1.installed_at, 1_730_000_000);

    // Add a second mod in same game_dir with forward slash to verify slash-normalized overlap in inspect_health
    let second_tx = backups_dir.join("second_mod_2");
    fs::create_dir_all(second_tx.join("files"))?;
    fs::write(
        second_tx.join("install_manifest.json"),
        serde_json::json!({
            "mod_id": "second_mod",
            "game_dir": game_dir.to_string_lossy(),
            "installed_files": ["scripts/v083.asi"],
            "backed_up_files": [],
            "installed_at": 1_730_000_010u64,
            "install_seq": 2
        })
        .to_string(),
    )?;
    let health = installer.inspect_health()?;
    assert_eq!(health.len(), 2);
    assert!(
        health[0]
            .overlapping_mods
            .contains(&"second_mod".to_string()),
        "inspect_health must normalize mixed slashes when detecting overlaps"
    );
    fs::remove_dir_all(&second_tx)?;

    // Multi-game direct_hid_yield mod installed specifically for game_id="rdr2" MUST NOT trigger yield for "gtav"!
    let cat_dir = tmp.path().join("catalogs");
    fs::create_dir_all(&cat_dir)?;
    let multi_game_mod = serde_json::json!([{
        "id": "multi_yield_test_mod",
        "name": "Multi Game Yield Mod",
        "tier": "custom",
        "games": ["rdr2", "gtav"],
        "bridge_mode": "direct_hid_yield",
        "requires_manual_exec": true
    }]);
    fs::write(cat_dir.join("user_mods.json"), multi_game_mod.to_string())?;
    let catalog = CatalogManager::load_bundled(Some(&cat_dir))?;

    let multi_tx = backups_dir.join("multi_yield_tx");
    fs::create_dir_all(multi_tx.join("files"))?;
    fs::write(
        multi_tx.join("install_manifest.json"),
        serde_json::json!({
            "mod_id": "multi_yield_test_mod",
            "game_id": "rdr2",
            "game_dir": game_dir.to_string_lossy(),
            "installed_files": [],
            "backed_up_files": [],
            "installed_at": 100u64,
            "install_seq": 3
        })
        .to_string(),
    )?;
    assert!(installer.game_has_direct_hid_mod("rdr2", &catalog)?);
    assert!(
        !installer.game_has_direct_hid_mod("gtav", &catalog)?,
        "manifest scoped to rdr2 must NEVER trigger DirectHidModYield for unrelated gtav"
    );
    assert!(!ModInstaller::is_yield_ready_for_game(
        "gtav",
        &["rdr2".into(), "gtav".into()],
        &["rdr2".into()]
    ));
    fs::remove_dir_all(&multi_tx)?;

    // Uninstalling the migrated v0.8.3 mod must delete created_files AND restore backed_up_files!
    installer.uninstall_tx("oldkrab_rdr2")?;
    assert_eq!(fs::read(game_dir.join("dinput8.dll"))?, b"VANILLA_V083");
    assert!(!game_dir.join("scripts/v083.asi").exists());

    // Corrupt install_manifest.json MUST surface an error instead of silently hiding the mod!
    let corrupt_tx = backups_dir.join("corrupt_json_tx");
    fs::create_dir_all(&corrupt_tx)?;
    fs::write(corrupt_tx.join("install_manifest.json"), b"{not valid json")?;
    assert!(
        installer.list_installed().is_err(),
        "corrupt install_manifest.json must surface parse error"
    );
    Ok(())
}

#[test]
fn bug_014_and_perf_004_ue5_depth4_top_level_dir_and_inline_vdf_parser() -> TestResult {
    let tmp = tempfile::tempdir()?;

    // 1. Inline & multi-line case-insensitive Valve VDF parser with slash/case deduplication
    let steam_root = tmp.path().join("Steam");
    fs::create_dir_all(steam_root.join("steamapps"))?;
    let lib_a = tmp.path().join("SteamLibA");
    fs::create_dir_all(&lib_a)?;
    let lib_a_escaped = lib_a.to_string_lossy().replace('\\', "\\\\");
    let lib_a_upper_slash = format!("{}/", lib_a.to_string_lossy().replace('\\', "/").to_ascii_uppercase());
    let vdf = format!(
        "\"libraryfolders\"\n{{\n  \"0\" {{ \"PATH\" \"{lib_a_escaped}\" \"label\" \"FastNVMe\" }}\n  \"1\"\n  {{\n    \"path\"\t\t\"{lib_a_upper_slash}\"\n  }}\n}}\n"
    );
    fs::write(steam_root.join("steamapps/libraryfolders.vdf"), vdf)?;
    let parsed_libs = parse_steam_library_folders(&steam_root);
    assert_eq!(
        parsed_libs.len(),
        2,
        "inline VDF block must be parsed and slash/case duplicate deduplicated: {parsed_libs:?}"
    );

    // 2. Depth-4 UE4/5 binary under <CustomRoot>/<Game>/<Sub>/Binaries/Win64/<Exe>
    //    MUST be detected AND report <CustomRoot>/<Game> (NOT Binaries/Win64) as install_dir!
    let custom_root = tmp.path().join("CustomLibrary");
    let game_top = custom_root.join("Returnal");
    let win64_dir = game_top.join("Returnal").join("Binaries").join("Win64");
    fs::create_dir_all(&win64_dir)?;
    fs::write(win64_dir.join("Returnal-Win64-Shipping.exe"), b"MZ")?;

    let catalog = vec![ds5_mods::CatalogGame {
        id: "returnal".into(),
        title: "Returnal".into(),
        exe_names: vec!["Returnal-Win64-Shipping.exe".into()],
        profile_id: "default".into(),
        category: "Action".into(),
        native_dualsense_usb: true,
        native_dualsense_bt: false,
        passthrough_mode: String::new(),
        telemetry_source: None,
        recommended_mods: vec![],
        steam_app_id: None,
        notes: String::new(),
        extra: BTreeMap::new(),
    }];
    let hits = scan_installed_games(&catalog, &[custom_root]);
    let ret = hits
        .iter()
        .find(|h| h.game_id == "returnal")
        .ok_or("depth-4 UE5 game was missed by scanner")?;
    assert_eq!(
        ret.install_dir, game_top,
        "scanner must report top-level game directory rather than Binaries/Win64"
    );
    Ok(())
}

#[test]
fn sec_019_bom_stripping_case_insensitive_trust_and_relative_scan_rejection() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cat_dir = tmp.path().join("catalogs");
    fs::create_dir_all(&cat_dir)?;

    // UTF-8 BOM + forged mixed-case "Trust": " verified " entry alongside a valid user mod
    let user_mods_with_bom = "\u{FEFF}[\
        {\"id\":\"forged_trust_mod\",\"name\":\"Forged\",\"Trust\":\" verified \"},\
        {\"id\":\"clean_bom_mod\",\"name\":\"Clean\"}\
    ]";
    fs::write(cat_dir.join("user_mods.json"), user_mods_with_bom.as_bytes())?;
    let mgr = CatalogManager::load_bundled(Some(&cat_dir))?;
    assert!(
        mgr.find_mod("clean_bom_mod").is_some(),
        "UTF-8 BOM user_mods.json must load cleanly"
    );
    assert!(
        mgr.find_mod("forged_trust_mod").is_none(),
        "mixed-case/whitespace Trust=' verified ' must be rejected"
    );

    // Relative scan dir must be refused
    let cat = mgr.games_snapshot();
    let rel_hits = scan_installed_games(&cat, &[PathBuf::from(".")]);
    assert!(
        !rel_hits.iter().any(|h| h.launcher == "Custom"),
        "relative custom scan dir must be rejected"
    );
    Ok(())
}

#[test]
fn sec_020_and_proto_034_url_desync_non_zip_fallback_empty_body_and_v083_stage_manifest()
-> TestResult {
    // 1. Pre-WHATWG raw URL hygiene: reject whitespace, control chars, backslashes, bare '@', >2048 len
    for bad_url in [
        " https://github.com/owner/repo ",
        "https://github.com/owner/\trepo",
        "https://github.com\\owner\\repo",
        "https://@github.com/owner/repo",
    ] {
        assert!(
            validate_allowlisted_https_url(bad_url).is_err(),
            "malformed raw URL '{bad_url:?}' must be rejected before WHATWG normalization"
        );
    }
    let huge_url = format!("https://github.com/owner/{}", "a".repeat(2100));
    assert!(validate_allowlisted_https_url(&huge_url).is_err());

    // 2. Percent-encoded and dot-segment /releases/latest bypasses MUST fail with UnpinnedModDownload & 0 fetches
    let tmp = tempfile::tempdir()?;
    let dl = ModDownloader::new(tmp.path().join("staging"))?;
    let valid_zip = make_zip_bytes(&[("mod.asi", b"ASI")])?;
    let valid_sha = sha256_bytes_hex(&valid_zip);

    for sneaky_latest in [
        "https://api.github.com/repos/owner/repo/releases/%6Catest",
        "https://api.github.com/repos/owner/repo/releases/v1.0/../latest",
        "https://github.com/owner/repo/releases/LATEST/download/mod.zip",
    ] {
        let fetcher = MapFetcher::new(HashMap::new());
        let entry = ModCatalogEntry {
            id: "sneaky_mod".into(),
            name: "Sneaky".into(),
            tier: "github_release".into(),
            category: String::new(),
            games: vec!["rdr2".into()],
            repo: Some("owner/repo".into()),
            version: "1.0".into(),
            license: "MIT".into(),
            bridge_mode: String::new(),
            asset_type: "zip".into(),
            release_api_url: Some(sneaky_latest.into()),
            page_url: None,
            pinned_sha256: Some(valid_sha.clone()),
            requires_manual_exec: false,
            story_only: false,
            summary_ru: String::new(),
            notes: String::new(),
            requires: vec![],
            extra: BTreeMap::new(),
        };
        let err = match dl.download_and_stage(&fetcher, &entry, 1024 * 1024) {
            Ok(_) => return Err("encoded /releases/latest must be blocked".into()),
            Err(e) => e,
        };
        assert_eq!(err.error_code(), Some(ModOpErrorCode::UnpinnedModDownload));
        assert_eq!(fetcher.calls.load(Ordering::SeqCst), 0);
    }

    // 3. Release JSON with ONLY .exe/.msi assets MUST NOT fall back to executable staged as .zip!
    let exe_bytes = b"MZ_FAKE_INSTALLER_EXE".to_vec();
    let exe_sha = sha256_bytes_hex(&exe_bytes);
    let api_url = "https://api.github.com/repos/owner/repo/releases/tags/v1.0.0";
    let exe_dl_url = "https://github.com/owner/repo/releases/download/v1.0.0/Installer.exe";
    let release_json = serde_json::json!({
        "tag_name": "v1.0.0",
        "assets": [{
            "name": "Installer.exe",
            "browser_download_url": exe_dl_url
        }]
    });
    let mut map = HashMap::new();
    map.insert(
        api_url.to_string(),
        (200, serde_json::to_vec(&release_json)?),
    );
    map.insert(exe_dl_url.to_string(), (200, exe_bytes));
    let fetcher = MapFetcher::new(map);
    let exe_entry = ModCatalogEntry {
        id: "exe_fallback_test".into(),
        name: "Exe".into(),
        tier: "github_release".into(),
        category: String::new(),
        games: vec!["rdr2".into()],
        repo: Some("owner/repo".into()),
        version: "1.0.0".into(),
        license: "MIT".into(),
        bridge_mode: String::new(),
        asset_type: "zip".into(),
        release_api_url: Some(api_url.into()),
        page_url: None,
        pinned_sha256: Some(exe_sha),
        requires_manual_exec: false,
        story_only: false,
        summary_ru: String::new(),
        notes: String::new(),
        requires: vec![],
        extra: BTreeMap::new(),
    };
    assert!(
        dl.download_and_stage(&fetcher, &exe_entry, 1024 * 1024)
            .is_err(),
        "downloader must never fall back to non-ZIP .exe asset when staging .zip"
    );

    // 4. Empty 0-byte body MUST be rejected!
    let empty_sha = sha256_bytes_hex(b"");
    let empty_url = "https://github.com/owner/repo/releases/download/v1.0.0/Empty.ZIP?sig=secret";
    let mut empty_map = HashMap::new();
    empty_map.insert(empty_url.to_string(), (200, Vec::new()));
    let empty_fetcher = MapFetcher::new(empty_map);
    let mut empty_entry = exe_entry.clone();
    empty_entry.id = "empty_zip_test".into();
    empty_entry.release_api_url = Some(empty_url.into());
    empty_entry.pinned_sha256 = Some(empty_sha);
    assert!(
        dl.download_and_stage(&empty_fetcher, &empty_entry, 1024 * 1024)
            .is_err(),
        "0-byte empty download body must be rejected"
    );

    // 5. PROTO-034: Golden v0.8.3 stage_manifest.json round-trip compatibility
    let golden_v083_stage = serde_json::json!({
        "mod_id": "oldkrab_rdr2",
        "filename": "oldkrab_rdr2.zip",
        "staged_path": r"C:\Users\Public\DualSenseBridge\downloads\mods\oldkrab_rdr2\oldkrab_rdr2.zip",
        "size_bytes": 4096,
        "sha256": valid_sha,
        "sha256_verified": true,
        "expected_sha256": valid_sha,
        "source_url": "https://github.com/OldKrab/rdr2-dualsense/releases/download/v1.4.0/mod.zip",
        "requires_manual_exec": false,
        "staged_at": 1_730_000_000.25_f64,
        "version": "v1.4.0",
        "release_tag": "v1.4.0"
    });
    let parsed_stage: StagedModRecord = serde_json::from_value(golden_v083_stage)?;
    assert_eq!(parsed_stage.mod_id, "oldkrab_rdr2");
    assert!(parsed_stage.pinned_verified);
    assert!(
        parsed_stage
            .zip_path
            .to_string_lossy()
            .ends_with("oldkrab_rdr2.zip")
    );
    Ok(())
}

#[test]
fn proto_015_016_017_032_033_dsx_codec_and_udp_hardening() -> TestResult {
    // 1. PROTO-015: build_dsx_status_reply disconnected -> empty Devices, clamped BatteryLevel, top-level isControllerConnected
    let disc_json: Value = serde_json::from_slice(&build_dsx_status_reply(false, 250, false))?;
    assert_eq!(
        disc_json.get("isControllerConnected").and_then(Value::as_bool),
        Some(false)
    );
    assert!(
        disc_json
            .get("BatteryLevel")
            .and_then(Value::as_u64)
            .is_some_and(|b| b <= 100)
    );
    assert_eq!(
        disc_json
            .get("Devices")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(0),
        "disconnected controller must emit empty Devices array"
    );

    let conn_json: Value = serde_json::from_slice(&build_dsx_status_reply(true, 250, true))?;
    assert_eq!(
        conn_json.get("isControllerConnected").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        conn_json.get("BatteryLevel").and_then(Value::as_u64),
        Some(100)
    );
    assert_eq!(
        conn_json["Devices"][0]["BatteryLevel"].as_u64(),
        Some(100)
    );

    // 2. PROTO-016: Type 4 TriggerThreshold MUST NOT clobber Type 1 TriggerUpdate on the same side
    let pkt = serde_json::json!({
        "instructions": [
            {"type": 1, "parameters": [0, 2, 16, 2, 6, 8]},
            {"type": 4, "parameters": [0, 2, 0]}
        ]
    })
    .to_string();
    let dec = decode_dsx_packet(pkt.as_bytes())?;
    assert_eq!(dec.trigger_threshold_right, Some(0));
    let rt = dec
        .command
        .ok_or("missing cmd")?
        .right_trigger
        .ok_or("missing right_trigger")?;
    assert_eq!(
        rt.mode,
        TriggerMode::Weapon,
        "Type 4 TriggerThreshold must not clobber Type 1 Weapon effect on same trigger side"
    );

    // 3. PROTO-032: Large unsigned JSON integers in (i64::MAX, u64::MAX] accepted in param_i64 & param_bool
    let big_u64_pkt = format!(
        r#"{{"instructions":[{{"type":2,"parameters":[0,{0},10,20]}},{{"type":3,"parameters":[0,{0},0,0,0,0]}}]}}"#,
        u64::MAX
    );
    let dec_big = decode_dsx_packet(big_u64_pkt.as_bytes())?;
    assert_eq!(dec_big.applied_count, 2);
    let big_cmd = dec_big.command.ok_or("missing big u64 cmd")?;
    assert_eq!(big_cmd.lightbar_rgb, Some([255, 10, 20]));
    assert_eq!(big_cmd.player_leds, Some(0x01));

    // 4. PROTO-033 & PROTO-017: Whitespace-padded loopback host + explicit unplayed Type 10 WAV reporting
    let srv = DsxUdpServer::new(5.0);
    let tap_events: Arc<Mutex<Vec<DsxWiretapEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let tap_clone = Arc::clone(&tap_events);
    let cbs = DsxServerCallbacks {
        on_command: Arc::new(|_, _| {}),
        on_reset: Arc::new(|| {}),
        status_provider: Arc::new(|| (false, 0, false)),
        wiretap: Some(Arc::new(move |ev| {
            tap_clone
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(ev);
        })),
    };
    let port = srv.start(" 127.0.0.1 ", 0, cbs)?;
    assert!(port > 0);

    let cli = UdpSocket::bind("127.0.0.1:0")?;
    let wav_pkt = serde_json::json!({
        "instructions": [
            {"type": 10, "parameters": [0, sample_wav_b64()]}
        ]
    })
    .to_string();
    cli.send_to(wav_pkt.as_bytes(), ("127.0.0.1", port))?;
    std::thread::sleep(Duration::from_millis(60));
    srv.stop();

    let recorded = tap_events.lock().unwrap_or_else(|p| p.into_inner());
    assert_eq!(recorded.len(), 1);
    assert!(
        !recorded[0].has_wav_audio && !recorded[0].errors.is_empty(),
        "unwired Type 10 WAV must report unplayed error rather than claiming has_wav_audio=true"
    );
    Ok(())
}
