use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ds5_mods::catalog::{CatalogGame, ModCatalogEntry};
use ds5_mods::downloader::ModDownloader;
use ds5_mods::http_safe::{HttpFetcher, HttpResponse};
use ds5_mods::scanners::{parse_steam_library_folders, scan_installed_games};
use ds5_mods::ModsError;

#[derive(Default)]
struct CountingRefusalFetcher {
    calls: AtomicUsize,
}

impl HttpFetcher for CountingRefusalFetcher {
    fn get_bytes(&self, url: &str, _max_bytes: usize) -> Result<HttpResponse, ModsError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(ModsError::ModHub(format!(
            "UNEXPECTED_NETWORK_FETCH_SENTINEL: {url}"
        )))
    }
}

fn sample_entry(id: &str, tier: &str, api: Option<&str>, page: Option<&str>) -> ModCatalogEntry {
    ModCatalogEntry {
        id: id.into(),
        name: id.into(),
        tier: tier.into(),
        category: "mods".into(),
        games: vec!["cyberpunk2077".into()],
        repo: Some("owner/repo".into()),
        version: "1.0.0".into(),
        license: "MIT".into(),
        bridge_mode: "dsx_udp".into(),
        asset_type: "zip".into(),
        release_api_url: api.map(str::to_string),
        page_url: page.map(str::to_string),
        pinned_sha256: None,
        requires_manual_exec: false,
        story_only: false,
        summary_ru: String::new(),
        notes: String::new(),
        requires: Vec::new(),
        extra: BTreeMap::new(),
    }
}

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn w5_r1_sec002_blocks_unpinned_and_latest_regardless_of_tier() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dl = ModDownloader::new(tmp.path().join("staging"))?;
    let fetcher = CountingRefusalFetcher::default();

    // Non-github_release tier with /releases/latest and pinned_sha256: None MUST be rejected BEFORE fetch!
    let custom_latest = sample_entry(
        "evil_custom",
        "custom",
        Some("https://api.github.com/repos/owner/repo/releases/latest"),
        None,
    );
    let msg = match dl.download_and_stage(&fetcher, &custom_latest, 1024 * 1024) {
        Ok(_) => return Err("custom tier with /releases/latest must be rejected".into()),
        Err(e) => e.to_string(),
    };
    assert_eq!(
        fetcher.calls.load(Ordering::SeqCst),
        0,
        "SEC-002 must reject /releases/latest before any network fetch call"
    );
    assert!(
        msg.contains("SEC-002") || msg.contains("Unpinned") || msg.contains("pinned_sha256"),
        "expected SEC-002 error before fetcher call, got: {msg}"
    );

    let custom_unpinned = sample_entry(
        "evil_unpinned",
        "direct_zip",
        None,
        Some("https://github.com/owner/repo/releases/download/v1.0/mod.zip"),
    );
    let msg2 = match dl.download_and_stage(&fetcher, &custom_unpinned, 1024 * 1024) {
        Ok(_) => return Err("custom tier without pinned_sha256 must be rejected".into()),
        Err(e) => e.to_string(),
    };
    assert_eq!(
        fetcher.calls.load(Ordering::SeqCst),
        0,
        "SEC-002 must reject unpinned custom tier before any network fetch call"
    );
    assert!(
        msg2.contains("SEC-002") || msg2.contains("pinned_sha256"),
        "expected SEC-002 error before fetcher call, got: {msg2}"
    );
    Ok(())
}

#[test]
fn w5_r1_scanners_reject_unc_and_device_paths_before_fs_probe() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let steam_root = tmp.path().join("SteamRoot");
    let steamapps = steam_root.join("steamapps");
    let valid_lib = tmp.path().join("ValidSteamLib");
    std::fs::create_dir_all(&steamapps)?;
    std::fs::create_dir_all(&valid_lib)?;
    let valid_escaped = valid_lib.to_string_lossy().replace('\\', "\\\\");
    std::fs::write(
        steamapps.join("libraryfolders.vdf"),
        format!(
            "\"libraryfolders\"\n{{\n  \"0\" {{ \"path\" \"\\\\\\\\192.0.2.1\\\\attacker_share\" }}\n  \"1\"\n  {{\n    \"path\" \"\\\\\\\\?\\\\C:\\\\Windows\"\n  }}\n  \"2\" {{ \"PATH\" \"{valid_escaped}\" }}\n}}\n"
        ),
    )?;

    let t0 = Instant::now();
    let libs = parse_steam_library_folders(&steam_root);
    assert_eq!(
        libs,
        vec![steam_root.clone(), valid_lib],
        "UNC/device paths in both inline and multi-line VDF blocks must be rejected while valid inline library parses"
    );

    let games: Vec<CatalogGame> = Vec::new();
    let res = scan_installed_games(
        &games,
        &[
            PathBuf::from(r"\\192.0.2.1\share"),
            PathBuf::from(r"\\?\C:\Windows\System32"),
        ],
    );
    let elapsed = t0.elapsed();
    assert!(res.is_empty());
    assert!(
        elapsed < Duration::from_secs(2),
        "UNC/device paths must be rejected syntactically BEFORE any Win32/SMB FS probe (took {elapsed:?})"
    );
    Ok(())
}

#[test]
fn w5_4_f01_mod_page_and_repo_urls_reject_non_443_ports_and_dot_segments() -> TestResult {
    use ds5_mods::catalog::{resolve_mod_page_url, resolve_repo_page_url};

    let mut bad_port_3240 = sample_entry(
        "bad_port_3240",
        "custom",
        None,
        Some("https://github.com:3240/owner/repo"),
    );
    bad_port_3240.repo = None;
    assert!(
        resolve_mod_page_url(&bad_port_3240).is_none(),
        "resolve_mod_page_url must reject explicit port 3240"
    );

    let mut bad_port_8443 = sample_entry(
        "bad_port_8443",
        "custom",
        None,
        Some("https://github.com:8443/owner/repo"),
    );
    bad_port_8443.repo = None;
    assert!(
        resolve_mod_page_url(&bad_port_8443).is_none(),
        "resolve_mod_page_url must reject explicit non-443 port"
    );

    for bad_repo in ["../evil", "owner/..", "./repo", "owner/.", ".hidden/repo", "owner/repo."] {
        assert!(
            resolve_repo_page_url(bad_repo).is_none(),
            "resolve_repo_page_url must reject dot-segment repo '{bad_repo}'"
        );
    }
    assert_eq!(
        resolve_repo_page_url("owner/repo.rs").as_deref(),
        Some("https://github.com/owner/repo.rs/releases")
    );
    Ok(())
}

#[test]
fn w5_1_f01_reset_synced_catalogs_deletes_synced_files_and_preserves_user_overlays() -> TestResult {
    use ds5_mods::catalog::CatalogManager;

    let tmp = tempfile::tempdir()?;
    let cat_dir = tmp.path().join("catalogs");
    std::fs::create_dir_all(&cat_dir)?;
    std::fs::write(cat_dir.join("games_catalog.json"), "[]")?;
    std::fs::write(cat_dir.join("mods_catalog.json"), "[]")?;
    std::fs::write(cat_dir.join("games_catalog.json.tmp"), "[]")?;
    std::fs::write(cat_dir.join("mods_catalog.json.tmp"), "[]")?;
    std::fs::write(cat_dir.join("user_games.json"), "[]")?;
    std::fs::write(cat_dir.join("user_mods.json"), "[]")?;

    let removed = CatalogManager::reset_synced_catalogs(&cat_dir)?;
    assert_eq!(removed, 2);
    assert!(!cat_dir.join("games_catalog.json").exists());
    assert!(!cat_dir.join("mods_catalog.json").exists());
    assert!(!cat_dir.join("games_catalog.json.tmp").exists());
    assert!(!cat_dir.join("mods_catalog.json.tmp").exists());
    assert!(cat_dir.join("user_games.json").is_file());
    assert!(cat_dir.join("user_mods.json").is_file());
    Ok(())
}
