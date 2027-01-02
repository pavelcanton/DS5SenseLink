use std::collections::{BTreeMap, HashMap, HashSet};
use std::error::Error;
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use ds5_mods::{
    CatalogManager, DEFAULT_MAX_DOWNLOAD_BYTES, HttpFetcher, HttpResponse, MAX_BUNDLE_STEPS,
    ModCatalogEntry, ModDownloader, ModInstaller, ModOpErrorCode, ModsError, build_install_plan,
    build_install_plan_from_entries, is_entry_auto_downloadable, is_nexusmods_entry,
    sync_catalogs_from_github, validate_allowlisted_https_url,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

type TestResult = Result<(), Box<dyn Error>>;

fn make_zip_bytes(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for &(name, data) in entries {
            zw.start_file(name, opts)?;
            zw.write_all(data)?;
        }
        zw.finish()?;
    }
    Ok(cur.into_inner())
}

fn make_zip_file(path: &Path, entries: &[(&str, &[u8])]) -> TestResult {
    let bytes = make_zip_bytes(entries)?;
    fs::write(path, bytes)?;
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn synthetic_mod(
    id: &str,
    requires: Vec<&str>,
    api_url: Option<&str>,
    pin: Option<String>,
) -> ModCatalogEntry {
    ModCatalogEntry {
        id: id.into(),
        name: format!("Mod {id}"),
        tier: "github_release".into(),
        category: "Game Mod".into(),
        games: vec!["rdr2".into()],
        repo: Some(format!("owner/{id}")),
        version: "v1.0.0".into(),
        license: "MIT".into(),
        bridge_mode: "dsx_udp".into(),
        asset_type: "zip".into(),
        release_api_url: api_url.map(str::to_string),
        page_url: Some(format!("https://github.com/owner/{id}/releases/tag/v1.0.0")),
        pinned_sha256: pin,
        requires_manual_exec: false,
        story_only: false,
        summary_ru: String::new(),
        notes: String::new(),
        requires: requires.into_iter().map(str::to_string).collect(),
        extra: BTreeMap::new(),
    }
}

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

// =========================================================================
// 1. Updated Catalog Pins + NexusMods & Manual-Exec Safety Invariants
// =========================================================================

#[test]
fn synced_catalog_pins_preserve_manual_exec_and_nexus_invariants() -> TestResult {
    let mgr = CatalogManager::load_bundled(None)?;

    let inputnext = mgr
        .find_mod("osyka_inputnext")
        .ok_or("osyka_inputnext missing from bundled catalog")?;
    assert_eq!(inputnext.version, "v1.6.0");
    assert_eq!(
        inputnext.release_api_url.as_deref(),
        Some("https://api.github.com/repos/osyka-yuri/InputNext/releases/tags/v1.6.0")
    );
    assert_eq!(
        inputnext.page_url.as_deref(),
        Some("https://github.com/osyka-yuri/InputNext/releases/tag/v1.6.0")
    );
    assert_eq!(
        inputnext.pinned_sha256.as_deref(),
        Some("832613899e7b280b54e38a62ced0ba8aa814560e27fb9b23ce2c5e8f94bcf403")
    );
    assert!(
        inputnext.requires_manual_exec,
        "CRITICAL: osyka_inputnext must preserve requires_manual_exec=true"
    );
    assert!(!is_entry_auto_downloadable(&inputnext));

    let shvdn = mgr
        .find_mod("scripthookvdotnet")
        .ok_or("scripthookvdotnet missing from bundled catalog")?;
    assert_eq!(shvdn.version, "v3.7.0-nightly.223");
    assert_eq!(
        shvdn.release_api_url.as_deref(),
        Some(
            "https://api.github.com/repos/scripthookvdotnet/scripthookvdotnet-nightly/releases/tags/v3.7.0-nightly.223"
        )
    );
    assert_eq!(
        shvdn.page_url.as_deref(),
        Some(
            "https://github.com/scripthookvdotnet/scripthookvdotnet-nightly/releases/tag/v3.7.0-nightly.223"
        )
    );
    assert_eq!(
        shvdn.pinned_sha256.as_deref(),
        Some("dfe1beb049dd4ae0e662078280bfd84255e1495250e4c286d86a172bddc0c620")
    );
    assert!(!shvdn.requires_manual_exec);
    assert!(is_entry_auto_downloadable(&shvdn));

    for nexus_id in [
        "nexus_cp2077_4156",
        "nexus_rdr2_ps_icons",
        "nexus_skyrim_dsx",
    ] {
        let entry = mgr
            .find_mod(nexus_id)
            .ok_or_else(|| format!("missing nexus entry {nexus_id}"))?;
        assert!(
            entry.release_api_url.is_none(),
            "{nexus_id} must preserve release_api_url=null"
        );
        assert!(
            entry.requires_manual_exec,
            "{nexus_id} must preserve requires_manual_exec=true"
        );
        assert!(is_nexusmods_entry(&entry));
        assert!(!is_entry_auto_downloadable(&entry));
    }

    // Verify all `requires` links across the entire bundled catalog resolve cleanly without cycles!
    let empty = HashSet::new();
    for entry in mgr.mods_snapshot() {
        let plan = build_install_plan(&mgr, &entry.id, &empty)?;
        assert_eq!(plan.target_mod_id, entry.id);
        assert!(!plan.steps.is_empty());
        assert_eq!(
            plan.steps.last().map(|s| s.mod_id.as_str()),
            Some(entry.id.as_str())
        );
    }
    Ok(())
}

// =========================================================================
// 2. Real Catalog Topological Plans (RDR2, GTA V, InputNext, NexusMods)
// =========================================================================

#[test]
fn real_catalog_topological_plans_and_already_installed_skipping() -> TestResult {
    let mgr = CatalogManager::load_bundled(None)?;
    let empty = HashSet::new();

    // RDR2 OldKrab: ultimate_asi_loader -> oldkrab_rdr2_dualsense (both auto-installable)
    let rdr2_plan = build_install_plan(&mgr, "oldkrab_rdr2_dualsense", &empty)?;
    assert_eq!(
        rdr2_plan.step_mod_ids(),
        vec!["ultimate_asi_loader", "oldkrab_rdr2_dualsense"]
    );
    assert!(rdr2_plan.already_installed_deps.is_empty());
    assert!(!rdr2_plan.target_already_installed);
    assert!(!rdr2_plan.has_manual_steps);
    assert!(rdr2_plan.can_auto_install_all);
    assert!(rdr2_plan.story_only);
    assert!(!rdr2_plan.steps[0].is_target);
    assert!(rdr2_plan.steps[1].is_target);

    // Skipping already-installed prerequisite (case-insensitive)
    let mut installed = HashSet::new();
    installed.insert("ULTIMATE_ASI_LOADER".to_string());
    let rdr2_partial = mgr.build_install_plan("oldkrab_rdr2_dualsense", &installed)?;
    assert_eq!(rdr2_partial.step_mod_ids(), vec!["oldkrab_rdr2_dualsense"]);
    assert_eq!(
        rdr2_partial.already_installed_deps,
        vec!["ultimate_asi_loader"]
    );
    assert!(!rdr2_partial.target_already_installed);
    assert!(rdr2_partial.can_auto_install_all);

    // Target itself already installed too
    installed.insert("oldkrab_rdr2_dualsense".to_string());
    let rdr2_done = build_install_plan(&mgr, "oldkrab_rdr2_dualsense", &installed)?;
    assert!(rdr2_done.steps.is_empty());
    assert_eq!(
        rdr2_done.already_installed_deps,
        vec!["ultimate_asi_loader"]
    );
    assert!(rdr2_done.target_already_installed);

    // GTA V Legacy dualsense4GTA5: scripthookvdotnet, ultimate_asi_loader, then zelmer69_dualsense4gta5 (manual .rar)
    let gta_plan = build_install_plan(&mgr, "zelmer69_dualsense4gta5", &empty)?;
    assert_eq!(
        gta_plan.step_mod_ids(),
        vec![
            "scripthookvdotnet",
            "ultimate_asi_loader",
            "zelmer69_dualsense4gta5"
        ]
    );
    assert!(gta_plan.steps[0].can_auto_download);
    assert!(!gta_plan.steps[0].requires_manual_exec);
    assert!(gta_plan.steps[1].can_auto_download);
    assert!(!gta_plan.steps[1].requires_manual_exec);
    assert!(!gta_plan.steps[2].can_auto_download);
    assert!(gta_plan.steps[2].requires_manual_exec);
    assert!(!gta_plan.steps[2].is_nexusmods);
    assert!(gta_plan.has_manual_steps);
    assert!(!gta_plan.can_auto_install_all);
    assert!(gta_plan.story_only);

    // InputNext Skyrim SE requires osyka_inputnext (requires_manual_exec=true)
    let skyrim_plan = build_install_plan(&mgr, "osyka_inputnext_skyrim_se", &empty)?;
    assert_eq!(
        skyrim_plan.step_mod_ids(),
        vec!["osyka_inputnext", "osyka_inputnext_skyrim_se"]
    );
    assert!(skyrim_plan.steps[0].requires_manual_exec);
    assert!(!skyrim_plan.steps[0].can_auto_download);
    assert!(!skyrim_plan.steps[1].requires_manual_exec);
    assert!(skyrim_plan.steps[1].can_auto_download);
    assert!(skyrim_plan.has_manual_steps);
    assert!(!skyrim_plan.can_auto_install_all);

    // Once user installed osyka_inputnext manually, adapter becomes auto-installable!
    let mut with_sdk = HashSet::new();
    with_sdk.insert("osyka_inputnext".to_string());
    let skyrim_auto = build_install_plan(&mgr, "osyka_inputnext_skyrim_se", &with_sdk)?;
    assert_eq!(skyrim_auto.step_mod_ids(), vec!["osyka_inputnext_skyrim_se"]);
    assert_eq!(skyrim_auto.already_installed_deps, vec!["osyka_inputnext"]);
    assert!(!skyrim_auto.has_manual_steps);
    assert!(skyrim_auto.can_auto_install_all);

    // NexusMods step annotation
    let nexus_plan = build_install_plan(&mgr, "nexus_rdr2_ps_icons", &empty)?;
    assert_eq!(nexus_plan.steps.len(), 1);
    assert!(nexus_plan.steps[0].is_nexusmods);
    assert!(nexus_plan.steps[0].requires_manual_exec);
    assert!(!nexus_plan.steps[0].can_auto_download);
    assert!(nexus_plan.has_manual_steps);
    assert!(!nexus_plan.can_auto_install_all);
    Ok(())
}

// =========================================================================
// 3. Cycles, Diamonds, Unknown IDs, Zero-PII, and MAX_BUNDLE_STEPS = 16 Cap
// =========================================================================

#[test]
fn planner_rejects_cycles_unknown_deps_and_exceeding_16_step_cap() -> TestResult {
    let empty = HashSet::new();

    // 3a. Self-cycle: a -> a
    let self_cycle = vec![synthetic_mod("mod_a", vec!["mod_a"], None, None)];
    let err = build_install_plan_from_entries(&self_cycle, "mod_a", &empty)
        .err()
        .ok_or("expected self-cycle rejection")?;
    assert_eq!(err.error_code(), Some(ModOpErrorCode::DependencyCycle));
    match err {
        ModsError::DependencyCycle(chain) => assert_eq!(chain, vec!["mod_a", "mod_a"]),
        other => return Err(format!("expected DependencyCycle, got {other:?}").into()),
    }

    // 3b. Indirect 3-node cycle (case-insensitive): root -> a -> b -> c -> A
    let indirect_cycle = vec![
        synthetic_mod("root", vec!["mod_a"], None, None),
        synthetic_mod("mod_a", vec!["mod_b"], None, None),
        synthetic_mod("mod_b", vec!["mod_c"], None, None),
        synthetic_mod("mod_c", vec!["MOD_A"], None, None),
    ];
    let err = build_install_plan_from_entries(&indirect_cycle, "root", &empty)
        .err()
        .ok_or("expected indirect cycle rejection")?;
    assert_eq!(err.error_code(), Some(ModOpErrorCode::DependencyCycle));
    match err {
        ModsError::DependencyCycle(chain) => {
            assert_eq!(chain, vec!["mod_a", "mod_b", "mod_c", "mod_a"]);
        }
        other => return Err(format!("expected DependencyCycle, got {other:?}").into()),
    }

    // 3c. Diamond DAG deduplicates shared dependency cleanly: a -> [b, c], b -> d, c -> d
    let diamond = vec![
        synthetic_mod("mod_a", vec!["mod_b", "mod_c"], None, None),
        synthetic_mod("mod_b", vec!["mod_d"], None, None),
        synthetic_mod("mod_c", vec!["mod_d"], None, None),
        synthetic_mod("mod_d", vec![], None, None),
    ];
    let d_plan = build_install_plan_from_entries(&diamond, "mod_a", &empty)?;
    assert_eq!(
        d_plan.step_mod_ids(),
        vec!["mod_d", "mod_b", "mod_c", "mod_a"]
    );

    // 3d. Unknown target and unknown dependency + Zero-PII scrubbing on malformed target
    let err_missing_target = build_install_plan_from_entries(&diamond, "no_such_mod", &empty)
        .err()
        .ok_or("expected unknown target error")?;
    assert_eq!(err_missing_target.error_code(), Some(ModOpErrorCode::ModNotFound));

    let err_pii = build_install_plan_from_entries(
        &diamond,
        r"C:\Users\SecretAlice\evil_mod",
        &empty,
    )
    .err()
    .ok_or("expected invalid id error")?;
    assert_eq!(err_pii.error_code(), Some(ModOpErrorCode::ModNotFound));
    assert!(!err_pii.to_string().contains("SecretAlice"));

    let bad_dep = vec![synthetic_mod("mod_x", vec!["missing_dep"], None, None)];
    let err_missing_dep = build_install_plan_from_entries(&bad_dep, "mod_x", &empty)
        .err()
        .ok_or("expected unknown dependency error")?;
    assert_eq!(err_missing_dep.error_code(), Some(ModOpErrorCode::ModNotFound));

    // 3e. Exact MAX_BUNDLE_STEPS (16) chain succeeds; 17-step chain rejected with BundleTooLarge!
    let mut chain_16 = Vec::new();
    for i in 0..MAX_BUNDLE_STEPS {
        let req = if i == 0 {
            Vec::new()
        } else {
            vec![format!("step_{}", i - 1)]
        };
        let mut entry = synthetic_mod(&format!("step_{i}"), vec![], None, None);
        entry.requires = req;
        chain_16.push(entry);
    }
    let mgr_16 = CatalogManager::from_entries(Vec::new(), chain_16.clone())?;
    let plan_16 = build_install_plan(&mgr_16, &format!("step_{}", MAX_BUNDLE_STEPS - 1), &empty)?;
    assert_eq!(plan_16.steps.len(), MAX_BUNDLE_STEPS);
    assert_eq!(plan_16.steps[0].mod_id, "step_0");
    assert_eq!(
        plan_16.steps[MAX_BUNDLE_STEPS - 1].mod_id,
        format!("step_{}", MAX_BUNDLE_STEPS - 1)
    );

    let mut chain_17 = chain_16;
    let mut extra = synthetic_mod(&format!("step_{MAX_BUNDLE_STEPS}"), vec![], None, None);
    extra.requires = vec![format!("step_{}", MAX_BUNDLE_STEPS - 1)];
    chain_17.push(extra);
    let err_17 = build_install_plan_from_entries(
        &chain_17,
        &format!("step_{MAX_BUNDLE_STEPS}"),
        &empty,
    )
    .err()
    .ok_or("expected >16 step cap error")?;
    assert_eq!(err_17.error_code(), Some(ModOpErrorCode::BundleTooLarge));

    // 3f. 16-node cycle is STILL classified as DependencyCycle (not BundleTooLarge)!
    let mut cycle_16 = Vec::new();
    for i in 0..MAX_BUNDLE_STEPS {
        let next = (i + 1) % MAX_BUNDLE_STEPS;
        let mut entry = synthetic_mod(&format!("cyc_{i}"), vec![], None, None);
        entry.requires = vec![format!("cyc_{next}")];
        cycle_16.push(entry);
    }
    let err_cyc16 = build_install_plan_from_entries(&cycle_16, "cyc_0", &empty)
        .err()
        .ok_or("expected 16-node cycle error")?;
    assert_eq!(err_cyc16.error_code(), Some(ModOpErrorCode::DependencyCycle));
    Ok(())
}

// =========================================================================
// 4. Transactional Bundle Install & Reverse-Order Rollback (Fetcher + Zips)
// =========================================================================

#[test]
fn install_bundle_with_fetcher_commits_all_and_skips_already_installed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let game_dir = tmp.path().join("RDR2");
    fs::create_dir_all(&game_dir)?;
    fs::write(game_dir.join("dinput8.dll"), b"VANILLA_DINPUT8")?;

    let dep_zip = make_zip_bytes(&[
        ("dinput8.dll", b"ASI_LOADER_DLL"),
        ("scripts/asi_loader.ini", b"[Loader]\nEnabled=1\n"),
    ])?;
    let target_zip = make_zip_bytes(&[
        ("scripts/rdr2_dualsense.asi", b"OLDKRAB_ASI"),
        ("scripts/rdr2_dualsense.ini", b"[Triggers]\nStrength=7\n"),
    ])?;

    let dep_url = "https://github.com/owner/dep_loader/releases/download/v1.0.0/dep.zip";
    let target_url = "https://github.com/owner/target_mod/releases/download/v1.0.0/target.zip";
    let entries = vec![
        synthetic_mod("dep_loader", vec![], Some(dep_url), Some(sha256_hex(&dep_zip))),
        synthetic_mod(
            "target_mod",
            vec!["dep_loader"],
            Some(target_url),
            Some(sha256_hex(&target_zip)),
        ),
    ];

    let mut responses = HashMap::new();
    responses.insert(dep_url.to_string(), (200, dep_zip));
    responses.insert(target_url.to_string(), (200, target_zip));
    let fetcher = MapFetcher::new(responses);

    let dl = ModDownloader::new(tmp.path().join("staged"))?;
    let installer = ModInstaller::new(tmp.path().join("backups"))?;

    let plan = build_install_plan_from_entries(&entries, "target_mod", &installer.installed_mod_ids()?)?;
    assert_eq!(plan.step_mod_ids(), vec!["dep_loader", "target_mod"]);

    let report = installer.install_bundle_with_fetcher(
        &plan,
        "rdr2",
        &game_dir,
        &dl,
        &fetcher,
        DEFAULT_MAX_DOWNLOAD_BYTES,
    )?;
    assert_eq!(report.target_mod_id, "target_mod");
    assert_eq!(report.installed.len(), 2);
    assert_eq!(report.installed[0].mod_id, "dep_loader");
    assert_eq!(report.installed[1].mod_id, "target_mod");
    assert_eq!(report.installed[0].manifest.game_id, "rdr2");
    assert_eq!(report.installed[1].manifest.game_id, "rdr2");
    assert_eq!(fs::read(game_dir.join("dinput8.dll"))?, b"ASI_LOADER_DLL");
    assert_eq!(fs::read(game_dir.join("scripts/rdr2_dualsense.asi"))?, b"OLDKRAB_ASI");

    // Re-planning with installed_mod_ids() skips both cleanly -> no-op bundle install!
    let installed_ids = installer.installed_mod_ids()?;
    let rerun_plan = build_install_plan_from_entries(&entries, "target_mod", &installed_ids)?;
    assert!(rerun_plan.steps.is_empty());
    assert_eq!(rerun_plan.already_installed_deps, vec!["dep_loader"]);
    assert!(rerun_plan.target_already_installed);
    let noop_report = installer.install_bundle_with_fetcher(
        &rerun_plan,
        "rdr2",
        &game_dir,
        &dl,
        &fetcher,
        DEFAULT_MAX_DOWNLOAD_BYTES,
    )?;
    assert!(noop_report.installed.is_empty());
    assert_eq!(noop_report.skipped_already_installed, vec!["dep_loader"]);
    Ok(())
}

#[test]
fn install_bundle_with_fetcher_rolls_back_in_reverse_order_on_step_k_sha256_or_install_failure()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let game_dir = tmp.path().join("GameRoot");
    fs::create_dir_all(&game_dir)?;
    fs::write(game_dir.join("dinput8.dll"), b"VANILLA_ORIG")?;

    // 3-step chain where step 0 and step 1 BOTH overwrite dinput8.dll + create unique files!
    let z0 = make_zip_bytes(&[("dinput8.dll", b"STEP_0_DLL"), ("step0.ini", b"0")])?;
    let z1 = make_zip_bytes(&[("dinput8.dll", b"STEP_1_DLL"), ("step1.ini", b"1")])?;
    let z2_bad_bytes = make_zip_bytes(&[("step2.asi", b"TAMPERED_PAYLOAD")])?;

    let u0 = "https://github.com/owner/s0/releases/download/v1.0/s0.zip";
    let u1 = "https://github.com/owner/s1/releases/download/v1.0/s1.zip";
    let u2 = "https://github.com/owner/s2/releases/download/v1.0/s2.zip";

    // Wrong SHA-256 pin for step 2 -> step 0 & step 1 install, step 2 fails SHA-256 -> reverse rollback!
    let entries_bad_sha = vec![
        synthetic_mod("step_0", vec![], Some(u0), Some(sha256_hex(&z0))),
        synthetic_mod("step_1", vec!["step_0"], Some(u1), Some(sha256_hex(&z1))),
        synthetic_mod("step_2", vec!["step_1"], Some(u2), Some("a".repeat(64))),
    ];
    let mut responses = HashMap::new();
    responses.insert(u0.to_string(), (200, z0.clone()));
    responses.insert(u1.to_string(), (200, z1.clone()));
    responses.insert(u2.to_string(), (200, z2_bad_bytes));
    let fetcher = MapFetcher::new(responses);

    let dl = ModDownloader::new(tmp.path().join("staged_sha"))?;
    let installer = ModInstaller::new(tmp.path().join("backups_sha"))?;
    let plan = build_install_plan_from_entries(&entries_bad_sha, "step_2", &HashSet::new())?;

    let err = installer
        .install_bundle_with_fetcher(
            &plan,
            "rdr2",
            &game_dir,
            &dl,
            &fetcher,
            DEFAULT_MAX_DOWNLOAD_BYTES,
        )
        .err()
        .ok_or("expected bundle failure on step 2 SHA-256 mismatch")?;

    let failure = err
        .bundle_failure()
        .ok_or("expected BundleFailureReport payload")?;
    assert_eq!(failure.target_mod_id, "step_2");
    assert_eq!(failure.failed_mod_id, "step_2");
    assert_eq!(failure.step_index, 2);
    assert!(failure.rollback_complete);
    assert!(failure.rollback_errors.is_empty());
    // Exact reverse order: step_1 rolled back first, then step_0!
    assert_eq!(failure.rolled_back_mod_ids, vec!["step_1", "step_0"]);
    assert!(failure.cause.contains("SHA-256 mismatch"));

    // Game directory must be 100% restored to exact vanilla state with zero half-installed mods!
    assert_eq!(fs::read(game_dir.join("dinput8.dll"))?, b"VANILLA_ORIG");
    assert!(!game_dir.join("step0.ini").exists());
    assert!(!game_dir.join("step1.ini").exists());
    assert!(installer.list_installed()?.is_empty());

    // Now test step 2 failing during ZIP install (corrupt non-ZIP bytes whose SHA-256 DOES match pin!)
    let corrupt_zip = b"NOT_A_VALID_ZIP_ARCHIVE".to_vec();
    let entries_corrupt = vec![
        synthetic_mod("step_0", vec![], Some(u0), Some(sha256_hex(&z0))),
        synthetic_mod("step_1", vec!["step_0"], Some(u1), Some(sha256_hex(&z1))),
        synthetic_mod(
            "step_2",
            vec!["step_1"],
            Some(u2),
            Some(sha256_hex(&corrupt_zip)),
        ),
    ];
    let mut responses2 = HashMap::new();
    responses2.insert(u0.to_string(), (200, z0));
    responses2.insert(u1.to_string(), (200, z1));
    responses2.insert(u2.to_string(), (200, corrupt_zip));
    let fetcher2 = MapFetcher::new(responses2);
    let plan2 = build_install_plan_from_entries(&entries_corrupt, "step_2", &HashSet::new())?;

    let err2 = installer
        .install_bundle_with_fetcher(
            &plan2,
            "rdr2",
            &game_dir,
            &dl,
            &fetcher2,
            DEFAULT_MAX_DOWNLOAD_BYTES,
        )
        .err()
        .ok_or("expected bundle failure on step 2 corrupt zip")?;
    let failure2 = err2
        .bundle_failure()
        .ok_or("expected BundleFailureReport for corrupt zip")?;
    assert_eq!(failure2.step_index, 2);
    assert_eq!(failure2.rolled_back_mod_ids, vec!["step_1", "step_0"]);
    assert!(failure2.rollback_complete);
    assert_eq!(fs::read(game_dir.join("dinput8.dll"))?, b"VANILLA_ORIG");
    assert!(!game_dir.join("step0.ini").exists());
    assert!(!game_dir.join("step1.ini").exists());
    assert!(installer.list_installed()?.is_empty());
    Ok(())
}

#[test]
fn install_bundle_refuses_manual_and_nexus_without_network_or_disk_mutation() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let game_dir = tmp.path().join("GTA5");
    fs::create_dir_all(&game_dir)?;
    fs::write(game_dir.join("GTA5.exe"), b"MZ")?;

    let mgr = CatalogManager::load_bundled(None)?;
    let dl = ModDownloader::new(tmp.path().join("staged"))?;
    let installer = ModInstaller::new(tmp.path().join("backups"))?;
    let fetcher = MapFetcher::new(HashMap::new());

    // 1. GTA V dualsense4GTA5 has 2 auto deps + manual .rar target -> refused before ANY network call!
    let gta_plan = build_install_plan(&mgr, "zelmer69_dualsense4gta5", &HashSet::new())?;
    let err = installer
        .install_bundle_with_fetcher(
            &gta_plan,
            "gta5_legacy",
            &game_dir,
            &dl,
            &fetcher,
            DEFAULT_MAX_DOWNLOAD_BYTES,
        )
        .err()
        .ok_or("expected ManualStepRequired for GTA V .rar bundle")?;
    assert_eq!(err.error_code(), Some(ModOpErrorCode::ManualStepRequired));
    assert_eq!(
        fetcher.calls.load(Ordering::SeqCst),
        0,
        "must not hit network when plan contains manual_exec step"
    );
    let rep = err.bundle_failure().ok_or("expected BundleFailureReport")?;
    assert_eq!(rep.failed_mod_id, "zelmer69_dualsense4gta5");
    assert_eq!(rep.step_index, 2);
    assert!(rep.rolled_back_mod_ids.is_empty());
    assert!(rep.rollback_complete);

    // 2. NexusMods entry via fetcher -> refused before ANY network call!
    let nexus_plan = build_install_plan(&mgr, "nexus_rdr2_ps_icons", &HashSet::new())?;
    let err_nx = installer
        .install_bundle_with_fetcher(
            &nexus_plan,
            "rdr2",
            &game_dir,
            &dl,
            &fetcher,
            DEFAULT_MAX_DOWNLOAD_BYTES,
        )
        .err()
        .ok_or("expected ManualStepRequired for NexusMods bundle")?;
    assert_eq!(err_nx.error_code(), Some(ModOpErrorCode::ManualStepRequired));
    assert_eq!(fetcher.calls.load(Ordering::SeqCst), 0);

    // 3. osyka_inputnext_skyrim_se with osyka_inputnext (requires_manual_exec=true) via local zips -> refused!
    let skyrim_plan = build_install_plan(&mgr, "osyka_inputnext_skyrim_se", &HashSet::new())?;
    let dummy_zip = tmp.path().join("dummy.zip");
    make_zip_file(&dummy_zip, &[("foo.txt", b"bar")])?;
    let mut zips = HashMap::new();
    zips.insert("osyka_inputnext".to_string(), dummy_zip.clone());
    zips.insert("osyka_inputnext_skyrim_se".to_string(), dummy_zip);
    let err_sdk = installer
        .install_bundle_from_zips(&skyrim_plan, "skyrim_se", &game_dir, &zips)
        .err()
        .ok_or("expected ManualStepRequired for manual companion SDK zip")?;
    assert_eq!(err_sdk.error_code(), Some(ModOpErrorCode::ManualStepRequired));
    assert!(installer.list_installed()?.is_empty());
    Ok(())
}

#[test]
fn install_bundle_from_zips_supports_local_nexus_zip_and_rolls_back_on_mid_bundle_error()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let game_dir = tmp.path().join("RDR2");
    fs::create_dir_all(&game_dir)?;
    fs::write(game_dir.join("dinput8.dll"), b"VANILLA")?;

    let mgr = CatalogManager::load_bundled(None)?;
    let installer = ModInstaller::new(tmp.path().join("backups"))?;

    // 1. Mid-bundle failure with install_bundle_from_zips: step 0 valid, step 1 missing zip -> rollback step 0!
    let rdr2_plan = build_install_plan(&mgr, "oldkrab_rdr2_dualsense", &HashSet::new())?;
    let z_asi = tmp.path().join("asi.zip");
    make_zip_file(&z_asi, &[("dinput8.dll", b"ASI_V10"), ("asi.txt", b"ok")])?;
    let mut partial_zips = HashMap::new();
    partial_zips.insert("ULTIMATE_ASI_LOADER".to_string(), z_asi.clone());

    let err = installer
        .install_bundle_from_zips(&rdr2_plan, "rdr2", &game_dir, &partial_zips)
        .err()
        .ok_or("expected failure when second zip is missing")?;
    assert_eq!(err.error_code(), Some(ModOpErrorCode::ModNotStaged));
    let fail = err.bundle_failure().ok_or("expected BundleFailureReport")?;
    assert_eq!(fail.step_index, 1);
    assert_eq!(fail.failed_mod_id, "oldkrab_rdr2_dualsense");
    assert_eq!(fail.rolled_back_mod_ids, vec!["ultimate_asi_loader"]);
    assert!(fail.rollback_complete);
    assert_eq!(fs::read(game_dir.join("dinput8.dll"))?, b"VANILLA");
    assert!(!game_dir.join("asi.txt").exists());
    assert!(installer.list_installed()?.is_empty());

    // 2. Full local-ZIP bundle succeeds when both ZIPs provided
    let z_oldkrab = tmp.path().join("oldkrab.zip");
    make_zip_file(&z_oldkrab, &[("scripts/oldkrab.asi", b"OK_MOD")])?;
    partial_zips.insert("oldkrab_rdr2_dualsense".to_string(), z_oldkrab);
    let ok = installer.install_bundle_from_zips(&rdr2_plan, "rdr2", &game_dir, &partial_zips)?;
    assert_eq!(ok.installed.len(), 2);
    assert_eq!(fs::read(game_dir.join("dinput8.dll"))?, b"ASI_V10");
    assert_eq!(fs::read(game_dir.join("scripts/oldkrab.asi"))?, b"OK_MOD");

    // 3. User-provided local NexusMods .zip installs safely via install_bundle_from_zips; missing zip rejected!
    let nexus_plan = build_install_plan(&mgr, "nexus_rdr2_ps_icons", &installer.installed_mod_ids()?)?;
    let err_no_nx_zip = installer
        .install_bundle_from_zips(&nexus_plan, "rdr2", &game_dir, &HashMap::new())
        .err()
        .ok_or("expected ManualStepRequired when NexusMods local zip is absent")?;
    assert_eq!(
        err_no_nx_zip.error_code(),
        Some(ModOpErrorCode::ManualStepRequired)
    );

    let z_nx = tmp.path().join("ps_icons.zip");
    make_zip_file(&z_nx, &[("lml/ps_icons.ytd", b"PS_ICONS")])?;
    let mut nx_map = HashMap::new();
    nx_map.insert("nexus_rdr2_ps_icons".to_string(), z_nx);
    let nx_ok = installer.install_bundle_from_zips(&nexus_plan, "rdr2", &game_dir, &nx_map)?;
    assert_eq!(nx_ok.installed.len(), 1);
    assert_eq!(fs::read(game_dir.join("lml/ps_icons.ytd"))?, b"PS_ICONS");
    Ok(())
}

#[test]
fn rollback_reports_incomplete_when_earlier_backup_is_corrupted_mid_bundle() -> TestResult {
    struct SabotagingFetcher {
        u0: String,
        z0: Vec<u8>,
        backups_root: PathBuf,
    }
    impl HttpFetcher for SabotagingFetcher {
        fn get_bytes(&self, url: &str, _max_bytes: usize) -> Result<HttpResponse, ModsError> {
            validate_allowlisted_https_url(url)?;
            if url == self.u0 {
                return Ok(HttpResponse {
                    status: 200,
                    final_url: url.to_string(),
                    body: self.z0.clone(),
                });
            }
            // Corrupt step_0's vanilla backup right before failing step_1!
            if let Ok(entries) = fs::read_dir(&self.backups_root) {
                for ent in entries.flatten() {
                    let bak = ent.path().join("files/dinput8.dll");
                    if bak.is_file() {
                        let _ = fs::write(&bak, b"CORRUPTED_BACKUP_BYTES");
                    }
                }
            }
            Ok(HttpResponse {
                status: 500,
                final_url: url.to_string(),
                body: Vec::new(),
            })
        }
    }

    let tmp = tempfile::tempdir()?;
    let game_dir = tmp.path().join("GameSabotage");
    let backups_dir = tmp.path().join("backups");
    fs::create_dir_all(&game_dir)?;
    fs::write(game_dir.join("dinput8.dll"), b"VANILLA_SAFE")?;

    let z0 = make_zip_bytes(&[("dinput8.dll", b"MOD_0")])?;
    let u0 = "https://github.com/owner/s0/releases/download/v1.0/s0.zip";
    let u1 = "https://github.com/owner/s1/releases/download/v1.0/s1.zip";
    let entries = vec![
        synthetic_mod("step_0", vec![], Some(u0), Some(sha256_hex(&z0))),
        synthetic_mod("step_1", vec!["step_0"], Some(u1), Some("b".repeat(64))),
    ];
    let plan = build_install_plan_from_entries(&entries, "step_1", &HashSet::new())?;

    let dl = ModDownloader::new(tmp.path().join("staged"))?;
    let installer = ModInstaller::new(&backups_dir)?;
    let fetcher = SabotagingFetcher {
        u0: u0.to_string(),
        z0,
        backups_root: backups_dir,
    };

    let err = installer
        .install_bundle_with_fetcher(
            &plan,
            "rdr2",
            &game_dir,
            &dl,
            &fetcher,
            DEFAULT_MAX_DOWNLOAD_BYTES,
        )
        .err()
        .ok_or("expected failure at step 1")?;
    let fail = err.bundle_failure().ok_or("expected BundleFailureReport")?;
    assert_eq!(fail.step_index, 1);
    assert!(!fail.rollback_complete);
    assert_eq!(fail.rollback_errors.len(), 1);
    assert!(fail.rolled_back_mod_ids.is_empty());
    assert!(fail.to_string().contains("complete=false"));
    Ok(())
}

#[test]
fn upstream_catalog_sync_supports_rust_v1_and_main_ports_rust_fallbacks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let rust_v1_g = "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/rust-v1/ports/rust/assets/data/games_catalog.json";
    let rust_v1_m = "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/rust-v1/ports/rust/assets/data/mods_catalog.json";

    let mut responses = HashMap::new();
    responses.insert(rust_v1_g.to_string(), (200, b"[]".to_vec()));
    responses.insert(rust_v1_m.to_string(), (200, b"[]".to_vec()));
    let fetcher = MapFetcher::new(responses);

    let rep = sync_catalogs_from_github(&fetcher, &tmp.path().join("sync_rust_v1"))?;
    assert!(rep.used_fallback_path);
    assert!(rep.games_updated && rep.mods_updated);

    let main_ports_g = "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/ports/rust/assets/data/games_catalog.json";
    let main_ports_m = "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/ports/rust/assets/data/mods_catalog.json";
    let mut responses2 = HashMap::new();
    responses2.insert(main_ports_g.to_string(), (200, b"[]".to_vec()));
    responses2.insert(main_ports_m.to_string(), (200, b"[]".to_vec()));
    let fetcher2 = MapFetcher::new(responses2);

    let rep2 = sync_catalogs_from_github(&fetcher2, &tmp.path().join("sync_main_ports"))?;
    assert!(rep2.used_fallback_path);
    assert!(rep2.games_updated && rep2.mods_updated);
    Ok(())
}
