use std::collections::{BTreeMap, HashMap, VecDeque};
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{Cursor, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ds5_mods::catalog::{
    CatalogGame, CatalogManager, ModCatalogEntry, sync_catalogs_from_github,
};
use ds5_mods::downloader::{ModDownloader, StagedModRecord};
use ds5_mods::dsx_udp::{
    DatagramIo, DsxAudioSink, DsxServerCallbacks, DsxUdpServer, DsxWiretapEvent,
};
use ds5_mods::error::{ModOpErrorCode, ModsError};
use ds5_mods::http_safe::{
    HttpFetcher, HttpResponse, RawHttpHop, RawHttpTransport, SafeRustlsFetcher,
    SsrfSafeDnsResolver, validate_allowlisted_https_url,
};
use ds5_mods::installer::{ModInstaller, PendingTxRecord};
use ds5_mods::scanners::{
    parse_epic_installed_dirs_from_manifest, parse_steam_library_folders, scan_installed_games,
    scan_installed_games_with_env,
};
use reqwest::dns::{Name, Resolve};
use serde_json::json;
use url::Url;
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

#[derive(Default)]
struct NotifyWake {
    notified: Mutex<bool>,
    cvar: Condvar,
}

impl std::task::Wake for NotifyWake {
    fn wake(self: Arc<Self>) {
        let mut g = self.notified.lock().unwrap_or_else(|p| p.into_inner());
        *g = true;
        self.cvar.notify_all();
    }
}

fn block_on_resolving(mut fut: reqwest::dns::Resolving) -> Result<Vec<SocketAddr>, String> {
    let notify = Arc::new(NotifyWake::default());
    let waker: Waker = Arc::clone(&notify).into();
    let mut cx = Context::from_waker(&waker);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(addrs)) => return Ok(addrs.collect()),
            Poll::Ready(Err(e)) => return Err(e.to_string()),
            Poll::Pending => {
                let g = notify.notified.lock().unwrap_or_else(|p| p.into_inner());
                let (mut g2, _) = notify
                    .cvar
                    .wait_timeout_while(g, Duration::from_millis(50), |n| !*n)
                    .unwrap_or_else(|p| p.into_inner());
                *g2 = false;
            }
        }
    }
}

struct DictFetcher {
    map: HashMap<String, (u16, Vec<u8>, String)>,
}

impl HttpFetcher for DictFetcher {
    fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<HttpResponse, ModsError> {
        validate_allowlisted_https_url(url)?;
        if let Some((status, body, final_url)) = self.map.get(url) {
            if body.len() > max_bytes {
                return Err(ModsError::ModHub("exceeds max_bytes".into()));
            }
            return Ok(HttpResponse {
                status: *status,
                final_url: final_url.clone(),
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

struct UnreachableTransport;

impl RawHttpTransport for UnreachableTransport {
    fn send_get(&self, _url: &Url, _remaining: Duration) -> Result<RawHttpHop, ModsError> {
        Err(ModsError::Io("unreachable transport hop".into()))
    }
}

// =========================================================================
// 4. scanners.rs — Multi-Launcher Env Seam, Epic, VDF Comments/Escapes, Layouts
// =========================================================================

#[test]
fn law7_scanners_multi_launcher_epic_vdf_escapes_and_engine_layouts() -> TestResult {
    let tmp = tempfile::tempdir()?;

    // 1. Steam root + VDF with comments, escapes, unquoted tokens, and bare drive-like entries
    let steam_root = tmp.path().join("FakeSteam");
    fs::create_dir_all(steam_root.join("steamapps/common/Cyberpunk 2077/bin/x64"))?;
    fs::write(
        steam_root.join("steamapps/common/Cyberpunk 2077/bin/x64/Cyberpunk2077.exe"),
        b"MZ",
    )?;
    let extra_steam = tmp.path().join("SteamLibH");
    fs::create_dir_all(
        extra_steam.join("steamapps/common/Hogwarts Legacy/Phoenix/Binaries/Win64"),
    )?;
    fs::write(
        extra_steam
            .join("steamapps/common/Hogwarts Legacy/Phoenix/Binaries/Win64/HogwartsLegacy.exe"),
        b"MZ",
    )?;
    let escaped_extra = extra_steam.to_string_lossy().replace('\\', "\\\\");
    let vdf_text = format!(
        "// Valve KeyValues comment\n\"libraryfolders\"\n{{\n  barekey \"ignored\\n\\t\\x\\\"val\"\n  \"0\" {{ \"path\" \"{escaped_extra}\" }}\n}}\n"
    );
    fs::write(steam_root.join("steamapps/libraryfolders.vdf"), vdf_text)?;

    // 2. Epic LauncherInstalled.dat manifest
    let epic_game = tmp.path().join("EpicReturnal");
    fs::create_dir_all(epic_game.join("Returnal/Binaries/Win64"))?;
    fs::write(
        epic_game.join("Returnal/Binaries/Win64/Returnal.exe"),
        b"MZ",
    )?;
    let epic_manifest = tmp.path().join("LauncherInstalled.dat");
    fs::write(
        &epic_manifest,
        serde_json::to_vec(&json!({
            "InstallationList": [
                {"InstallLocation": epic_game.to_string_lossy()},
                {"InstallLocation": epic_game.to_string_lossy()},
                {"InstallLocation": r"\\192.0.2.1\bad_unc"}
            ]
        }))?,
    )?;
    assert_eq!(
        parse_epic_installed_dirs_from_manifest(&epic_manifest).len(),
        1
    );
    assert!(parse_epic_installed_dirs_from_manifest(&PathBuf::from("relative.dat")).is_empty());

    // 3. Simulated drive base (XboxGames + GOG Galaxy) + Custom direct root layouts
    let fake_drive = tmp.path().join("FakeDriveM");
    fs::create_dir_all(fake_drive.join("XboxGames/ForzaHorizon5/Content"))?;
    fs::write(
        fake_drive.join("XboxGames/ForzaHorizon5/Content/ForzaHorizon5.exe"),
        b"MZ",
    )?;

    let custom_direct_ue = tmp.path().join("DirectUEGame");
    fs::create_dir_all(custom_direct_ue.join("Sub/Binaries/Win64"))?;
    fs::write(custom_direct_ue.join("Sub/Binaries/Win64/DirectUE.exe"), b"MZ")?;

    let custom_direct_bin = tmp.path().join("DirectBinGame");
    fs::create_dir_all(custom_direct_bin.join("bin/x64"))?;
    fs::write(custom_direct_bin.join("bin/x64/DirectBin.exe"), b"MZ")?;

    let custom_xbox = tmp.path().join("CustomXboxRoot");
    fs::create_dir_all(custom_xbox.join("Starfield/Content"))?;
    fs::write(custom_xbox.join("Starfield/Content/Starfield.exe"), b"MZ")?;

    let mk_game = |id: &str, exe: &str| CatalogGame {
        id: id.into(),
        title: id.into(),
        exe_names: vec![exe.into()],
        profile_id: "default".into(),
        category: String::new(),
        native_dualsense_usb: false,
        native_dualsense_bt: false,
        passthrough_mode: String::new(),
        telemetry_source: None,
        recommended_mods: vec![],
        steam_app_id: None,
        notes: String::new(),
        extra: BTreeMap::new(),
    };
    let catalog = vec![
        mk_game("cp2077", "Cyberpunk2077.exe"),
        mk_game("hogwarts", "HogwartsLegacy.exe"),
        mk_game("returnal", "Returnal.exe"),
        mk_game("fh5", "ForzaHorizon5.exe"),
        mk_game("direct_ue", "DirectUE.exe"),
        mk_game("direct_bin", "DirectBin.exe"),
        mk_game("starfield", "Starfield.exe"),
    ];

    // Empty catalog returns empty immediately
    assert!(scan_installed_games_with_env(&[], &[], &[], None, &[]).is_empty());

    let detected = scan_installed_games_with_env(
        &catalog,
        &[
            custom_direct_ue.clone(),
            custom_direct_bin.clone(),
            custom_xbox.clone(),
        ],
        std::slice::from_ref(&steam_root),
        Some(&epic_manifest),
        std::slice::from_ref(&fake_drive),
    );
    assert_eq!(
        detected.len(),
        7,
        "expected all 7 games detected: {detected:?}"
    );

    let check_dir = |gid: &str, expected: &Path| -> TestResult {
        let hit = detected
            .iter()
            .find(|d| d.game_id == gid)
            .ok_or_else(|| format!("missing {gid}"))?;
        assert_eq!(hit.install_dir, expected, "wrong install_dir for {gid}");
        Ok(())
    };
    check_dir("cp2077", &steam_root.join("steamapps/common/Cyberpunk 2077"))?;
    check_dir("hogwarts", &extra_steam.join("steamapps/common/Hogwarts Legacy"))?;
    check_dir("returnal", &epic_game)?;
    check_dir("fh5", &fake_drive.join("XboxGames/ForzaHorizon5"))?;
    check_dir("direct_ue", &custom_direct_ue)?;
    check_dir("direct_bin", &custom_direct_bin)?;
    check_dir("starfield", &custom_xbox.join("Starfield"))?;

    let _ = parse_steam_library_folders(&tmp.path().join("NoSuchSteam"));
    Ok(())
}

// =========================================================================
// 5. dsx_udp.rs — Audio Sink, Sticky TTL, IPv6, Rate Limiter, Reset & Rejects
// =========================================================================

#[test]
fn law7_dsx_udp_audio_sink_ipv6_rate_limit_sticky_ttl_and_reset() -> TestResult {
    let srv = DsxUdpServer::default();
    let bad_ttl_srv = DsxUdpServer::new(f64::NAN);
    assert!((bad_ttl_srv.status().ttl_seconds - 5.0).abs() < f64::EPSILON);

    assert!(srv.set_ttl_seconds(-1.0).is_err());
    assert!(srv.set_ttl_seconds(f64::INFINITY).is_err());
    assert!(srv.set_ttl_seconds(100_000.0).is_err());
    srv.set_ttl_seconds(0.0)?; // sticky TTL -> None

    let observed_ttls: Arc<Mutex<Vec<Option<f64>>>> = Arc::new(Mutex::new(Vec::new()));
    let reset_count = Arc::new(AtomicUsize::new(0));
    let wiretap_log: Arc<Mutex<Vec<DsxWiretapEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let audio_calls = Arc::new(AtomicUsize::new(0));
    let fail_audio = Arc::new(AtomicBool::new(false));

    let ttls_c = Arc::clone(&observed_ttls);
    let rst_c = Arc::clone(&reset_count);
    let tap_c = Arc::clone(&wiretap_log);
    let aud_c = Arc::clone(&audio_calls);
    let fail_c = Arc::clone(&fail_audio);

    let make_cbs = || DsxServerCallbacks {
        on_command: Arc::new({
            let ttls_c = Arc::clone(&ttls_c);
            move |_, ttl| {
                ttls_c.lock().unwrap_or_else(|p| p.into_inner()).push(ttl);
            }
        }),
        on_reset: Arc::new({
            let rst_c = Arc::clone(&rst_c);
            move || {
                rst_c.fetch_add(1, Ordering::SeqCst);
            }
        }),
        status_provider: Arc::new(|| (true, 80, true)),
        wiretap: Some(Arc::new({
            let tap_c = Arc::clone(&tap_c);
            move |ev| {
                tap_c.lock().unwrap_or_else(|p| p.into_inner()).push(ev);
            }
        })),
    };

    let audio_sink: DsxAudioSink = Arc::new(move |bytes| {
        aud_c.fetch_add(bytes.len(), Ordering::SeqCst);
        if fail_c.load(Ordering::SeqCst) {
            Err(r"audio sink error at C:\Users\SecretUser\audio.wav".into())
        } else {
            Ok(())
        }
    });

    let port = srv.start_with_audio("127.0.0.1", 0, make_cbs(), Some(audio_sink))?;
    let cli = UdpSocket::bind("127.0.0.1:0")?;

    let wav_b64 = STANDARD.encode(b"RAW_PCM_HAPTIC_CLIP");
    let pkt_ok = json!({
        "instructions": [
            {"type": 2, "parameters": [0, 10, 20, 30]},
            {"type": 7, "parameters": [0]},
            {"type": 2, "parameters": [0, 40, 50, 60]},
            {"type": 10, "parameters": [0, wav_b64]}
        ]
    })
    .to_string();
    cli.send_to(pkt_ok.as_bytes(), ("127.0.0.1", port))?;
    thread::sleep(Duration::from_millis(50));

    assert_eq!(reset_count.load(Ordering::SeqCst), 1);
    assert!(audio_calls.load(Ordering::SeqCst) > 0);
    assert_eq!(
        observed_ttls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .first()
            .copied(),
        Some(None),
        "ttl_seconds == 0.0 must pass None (sticky) to on_command"
    );

    // Trigger failing audio sink + invalid JSON packet
    fail_audio.store(true, Ordering::SeqCst);
    let audio_only = json!({
        "instructions": [{"type": 10, "parameters": [0, wav_b64]}]
    })
    .to_string();
    cli.send_to(audio_only.as_bytes(), ("127.0.0.1", port))?;
    cli.send_to(b"{invalid_json", ("127.0.0.1", port))?;
    thread::sleep(Duration::from_millis(50));

    // Burst > 210 datagrams to exercise token-bucket rate limiter
    for _ in 0..225 {
        let _ = cli.send_to(b"{}", ("127.0.0.1", port));
    }
    thread::sleep(Duration::from_millis(60));
    let st = srv.status();
    assert!(st.packets_rejected >= 2);
    assert!(st.rate_limited > 0, "expected rate_limited > 0, got {st:?}");

    // Verify Zero-PII scrubbing on audio sink error in wiretap
    {
        let events = wiretap_log.lock().unwrap_or_else(|p| p.into_inner());
        assert!(events.iter().any(|ev| ev.has_wav_audio));
        for ev in events.iter() {
            for e in &ev.errors {
                assert!(!e.contains("SecretUser"), "wiretap leaked PII path: {e}");
            }
        }
    }

    // Re-starting onto IPv6 loopback `[::1]` cleanly stops previous worker and binds IPv6!
    if let Ok(v6_port) = srv.start(" [::1] ", 0, make_cbs()) {
        assert!(v6_port > 0);
        if let Ok(cli6) = UdpSocket::bind("[::1]:0") {
            let _ = cli6.send_to(b"{}", ("[::1]", v6_port));
            thread::sleep(Duration::from_millis(30));
        }
    }
    srv.stop();
    Ok(())
}

// =========================================================================
// 6. installer.rs & fs_atomic.rs — Cross-Instance Locks, 3-Way Handoff, Recovery
// =========================================================================

#[test]
fn law7_installer_cross_instance_locks_3way_overlap_interrupted_uninstall_and_health()
-> TestResult {
    let tmp = tempfile::tempdir()?;
    let game_dir = tmp.path().join("GameDir");
    let backups_dir = tmp.path().join("BackupsDir");
    fs::create_dir_all(&game_dir)?;
    fs::write(game_dir.join("dinput8.dll"), b"VANILLA_0")?;

    // Error variants & untyped error_code() == None
    let io_err = ModsError::Io("disk".into());
    assert_eq!(io_err.error_code(), None);

    // 1. OS exclusive lockfile contention across instances (`CONCURRENCY-006`)
    let _init = ModInstaller::new(&backups_dir)?;
    {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let lock_file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(0)
                .open(backups_dir.join(".ds5_tx.lock"))?;
            let fast_inst =
                ModInstaller::with_lock_timeout(&backups_dir, Duration::from_millis(35))?;
            assert!(
                fast_inst.list_installed().is_err(),
                "second ModInstaller must block/fail when OS exclusive .ds5_tx.lock is held"
            );
            drop(lock_file);
        }
    }

    // 2. Concurrent threads using two independent ModInstaller instances on the same backups_dir
    let zip1 = tmp.path().join("m1.zip");
    let zip2 = tmp.path().join("m2.zip");
    let zip3 = tmp.path().join("m3.zip");
    make_zip_file(&zip1, &[("dinput8.dll", b"MOD_1"), ("m1.ini", b"1")])?;
    make_zip_file(&zip2, &[("dinput8.dll", b"MOD_2"), ("m2.ini", b"2")])?;
    make_zip_file(&zip3, &[("dinput8.dll", b"MOD_3"), ("m3.ini", b"3")])?;

    let b1 = backups_dir.clone();
    let g1 = game_dir.clone();
    let z1 = zip1.clone();
    let b2 = backups_dir.clone();
    let g2 = game_dir.clone();
    let z2 = zip2.clone();

    let t1 = thread::spawn(move || -> Result<String, String> {
        let inst = ModInstaller::new(&b1).map_err(|e| e.to_string())?;
        let (tx, _) = inst
            .install_zip_atomic("conc_mod_1", "1.0", &z1, &g1)
            .map_err(|e| e.to_string())?;
        Ok(tx)
    });
    let t2 = thread::spawn(move || -> Result<String, String> {
        let inst = ModInstaller::new(&b2).map_err(|e| e.to_string())?;
        let (tx, _) = inst
            .install_zip_atomic("conc_mod_2", "1.0", &z2, &g2)
            .map_err(|e| e.to_string())?;
        Ok(tx)
    });
    let tx1 = t1.join().map_err(|_| "t1 panicked")??;
    let tx2 = t2.join().map_err(|_| "t2 panicked")??;

    let installer = ModInstaller::new(&backups_dir)?;
    let (tx3, _) = installer.install_zip_atomic("conc_mod_3", "1.0", &zip3, &game_dir)?;

    // Determine chronological install_seq order among tx1, tx2, tx3 and uninstall MIDDLE first!
    let ordered = installer.list_installed()?;
    assert_eq!(ordered.len(), 3);
    let first_tx = ordered[0].0.clone();
    let middle_tx = ordered[1].0.clone();
    let last_tx = ordered[2].0.clone();
    let _ = (tx1, tx2, tx3);

    installer.uninstall_tx(&middle_tx)?;
    installer.uninstall_tx(&last_tx)?;
    installer.uninstall_tx(&first_tx)?;
    assert_eq!(
        fs::read(game_dir.join("dinput8.dll"))?,
        b"VANILLA_0",
        "3-way arbitrary non-LIFO uninstall must restore original vanilla file"
    );

    // 3. Edge cases: missing game_dir, missing zip, empty zip, file/directory collision
    assert_eq!(
        installer
            .install_zip_atomic("m", "1", &zip1, &tmp.path().join("MissingGame"))
            .err()
            .and_then(|e| e.error_code()),
        Some(ModOpErrorCode::GameNotFound)
    );
    assert_eq!(
        installer
            .install_zip_atomic("m", "1", &tmp.path().join("missing.zip"), &game_dir)
            .err()
            .and_then(|e| e.error_code()),
        Some(ModOpErrorCode::ModNotStaged)
    );
    let empty_zip = tmp.path().join("empty.zip");
    make_zip_file(&empty_zip, &[])?;
    assert!(
        installer
            .install_zip_atomic("empty_mod", "1", &empty_zip, &game_dir)
            .is_err()
    );

    fs::create_dir_all(game_dir.join("dir_collision.asi"))?;
    let coll_zip = tmp.path().join("coll.zip");
    make_zip_file(&coll_zip, &[("dir_collision.asi", b"FILE_OVER_DIR")])?;
    assert!(
        installer
            .install_zip_atomic("coll_mod", "1", &coll_zip, &game_dir)
            .is_err()
    );
    fs::remove_dir_all(game_dir.join("dir_collision.asi"))?;

    // 4. Interrupted uninstall_tx idempotency + health inspection corrupt/missing branches
    let (tx_int, _) = installer.install_zip_atomic("interrupt_mod", "1.0", &zip1, &game_dir)?;
    let tx_int_dir = backups_dir.join(&tx_int);

    // Corrupt backup file detection
    let orig_bak = fs::read(tx_int_dir.join("files/dinput8.dll"))?;
    fs::write(tx_int_dir.join("files/dinput8.dll"), b"CORRUPTED_BACKUP")?;
    let h_corrupt = installer.inspect_health()?;
    assert!(!h_corrupt[0].backup_intact);
    assert_eq!(h_corrupt[0].corrupt_backup_files, vec!["dinput8.dll"]);
    assert_eq!(
        installer
            .uninstall_tx(&tx_int)
            .err()
            .and_then(|e| e.error_code()),
        Some(ModOpErrorCode::BackupCorrupt)
    );

    // Missing backup file detection
    fs::remove_file(tx_int_dir.join("files/dinput8.dll"))?;
    let h_missing_bak = installer.inspect_health()?;
    assert_eq!(h_missing_bak[0].missing_backup_files, 1);
    assert_eq!(
        installer
            .uninstall_tx(&tx_int)
            .err()
            .and_then(|e| e.error_code()),
        Some(ModOpErrorCode::BackupCorrupt)
    );
    fs::write(tx_int_dir.join("files/dinput8.dll"), &orig_bak)?;

    // Missing installed file detection
    fs::remove_file(game_dir.join("m1.ini"))?;
    let h_missing_inst = installer.inspect_health()?;
    assert_eq!(h_missing_inst[0].missing_installed_files, 1);

    // Simulate interrupted uninstall: live dinput8.dll already restored to VANILLA_0 AND pending_uninstall.json present!
    fs::write(game_dir.join("dinput8.dll"), b"VANILLA_0")?;
    fs::write(
        tx_int_dir.join("pending_uninstall.json"),
        r#"{"tx_id":"x","mod_id":"interrupt_mod","started_at":1}"#,
    )?;
    installer.uninstall_tx(&tx_int)?;
    assert_eq!(fs::read(game_dir.join("dinput8.dll"))?, b"VANILLA_0");
    assert!(!tx_int_dir.exists());

    // Simulate interrupted uninstall where install_manifest.json was already gone
    let half_gone = backups_dir.join("half_uninstalled_tx");
    fs::create_dir_all(&half_gone)?;
    fs::write(
        half_gone.join("pending_uninstall.json"),
        r#"{"tx_id":"half_uninstalled_tx","mod_id":"m","started_at":1}"#,
    )?;
    installer.uninstall_tx("half_uninstalled_tx")?;
    assert!(!half_gone.exists());

    // 5. Recovery when install_manifest.json ALREADY committed before crash
    let (tx_comm, mf_comm) =
        installer.install_zip_atomic("committed_mod", "1.0", &zip1, &game_dir)?;
    let stale_pending = PendingTxRecord {
        tx_id: tx_comm.clone(),
        mod_id: "committed_mod".into(),
        game_dir: game_dir.to_string_lossy().into_owned(),
        backup_dir: backups_dir.join(&tx_comm).to_string_lossy().into_owned(),
        started_at: mf_comm.installed_at,
        planned_created_files: vec!["m1.ini".into()],
        planned_backed_up_files: vec!["dinput8.dll".into()],
    };
    fs::write(
        backups_dir.join("pending_install.json"),
        serde_json::to_string(&stale_pending)?,
    )?;
    assert_eq!(installer.recover_pending_transactions()?, 1);
    assert_eq!(
        installer.list_installed()?.len(),
        1,
        "already-committed TX must not be rolled back by stale pending_install.json cleanup"
    );

    // Blank game_id fallback in game_has_direct_hid_mod & is_yield_ready_for_game
    let catalog = CatalogManager::load_bundled(None)?;
    assert!(!installer.game_has_direct_hid_mod("   ", &catalog)?);
    assert!(ModInstaller::is_yield_ready_for_game(
        "",
        &["rdr2".into()],
        &["rdr2".into()]
    ));
    installer.uninstall_tx(&tx_comm)?;
    assert_eq!(
        installer
            .uninstall_tx("nonexistent_tx")
            .err()
            .and_then(|e| e.error_code()),
        Some(ModOpErrorCode::ModNotInstalled)
    );
    Ok(())
}

// =========================================================================
// 7. Deep Edge Branches — UDP Mock IO, SSRF Reactor, Installer & Scanner Guards
// =========================================================================

type DatagramEvent = std::io::Result<(Vec<u8>, SocketAddr)>;

struct MockDatagramIo {
    script: Mutex<VecDeque<DatagramEvent>>,
    fail_send: bool,
}

impl DatagramIo for MockDatagramIo {
    fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let mut g = self.script.lock().unwrap_or_else(|p| p.into_inner());
        match g.pop_front() {
            Some(Ok((payload, peer))) => {
                let n = payload.len().min(buf.len());
                buf[..n].copy_from_slice(&payload[..n]);
                Ok((n, peer))
            }
            Some(Err(e)) => Err(e),
            None => Err(std::io::Error::other("fatal_eof_stop")),
        }
    }

    fn send_to(&self, _buf: &[u8], _addr: SocketAddr) -> std::io::Result<usize> {
        if self.fail_send {
            Err(std::io::Error::other(
                r"send_to failed at C:\Users\PrivateName\sock",
            ))
        } else {
            Ok(64)
        }
    }
}

struct IgnoringCapFetcher {
    payload: Vec<u8>,
}

impl HttpFetcher for IgnoringCapFetcher {
    fn get_bytes(&self, url: &str, _max_bytes: usize) -> Result<HttpResponse, ModsError> {
        Ok(HttpResponse {
            status: 200,
            final_url: url.to_string(),
            body: self.payload.clone(),
        })
    }
}

#[test]
fn law7_deep_edge_branches_across_udp_http_catalog_downloader_scanners_and_installer()
-> TestResult {
    // 1. DsxUdpServer MockDatagramIo: WinError 10054, WinError 10040, port-0, port-3240,
    //    self-port, non-loopback peer, IPv4-mapped IPv6 peer, send_to failure, & 32-error exit guard!
    let srv = DsxUdpServer::new(5.0);
    let mut events_q: VecDeque<DatagramEvent> = VecDeque::new();
    events_q.push_back(Err(std::io::Error::from_raw_os_error(10054)));
    events_q.push_back(Err(std::io::Error::from_raw_os_error(10040)));
    events_q.push_back(Ok((
        b"{}".to_vec(),
        SocketAddr::from(([127, 0, 0, 1], 0)), // port 0 rejected
    )));
    events_q.push_back(Ok((
        b"{}".to_vec(),
        SocketAddr::from(([127, 0, 0, 1], 3240)), // port 3240 rejected
    )));
    events_q.push_back(Ok((
        b"{}".to_vec(),
        SocketAddr::from(([127, 0, 0, 1], 6969)), // self bound_port rejected
    )));
    events_q.push_back(Ok((
        b"{}".to_vec(),
        SocketAddr::from(([192, 0, 2, 10], 5555)), // non-loopback rejected
    )));
    // Valid IPv4-mapped IPv6 loopback peer requesting Type 11 status while send_to fails!
    let mapped_peer: SocketAddr = "[::ffff:127.0.0.1]:54321".parse()?;
    events_q.push_back(Ok((
        br#"{"instructions":[{"type":11,"parameters":[0]}]}"#.to_vec(),
        mapped_peer,
    )));
    let tap_errs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let tap_errs_c = Arc::clone(&tap_errs);
    let cbs = DsxServerCallbacks {
        on_command: Arc::new(|_, _| {}),
        on_reset: Arc::new(|| {}),
        status_provider: Arc::new(|| (true, 55, false)),
        wiretap: Some(Arc::new(move |ev| {
            tap_errs_c
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .extend(ev.errors);
        })),
    };
    let mock_io = MockDatagramIo {
        script: Mutex::new(events_q),
        fail_send: true,
    };
    srv.run_mock_io_for_test(&mock_io, 6969, cbs);
    let st = srv.status();
    assert!(
        !st.running && st.bound_port == 0,
        "WorkerExitGuard must reset running and bound_port on fatal recv_from exit"
    );
    assert_eq!(st.packets_rejected, 5); // 10040 + port0 + port3240 + self-port + non-loopback
    assert_eq!(st.packets_received, 1);
    assert_eq!(st.send_errors, 1);
    for msg in tap_errs.lock().unwrap_or_else(|p| p.into_inner()).iter() {
        assert!(!msg.contains("PrivateName"));
    }

    // 2. http_safe: ReqwestBlockingTransport live SSRF refusal on current_thread Tokio reactor,
    //    zero-deadline pre-hop timeout, >16 inflight DNS cap, and RingClientProvider random fill
    let ssrf_fetcher = SafeRustlsFetcher::with_dns_resolver(
        SsrfSafeDnsResolver::with_custom_lookup(
            Arc::new(|_| Ok(vec![SocketAddr::from(([127, 0, 0, 1], 443))])),
            Duration::from_secs(2),
        ),
    )?;
    let ssrf_err = ssrf_fetcher.get_bytes(
        "https://github.com/org/repo/releases/download/v1/mod.zip?sig=PRESIGNED_SECRET",
        1024,
    );
    assert!(ssrf_err.is_err());
    if let Err(e) = ssrf_err {
        assert!(!e.to_string().contains("PRESIGNED_SECRET"));
    }

    // Zero-deadline pre-hop failure
    let zero_dl = SafeRustlsFetcher::with_raw_transport(
        Arc::new(UnreachableTransport),
        Duration::ZERO,
    );
    assert!(zero_dl.get_bytes("https://github.com/org/repo", 1024).is_err());

    // > 16 concurrent DNS lookups hits MAX_INFLIGHT_DNS_LOOKUPS WouldBlock guard cleanly
    let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
    let gate_rx = Arc::new(Mutex::new(gate_rx));
    let blocker_dns = SsrfSafeDnsResolver::with_custom_lookup(
        Arc::new(move |_| {
            let _ = gate_rx
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .recv_timeout(Duration::from_millis(80));
            Ok(vec![SocketAddr::from(([140, 82, 121, 4], 443))])
        }),
        Duration::from_millis(150),
    );
    let mut held_futs = Vec::new();
    for _ in 0..18 {
        held_futs.push(blocker_dns.resolve("github.com".parse::<Name>()?));
    }
    if let Some(overflow_fut) = held_futs.pop() {
        assert!(block_on_resolving(overflow_fut).is_err());
    }
    drop(held_futs);
    drop(gate_tx);

    // Exercise RingClientProvider::fill via rustls default provider installed by SafeRustlsFetcher
    if let Some(prov) = rustls::crypto::CryptoProvider::get_default() {
        let mut rnd = [0u8; 16];
        assert!(prov.secure_random.fill(&mut rnd).is_ok());
        let bad_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(vec![0u8; 4]),
        );
        let _ = prov.key_provider.load_private_key(bad_key);
    }

    // 3. Catalog sync invalid JSON & fallback 404->500 + user_games.json
    let tmp = tempfile::tempdir()?;
    let primary_g = "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/assets/data/games_catalog.json";
    let primary_m = "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/assets/data/mods_catalog.json";
    let fallback_g = "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/src/dualsense_bridge/data/games_catalog.json";

    let mut bad_g_map = HashMap::new();
    bad_g_map.insert(primary_g.into(), (200, b"not_json".to_vec(), primary_g.into()));
    assert!(
        sync_catalogs_from_github(&DictFetcher { map: bad_g_map }, &tmp.path().join("s1")).is_err()
    );

    let mut bad_m_map = HashMap::new();
    bad_m_map.insert(primary_g.into(), (200, b"[]".to_vec(), primary_g.into()));
    bad_m_map.insert(
        primary_m.into(),
        (200, b"not_json".to_vec(), primary_m.into()),
    );
    assert!(
        sync_catalogs_from_github(&DictFetcher { map: bad_m_map }, &tmp.path().join("s2")).is_err()
    );

    let mut fb_500_map = HashMap::new();
    fb_500_map.insert(fallback_g.into(), (503, Vec::new(), fallback_g.into()));
    assert!(
        sync_catalogs_from_github(&DictFetcher { map: fb_500_map }, &tmp.path().join("s3"))
            .is_err()
    );

    // 4. Downloader oversize body from misbehaving fetcher & corrupt stage_manifest.json
    let dl = ModDownloader::new(tmp.path().join("dl_stage"))?;
    let big_body = vec![b'Z'; 200];
    let big_sha = sha256_hex(&big_body);
    let cap_entry = ModCatalogEntry {
        id: "cap_test_mod".into(),
        name: "Cap".into(),
        tier: "github_release".into(),
        category: String::new(),
        games: vec!["rdr2".into()],
        repo: Some("o/r".into()),
        version: "1.0".into(),
        license: "MIT".into(),
        bridge_mode: String::new(),
        asset_type: "zip".into(),
        release_api_url: Some("https://github.com/o/r/releases/download/v1/cap.zip".into()),
        page_url: None,
        pinned_sha256: Some(big_sha),
        requires_manual_exec: false,
        story_only: false,
        summary_ru: String::new(),
        notes: String::new(),
        requires: vec![],
        extra: BTreeMap::new(),
    };
    assert!(
        dl.download_and_stage(&IgnoringCapFetcher { payload: big_body }, &cap_entry, 64)
            .is_err()
    );
    let corrupt_stage_dir = tmp.path().join("dl_stage").join("corrupt_stage");
    fs::create_dir_all(&corrupt_stage_dir)?;
    fs::write(corrupt_stage_dir.join("stage_manifest.json"), b"{bad")?;
    assert!(dl.read_stage_manifest("corrupt_stage").is_err());
    // Oversize > 512 KiB manifest rejected by read_bounded_utf8_file metadata cap
    fs::write(
        corrupt_stage_dir.join("stage_manifest.json"),
        vec![b' '; 600 * 1024],
    )?;
    assert!(dl.read_stage_manifest("corrupt_stage").is_err());
    // Non-UTF-8 manifest rejected
    fs::write(
        corrupt_stage_dir.join("stage_manifest.json"),
        [0xFF, 0xFE, 0xFD],
    )?;
    assert!(dl.read_stage_manifest("corrupt_stage").is_err());

    // 5. Installer recovery guard failures, nested restore_tree_into, & health edge cases
    let game_dir = tmp.path().join("InstGame");
    let backups_dir = tmp.path().join("InstBackups");
    fs::create_dir_all(&game_dir)?;
    let inst = ModInstaller::new(&backups_dir)?;

    // 5a. pending_install.json is a directory -> fails closed!
    let pending_path = backups_dir.join("pending_install.json");
    fs::create_dir_all(&pending_path)?;
    assert!(inst.recover_pending_transactions().is_err());
    fs::remove_dir_all(&pending_path)?;

    // 5b. corrupt JSON in pending_install.json -> fails closed & preserves journal!
    fs::write(&pending_path, b"{corrupt_pending")?;
    assert!(inst.recover_pending_transactions().is_err());
    assert!(pending_path.is_file());
    fs::remove_file(&pending_path)?;

    // 5c. invalid backup_dir syntax & outside backups_root in pending_install.json
    for (bad_tx, bad_bdir) in [
        ("ok_tx", r"\\192.0.2.1\share\tx".to_string()),
        (
            "ok_tx",
            tmp.path().join("outside_tx").to_string_lossy().into_owned(),
        ),
        ("CON", backups_dir.join("CON").to_string_lossy().into_owned()),
    ] {
        let rec = PendingTxRecord {
            tx_id: bad_tx.into(),
            mod_id: "m".into(),
            game_dir: game_dir.to_string_lossy().into_owned(),
            backup_dir: bad_bdir,
            started_at: 1,
            planned_created_files: vec![],
            planned_backed_up_files: vec![],
        };
        fs::write(&pending_path, serde_json::to_string(&rec)?)?;
        assert!(inst.recover_pending_transactions().is_err());
        fs::remove_file(&pending_path)?;
    }

    // 5d. missing backup_dir when planned_backed_up_files is non-empty -> BackupCorrupt & preserves journal!
    let missing_bdir_rec = PendingTxRecord {
        tx_id: "vanished_tx".into(),
        mod_id: "m".into(),
        game_dir: game_dir.to_string_lossy().into_owned(),
        backup_dir: backups_dir
            .join("vanished_tx")
            .to_string_lossy()
            .into_owned(),
        started_at: 1,
        planned_created_files: vec![],
        planned_backed_up_files: vec!["dinput8.dll".into()],
    };
    fs::write(&pending_path, serde_json::to_string(&missing_bdir_rec)?)?;
    assert_eq!(
        inst.recover_pending_transactions()
            .err()
            .and_then(|e| e.error_code()),
        Some(ModOpErrorCode::BackupCorrupt)
    );
    assert!(pending_path.is_file());
    fs::remove_file(&pending_path)?;

    // 5e. Nested subdirectory inside backup_dir/files/sub/cfg.ini + directory collision on planned_created_files
    let nested_tx = backups_dir.join("nested_crash_tx");
    fs::create_dir_all(nested_tx.join("files/sub/deep"))?;
    fs::write(nested_tx.join("files/sub/deep/cfg.ini"), b"DEEP_VANILLA")?;
    fs::create_dir_all(game_dir.join("blocking_dir_as_file"))?;
    let nested_rec = PendingTxRecord {
        tx_id: "nested_crash_tx".into(),
        mod_id: "m".into(),
        game_dir: game_dir.to_string_lossy().into_owned(),
        backup_dir: nested_tx.to_string_lossy().into_owned(),
        started_at: 1,
        planned_created_files: vec!["blocking_dir_as_file".into()],
        planned_backed_up_files: vec!["sub/deep/cfg.ini".into()],
    };
    fs::write(&pending_path, serde_json::to_string(&nested_rec)?)?;
    // Fails because planned_created_files entry is a directory, preserving journal!
    assert!(inst.recover_pending_transactions().is_err());
    assert!(pending_path.is_file());
    assert_eq!(fs::read(game_dir.join("sub/deep/cfg.ini"))?, b"DEEP_VANILLA");
    // Remove blocking dir and retry -> succeeds cleanly!
    fs::remove_dir_all(game_dir.join("blocking_dir_as_file"))?;
    assert_eq!(inst.recover_pending_transactions()?, 1);
    assert!(!pending_path.exists());

    // 5f. Pre-existing empty tx_id directory forces allocate_unique_tx_dir nonce retry (`attempt > 0`)
    let now_approx = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for delta in 0..=2 {
        let _ = fs::create_dir_all(backups_dir.join(format!("nonce_mod_1_{}", now_approx + delta)));
    }
    let ok_zip = tmp.path().join("nonce.zip");
    make_zip_file(&ok_zip, &[("a/b/plugin.asi", b"PLUGIN")])?;
    let (nonce_tx, _) = inst.install_zip_atomic("nonce_mod", "1.0", &ok_zip, &game_dir)?;
    inst.uninstall_tx(&nonce_tx)?;

    // 5g. inspect_health & uninstall_tx with missing/corrupt manifest or unsafe paths inside manifest
    let no_mf_tx = backups_dir.join("no_manifest_tx");
    fs::create_dir_all(&no_mf_tx)?;
    assert_eq!(
        inst.uninstall_tx("no_manifest_tx")
            .err()
            .and_then(|e| e.error_code()),
        Some(ModOpErrorCode::BackupCorrupt)
    );
    fs::remove_dir_all(&no_mf_tx)?;

    let bad_path_tx = backups_dir.join("bad_paths_tx");
    fs::create_dir_all(bad_path_tx.join("files"))?;
    fs::write(
        bad_path_tx.join("install_manifest.json"),
        json!({
            "mod_id": "bad_paths",
            "game_dir": r"\\192.0.2.1\unsafe_game",
            "installed_files": ["../escape.asi"],
            "backed_up_files": ["../escape.dll"],
            "installed_at": 1,
            "install_seq": 9
        })
        .to_string(),
    )?;
    let health_bad = inst.inspect_health()?;
    assert_eq!(health_bad.len(), 1);
    assert!(!health_bad[0].healthy && !health_bad[0].backup_intact);
    fs::remove_dir_all(&bad_path_tx)?;

    // 6. XboxGames Program Files allowance, relative/app_data game_dir blocks, mid-TX rollback,
    //    blank game_id catalog fallback, user_games default_profile, and scanner PF/depth-0 edges
    assert_eq!(
        inst.install_zip_atomic(
            "xbox_probe",
            "1.0",
            &ok_zip,
            Path::new(r"C:\Program Files\XboxGames\NonExistentXboxTitle_DS5Test")
        )
        .err()
        .and_then(|e| e.error_code()),
        Some(ModOpErrorCode::GameNotFound),
        "Program Files\\XboxGames\\<Game> must pass path guard and reach GameNotFound"
    );
    assert!(
        inst.install_zip_atomic("rel_probe", "1.0", &ok_zip, Path::new("relative_game_dir"))
            .is_err()
    );
    assert!(
        inst.install_zip_atomic(
            "pf_block",
            "1.0",
            &ok_zip,
            Path::new(r"C:\Program Files\Windows NT")
        )
        .is_err()
    );
    if let Ok(app_data) = ds5_safety::paths::resolve_user_data_dir(false) {
        assert!(
            inst.install_zip_atomic("appdata_block", "1.0", &ok_zip, &app_data)
                .is_err()
        );
    }

    // Mid-apply rollback: file 1 ("00_first.ini") backed up & overwritten, file 2 ("blocker/second.ini")
    // collides with regular file `game_dir/blocker`, triggering clean transactional rollback!
    fs::write(game_dir.join("00_first.ini"), b"VANILLA_FIRST")?;
    fs::write(game_dir.join("blocker"), b"REGULAR_FILE_NOT_DIR")?;
    let mid_fail_zip = tmp.path().join("mid_fail.zip");
    make_zip_file(
        &mid_fail_zip,
        &[
            ("00_first.ini", b"MODDED_FIRST"),
            ("01_created.ini", b"CREATED_TEMP"),
            ("blocker/second.ini", b"COLLIDES_WITH_FILE_PARENT"),
        ],
    )?;
    assert!(
        inst.install_zip_atomic("mid_fail_mod", "1.0", &mid_fail_zip, &game_dir)
            .is_err()
    );
    assert_eq!(
        fs::read(game_dir.join("00_first.ini"))?,
        b"VANILLA_FIRST",
        "mid-install failure must restore overwritten vanilla file"
    );
    assert!(
        !game_dir.join("01_created.ini").exists(),
        "mid-install failure must remove newly created mod file"
    );
    assert!(!backups_dir.join("pending_install.json").exists());

    // Blank manifest game_id fallback in game_has_direct_hid_mod + non-file/oversize install_manifest
    let cat_dir2 = tmp.path().join("cat_extra");
    fs::create_dir_all(&cat_dir2)?;
    fs::write(
        cat_dir2.join("user_games.json"),
        r#"[{"id":"min_default_prof","title":"Min","exe_names":["Min.exe"]}]"#,
    )?;
    fs::write(
        cat_dir2.join("user_mods.json"),
        r#"[{"id":"blank_gid_yield_mod","name":"Yield","games":["rdr2"],"bridge_mode":"direct_hid_yield","requires_manual_exec":true}]"#,
    )?;
    let cat2 = CatalogManager::load_bundled(Some(&cat_dir2))?;
    assert!(
        cat2.games_snapshot()
            .iter()
            .any(|g| g.id == "min_default_prof" && g.profile_id == "default")
    );

    let blank_gid_tx = backups_dir.join("blank_gid_tx");
    fs::create_dir_all(blank_gid_tx.join("files"))?;
    fs::write(
        blank_gid_tx.join("install_manifest.json"),
        json!({
            "mod_id": "blank_gid_yield_mod",
            "game_id": "",
            "game_dir": game_dir.to_string_lossy(),
            "installed_files": [],
            "backed_up_files": [],
            "installed_at": 1,
            "install_seq": 1
        })
        .to_string(),
    )?;
    assert!(inst.game_has_direct_hid_mod("rdr2", &cat2)?);
    assert!(!inst.game_has_direct_hid_mod("cyberpunk2077", &cat2)?);
    fs::remove_dir_all(&blank_gid_tx)?;

    let dir_mf_tx = backups_dir.join("dir_as_manifest_tx");
    fs::create_dir_all(dir_mf_tx.join("install_manifest.json"))?;
    assert_eq!(
        inst.list_installed().err().and_then(|e| e.error_code()),
        Some(ModOpErrorCode::BackupCorrupt)
    );
    fs::remove_dir_all(&dir_mf_tx)?;

    // Catalog fallback 404 -> mods 503 + scanner depth-0 & PF branches
    let fallback_m = "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/src/dualsense_bridge/data/mods_catalog.json";
    let mut fb_m_503 = HashMap::new();
    fb_m_503.insert(primary_g.into(), (200, b"[]".to_vec(), primary_g.into()));
    fb_m_503.insert(fallback_m.into(), (503, Vec::new(), fallback_m.into()));
    assert!(
        sync_catalogs_from_github(&DictFetcher { map: fb_m_503 }, &tmp.path().join("s4")).is_err()
    );

    let depth0_custom = tmp.path().join("Depth0Game");
    fs::create_dir_all(&depth0_custom)?;
    fs::write(depth0_custom.join("Min.exe"), b"MZ")?;
    let bad_epic = tmp.path().join("BadEpic.dat");
    fs::write(&bad_epic, b"{not_json")?;
    let bare_steam = tmp.path().join("BareSteam");
    fs::create_dir_all(bare_steam.join("steamapps/common"))?;
    fs::write(bare_steam.join("steamapps/common/Min.exe"), b"MZ")?;
    fs::write(
        bare_steam.join("steamapps/libraryfolders.vdf"),
        "/ single slash\n\"dangling_key\"",
    )?;
    let d0_hits = scan_installed_games_with_env(
        &cat2.games_snapshot(),
        &[
            depth0_custom.clone(),
            PathBuf::from(r"C:\Program Files\XboxGames\NonExistent_DS5Test"),
            PathBuf::from(r"C:\Program Files\Steam\steamapps\common\NonExistentPortal_DS5Test"),
            PathBuf::from(r"C:\Program Files\Windows NT"),
            PathBuf::from(r"C:\"),
        ],
        std::slice::from_ref(&bare_steam),
        Some(&bad_epic),
        &[],
    );
    assert!(d0_hits.iter().any(|h| h.install_dir == depth0_custom));

    // User dot-dir scan refusal, empty game id in catalog, VDF lonely token & bare drive,
    // downloader negative float timestamp, control-char tag_name, and empty version fallback
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let dot_dir = PathBuf::from(profile).join(".ds5_dot_probe_nonexistent");
        let _ = scan_installed_games_with_env(&cat2.games_snapshot(), &[dot_dir], &[], None, &[]);
    }
    let mut games_with_blank = cat2.games_snapshot();
    games_with_blank.push(CatalogGame {
        id: "   ".into(),
        title: "Blank".into(),
        exe_names: vec!["Blank.exe".into()],
        profile_id: "default".into(),
        category: String::new(),
        native_dualsense_usb: false,
        native_dualsense_bt: false,
        passthrough_mode: String::new(),
        telemetry_source: None,
        recommended_mods: vec![],
        steam_app_id: None,
        notes: String::new(),
        extra: BTreeMap::new(),
    });
    let _ = scan_installed_games_with_env(&games_with_blank, &[depth0_custom], &[], None, &[]);

    fs::write(
        bare_steam.join("steamapps/libraryfolders.vdf"),
        "\"libraryfolders\" { \"0\" { \"path\" \"\" \"1\" { \"lonely\" } \"path\" \"C:\" } }",
    )?;
    let _ = parse_steam_library_folders(&bare_steam);

    assert!(
        serde_json::from_value::<StagedModRecord>(json!({
            "mod_id": "m", "filename": "m.zip", "staged_path": r"C:\m.zip",
            "size_bytes": 1, "sha256": "0".repeat(64), "staged_at": -1.5_f64
        }))
        .is_err()
    );

    let ctrl_zip = make_zip_bytes(&[("a.ini", b"1")])?;
    let ctrl_sha = sha256_hex(&ctrl_zip);
    let ctrl_api = "https://api.github.com/repos/o/r/releases/99";
    let ctrl_dl_url = "https://github.com/o/r/releases/download/v1/Ctrl.zip";
    let ctrl_rel = json!({
        "tag_name": "bad\u{0007}tag",
        "assets": [
            {"name": "EvilLatest.zip", "browser_download_url": "https://github.com/o/r/releases/latest/download/EvilLatest.zip"},
            {"name": "Ctrl.zip", "browser_download_url": ctrl_dl_url}
        ]
    });
    let mut ctrl_map = HashMap::new();
    ctrl_map.insert(
        ctrl_api.into(),
        (200, serde_json::to_vec(&ctrl_rel)?, ctrl_api.into()),
    );
    ctrl_map.insert(ctrl_dl_url.into(), (200, ctrl_zip, ctrl_dl_url.into()));
    let mut ctrl_entry = cap_entry;
    ctrl_entry.id = "ctrl_tag_mod".into();
    ctrl_entry.version = String::new();
    ctrl_entry.release_api_url = Some(ctrl_api.into());
    ctrl_entry.pinned_sha256 = Some(ctrl_sha);
    let ctrl_rec =
        dl.download_and_stage(&DictFetcher { map: ctrl_map }, &ctrl_entry, 1024 * 1024)?;
    assert!(ctrl_rec.release_tag.is_none());

    // Long >64-char filename + read-only backup file inside tx_dir/files during uninstall_tx
    // + oversized Epic manifest (> 2 MiB) & empty exe_name entry
    let long_leaf = format!("{}.ini", "long_mod_config_name_".repeat(4));
    fs::write(game_dir.join(&long_leaf), b"ORIG_LONG")?;
    let long_zip = tmp.path().join("long_leaf.zip");
    make_zip_file(&long_zip, &[(&long_leaf, b"NEW_LONG")])?;
    let (long_tx, _) = inst.install_zip_atomic("long_leaf_mod", "1.0", &long_zip, &game_dir)?;
    let ro_bak = backups_dir.join(&long_tx).join("files").join(&long_leaf);
    let mut ro_p = fs::metadata(&ro_bak)?.permissions();
    ro_p.set_readonly(true);
    fs::set_permissions(&ro_bak, ro_p)?;
    inst.uninstall_tx(&long_tx)?;

    let huge_epic = tmp.path().join("HugeEpic.dat");
    fs::write(&huge_epic, vec![b' '; 2 * 1024 * 1024 + 64])?;
    assert!(parse_epic_installed_dirs_from_manifest(&huge_epic).is_empty());
    fs::write(
        bare_steam.join("steamapps/libraryfolders.vdf"),
        vec![b' '; 2 * 1024 * 1024 + 64],
    )?;
    let _ = parse_steam_library_folders(&bare_steam);

    games_with_blank.push(CatalogGame {
        id: "empty_exe_game".into(),
        title: "EmptyExe".into(),
        exe_names: vec!["   ".into()],
        profile_id: "default".into(),
        category: String::new(),
        native_dualsense_usb: false,
        native_dualsense_bt: false,
        passthrough_mode: String::new(),
        telemetry_source: None,
        recommended_mods: vec![],
        steam_app_id: None,
        notes: String::new(),
        extra: BTreeMap::new(),
    });
    let _ = scan_installed_games_with_env(&games_with_blank, &[], &[], None, &[]);

    // Depth > 5 cap, duplicate exe-per-game dedup, and real Windows NTFS junction refusal
    let deep_root = tmp.path().join("DeepRoot");
    let deep_d6 = deep_root.join("d1/d2/d3/d4/d5/d6");
    fs::create_dir_all(&deep_d6)?;
    fs::write(deep_d6.join("Min.exe"), b"MZ")?;
    let multi_exe_dir = tmp.path().join("MultiExeGame");
    fs::create_dir_all(&multi_exe_dir)?;
    fs::write(multi_exe_dir.join("MultiA.exe"), b"MZ")?;
    fs::write(multi_exe_dir.join("MultiB.exe"), b"MZ")?;
    let multi_cat = vec![CatalogGame {
        id: "multi_exe".into(),
        title: "Multi".into(),
        exe_names: vec!["MultiA.exe".into(), "MultiB.exe".into()],
        profile_id: "default".into(),
        category: String::new(),
        native_dualsense_usb: false,
        native_dualsense_bt: false,
        passthrough_mode: String::new(),
        telemetry_source: None,
        recommended_mods: vec![],
        steam_app_id: None,
        notes: String::new(),
        extra: BTreeMap::new(),
    }];

    #[cfg(windows)]
    {
        let junc_target = tmp.path().join("JuncTarget");
        fs::create_dir_all(&junc_target)?;
        let junc_root = tmp.path().join("JuncScanRoot");
        let junc_child = multi_exe_dir.join("NestedJunction");
        let _ = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junc_root)
            .arg(&junc_target)
            .output();
        let _ = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junc_child)
            .arg(&junc_target)
            .output();

        let hits = scan_installed_games_with_env(
            &multi_cat,
            &[junc_root.clone(), deep_root, multi_exe_dir.clone()],
            &[],
            None,
            &[],
        );
        assert_eq!(
            hits.len(),
            1,
            "expected 1 deduplicated hit, junction & depth-6 skipped"
        );
        assert!(
            inst.install_zip_atomic("junc_mod", "1.0", &ok_zip, &junc_root)
                .is_err()
        );
        assert!(CatalogManager::reset_synced_catalogs(&junc_root).is_err());

        let _ = fs::remove_dir(&junc_child);
        let _ = fs::remove_dir(&junc_root);
    }

    // Depth-1 plain CustomRoot game + missing Epic manifest path + directory-as-VDF
    let plain_container = tmp.path().join("PlainCustomContainer");
    fs::create_dir_all(plain_container.join("PlainSub"))?;
    fs::write(plain_container.join("PlainSub/MultiA.exe"), b"MZ")?;
    let _ = scan_installed_games_with_env(
        &multi_cat,
        &[plain_container],
        &[],
        Some(Path::new(r"C:\NonExistentEpicManifest_DS5Test.dat")),
        &[],
    );
    let dir_vdf_steam = tmp.path().join("DirVdfSteam");
    fs::create_dir_all(dir_vdf_steam.join("steamapps/libraryfolders.vdf"))?;
    let _ = parse_steam_library_folders(&dir_vdf_steam);

    // Program Files launcher-container prefix checks + public scan_installed_games entry point
    let pf_hits = scan_installed_games_with_env(
        &multi_cat,
        &[
            multi_exe_dir.join("..").join("MultiExeGame"),
            multi_exe_dir.clone(),
        ],
        &[PathBuf::from(r"C:\Program Files (x86)\Steam")],
        None,
        &[
            PathBuf::from(r"C:\Program Files"),
            PathBuf::from(r"C:\Program Files (x86)"),
        ],
    );
    assert!(pf_hits.iter().any(|h| h.game_id == "multi_exe"));
    let pub_hits = scan_installed_games(&multi_cat, &[multi_exe_dir]);
    assert!(pub_hits.iter().any(|h| h.game_id == "multi_exe"));

    // TempFileGuard Drop unlink when commit_temp_file collides with a directory at destination
    let stage_collision_root = tmp.path().join("dl_guard_drop");
    fs::create_dir_all(stage_collision_root.join("guard_mod/guard_mod.zip"))?;
    let dl_drop = ModDownloader::new(&stage_collision_root)?;
    let g_zip = make_zip_bytes(&[("x.ini", b"1")])?;
    let g_sha = sha256_hex(&g_zip);
    let g_url = "https://github.com/o/r/releases/download/v1/guard.zip";
    let mut g_map = HashMap::new();
    g_map.insert(g_url.into(), (200, g_zip, g_url.into()));
    let g_entry = ModCatalogEntry {
        id: "guard_mod".into(),
        name: "Guard".into(),
        tier: "github_release".into(),
        category: String::new(),
        games: vec!["rdr2".into()],
        repo: Some("o/r".into()),
        version: "1.0".into(),
        license: "MIT".into(),
        bridge_mode: String::new(),
        asset_type: "zip".into(),
        release_api_url: Some(g_url.into()),
        page_url: None,
        pinned_sha256: Some(g_sha),
        requires_manual_exec: false,
        story_only: false,
        summary_ru: String::new(),
        notes: String::new(),
        requires: vec![],
        extra: BTreeMap::new(),
    };
    assert!(
        dl_drop
            .download_and_stage(&DictFetcher { map: g_map }, &g_entry, 1024 * 1024)
            .is_err()
    );
    for ent in fs::read_dir(stage_collision_root.join("guard_mod"))? {
        let name = ent?.file_name().to_string_lossy().into_owned();
        assert!(!name.ends_with(".ds5tmp"), "leaked temp file: {name}");
    }

    // In-process gate contention timeout when sibling ModInstaller holds the canonical gate
    let gate_backups = tmp.path().join("GateBackups");
    let gate_game = tmp.path().join("GateGame");
    fs::create_dir_all(&gate_game)?;
    let mut many_entries_buf: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..36 {
        many_entries_buf.push((format!("sub/f_{i:02}.ini"), vec![b'X'; 256]));
    }
    let many_refs: Vec<(&str, &[u8])> = many_entries_buf
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    let many_zip = tmp.path().join("many.zip");
    make_zip_file(&many_zip, &many_refs)?;
    let _ = ModInstaller::new(&gate_backups)?;
    let gb_worker = gate_backups.clone();
    let gg_worker = gate_game.clone();
    let started = Arc::new(AtomicBool::new(false));
    let started_c = Arc::clone(&started);
    let worker = thread::spawn(move || -> Result<(), String> {
        let inst_w = ModInstaller::new(&gb_worker).map_err(|e| e.to_string())?;
        started_c.store(true, Ordering::SeqCst);
        for idx in 0..3 {
            let (tx, _) = inst_w
                .install_zip_atomic(&format!("gate_m_{idx}"), "1.0", &many_zip, &gg_worker)
                .map_err(|e| e.to_string())?;
            inst_w.uninstall_tx(&tx).map_err(|e| e.to_string())?;
        }
        Ok(())
    });
    while !started.load(Ordering::SeqCst) {
        thread::yield_now();
    }
    let probe_inst = ModInstaller::with_lock_timeout(&gate_backups, Duration::from_millis(1))?;
    for _ in 0..40 {
        if probe_inst.list_installed().is_err() {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    worker.join().map_err(|_| "gate worker panicked")??;
    Ok(())
}
