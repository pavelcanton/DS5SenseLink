use std::error::Error;
use std::fs;
use std::io::{Cursor, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use ds5_safety::SafetyError;
use ds5_safety::net::{
    is_global_ip, validate_global_ip, validate_https_allowlist_url, validate_loopback_host,
};
use ds5_safety::paths::{
    remove_file_with_retry, snapshot_regular_file, validate_safe_game_dir, validate_user_data_dir,
    write_unique_corrupt_backup,
};
use ds5_safety::pii::{scrub_json_value, scrub_pii};
use ds5_safety::reparse::{
    ensure_safe_dir_all, harden_directory_owner_only_acl, is_symlink_or_reparse_point,
};
use ds5_safety::zip_guard::{
    ZipExtractLimits, extract_zip_bounded, sha256_file_safe, validate_zip_entry_path,
};
use serde_json::{Map, Value, json};
use zip::CompressionMethod;
use zip::write::SimpleFileOptions;

type TestResult = Result<(), Box<dyn Error>>;

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cand = manifest_dir.join("../..");
    cand.canonicalize().unwrap_or(cand)
}

struct JunctionGuard {
    link_path: PathBuf,
}

impl JunctionGuard {
    fn create(link_path: PathBuf, target_dir: &Path) -> Result<Self, Box<dyn Error>> {
        let out = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link_path)
            .arg(target_dir)
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "mklink /J failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(Self { link_path })
    }
}

impl Drop for JunctionGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.link_path);
    }
}

struct NonSurrogateReparseGuard {
    dir_path: PathBuf,
}

impl NonSurrogateReparseGuard {
    fn attach(dir_path: PathBuf) -> Result<Self, Box<dyn Error>> {
        let script = concat!(
            "import ctypes, struct, sys\n",
            "p = sys.argv[1]\n",
            "k32 = ctypes.WinDLL('kernel32', use_last_error=True)\n",
            "k32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]\n",
            "k32.CreateFileW.restype = ctypes.c_void_p\n",
            "k32.DeviceIoControl.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]\n",
            "k32.DeviceIoControl.restype = ctypes.c_int\n",
            "k32.CloseHandle.argtypes = [ctypes.c_void_p]\n",
            "h = k32.CreateFileW(p, 0x40000000, 7, None, 3, 0x02200000, None)\n",
            "buf = struct.pack('<IHH16s', 0x00000100, 0, 0, bytes(range(1, 17)))\n",
            "ret = ctypes.c_uint32(0)\n",
            "ok = k32.DeviceIoControl(h, 0x000900A4, buf, 24, None, 0, ctypes.byref(ret), None)\n",
            "err = ctypes.get_last_error()\n",
            "k32.CloseHandle(h)\n",
            "if not ok: raise SystemExit(f'FSCTL_SET_REPARSE_POINT err={err}')\n",
        );
        let out = Command::new("python")
            .arg("-c")
            .arg(script)
            .arg(&dir_path)
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "attach non-surrogate reparse tag failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        Ok(Self { dir_path })
    }
}

impl Drop for NonSurrogateReparseGuard {
    fn drop(&mut self) {
        let script = concat!(
            "import ctypes, struct, sys\n",
            "p = sys.argv[1]\n",
            "k32 = ctypes.WinDLL('kernel32', use_last_error=True)\n",
            "k32.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]\n",
            "k32.CreateFileW.restype = ctypes.c_void_p\n",
            "k32.DeviceIoControl.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]\n",
            "k32.CloseHandle.argtypes = [ctypes.c_void_p]\n",
            "h = k32.CreateFileW(p, 0x40000000, 7, None, 3, 0x02200000, None)\n",
            "buf = struct.pack('<IHH16s', 0x00000100, 0, 0, bytes(range(1, 17)))\n",
            "ret = ctypes.c_uint32(0)\n",
            "k32.DeviceIoControl(h, 0x000900AC, buf, 24, None, 0, ctypes.byref(ret), None)\n",
            "k32.CloseHandle(h)\n",
        );
        let _ = Command::new("python")
            .arg("-c")
            .arg(script)
            .arg(&self.dir_path)
            .output();
    }
}

fn query_whoami_sid() -> Result<String, Box<dyn Error>> {
    let out = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
    if !out.status.success() {
        return Err("whoami /user failed".into());
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let sid = line
        .trim()
        .rsplit(',')
        .next()
        .unwrap_or("")
        .trim_matches('"')
        .trim();
    if !sid.starts_with("S-1-") {
        return Err(format!("unexpected SID from whoami: {sid}").into());
    }
    Ok(sid.to_string())
}

fn query_path_sddl(path: &Path) -> Result<String, Box<dyn Error>> {
    let script = concat!(
        "import ctypes, sys\n",
        "from ctypes import wintypes\n",
        "adv = ctypes.WinDLL('advapi32', use_last_error=True)\n",
        "k32 = ctypes.WinDLL('kernel32', use_last_error=True)\n",
        "adv.GetNamedSecurityInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]\n",
        "adv.GetNamedSecurityInfoW.restype = wintypes.DWORD\n",
        "adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.ULONG)]\n",
        "adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL\n",
        "k32.LocalFree.argtypes = [ctypes.c_void_p]\n",
        "sd = ctypes.c_void_p()\n",
        "rc = adv.GetNamedSecurityInfoW(sys.argv[1], 1, 4, None, None, None, None, ctypes.byref(sd))\n",
        "if rc != 0: raise SystemExit(f'GetNamedSecurityInfoW rc={rc}')\n",
        "sddl_ptr = wintypes.LPWSTR()\n",
        "sddl_len = wintypes.ULONG()\n",
        "ok = adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 4, ctypes.byref(sddl_ptr), ctypes.byref(sddl_len))\n",
        "err = ctypes.get_last_error()\n",
        "s = sddl_ptr.value if ok else ''\n",
        "if sddl_ptr: k32.LocalFree(ctypes.cast(sddl_ptr, ctypes.c_void_p))\n",
        "if sd: k32.LocalFree(sd)\n",
        "if not ok: raise SystemExit(f'ConvertSD err={err}')\n",
        "print(s)\n",
    );
    let out = Command::new("python")
        .arg("-c")
        .arg(script)
        .arg(path)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "query_path_sddl failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[test]
fn tdd_sec_001_harden_dacl_current_user_sid_ancestor_junction_and_fail_closed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let real_target = tmp.path().join("real_target");
    let sub_dir = real_target.join("nested_sub");
    fs::create_dir_all(&sub_dir)?;

    // 1. Ancestor junction traversal MUST be refused before opening or mutating DACLs.
    let junc_path = tmp.path().join("junc_parent");
    let _junc = JunctionGuard::create(junc_path.clone(), &real_target)?;
    let via_junc = junc_path.join("nested_sub");
    let junc_res = harden_directory_owner_only_acl(&via_junc);
    assert!(
        matches!(junc_res, Err(SafetyError::ReparsePointRefused(_))),
        "SEC-001: harden_directory_owner_only_acl must refuse ancestor junction, got {junc_res:?}"
    );

    // 2. Regular file MUST be rejected via GetFileInformationByHandle directory verification.
    let reg_file = tmp.path().join("plain_file.txt");
    fs::write(&reg_file, b"hello")?;
    let file_res = harden_directory_owner_only_acl(&reg_file);
    assert!(
        file_res.is_err(),
        "SEC-001: harden_directory_owner_only_acl must reject regular files"
    );

    // 3. Hardened directory DACL MUST explicitly include current process TokenUser SID (preventing UAC self-lockout).
    let hardened_dir = tmp.path().join("owner_hardened");
    fs::create_dir_all(&hardened_dir)?;
    harden_directory_owner_only_acl(&hardened_dir)?;
    let user_sid = query_whoami_sid()?;
    let sddl = query_path_sddl(&hardened_dir)?;
    let dacl_part = sddl.split("D:").nth(1).unwrap_or("");
    // Windows ConvertSecurityDescriptorToStringSecurityDescriptorW abbreviates the built-in
    // Local Administrator SID (`S-1-5-21-...-500`, e.g. GitHub Actions `runneradmin`) as `LA`.
    let grants_user = dacl_part.contains(&format!(";;;{user_sid})"))
        || (user_sid.ends_with("-500") && dacl_part.contains(";;;LA)"));
    assert!(
        grants_user,
        "SEC-001: protected DACL must grant explicit ACE to current TokenUser SID {user_sid}, got SDDL: {sddl}"
    );
    // Verify we did not lock ourselves out of creating child files inside the hardened directory.
    let probe = hardened_dir.join("child_probe.json");
    fs::write(&probe, b"{}")?;
    assert_eq!(fs::read(&probe)?, b"{}");

    // 4. Fail-closed propagation checks in paths.rs and ds5-app/src/main.rs.
    let paths_rs = fs::read_to_string(workspace_root().join("crates/ds5-safety/src/paths.rs"))?;
    assert!(
        !paths_rs.contains("let _ = harden_directory_owner_only_acl"),
        "SEC-001: resolve_user_data_dir must never swallow harden_directory_owner_only_acl errors"
    );
    let main_rs = fs::read_to_string(workspace_root().join("crates/ds5-app/src/main.rs"))?;
    let app_lib_rs = fs::read_to_string(workspace_root().join("crates/ds5-app/src/lib.rs"))?;
    assert!(
        !main_rs.contains("resolve_user_data_dir(true).ok()")
            && !app_lib_rs.contains("resolve_user_data_dir(true).ok()"),
        "SEC-001: run_serve must propagate resolve_user_data_dir(true) fail-closed instead of .ok()"
    );
    Ok(())
}

#[test]
fn tdd_sec_002_reject_drive_roots_curdir_users_userprofile_and_boot_dirs() -> TestResult {
    let mut blocked_paths = vec![
        PathBuf::from(r"C:\"),
        PathBuf::from(r"D:\"),
        PathBuf::from(r"C:\."),
        PathBuf::from(r"C:\Users"),
        PathBuf::from(r"C:\Boot"),
        PathBuf::from(r"C:\Boot\BCD"),
        PathBuf::from(r"C:\Recovery"),
        PathBuf::from(r"C:\EFI"),
        PathBuf::from(r"C:\System Volume Information"),
        PathBuf::from(r"C:\$Recycle.Bin"),
    ];
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let trimmed = profile.trim();
        if !trimmed.is_empty() {
            blocked_paths.push(PathBuf::from(trimmed));
        }
    }
    for bad in &blocked_paths {
        assert!(
            validate_safe_game_dir(bad).is_err(),
            "SEC-002: validate_safe_game_dir must reject '{}'",
            bad.display()
        );
        assert!(
            validate_user_data_dir(bad).is_err(),
            "SEC-002: validate_user_data_dir must reject '{}'",
            bad.display()
        );
    }
    Ok(())
}

#[test]
fn tdd_sec_003_ancestor_reparse_parentdir_and_handle_toctou_guards() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let real_dir = tmp.path().join("real_vault");
    fs::create_dir_all(&real_dir)?;
    let secret_file = real_dir.join("victim.json");
    fs::write(&secret_file, b"{\"keep\":true}")?;

    let junc = tmp.path().join("junc_vault");
    let _guard = JunctionGuard::create(junc.clone(), &real_dir)?;
    let via_junc = junc.join("victim.json");

    // 1. remove_file_with_retry, snapshot_regular_file, write_unique_corrupt_backup MUST check full ancestor reparse chain!
    assert!(
        matches!(
            snapshot_regular_file(&via_junc),
            Err(SafetyError::ReparsePointRefused(_))
        ),
        "SEC-003: snapshot_regular_file must refuse ancestor NTFS junction"
    );
    assert!(
        matches!(
            write_unique_corrupt_backup(&via_junc, b"bad"),
            Err(SafetyError::ReparsePointRefused(_))
        ),
        "SEC-003: write_unique_corrupt_backup must refuse ancestor NTFS junction"
    );
    assert!(
        matches!(
            remove_file_with_retry(&via_junc, 2),
            Err(SafetyError::ReparsePointRefused(_))
        ),
        "SEC-003: remove_file_with_retry must refuse ancestor NTFS junction"
    );
    assert_eq!(
        fs::read(&secret_file)?,
        b"{\"keep\":true}",
        "SEC-003: victim file behind junction must remain untouched"
    );

    // 2. ensure_safe_dir_all MUST reject ParentDir ('..') traversal segments!
    let parent_escape = tmp.path().join("a").join("..").join("escaped_dir");
    assert!(
        ensure_safe_dir_all(&parent_escape).is_err(),
        "SEC-003: ensure_safe_dir_all must reject ParentDir ('..') components"
    );

    // 3. ensure_safe_dir_all MUST reject regular file collision at target path!
    let blocker_file = tmp.path().join("blocker_file");
    fs::write(&blocker_file, b"not_a_dir")?;
    assert!(
        ensure_safe_dir_all(&blocker_file).is_err(),
        "SEC-003: ensure_safe_dir_all must fail when target is a regular file"
    );
    assert!(
        ensure_safe_dir_all(&blocker_file.join("child")).is_err(),
        "SEC-003: ensure_safe_dir_all must fail when ancestor is a regular file"
    );
    Ok(())
}

#[test]
fn tdd_sec_004_zip_unicode_casefold_ratio_dos_reparse_83_bidi_and_sha256() -> TestResult {
    // 1. Path bypasses: 8.3 short alias, BiDi override, anti-cheat leaf, double executable extension.
    for bad_entry in [
        "PROGRA~1/mod.ini",
        "mods/EASYAN~1/cfg.ini",
        "mods/evil\u{202E}ini.exe",
        "mods/evil\u{200F}cfg.ini",
        "mods/battleye.dll",
        "mods/vanguard.dll",
        "mods/xigncode3.asi",
        "mods/payload.exe.txt",
        "mods/dropper.ps1.json",
        "mods/hook.bat.ini",
    ] {
        assert!(
            validate_zip_entry_path(bad_entry).is_err(),
            "SEC-004: validate_zip_entry_path must reject '{bad_entry}'"
        );
    }

    // 2. Unicode full case-folding collision (`Мод.ini` vs `мод.ini`) inside one ZIP archive.
    let mut uni_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut uni_buf);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zw.start_file("mods/Мод.ini", opts)?;
        zw.write_all(b"first=1\n")?;
        zw.start_file("mods/мод.ini", opts)?;
        zw.write_all(b"second=2\n")?;
        zw.finish()?;
    }
    let tmp = tempfile::tempdir()?;
    let dest_uni = tmp.path().join("dest_uni");
    fs::create_dir_all(&dest_uni)?;
    assert!(
        extract_zip_bounded(
            Cursor::new(uni_buf.into_inner()),
            &dest_uni,
            ZipExtractLimits::default()
        )
        .is_err(),
        "SEC-004: Unicode case-folding collision ('Мод.ini' vs 'мод.ini') must be rejected"
    );

    // 3. Sub-1 MiB zip-bomb entry (64 KiB < 1 MiB threshold, ratio > 100:1) MUST be rejected!
    let mut sub_1m_bomb = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut sub_1m_bomb);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        zw.start_file("mods/sub1m.bin", opts)?;
        zw.write_all(&vec![0u8; 64 * 1024])?;
        zw.finish()?;
    }
    let dest_bomb = tmp.path().join("dest_bomb");
    fs::create_dir_all(&dest_bomb)?;
    assert!(
        extract_zip_bounded(
            Cursor::new(sub_1m_bomb.into_inner()),
            &dest_bomb,
            ZipExtractLimits::default()
        )
        .is_err(),
        "SEC-004: sub-1 MiB zip-bomb ratio > 100:1 must be rejected even below 1 MiB"
    );

    // 4. Special POSIX mode (FIFO 0o010644), DOS-tagged upper-16 symlink (0o120777 << 16),
    //    Windows reparse attribute (0x0400), and directory traversal entry (`../escape_dir/`) MUST be rejected!
    let patch_cd_ext_attr = |mut raw: Vec<u8>, create_sys: u8, ext_attr: u32| -> Result<Vec<u8>, Box<dyn Error>> {
        let pos = raw
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .ok_or("missing ZIP Central Directory signature")?;
        raw[pos + 5] = create_sys;
        raw[pos + 38..pos + 42].copy_from_slice(&ext_attr.to_le_bytes());
        Ok(raw)
    };
    let mut base_attr_zip = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut base_attr_zip);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zw.start_file("mods/named_pipe.ini", opts)?;
        zw.write_all(b"x")?;
        zw.finish()?;
    }
    let base_raw = base_attr_zip.into_inner();
    let dest_fifo = tmp.path().join("dest_fifo");
    fs::create_dir_all(&dest_fifo)?;
    for (label, sys, ext_attr) in [
        ("POSIX FIFO 0o010644", 3u8, 0o010644u32 << 16),
        ("DOS-system upper-16 symlink 0o120777", 0u8, 0o120777u32 << 16),
        ("Windows reparse 0x0400", 0u8, 0x0000_0420u32),
    ] {
        let patched = patch_cd_ext_attr(base_raw.clone(), sys, ext_attr)?;
        assert!(
            extract_zip_bounded(
                Cursor::new(patched),
                &dest_fifo,
                ZipExtractLimits::default()
            )
            .is_err(),
            "SEC-004: {label} entry must be rejected"
        );
    }

    let mut bad_dir_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut bad_dir_buf);
        zw.add_directory("../escape_dir/", SimpleFileOptions::default())?;
        zw.finish()?;
    }
    assert!(
        extract_zip_bounded(
            Cursor::new(bad_dir_buf.into_inner()),
            &dest_fifo,
            ZipExtractLimits::default()
        )
        .is_err(),
        "SEC-004: invalid traversal directory entry must be validated before continue"
    );

    // 5. sha256_file_safe MUST reject directories and ancestor NTFS junctions.
    assert!(
        sha256_file_safe(&dest_fifo, 1024).is_err(),
        "SEC-004: sha256_file_safe must reject directories"
    );
    let real_f_dir = tmp.path().join("real_hash_dir");
    fs::create_dir_all(&real_f_dir)?;
    fs::write(real_f_dir.join("a.bin"), b"1234")?;
    let junc_hash = tmp.path().join("junc_hash_dir");
    let _jg = JunctionGuard::create(junc_hash.clone(), &real_f_dir)?;
    assert!(
        matches!(
            sha256_file_safe(&junc_hash.join("a.bin"), 1024),
            Err(SafetyError::ReparsePointRefused(_))
        ),
        "SEC-004: sha256_file_safe must reject files accessed via ancestor junction"
    );
    Ok(())
}

#[test]
fn tdd_sec_005_pii_obfuscation_bare_cr_vt100_long_osc_ipv6_json_esc_and_pem() -> TestResult {
    let long_osc = format!(
        "err\x1b]0;{}\x07D:\\AliceOscVault\\secret.txt",
        "W".repeat(220)
    );
    for (raw, forbidden) in [
        ("pass\rword=SuperCrSecret99", "SuperCrSecret99"),
        ("peer 192.168.\r1.55 ok", "192.168"),
        ("pass\x1b(Bword=Vt100Secret99", "Vt100Secret99"),
        (
            "Authorization:\u{2003}Bearer\u{202F}UniSpaceJwt99",
            "UniSpaceJwt99",
        ),
        (long_osc.as_str(), "AliceOscVault"),
        ("https://example.com\x1b[0m192.168.1.77", "192.168.1.77"),
        ("id1\x1b[0m20::1", "20::1"),
        ("fe80::1\x1b[0ma_tail", "fe80::1"),
        (r#"{"m":"log\u000aaa:bb:cc:dd:ee:ff"}"#, "aa:bb:cc"),
        (
            r#"{"m":"log\u0020HID\\VID_054C&PID_0CE6\\7&abc"}"#,
            "VID_054C",
        ),
        (
            "-----BEGIN AES-256-CBC PRIVATE KEY-----\nMIIEvHyphenKey99\n-----END AES-256-CBC PRIVATE KEY-----",
            "MIIEvHyphenKey99",
        ),
        (
            "-----BEGIN X.509 CERTIFICATE-----\nMIIDotCert99\n-----END X.509 CERTIFICATE-----",
            "MIIDotCert99",
        ),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "SEC-005 leak of '{forbidden}' on '{raw}' -> '{out}'"
        );
    }

    // EMAIL_RE must not corrupt JSON \u0020 escapes into invalid `\<email>`.
    let email_json = r#"{"msg":"contact\u0020alice@example.com"}"#;
    let scrubbed_email_json = scrub_pii(email_json);
    assert!(
        !scrubbed_email_json.contains("alice@example.com"),
        "SEC-005: email after \\u0020 must be redacted: {scrubbed_email_json}"
    );
    let parsed_json: Value = serde_json::from_str(&scrubbed_email_json).map_err(|e| {
        format!("SEC-005: EMAIL_RE corrupted valid JSON '{scrubbed_email_json}': {e}")
    })?;
    assert!(
        parsed_json["msg"]
            .as_str()
            .is_some_and(|s| s.contains("<email>"))
    );

    // Underscore-adjacent USERNAME must be redacted.
    if let Ok(user) = std::env::var("USERNAME")
        && user.len() >= 3
    {
        let probe = format!("cache_dir_{user}_profile");
        let out = scrub_pii(&probe);
        assert!(
            !out.to_ascii_lowercase()
                .contains(&user.to_ascii_lowercase()),
            "SEC-005: underscore-adjacent USERNAME '{user}' leaked in '{out}'"
        );
    }
    Ok(())
}

#[test]
fn tdd_sec_006_pii_key_policy_mac_tokens_unescape_order_and_512kib_fail_closed() -> TestResult {
    for key in [
        "wifi_mac",
        "hci_mac",
        "bt_hci_mac",
        "bt_mac_profile",
        "mac_props",
        "mac_provider",
        "mac_osint",
        "mac_minimal",
        "btmacid",
    ] {
        let kv_line = format!("{key}=112233445566");
        let scrubbed_kv = scrub_pii(&kv_line);
        assert!(
            !scrubbed_kv.contains("112233445566"),
            "SEC-006: key '{key}' leaked in scrub_pii: {scrubbed_kv}"
        );
        let j = json!({ key: "aa:bb:cc:dd:ee:ff" });
        let sj = scrub_json_value(&j);
        assert_eq!(
            sj[key], "<redacted>",
            "SEC-006: key '{key}' must be classified sensitive in scrub_json_value"
        );
    }

    // Apple hardware/OS product tokens must remain non-sensitive.
    let benign = scrub_json_value(&json!({
        "mac_os": "15.2",
        "mac_book": "Air",
        "mac_mini": "M4",
        "mac_studio": "M2",
        "mac_pro": "Tower",
        "i_mac": "24in"
    }));
    assert_eq!(benign["mac_os"], "15.2");
    assert_eq!(benign["mac_pro"], "Tower");
    assert_eq!(benign["i_mac"], "24in");

    // Escaped ZWSP inside key (`"pass\u200bword"`) and escaped backslash before 't' (`"a\\token"`).
    for (raw, forbidden) in [
        (r#"{"pass\u200bword": "ZwspKeySecret99"}"#, "ZwspKeySecret99"),
        (r#"{"a\\token": "BackslashTKeySecret99"}"#, "BackslashTKeySecret99"),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "SEC-006: escaped key bypass leaked '{forbidden}' -> '{out}'"
        );
    }

    // Oversized >512 KiB key MUST fail CLOSED ("<redacted>"), never fail open!
    let huge_key = format!("{}_custom", "k".repeat(525_000));
    let mut big_map = Map::new();
    big_map.insert(huge_key.clone(), Value::String("OversizedKeySecret99".into()));
    let scrubbed_big = scrub_json_value(&Value::Object(big_map));
    assert_eq!(
        scrubbed_big[&huge_key], "<redacted>",
        "SEC-006: >512 KiB JSON key must fail closed"
    );
    Ok(())
}

#[test]
fn tdd_sec_007_pii_paths_json_file_uri_unc_u_escapes_guid_and_escaped_quotes() -> TestResult {
    for (raw, forbidden) in [
        (
            r#"{"uri":"file:\/\/\/C:\/Users\/AliceJsonUri\/secret.txt"}"#,
            "AliceJsonUri",
        ),
        (
            r"file://\filesrv.internal\share\AliceUncBs\secret.txt",
            "filesrv.internal",
        ),
        (
            "file:///C|/Users/AlicePipeDrive/secret.txt",
            "AlicePipeDrive",
        ),
        (
            "file://///filesrv5.internal/share/Alice5Slash/secret.txt",
            "filesrv5.internal",
        ),
        (
            r"target:\\filesrv-colon.internal\share\AliceColon\secret.txt",
            "filesrv-colon.internal",
        ),
        (";~/alice_semi_secret/id_rsa", "alice_semi_secret"),
        ("{/Users/alice_brace/id_rsa}", "alice_brace"),
        ("|/home/alice_pipe/id_rsa|", "alice_pipe"),
        ("`~/alice_backtick/id_rsa`", "alice_backtick"),
        ("<td>/home/alice_html/id_rsa</td>", "alice_html"),
        (
            r#"{"p":"C:\\Users\\\u0418\u0432\u0430\u043d\\secret_cyr.txt"}"#,
            "secret_cyr.txt",
        ),
        (
            r"C:\Users\\AliceDoubleBs\Documents\\secret.txt",
            "AliceDoubleBs",
        ),
        ("/home/alice_double_slash//secrets/id_rsa", "id_rsa"),
        (
            r"C:\Users\AliceGuid\AppData\{12345678-1234-1234-1234-123456789ABC}\secret_guid.dat",
            "secret_guid.dat",
        ),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "SEC-007 path leak of '{forbidden}' on '{raw}' -> '{out}'"
        );
    }

    // Escaped quotes inside nested JSON string MUST preserve valid JSON!
    let nested_json = r#"{"outer":"{\"p\":\"C:\\\\Users\\\\AliceNested\\\\a.txt\"}"}"#;
    let scrubbed_nested = scrub_pii(nested_json);
    assert!(!scrubbed_nested.contains("AliceNested"));
    let reparsed: Value = serde_json::from_str(&scrubbed_nested).map_err(|e| {
        format!("SEC-007: scrub_local_paths corrupted valid nested JSON '{scrubbed_nested}': {e}")
    })?;
    assert!(reparsed["outer"].is_string());

    // Localized non-ASCII OS error text after `:` delimiter outside path must be preserved.
    let ru_err = r"C:\Users\AliceRu\secret.txt: Отказано в доступе";
    let scrubbed_ru = scrub_pii(ru_err);
    assert_eq!(
        scrubbed_ru, "<path>: Отказано в доступе",
        "SEC-007: localized OS error outside path must not be swallowed: {scrubbed_ru}"
    );
    Ok(())
}

#[test]
fn tdd_sec_008_pii_net_tokens_url_userinfo_ipv4_colon_pair_and_ipv6_zones() -> TestResult {
    for (raw, forbidden) in [
        (
            "https://alice.com;role=admin:SubDelimSecret99@example.com/api",
            "SubDelimSecret99",
        ),
        (
            "https://u[0]:pa]ss}Unbal99@example.com/api",
            "Unbal99",
        ),
        ("https://alice:p<3Angle99@example.com/api", "Angle99"),
        (
            "https://admin:LeadDotSecret99@.internal.corp/api",
            "LeadDotSecret99",
        ),
        ("https://admin:EmptyHostPort99@:8080/api", "EmptyHostPort99"),
        (
            "1password://vault_u:DigitScheme99@vault.local/item",
            "DigitScheme99",
        ),
        (
            "my_rpc://svc_u:UnderScheme99@rpc.local/call",
            "UnderScheme99",
        ),
        (
            r#"{"u":"https:\u002f\u002falice:UniSlashSecret99@example.com\u002fv1"}"#,
            "UniSlashSecret99",
        ),
        ("10.0.0.1:192.168.1.50", "10.0.0.1"),
        ("10.0.0.1:192.168.1.50", "192.168.1.50"),
        ("10.0.0.1:8080ms", "10.0.0.1"),
        (r#"{"ip":"log\u000afe80::1234"}"#, "fe80::1234"),
        ("host::dead:beef", "dead:beef"),
        ("2001:db8:1:2:3:4:5:6.json", "2001:db8"),
        ("[fe80::1%Will's Wi-Fi]:8080", "fe80::1"),
        ("[fe80::1%Will's Wi-Fi]:8080", "Will's"),
        ("peer fe80::1%Alice's_LAN ok", "Alice's_LAN"),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "SEC-008 leak of '{forbidden}' on '{raw}' -> '{out}'"
        );
    }

    assert_eq!(scrub_pii("10.0.0.1:192.168.1.50"), "<ip>:<ip>");
    assert_eq!(scrub_pii("10.0.0.1:8080ms"), "<ip>:8080ms");

    // Credential-less empty-port URL followed by comma + email MUST NOT corrupt the URL!
    assert_eq!(
        scrub_pii("https://example.com:,alice@corp.example"),
        "https://example.com:,<email>"
    );

    // Credential-less URL ending in escaped literal backslash `\\"` before sibling email field MUST stay valid JSON!
    let bs_url_json = r#"{"u":"https://example.com\\","e":"alice@corp.example"}"#;
    let scrubbed_bs = scrub_pii(bs_url_json);
    let parsed: Value = serde_json::from_str(&scrubbed_bs).map_err(|e| {
        format!("SEC-008: escaped-backslash URL corrupted valid JSON '{scrubbed_bs}': {e}")
    })?;
    assert_eq!(parsed["u"], r"https://example.com\");
    assert_eq!(parsed["e"], "<email>");
    Ok(())
}

#[test]
fn tdd_sec_009_pii_secrets_empty_kv_fail_closed_quotes_dotted_yaml_and_headers() -> TestResult {
    // 1. Empty sensitive KV line must not swallow the next line's key= or normal field.
    let empty_kv_1 = scrub_pii("password=\napi_key = NextLineApiSecret99");
    assert!(
        !empty_kv_1.contains("NextLineApiSecret99") && empty_kv_1.contains("api_key"),
        "SEC-009: empty KV line swallowed next line's key= prefix: {empty_kv_1}"
    );
    let empty_kv_2 = scrub_pii("token=\nnormal_field=KEEP_NORMAL_VAL");
    assert!(
        empty_kv_2.contains("normal_field=KEEP_NORMAL_VAL"),
        "SEC-009: empty KV line destroyed non-sensitive next line: {empty_kv_2}"
    );

    // 2. Unclosed multiline container at col 0, quote conflation, 2-char py prefixes, multi-bs quotes,
    //    dotted keys, spaced s / n, YAML tags/anchors, pass-order compound suffix, chained key, multiline quote.
    for (raw, forbidden) in [
        (
            "\"credentials\": {\n\"secret\": \"Col0UnclosedObjSecret99\"",
            "Col0UnclosedObjSecret99",
        ),
        (
            "Bearer (\n\"Col0UnclosedBearerSecret99\"",
            "Col0UnclosedBearerSecret99",
        ),
        (
            r#"{\"secret\": {\"k\": \"val's } DistinctQuoteSecret99\"}, \"keep\": 1}"#,
            "DistinctQuoteSecret99",
        ),
        (
            r#"{rb'token': br'Py2CharTokSecret99', rf"api_key": fr"Py2CharApiSecret99"}"#,
            "Py2CharTokSecret99",
        ),
        (
            r#"{rb'token': br'Py2CharTokSecret99', rf"api_key": fr"Py2CharApiSecret99"}"#,
            "Py2CharApiSecret99",
        ),
        (
            r#"\\\"token\\\": \\\"MultiBs3Secret99\\\""#,
            "MultiBs3Secret99",
        ),
        (
            "api.key=DottedApiSecret99 private.key=DottedPrivSecret99",
            "DottedApiSecret99",
        ),
        (
            "api.key=DottedApiSecret99 private.key=DottedPrivSecret99",
            "DottedPrivSecret99",
        ),
        ("device s / n: SN_SPACED_UNQUOTED_99", "SN_SPACED_UNQUOTED_99"),
        (
            "password: !secret &anc YamlAnchorTagSecret99",
            "YamlAnchorTagSecret99",
        ),
        (
            "api_key=ghp_1234567890abcdef:CompoundSuffixSecret99",
            "CompoundSuffixSecret99",
        ),
        (
            r#""password": "SuperSecretPasswordNoDigits": "other_val""#,
            "SuperSecretPasswordNoDigits",
        ),
        (
            "\"secret\": \"line1\ntoken=mid_part\nLine3MultilineQuoteSecret99\"",
            "Line3MultilineQuoteSecret99",
        ),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "SEC-009 secret leak of '{forbidden}' on '{raw}' -> '{out}'"
        );
    }

    // 3. Long-prefix (>128 bytes) header inside JSON string MUST NOT eat closing quote or sibling JSON fields!
    let long_hdr_json = format!(
        r#"{{"log":"{} Authorization: Bearer LongPrefixHdrSecret99","sibling":"KEEP_SIBLING_OK"}}"#,
        "P".repeat(180)
    );
    let scrubbed_hdr = scrub_pii(&long_hdr_json);
    assert!(!scrubbed_hdr.contains("LongPrefixHdrSecret99"));
    let parsed_hdr: Value = serde_json::from_str(&scrubbed_hdr).map_err(|e| {
        format!("SEC-009: inside_json_str header truncation destroyed valid JSON '{scrubbed_hdr}': {e}")
    })?;
    assert_eq!(parsed_hdr["sibling"], "KEEP_SIBLING_OK");
    Ok(())
}

#[test]
fn tdd_sec_010_ssrf_rfc6890_ipv6_url_allowlist_traversal_and_localhost_ci() -> TestResult {
    // 1. RFC 6890 non-global IPv6 prefixes MUST be rejected.
    for non_global in [
        "::ffff:0:10.0.0.1",
        "::ffff:0:8.8.8.8",
        "2001:2::1",
        "2001:2:0:ffff::1",
        "3fff::1",
        "3fff:0fff:ffff::1",
        "5f00::1",
        "5f00:ffff::1",
    ] {
        let ip: IpAddr = non_global.parse()?;
        assert!(
            !is_global_ip(ip) && validate_global_ip(ip).is_err(),
            "SEC-010: RFC 6890 non-global IPv6 '{non_global}' must be blocked"
        );
    }

    // 2. URL allowlist traversal, zone-ID, non-canonical IPv4, +port, multi-colon, empty brackets.
    let prefixes = &[
        "https://github.com/OldKrab/",
        "https://1.1.1.1/",
        "https://[2606:4700:4700::1111]/",
    ];
    for bad_url in [
        "https://github.com/OldKrab/../evil/mod.zip",
        "https://github.com/OldKrab/%2e%2e/evil/mod.zip",
        "https://github.com/OldKrab/repo%2f..%2fevil/mod.zip",
        "https://[2606:4700:4700::1111%25eth0]/a",
        "https://0177.0.0.1/a",
        "https://2130706433/a",
        "https://1.1.1.1./a",
        "https://github.com:+443/OldKrab/a",
        "https://github.com:foo:443/OldKrab/a",
        "https://[]/a",
    ] {
        assert!(
            validate_https_allowlist_url(bad_url, &[prefixes[0], "https://github.com", "https://0177.0.0.1/", "https://2130706433/", "https://1.1.1.1./", "https://[2606:4700:4700::1111%25eth0]/", "https://[]/"]).is_err(),
            "SEC-010: unsafe URL '{bad_url}' must be rejected"
        );
    }

    // 3. Case-insensitive localhost in validate_loopback_host.
    assert!(validate_loopback_host("LOCALHOST").is_ok());
    assert!(validate_loopback_host("LocalHost").is_ok());
    Ok(())
}

#[test]
fn tdd_bug_001_reparse_surrogate_trailing_slash_on_non_surrogate_reparse_dir() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let cloud_like_dir = tmp.path().join("wof_cloud_dir");
    fs::create_dir_all(&cloud_like_dir)?;
    let _reparse_guard = NonSurrogateReparseGuard::attach(cloud_like_dir.clone())?;

    // Without trailing slash: non-surrogate reparse tag (0x0000_0100) is NOT a name surrogate.
    assert!(
        !is_symlink_or_reparse_point(&cloud_like_dir),
        "BUG-001 precondition: non-surrogate reparse dir without trailing slash must return false"
    );

    // With trailing backslash and forward slash: FindFirstFileW must NOT fail with false-positive true!
    let with_bs = PathBuf::from(format!("{}\\", cloud_like_dir.display()));
    let with_fs = PathBuf::from(format!("{}/", cloud_like_dir.display()));
    assert!(
        !is_symlink_or_reparse_point(&with_bs),
        "BUG-001: trailing backslash on non-surrogate reparse dir caused false-positive ReparsePointRefused"
    );
    assert!(
        !is_symlink_or_reparse_point(&with_fs),
        "BUG-001: trailing slash on non-surrogate reparse dir caused false-positive ReparsePointRefused"
    );
    Ok(())
}

#[test]
fn tdd_concurrency_001_zip_guard_preserve_existing_tmp_and_rollback_partial() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dest = tmp.path().join("extract_dest");
    fs::create_dir_all(&dest)?;

    // Pre-create a file matching the legacy PID-only temp path `.first.ini.ds5tmp.<pid>`!
    let legacy_tmp = dest.join(format!(".first.ini.ds5tmp.{}", std::process::id()));
    fs::write(&legacy_tmp, b"PRE_EXISTING_USER_DATA")?;

    // Build a 2-entry ZIP where entry 1 succeeds and entry 2 fails mid-archive (banned .exe).
    let mut zbuf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zbuf);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zw.start_file("first.ini", opts)?;
        zw.write_all(b"[mod]\nok=1\n")?;
        zw.start_file("second_bad.exe", opts)?;
        zw.write_all(b"MZ_BLOCKED")?;
        zw.finish()?;
    }

    let res = extract_zip_bounded(
        Cursor::new(zbuf.into_inner()),
        &dest,
        ZipExtractLimits::default(),
    );
    assert!(res.is_err(), "CONCURRENCY-001: archive with banned 2nd entry must fail");

    // 1. Pre-existing file at legacy temp path MUST NEVER be deleted!
    assert_eq!(
        fs::read(&legacy_tmp)?,
        b"PRE_EXISTING_USER_DATA",
        "CONCURRENCY-001: pre-existing file was destructively deleted on AlreadyExists / temp collision"
    );

    // 2. Partial extraction (`first.ini`) MUST be rolled back when archive fails mid-extraction!
    assert!(
        !dest.join("first.ini").exists(),
        "CONCURRENCY-001: partial extraction 'first.ini' was left behind on mid-archive error"
    );
    Ok(())
}

#[test]
fn tdd_perf_002_cached_env_identity_rules_and_wiretap_outside_mutex() -> TestResult {
    // Warmup once so LazyLock regexes and env cache initialize.
    let _ = scrub_pii("Controller status ok on port 8765");

    let t0 = Instant::now();
    for i in 0..600 {
        let out = scrub_pii(&format!("Controller frame {i} healthy"));
        assert!(!out.is_empty());
    }
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(
        elapsed_ms < 25,
        "PERF-002: 600 scrub_pii calls took {elapsed_ms}ms (expected < 25ms with cached EnvIdentityRules; uncached Regex::new recompiles 3,000+ DFAs)"
    );

    // Also verify WiretapBuffer::push scrubs outside the Mutex lock and caps input length.
    let pnp_src = fs::read_to_string(workspace_root().join("crates/ds5-core/src/pnp_runtime.rs"))?;
    let push_body = pnp_src
        .split("pub fn push(")
        .nth(1)
        .and_then(|s| s.split("pub fn snapshot(").next())
        .ok_or("missing WiretapBuffer::push")?;
    let scrub_pos = push_body
        .find("scrub_pii(")
        .or_else(|| {
            assert!(
                pnp_src.contains("fn scrub_and_cap(") && pnp_src.contains("scrub_pii("),
                "PERF-002: scrub_and_cap helper must invoke scrub_pii()"
            );
            push_body.find("scrub_and_cap(")
        })
        .ok_or("missing scrub_pii/scrub_and_cap in push")?;
    let lock_pos = push_body.find(".lock()").ok_or("missing .lock() in push")?;
    assert!(
        scrub_pos < lock_pos,
        "PERF-002: WiretapBuffer::push must run scrub_pii() BEFORE acquiring self.inner.lock()"
    );
    Ok(())
}

#[test]
fn tdd_perf_005_secret_scan_ctx_indent_at_linear_scaling_200kb() -> TestResult {
    // Single-line payload where early match triggers eol_at lookahead to end-of-line (200 KB),
    // causing old SecretScanCtx::indent_at (`if end < self.scanned_up_to`) to walk backwards to index 0
    // on EVERY subsequent sensitive KV match -> O(N^2)!
    let first = "Authorization: Bearer first_tok ";
    let unit = "token=abcd1234 ";
    let make_input = |target_bytes: usize| -> String {
        let reps = target_bytes / unit.len();
        let mut s = String::with_capacity(first.len() + reps * unit.len());
        s.push_str(first);
        for _ in 0..reps {
            s.push_str(unit);
        }
        s
    };
    let in_100k = make_input(100_000);
    let in_200k = make_input(200_000);

    // Warmup
    let _ = scrub_pii(&make_input(4_000));

    let t1 = Instant::now();
    let out1 = scrub_pii(&in_100k);
    let d1 = t1.elapsed().as_secs_f64().max(0.000_1);

    let t2 = Instant::now();
    let out2 = scrub_pii(&in_200k);
    let d2 = t2.elapsed();
    let d2_ms = d2.as_millis();
    let ratio = d2.as_secs_f64() / d1;

    assert!(!out1.contains("abcd1234") && !out2.contains("abcd1234"));
    assert!(
        d2_ms < 80 && ratio < 2.8,
        "PERF-005: quadratic O(N^2) indent_at regression: 100KB={:.1}ms, 200KB={}ms, ratio={:.2}x (expected <80ms and <2.8x)",
        d1 * 1000.0,
        d2_ms,
        ratio
    );
    Ok(())
}

#[test]
fn tdd_perf_009_scrub_json_value_stops_at_max_scrub_nodes_budget() -> TestResult {
    let huge_arr = Value::Array(
        (0..50_000)
            .map(|i| Value::String(format!("item_{i}")))
            .collect(),
    );
    let t0 = Instant::now();
    let out_arr = scrub_json_value(&huge_arr);
    let arr_ms = t0.elapsed().as_millis();
    let items = out_arr.as_array().ok_or("expected array")?;
    assert!(
        items.len() <= 4097,
        "PERF-009: scrub_json_rec kept iterating 50,000 array items after MAX_SCRUB_NODES=4096 (got len={})",
        items.len()
    );
    assert_eq!(
        items.last().and_then(Value::as_str),
        Some("<truncated>"),
        "PERF-009: truncated array must end with single <truncated> marker"
    );
    assert!(
        arr_ms < 100,
        "PERF-009: 50,000-element array took {arr_ms}ms"
    );

    let mut huge_map = Map::new();
    for i in 0..20_000 {
        huge_map.insert(format!("key_{i}"), Value::String("v".into()));
    }
    let t1 = Instant::now();
    let out_obj = scrub_json_value(&Value::Object(huge_map));
    let obj_ms = t1.elapsed().as_millis();
    let map = out_obj.as_object().ok_or("expected object")?;
    assert!(
        map.len() <= 4097,
        "PERF-009: scrub_json_rec kept iterating 20,000 object keys after MAX_SCRUB_NODES=4096 (got len={})",
        map.len()
    );
    assert!(obj_ms < 100, "PERF-009: 20,000-key object took {obj_ms}ms");
    Ok(())
}

#[test]
fn tdd_perf_010_url_userinfo_angle_at_flood_192kb_linear_time() -> TestResult {
    // 192 KB '@'-bearing XML PI / HTML comment flood after `https://`
    let flood = format!("https://{}example.com/api", "@<!--x-->".repeat(21_300));
    assert!(flood.len() >= 190_000);

    let t0 = Instant::now();
    let out = scrub_pii(&flood);
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(!out.is_empty());
    assert!(
        elapsed_ms < 50,
        "PERF-010: 192 KB '@<!--x-->' URL flood took {elapsed_ms}ms (must be < 50ms O(N), not quadratic)"
    );
    Ok(())
}

#[test]
fn tdd_test_004_safety_no_unreachable_retry_tails_and_coverage_suite() -> TestResult {
    let root = workspace_root();
    let paths_src = fs::read_to_string(root.join("crates/ds5-safety/src/paths.rs"))?;
    assert!(
        !paths_src.contains("\"exhausted retries\"")
            && !paths_src.contains("\"exhausted rename retries\""),
        "TEST-004: unreachable post-loop dead error tails must be removed from paths.rs"
    );
    let cov_suite = root.join("crates/ds5-safety/tests/cc7_l1_safety_coverage.rs");
    assert!(
        cov_suite.is_file(),
        "TEST-004: dedicated >=95% coverage suite crates/ds5-safety/tests/cc7_l1_safety_coverage.rs must exist"
    );
    Ok(())
}
