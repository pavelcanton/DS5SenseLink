use std::error::Error;
use std::io::{Cursor, Write};
use std::net::IpAddr;
use std::path::Path;

use ds5_safety::net::{
    FORBIDDEN_USBIP_PORT, is_global_ip, validate_global_ip, validate_https_allowlist_url,
    validate_loopback_host, validate_port,
};
use ds5_safety::paths::{
    has_invalid_windows_path_syntax, is_protected_system_dir, is_protected_user_dot_dir,
    is_windows_reserved_filename, read_file_with_retry, remove_file_with_retry, rename_with_retry,
    snapshot_regular_file, validate_safe_game_dir, validate_user_data_dir,
    write_unique_corrupt_backup,
};
use ds5_safety::pii::{sanitize_audio_error, scrub_json_value, scrub_pii};
use ds5_safety::reparse::{
    DirScanCache, harden_directory_owner_only_acl, normalize_win32_long_path,
};
use ds5_safety::zip_guard::{ZipExtractLimits, extract_zip_bounded, validate_zip_entry_path};
use serde_json::json;
use zip::write::SimpleFileOptions;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn network_loopback_port_3240_and_ssrf_global_ip() -> TestResult {
    assert!(validate_loopback_host("127.0.0.1").is_ok());
    assert!(validate_loopback_host("localhost").is_ok());
    assert!(validate_loopback_host("::1").is_ok());
    assert!(validate_loopback_host("0.0.0.0").is_err());
    assert!(validate_loopback_host("192.168.1.5").is_err());

    assert!(validate_port(FORBIDDEN_USBIP_PORT, true).is_err());
    assert!(validate_port(FORBIDDEN_USBIP_PORT, false).is_err());
    assert!(validate_port(0, true).is_ok());
    assert!(validate_port(0, false).is_err());
    assert!(validate_port(8765, false).is_ok());

    let blocked = [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.1.1",
        "100.64.0.1",
        "192.88.99.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.5",
        "::ffff:100.64.0.1",
        "2001:20::1",
        "2001:0::1",
        "::127.0.0.1",
        "64:ff9b::127.0.0.1",
        "64:ff9b:1::1",
        "198.18.0.1",
        "198.19.255.254",
        "192.0.0.1",
        "240.0.0.1",
        "64:ff9b::10.0.0.1",
        "64:ff9b::100.64.0.1",
        "64:ff9b::192.168.1.1",
        "64:ff9b::198.18.0.1",
        "64:ff9b:1::8.8.8.8",
        "2002:0a00:0001::1",
        "2002:c0a8:0101::1",
        "2002:7f00:0001::1",
        "2002:c612:0001::1",
        "2001:10::1",
        "2001:1f::1",
        "2001:2f::1",
        "2001:db8::1",
        "fec0::1",
        "feff::1",
        "100::1",
        "100::ffff",
    ];
    for ip_str in blocked {
        let ip: IpAddr = ip_str.parse()?;
        assert!(!is_global_ip(ip), "{ip_str} must NOT be considered global");
        assert!(validate_global_ip(ip).is_err());
    }
    for ok_str in [
        "140.82.121.4",
        "1.1.1.1",
        "192.88.98.1",
        "192.87.99.1",
        "198.17.0.1",
        "198.20.0.1",
        "192.0.1.1",
        "192.1.0.1",
        "2606:4700:4700::1111",
        "0:0:0:0:0:1::1",
        "64:ff9b::8.8.8.8",
        "64:ff9b::1.1.1.1",
        "64:ff9b:0:1::1",
        "64:ff9b:0:0:1::1",
        "64:ff9b:0:0:0:1::1",
        "2002:0808:0808::1",
        "2002:0101:0101::1",
        "2001:1::1",
        "2001:30::1",
        "2001:4860:4860::8888",
        "2001:db9::1",
        "fe00::1",
        "100:1::1",
        "100:0:1::1",
        "100:0:0:1::1",
    ] {
        let ip: IpAddr = ok_str.parse()?;
        assert!(is_global_ip(ip), "{ok_str} must be global");
        assert!(validate_global_ip(ip).is_ok());
    }

    let prefixes = &[
        "https://api.github.com/",
        "https://raw.githubusercontent.com/",
    ];
    assert!(validate_https_allowlist_url("https://api.github.com/repos/a/b", prefixes).is_ok());
    assert!(validate_https_allowlist_url("http://api.github.com/repos/a/b", prefixes).is_err());
    assert!(validate_https_allowlist_url("https://api.github.com:3240/x", prefixes).is_err());
    assert!(validate_https_allowlist_url("https://evil.example.com/x", prefixes).is_err());
    assert!(validate_https_allowlist_url("https://[::1]evil/x", prefixes).is_err());
    assert!(validate_https_allowlist_url("", prefixes).is_err());
    assert!(validate_https_allowlist_url(" https://api.github.com/a", prefixes).is_err());
    assert!(validate_https_allowlist_url("https://api.github.com/a\\b", prefixes).is_err());
    assert!(validate_https_allowlist_url("https://api.github.com/a\x01b", prefixes).is_err());
    assert!(validate_https_allowlist_url("https://user@api.github.com/a", prefixes).is_err());
    assert!(validate_https_allowlist_url("https:///a", prefixes).is_err());
    let base = "https://api.github.com/";
    let exact_2048 = format!("{base}{}", "a".repeat(2048 - base.len()));
    let over_2049 = format!("{base}{}", "a".repeat(2049 - base.len()));
    assert!(validate_https_allowlist_url(&exact_2048, prefixes).is_ok());
    assert!(validate_https_allowlist_url(&over_2049, prefixes).is_err());
    assert!(validate_https_allowlist_url("https://1.1.1.1/a", &["https://1.1.1.1/"]).is_ok());
    assert!(validate_https_allowlist_url("https://127.0.0.1/a", &["https://127.0.0.1/"]).is_err());
    // W5-4-F02: prefix without trailing slash must enforce authority/path boundary
    assert!(
        validate_https_allowlist_url(
            "https://api.github.com.evil.example/repos/a/b",
            &["https://api.github.com"]
        )
        .is_err()
    );
    assert!(
        validate_https_allowlist_url(
            "https://api.github.com:8443/repos/a/b",
            &["https://api.github.com"]
        )
        .is_err()
    );
    assert!(
        validate_https_allowlist_url(
            "https://api.github.com/repos_evil/a/b",
            &["https://api.github.com/repos"]
        )
        .is_err()
    );
    assert!(
        validate_https_allowlist_url(
            "https://api.github.com/repos/a/b",
            &["https://api.github.com"]
        )
        .is_ok()
    );
    Ok(())
}

#[test]
fn windows_path_reserved_names_dot_dirs_and_fs_guards() -> TestResult {
    for bad in [
        "CON",
        "con.txt",
        "NUL",
        "AUX.json",
        "COM1",
        "LPT9",
        "COM\u{00b9}",
        "PRN ",
    ] {
        assert!(is_windows_reserved_filename(bad), "{bad} must be reserved");
    }
    assert!(!is_windows_reserved_filename("config.json"));
    assert!(!is_windows_reserved_filename("console.log"));

    assert!(has_invalid_windows_path_syntax(r"\\server\share\x"));
    assert!(has_invalid_windows_path_syntax(r"\\?\C:\foo"));
    assert!(has_invalid_windows_path_syntax("C:relative\\path"));
    assert!(has_invalid_windows_path_syntax("C:\\dir\\..\\secret"));
    assert!(has_invalid_windows_path_syntax("C:\\dir\\file. "));
    assert!(has_invalid_windows_path_syntax("C:\\dir\\file:stream"));
    assert!(!has_invalid_windows_path_syntax(r"D:\Games\Cyberpunk 2077"));

    assert!(is_protected_system_dir(Path::new(r"C:\Windows\System32")));
    assert!(is_protected_system_dir(Path::new(r"C:\ProgramData\Foo")));
    assert!(is_protected_system_dir(Path::new(
        r"C:\Program Files\SomeApp"
    )));

    // SEC-006: block ALL sensitive user dot-directories (.ssh, .aws, .gnupg, .kube, .docker, .config, .gemini, .cargo)
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        for dot in [
            ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".config", ".gemini", ".cargo",
        ] {
            let p = Path::new(&home).join(dot).join("nested");
            assert!(
                is_protected_user_dot_dir(&p),
                "{dot} must be blocked (SEC-006)"
            );
            assert!(validate_safe_game_dir(&p).is_err());
        }
    }

    let tmp = tempfile::tempdir()?;
    let valid_user = tmp.path().join("DualSenseBridge");
    assert!(validate_user_data_dir(&valid_user).is_ok());
    assert!(validate_user_data_dir(Path::new(r"C:\Windows\Temp")).is_err());
    assert!(validate_user_data_dir(Path::new("relative\\dir")).is_err());
    assert!(validate_safe_game_dir(tmp.path()).is_ok());
    assert!(validate_safe_game_dir(Path::new("relative\\game")).is_err());
    assert!(validate_safe_game_dir(Path::new(r"C:\Program Files\Random")).is_err());

    // SEC-003 + BUG-013 + PERF-008 + CONCURRENCY-017/022
    std::fs::create_dir_all(&valid_user)?;
    harden_directory_owner_only_acl(&valid_user)?;
    let long_norm = normalize_win32_long_path(&valid_user);
    assert!(long_norm.is_dir());

    let mut cache = DirScanCache::default();
    assert!(cache.is_safe_dir(&valid_user));
    assert!(cache.is_safe_dir(&valid_user));

    let fpath = valid_user.join("test.json");
    std::fs::write(&fpath, b"{\"ok\":true}")?;
    assert_eq!(read_file_with_retry(&fpath, 3)?, b"{\"ok\":true}");
    let bak1 = write_unique_corrupt_backup(&fpath, b"bad1")?;
    let bak2 = write_unique_corrupt_backup(&fpath, b"bad2")?;
    assert_ne!(bak1, bak2);
    assert_eq!(
        snapshot_regular_file(&valid_user.join("missing.json"))?,
        None
    );
    let moved = valid_user.join("moved.json");
    rename_with_retry(&fpath, &moved, 3)?;
    remove_file_with_retry(&moved, 3)?;
    assert!(!moved.exists());
    Ok(())
}

#[test]
fn zero_pii_scrubber_bug_002_021_024_and_perf_005() -> TestResult {
    let sample = r"User C:\Users\Alice\AppData\Local\DualSenseBridge failed for alice@example.com MAC AA:BB:CC:DD:EE:FF token=ghp_1234567890abcdef Bearer secret_jwt_val ip 192.168.1.42 https://admin:hunter2@host.example/x";
    let scrubbed = scrub_pii(sample);
    assert!(!scrubbed.contains("Alice"));
    assert!(!scrubbed.contains("alice@example.com"));
    assert!(!scrubbed.contains("AA:BB:CC:DD:EE:FF"));
    assert!(!scrubbed.contains("ghp_1234567890abcdef"));
    assert!(!scrubbed.contains("secret_jwt_val"));
    assert!(!scrubbed.contains("192.168.1.42"));
    assert!(!scrubbed.contains("hunter2"));

    // BUG-002 + W4 Zero-PII space-bearing Windows/UNC/quoted/%ENV%/~/ paths, Cyrillic emails, Authorization & Cookie headers
    let unicode_ip = "peer 10.20.30.40\u{00b2} and \u{2460}192.168.0.1\u{2082} done";
    let scrubbed_uni = scrub_pii(unicode_ip);
    assert!(!scrubbed_uni.contains("10.20.30.40"));
    assert!(!scrubbed_uni.contains("192.168.0.1"));

    let cyr_path = r"Ошибка чтения C:\Users\Иван Петров\Documents\Мои игры\save.dat";
    assert_eq!(scrub_pii(cyr_path), "Ошибка чтения <path>");
    let fuzz_cyr =
        r"Err C:\Users\Иван Петров\AppData\file_2.json host=10.0.0.2 mail=иван@test.local";
    assert_eq!(scrub_pii(fuzz_cyr), "Err <path> host=<ip> mail=<email>");
    let en_space = r"Failed to open C:\Users\John Doe\Documents\My Secret\key.txt";
    assert_eq!(scrub_pii(en_space), "Failed to open <path>");
    let unc_space = r"UNC \\192.168.1.55\Shared Docs\Иван Петров\secret file.txt";
    assert_eq!(scrub_pii(unc_space), "UNC <path>");
    let env_tilde = r"path %USERPROFILE%\AppData\secret.json and ~/my_secret/cfg.json";
    assert_eq!(scrub_pii(env_tilde), "path <path> and <path>");
    let auth_tok = "Authorization: Token my_super_secret_token_999";
    let auth_clean = scrub_pii(auth_tok);
    assert!(!auth_clean.contains("my_super_secret_token_999"));
    assert_eq!(
        scrub_pii(
            "Contact alice.smith@example.com with Authorization: Bearer ghp_1234567890abcdefghijklmnop123456"
        ),
        "Contact <email> with Authorization: <redacted>"
    );
    assert_eq!(
        scrub_pii("api_key=ghp_1234567890abcdefghijklmnop123456"),
        "api_key=<redacted>"
    );
    let cookie_multi = "Cookie: session=secret_sess_1; user_id=alice_secret_2";
    let cookie_clean = scrub_pii(cookie_multi);
    assert!(!cookie_clean.contains("secret_sess_1") && !cookie_clean.contains("alice_secret_2"));

    // W4 adversarial Zero-PII parity probes (parentheses, brackets, NT device paths, serial aliases, NUL/BiDi, SWD/HDAUDIO, two paths)
    assert_eq!(
        scrub_pii(r"Failed at C:\Program Files (x86)\MyApp\alice_secret.dll now"),
        "Failed at <path> now"
    );
    assert_eq!(
        scrub_pii(
            r"DLL missing in C:\Program Files (x86)\Steam\steamapps\common\My Game\bin\x64\mod.dll"
        ),
        "DLL missing in <path>"
    );
    assert_eq!(
        scrub_pii(r"Failed at C:\Users\Alice (Work)\foo.dll now"),
        "Failed at <path> now"
    );
    assert_eq!(
        scrub_pii("file:///C:/Program Files (x86)/Steam/userdata/12345/config.vdf"),
        "<path>"
    );
    assert_eq!(
        scrub_pii(r"Copy \\SRV\Program Files (x86)\App\key.pem failed"),
        "Copy <path> failed"
    );
    assert_eq!(
        scrub_pii(r"Mod in C:\Games\[Mod Pack]\Alice\config.ini failed"),
        "Mod in <path> failed"
    );
    assert_eq!(
        scrub_pii("Open /Users/Alice (Work)/Documents/key.pem failed"),
        "Open <path> failed"
    );
    assert_eq!(
        scrub_pii(r"Folder C:\Users\Alice\My Secret Folder is locked"),
        "Folder <path> is locked"
    );
    let under_path = scrub_pii(r"err_C:\Users\Alice\secret.dll failed");
    assert!(!under_path.contains("Alice") && !under_path.contains("secret.dll"));
    assert_eq!(
        scrub_pii(r"Mount \Device\HarddiskVolume3\Users\Alice\secret.bin failed"),
        "Mount <path> failed"
    );
    let ser = scrub_pii(
        r#"Controller serial_no=SN-NO-1234 serial_num="SN-NUM-5678" s/n: "SN-ALT-7777" failed"#,
    );
    assert!(
        !ser.contains("SN-NO-1234") && !ser.contains("SN-NUM-5678") && !ser.contains("SN-ALT-7777")
    );
    assert_eq!(
        scrub_pii("IP 192.168.\x001.55 connected"),
        "IP <ip> connected"
    );
    assert_eq!(
        scrub_pii("RED \u{061c}\u{200e}\u{200f}\u{202e}ALERT"),
        "RED ALERT"
    );
    let swd = scrub_pii(
        r"PnP SWD\MMDEVAPI\{0.0.0.00000000}.{12345678-1234-1234-1234-123456789abc} HDAUDIO\FUNC_01&VEN_10EC\4&abc",
    );
    assert!(
        !swd.contains("SWD")
            && !swd.contains("HDAUDIO")
            && !swd.contains("FUNC_01")
            && !swd.contains("12345678")
    );
    assert_eq!(
        scrub_pii(r"Two paths C:\Users\John Doe\mod.zip and \\SRV\Share Name\f.txt end"),
        "Two paths <path> and <path> end"
    );

    // W4-v3 adversarial Zero-PII regressions (stopwords/dots/apostrophes mid-path, quoted/escaped JSON keys,
    // Cookie/Auth with embedded quotes & JSON braces, space-separated keys, short aliases, ANSI boundary glue, ZWSP)
    for (raw, forbidden) in [
        (
            r"Scanning D:\Games\God of War Ragnarök\Users\AliceSecret\save.bin",
            "AliceSecret",
        ),
        (
            r"Error reading D:\Games\The Last of Us Part I\Users\Alice\save.dat",
            "save.dat",
        ),
        (r"Ошибка C:\Папка для Ивана\save.dat", "Ивана"),
        (
            r"Error opening C:\Users\O'Connor\Documents\secret.txt failed",
            "Connor",
        ),
        (
            r"Scan D:\Games\Assassin's Creed\Users\Alice\save.bin failed",
            "Creed",
        ),
        (r"Err C:\App v1.2 Beta\secret.txt failed", "Beta"),
        (
            "Meta serial number: SN-SPACE-9999 api key: SECRET_KEY_SPACE_1234",
            "SN-SPACE-9999",
        ),
        (
            "Meta serial number: SN-SPACE-9999 api key: SECRET_KEY_SPACE_1234",
            "SECRET_KEY_SPACE_1234",
        ),
        (
            r#"Cookie: "theme=dark"; session_id=SUPERSECRET999; csrf=XYZ789"#,
            "SUPERSECRET999",
        ),
        (
            r#"Cookie: prefs={"theme":"dark","lang":"ru"}; session_id=SUPERSECRET999; csrf=XYZ789"#,
            "XYZ789",
        ),
        (
            r#"Authorization: Custom payload={"a":"1","b":"2"}, sig=SECRET_PARAM_888"#,
            "SECRET_PARAM_888",
        ),
        (
            r#"{"Authorization":"Bearer json_tok_1","Cookie":"sid=json_cook_2","api_key":"json_key_3"}"#,
            "json_tok_1",
        ),
        (
            r#"{"Authorization":"Bearer json_tok_1","Cookie":"sid=json_cook_2","api_key":"json_key_3"}"#,
            "json_cook_2",
        ),
        (
            r#"{"Authorization":"Bearer json_tok_1","Cookie":"sid=json_cook_2","api_key":"json_key_3"}"#,
            "json_key_3",
        ),
        (
            r#"log \"Cookie\": \"sid=esc_cook_4\" and 'api_key': 'sq_key_5'"#,
            "esc_cook_4",
        ),
        (
            r#"log \"Cookie\": \"sid=esc_cook_4\" and 'api_key': 'sq_key_5'"#,
            "sq_key_5",
        ),
        (
            "creds sn=SN111 pwd=PW222 credential=CR333 api-key=AK444 private-key=PK555",
            "SN111",
        ),
        (
            "creds sn=SN111 pwd=PW222 credential=CR333 api-key=AK444 private-key=PK555",
            "PW222",
        ),
        (
            "creds sn=SN111 pwd=PW222 credential=CR333 api-key=AK444 private-key=PK555",
            "PK555",
        ),
        (
            "error\x1b[31mD:\\AlicePrivate\\wallet\\keys.txt",
            "AlicePrivate",
        ),
        ("192.168.1.50\x1b[0mok", "192.168.1.50"),
        (
            "Be\u{200b}arer super_secret_jwt_123 pass\u{200b}wo\u{200b}rd=synth_pass_222",
            "super_secret_jwt_123",
        ),
        (
            "Be\u{200b}arer super_secret_jwt_123 pass\u{200b}wo\u{200b}rd=synth_pass_222",
            "synth_pass_222",
        ),
        (
            "github_token=secret_gh_123456 auth_token: my_auth_tok_999 user_password=hunter2_secret",
            "secret_gh_123456",
        ),
        (
            "github_token=secret_gh_123456 auth_token: my_auth_tok_999 user_password=hunter2_secret",
            "my_auth_tok_999",
        ),
        (
            "github_token=secret_gh_123456 auth_token: my_auth_tok_999 user_password=hunter2_secret",
            "hunter2_secret",
        ),
        (
            "device_serial=ctrl_serial_987654 session_cookie: sid=sess_secret_777 bt_mac_1=deadbeefcafe",
            "ctrl_serial_987654",
        ),
        (
            "device_serial=ctrl_serial_987654 session_cookie: sid=sess_secret_777 bt_mac_1=deadbeefcafe",
            "sess_secret_777",
        ),
        (
            "device_serial=ctrl_serial_987654 session_cookie: sid=sess_secret_777 bt_mac_1=deadbeefcafe",
            "deadbeefcafe",
        ),
        (
            r#"{"github_token":"tok_json_111","host_mac":"AABBCCDDEEFF","bt_mac":" aabbccddeeff ","auth":{"session_token":"nested_tok_444"}}"#,
            "tok_json_111",
        ),
        (
            r#"{"github_token":"tok_json_111","host_mac":"AABBCCDDEEFF","bt_mac":" aabbccddeeff ","auth":{"session_token":"nested_tok_444"}}"#,
            "AABBCCDDEEFF",
        ),
        (
            r#"{"github_token":"tok_json_111","host_mac":"AABBCCDDEEFF","bt_mac":" aabbccddeeff ","auth":{"session_token":"nested_tok_444"}}"#,
            "aabbccddeeff",
        ),
        (
            r#"{"github_token":"tok_json_111","host_mac":"AABBCCDDEEFF","bt_mac":" aabbccddeeff ","auth":{"session_token":"nested_tok_444"}}"#,
            "nested_tok_444",
        ),
        (
            "https://api.example.com/v1?auth_token=url_tok_555&x=1",
            "url_tok_555",
        ),
        (
            r#"{"Cookie":{"sid":"NESTED_COOKIE_99"},"api_key":["ARR_KEY_1","ARR_KEY_2"]}"#,
            "NESTED_COOKIE_99",
        ),
        (
            r#"{"Cookie":{"sid":"NESTED_COOKIE_99"},"api_key":["ARR_KEY_1","ARR_KEY_2"]}"#,
            "ARR_KEY_2",
        ),
        (
            r#"Cookie=sid="abc{123}"; csrftoken=CSRF_SECRET_99"#,
            "CSRF_SECRET_99",
        ),
        (
            "private_key: \"-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9\n-----END PRIVATE KEY-----\"",
            "MIIEvAIBADANBgkqhkiG9",
        ),
        (
            "Be\x1b[31marer ansi_jwt_1 pass\x1b[31mword=ansi_pw_2 to\x1b[31mken=ansi_tk_3 192.168.1\x1b[31m5.50",
            "ansi_jwt_1",
        ),
        (
            "Be\x1b[31marer ansi_jwt_1 pass\x1b[31mword=ansi_pw_2 to\x1b[31mken=ansi_tk_3 192.168.1\x1b[31m5.50",
            "ansi_pw_2",
        ),
        (
            "Be\x1b[31marer ansi_jwt_1 pass\x1b[31mword=ansi_pw_2 to\x1b[31mken=ansi_tk_3 192.168.1\x1b[31m5.50",
            "ansi_tk_3",
        ),
        (
            "Be\x1b[31marer ansi_jwt_1 pass\x1b[31mword=ansi_pw_2 to\x1b[31mken=ansi_tk_3 192.168.1\x1b[31m5.50",
            "192.168.15.50",
        ),
        (
            r#""x\n192.168.1.50" "x\nghp_SecretToken99999" "x\naa:bb:cc:dd:ee:ff""#,
            "192.168.1.50",
        ),
        (
            r#""x\n192.168.1.50" "x\nghp_SecretToken99999" "x\naa:bb:cc:dd:ee:ff""#,
            "SecretToken99999",
        ),
        (
            r#""x\n192.168.1.50" "x\nghp_SecretToken99999" "x\naa:bb:cc:dd:ee:ff""#,
            "aa:bb:cc:dd:ee:ff",
        ),
        (r"C:\Users\Папка для Ивана", "Ивана"),
        (r"C:\Users\Иван и Мария", "Мария"),
        (r"D:\Games\God of War Ragnarök", "Ragnarök"),
        (r"C:\Users\Alice\notes for alice.txt", "alice.txt"),
        (r"C:\Users\Alice\Папка для USB/АлисаЛичное/Пароли", "Пароли"),
        (r"'C:\Users\O'Connor\save.dat'", "Connor"),
        (
            "'~/my_secret/cfg.json' \"/home/alice/key.pem\" '/Users/bob/doc.txt' \"/mnt/c/Users/eve/a.bin\"",
            "my_secret",
        ),
        (
            "'~/my_secret/cfg.json' \"/home/alice/key.pem\" '/Users/bob/doc.txt' \"/mnt/c/Users/eve/a.bin\"",
            "alice",
        ),
        (
            "'~/my_secret/cfg.json' \"/home/alice/key.pem\" '/Users/bob/doc.txt' \"/mnt/c/Users/eve/a.bin\"",
            "bob",
        ),
        (
            "'~/my_secret/cfg.json' \"/home/alice/key.pem\" '/Users/bob/doc.txt' \"/mnt/c/Users/eve/a.bin\"",
            "eve",
        ),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "PII leak of '{forbidden}' on input '{raw}' -> '{out}'"
        );
    }
    let esc_preserve = scrub_pii(r#"{\"Cookie\":\"sid=ESC1\",\"other\":\"KEEP_VAL\"}"#);
    assert!(
        !esc_preserve.contains("ESC1") && esc_preserve.contains("KEEP_VAL"),
        "escaped JSON secret must preserve subsequent non-secret fields: {esc_preserve}"
    );

    // W4-v5 regressions: ANSI-split MAC/token/KV/IPv6/email + OSC escapes + BUG-002 Unicode Nd `\u{0662}`,
    // escaped nested JSON objects/arrays, JSON double-backslash paths, forward-slash UNC, `\??\UNC\`,
    // camelCase MAC keys, quoted `=` secrets, non-connector filename stopwords, YAML block scalar PEM!
    for (raw, forbidden) in [
        ("1\x1b[31mA:BB:CC:DD:EE:FF", "BB:CC"),
        ("ghp_1234\x1b[31mabcdef5678", "abcdef5678"),
        ("token=abc1\x1b[31mdef456", "def456"),
        ("fe80::1\x1b[31ma2b", "a2b"),
        ("alice1\x1b[31mtest@example.com", "alice1"),
        ("pass\x1b]0;title\x07word=osc_secret_99", "osc_secret_99"),
        ("192.168.1.50\u{0662}", "192.168.1.50"),
        (
            r#"{\"credentials\":{\"u\":\"alice\",\"k\":\"TOPSECRET\",\"b\":\"val}ue\"},\"other\":\"KEEP\"}"#,
            "TOPSECRET",
        ),
        (
            r#"{\"bt_macs\":[\"aa:bb:cc:dd:ee:ff\",\"112233445566\"],\"other\":\"KEEP\"}"#,
            "112233445566",
        ),
        (
            r#"{"msg":"failed at C:\\Users\\Alice Doe\\secret.txt"}"#,
            "Alice Doe",
        ),
        (
            r#"{"msg":"err\nC:\\Users\\Alice\\secret.txt"}"#,
            "secret.txt",
        ),
        (
            "db_pwd=SuperSecret123 ctrl_sn=SN987654 btMac=aabbccddeeff mac1=112233445566",
            "SuperSecret123",
        ),
        (
            "db_pwd=SuperSecret123 ctrl_sn=SN987654 btMac=aabbccddeeff mac1=112233445566",
            "SN987654",
        ),
        (
            "db_pwd=SuperSecret123 ctrl_sn=SN987654 btMac=aabbccddeeff mac1=112233445566",
            "aabbccddeeff",
        ),
        (
            "db_pwd=SuperSecret123 ctrl_sn=SN987654 btMac=aabbccddeeff mac1=112233445566",
            "112233445566",
        ),
        (
            r#""client secret": "CS1" "my api key": "MAK2" "bt mac addr": "aabbccddeeff" "api_key"="EQ1" 'password'='SQ1'"#,
            "CS1",
        ),
        (
            r#""client secret": "CS1" "my api key": "MAK2" "bt mac addr": "aabbccddeeff" "api_key"="EQ1" 'password'='SQ1'"#,
            "MAK2",
        ),
        (
            r#""client secret": "CS1" "my api key": "MAK2" "bt mac addr": "aabbccddeeff" "api_key"="EQ1" 'password'='SQ1'"#,
            "EQ1",
        ),
        (
            r#""client secret": "CS1" "my api key": "MAK2" "bt mac addr": "aabbccddeeff" "api_key"="EQ1" 'password'='SQ1'"#,
            "SQ1",
        ),
        (
            r"\??\UNC\filesrv\priv\b.txt //fileserver.lan/Users/Alice/secret.txt",
            "filesrv",
        ),
        (
            r"\??\UNC\filesrv\priv\b.txt //fileserver.lan/Users/Alice/secret.txt",
            "fileserver.lan",
        ),
        (
            r"C:\Users\Bob\notes is alice_secret.txt",
            "alice_secret.txt",
        ),
        (r"C:\Users\Алиса\файл не найден.txt", "найден.txt"),
        (
            "private_key: |\n  -----BEGIN PRIVATE KEY-----\n  MIIEvYAMLBLOCK99\n  -----END PRIVATE KEY-----\nnext_key: safe",
            "MIIEvYAMLBLOCK99",
        ),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "W4-v5 PII leak of '{forbidden}' on '{raw}' -> '{out}'"
        );
    }
    let esc_obj =
        scrub_pii(r#"{\"credentials\":{\"u\":\"alice\",\"k\":\"TOPSECRET\"},\"other\":\"KEEP\"}"#);
    assert!(esc_obj.contains("KEEP") && !esc_obj.contains("TOPSECRET"));

    // W4-v6 regressions: coalesced CSI/OSC (colon subparams & space intermediate), generic RFC 3986
    // userinfo, file://host/share UNC, JSON double-backslash root-relative paths, escaped string ending
    // in literal backslash, camelCase MAC/pwd/sn keys, and indented YAML block lists/child maps.
    for (raw, forbidden) in [
        ("tok\x1b[38:2:255:0:0men=COLON_CSI_SEC", "COLON_CSI_SEC"),
        ("pass\x1b[1 qword=INTER_CSI_SEC", "INTER_CSI_SEC"),
        ("to\x1b[31m\x1b[32mken=COALESCED_SEC", "COALESCED_SEC"),
        ("redis://admin:RedisPass99@10.0.0.5:6379/0", "RedisPass99"),
        ("amqps://svc:MqSecret42@broker.internal/vhost", "MqSecret42"),
        ("file://filesrv.corp/share/Alice/secret.txt", "filesrv.corp"),
        (
            r#"{"p":"\\Users\\Alice\\id_rsa.pem","d":"\\Device\\HarddiskVolume1\\Users\\Bob\\k.bin"}"#,
            "id_rsa.pem",
        ),
        (
            r#"{"p":"\\Users\\Alice\\id_rsa.pem","d":"\\Device\\HarddiskVolume1\\Users\\Bob\\k.bin"}"#,
            "HarddiskVolume1",
        ),
        (
            "macAddress=aa:bb:cc:dd:ee:ff btMacId=112233445566 userPwd=Sec99 deviceSn=SN123456",
            "Sec99",
        ),
        (
            "macAddress=aa:bb:cc:dd:ee:ff btMacId=112233445566 userPwd=Sec99 deviceSn=SN123456",
            "SN123456",
        ),
        (
            "macAddress=aa:bb:cc:dd:ee:ff btMacId=112233445566 userPwd=Sec99 deviceSn=SN123456",
            "112233445566",
        ),
        (
            "tokens:\n  - secret_yaml_item_1\n  - secret_yaml_item_2\npublic_name: safe_val",
            "secret_yaml_item_2",
        ),
        (
            "credentials:\n  user: alice\n  pass: top_yaml_sec\nnext_top: safe_top",
            "top_yaml_sec",
        ),
        ("api_key: INLINE_SEC_77 # benign_note", "INLINE_SEC_77"),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "W4-v6 PII leak of '{forbidden}' on '{raw}' -> '{out}'"
        );
    }
    let esc_bs = scrub_pii(r#"{\"token\":\"SEC_BS\\\\\",\"other\":\"KEEP_AFTER_BS\"}"#);
    assert!(
        !esc_bs.contains("SEC_BS") && esc_bs.contains("KEEP_AFTER_BS"),
        "escaped JSON secret ending in literal backslash must preserve sibling field: {esc_bs}"
    );
    let yaml_sibling =
        scrub_pii("tokens:\n  - secret_yaml_item_1\n  - secret_yaml_item_2\npublic_name: safe_val");
    assert!(
        yaml_sibling.contains("safe_val") && !yaml_sibling.contains("secret_yaml_item_1"),
        "YAML block list scrubbing must stop at dedented sibling key: {yaml_sibling}"
    );

    // W4-v7 regressions: truncated/unclosed quoted strings & JSON containers, '@' inside URL userinfo
    // (email-as-username or '@' password), quoted-key YAML multiline blocks/lists, and C0/8-bit C1 CSI obfuscation.
    for (raw, forbidden) in [
        (
            r#"{"api_key": "SUPER_TRUNCATED_KEY_777"#,
            "SUPER_TRUNCATED_KEY_777",
        ),
        (r#"token="UNCLOSED_SECRET_999"#, "UNCLOSED_SECRET_999"),
        ("password='TRUNC_SQ_555", "TRUNC_SQ_555"),
        (r#"{\"token\":\"TRUNC_ESC_SEC_888"#, "TRUNC_ESC_SEC_888"),
        (
            r#"{"credentials": {"user": "alice", "secret": "TRUNC_OBJ_999"#,
            "TRUNC_OBJ_999",
        ),
        (
            "sftp://alice@corp.com:SuperSecretPass99@10.0.0.5/files",
            "SuperSecretPass99",
        ),
        ("postgres://admin:P@ssword99@10.0.0.5:5432/prod", "ssword99"),
        ("redis://user:MyP@ss123@redis-internal:6379/0", "ss123"),
        ("https://user:p@ssword99@localhost/x", "ssword99"),
        (
            "\"private_key\": |-\n  YAML_Q_SEC_1\nother: KEEP_Q",
            "YAML_Q_SEC_1",
        ),
        (
            "\"tokens\":\n  - YAML_QLIST_1\nother: KEEP_QL",
            "YAML_QLIST_1",
        ),
        (
            "pass\x07word=CTRL_SECRET_88 and 192.168.1.\x0155",
            "CTRL_SECRET_88",
        ),
        (
            "pass\x07word=CTRL_SECRET_88 and 192.168.1.\x0155",
            "192.168.1",
        ),
        ("to\u{009b}31mken=C1_CSI_SECRET", "C1_CSI_SECRET"),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "W4-v7 PII leak of '{forbidden}' on '{raw}' -> '{out}'"
        );
    }
    let yq = scrub_pii("\"private_key\": |-\n  YAML_Q_SEC_1\nother: KEEP_Q");
    assert!(yq.contains("KEEP_Q") && !yq.contains("YAML_Q_SEC_1"));
    let yql = scrub_pii("\"tokens\":\n  - YAML_QLIST_1\nother: KEEP_QL");
    assert!(yql.contains("KEEP_QL") && !yql.contains("YAML_QLIST_1"));

    // W4-v8 regressions: same-indent YAML sequence-of-mappings & dash continuations, full ANSI/C0/C1
    // boundary-glue recovery, truncated multiline PEM quotes, RFC 8259 \uXXXX JSON keys, and scrub_json_value parity.
    for (raw, forbidden) in [
        (
            "credentials:\n- user: alice_val_1\n  key_a: NESTED_SEC_1\n- user: bob_val_2\n  key_b: NESTED_SEC_2\nother: KEEP_Y1",
            "NESTED_SEC_2",
        ),
        (
            "credentials:\n- user: alice_val_1\n  key_a: NESTED_SEC_1\n- user: bob_val_2\n  key_b: NESTED_SEC_2\nother: KEEP_Y1",
            "bob_val_2",
        ),
        (
            "\"credentials\":\n- user: alice_q1\n  k1: Q_NEST_1\n- user: bob_q2\n  k2: Q_NEST_2\nother: KEEP_YQ",
            "Q_NEST_2",
        ),
        (
            "tokens:\n-\n  CONT_SEC_1\n-\n  CONT_SEC_2\nother: KEEP_YC",
            "CONT_SEC_2",
        ),
        ("192.168.1.50\x1b[0m200", "192.168.1.50"),
        ("status\x1b[0m192.168.1.50", "192.168.1.50"),
        ("status\u{009b}0m192.168.1.50", "192.168.1.50"),
        ("status\x07192.168.1.50", "192.168.1.50"),
        ("foo\x1b[0mghp_1234567890abcdef", "1234567890abcdef"),
        ("ok\x1b[0mBearer secret_tok_999", "secret_tok_999"),
        ("mac\x1b[0mAA:BB:CC:DD:EE:FF", "AA:BB:CC"),
        ("AA:BB:CC:DD:EE:FF\x1b[0mZ", "AA:BB:CC"),
        ("ok\x1b[0m/Users/alice/secret.txt", "secret.txt"),
        ("ok\x1b[0m~/secret/key.pem", "key.pem"),
        (
            "private_key: \"-----BEGIN PRIVATE KEY-----\nMIIEvTRUNCATED_LINE2",
            "MIIEvTRUNCATED_LINE2",
        ),
        (
            "{\"private_key\": \"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA_LEAKED_KEY_DATA",
            "MIIEowIBAAKCAQEA_LEAKED_KEY_DATA",
        ),
        (
            "{\\\"private_key\\\": \\\"-----BEGIN PRIVATE KEY-----\nMIIEvESC_TRUNC_LINE2",
            "MIIEvESC_TRUNC_LINE2",
        ),
        (r#"{"tok\u0065n": "UNI_KEY_SEC_123"}"#, "UNI_KEY_SEC_123"),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "W4-v8 PII leak of '{forbidden}' on '{raw}' -> '{out}'"
        );
    }
    let y_keep = scrub_pii(
        "credentials:\n- user: alice_val_1\n  key_a: NESTED_SEC_1\n- user: bob_val_2\n  key_b: NESTED_SEC_2\nother: KEEP_Y1",
    );
    assert!(y_keep.contains("KEEP_Y1") && !y_keep.contains("NESTED_SEC_2"));
    let scrubbed_obj = scrub_json_value(&serde_json::json!({
        "hostname": "MY-WORKSTATION",
        "host_name": "MY-HOST-2",
        "user_name": "alice_u",
        "session_id": "sess_998877",
        "endpoint_id": "ep_1234",
        "instance_id": "inst_5678",
        "install_dir": "D:\\Games\\SecretGame",
        "device_path": "\\\\?\\hid#vid_054c",
        "hid_path": "\\\\?\\hid#pid_0ce6",
        "client_host": "workstation.local",
        "status": "ok"
    }));
    for k in [
        "hostname",
        "host_name",
        "user_name",
        "session_id",
        "endpoint_id",
        "instance_id",
        "install_dir",
        "device_path",
        "hid_path",
        "client_host",
    ] {
        assert_eq!(scrubbed_obj[k], "<redacted>", "key {k} must be redacted");
    }
    assert_eq!(scrubbed_obj["status"], "ok");

    // W4-v9 regressions: IPv4:port/separator/Bearer ANSI boundary glue, YAML `#` comment lines,
    // extended sensitive key classification (`pwd_hash`, `sn_code`, `device/s/n`, `a/b/token`, `a/b/mac`,
    // `auth:token`, >64-char keys), and ZWSP/ANSI-obfuscated keys inside `scrub_json_value`.
    for (raw, forbidden) in [
        ("192.168.1.50:8080\x1b[0mok", "192.168.1.50"),
        ("192.168.1.50:8080\u{009b}0mok", "192.168.1.50"),
        ("192.168.1.50:8080\u{009d}0;t\u{009c}ok", "192.168.1.50"),
        ("192.168.1.50:8080\x07ok", "192.168.1.50"),
        ("192.168.1.50\x1b[0m.1", "192.168.1.50"),
        ("peer_\x1b[0m192.168.1.50", "192.168.1.50"),
        ("v1.\x1b[0m192.168.1.50", "192.168.1.50"),
        ("foo_\x1b[0mghp_1234567890abcdef", "1234567890abcdef"),
        ("foo-\x1b[0mghp_1234567890abcdef", "1234567890abcdef"),
        ("foo_\x1b[0mBearer sec_tok_999", "sec_tok_999"),
        ("Bearer\x1b[0msecret_jwt_abc123", "secret_jwt_abc123"),
        ("foo_\x1b[0mAA:BB:CC:DD:EE:FF", "AA:BB:CC"),
        ("AA:BB:CC:DD:EE:FF\x1b[0m_dev", "AA:BB:CC"),
        ("prefix:\x1b[0m//filesrv/share/alice.txt", "filesrv"),
        (
            "tokens:\n  # comment\n- COMMENT_DASH_SEC",
            "COMMENT_DASH_SEC",
        ),
        ("tokens:\n# comment\n- COL0_CMT_SEC", "COL0_CMT_SEC"),
        (
            "credentials:\n# note\n  user: alice_sec\n  pass: pw_sec\nnext: SAFE_V9",
            "pw_sec",
        ),
        ("pwd_hash=HASH_SEC_1 sn_code=SN_CODE_2", "HASH_SEC_1"),
        ("pwd_hash=HASH_SEC_1 sn_code=SN_CODE_2", "SN_CODE_2"),
        (r#"{"device/s/n":"DEV_SN_99"}"#, "DEV_SN_99"),
        (r#"{"a/b/token":"AB_TOK_88"}"#, "AB_TOK_88"),
        (r#"{"a/b/mac":"112233445566"}"#, "112233445566"),
        (r#"{"auth:token":"AUTH_COLON_77"}"#, "AUTH_COLON_77"),
        (
            r#"{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_token":"LONG_KEY_SEC_66"}"#,
            "LONG_KEY_SEC_66",
        ),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "W4-v9 PII leak of '{forbidden}' on '{raw}' -> '{out}'"
        );
    }
    let obf_json = scrub_json_value(&serde_json::json!({
        "to\u{200b}ken": "ZWSP_JSON_SEC",
        "pass\x1b[31mword": "ANSI_JSON_SEC",
        "device/s/n": "JSON_SN_SEC",
        "a/b/token": "JSON_AB_TOK",
        "a/b/mac": "aabbccddeeff"
    }));
    assert_eq!(obf_json["token"], "<redacted>");
    assert_eq!(obf_json["password"], "<redacted>");
    assert_eq!(obf_json["device/s/n"], "<redacted>");
    assert_eq!(obf_json["a/b/token"], "<redacted>");
    assert_eq!(obf_json["a/b/mac"], "<redacted>");

    // W4-v10 regressions: YAML block scalar `#` literal payloads, single-pass ZWSP/U+2028 boundary-glue
    // recovery, short-key & NT-path & hex-adjacent IPv6 ANSI boundary glue, `s / n`, and >256-byte keys.
    let huge_key_json = format!(r#"{{"{}_token":"HUGE_KEY_SEC_66"}}"#, "a".repeat(260));
    for (raw, forbidden) in [
        (
            "secret: |\n  #HASH_SECRET_123\nother: SAFE_NEXT",
            "HASH_SECRET_123",
        ),
        ("token: >-\n  #FOLDED_HASH_SEC\nnext: ok", "FOLDED_HASH_SEC"),
        (
            "\"secret\": |\n  #QUOTED_YAML_HASH_SEC\nother: ok",
            "QUOTED_YAML_HASH_SEC",
        ),
        ("192.168.1.50\u{200b}ok", "192.168.1.50"),
        ("status\u{200b}192.168.1.50", "192.168.1.50"),
        ("192.168.1.50\u{2028}ok", "192.168.1.50"),
        ("foo\u{2028}ghp_1234567890abcdef", "1234567890abcdef"),
        ("Bearer\u{200b}secret_jwt_123", "secret_jwt_123"),
        ("foo\u{200b}/Users/alice/secret.txt", "secret.txt"),
        ("foo\x1b[0mpwd=SECRET_PWD_99", "SECRET_PWD_99"),
        ("foo\x1b[0msn=SN_998877", "SN_998877"),
        ("foo\x1b[0ms/n=SN_SLASH_99", "SN_SLASH_99"),
        ("foo\x1b[0ms_n=SN_US_99", "SN_US_99"),
        ("tar\x1b[0mmac=112233445566", "112233445566"),
        (
            "foo\x1b[0m\\Device\\HarddiskVolume1\\secret.bin",
            "HarddiskVolume1",
        ),
        ("foo\x1b[0m\\Users\\Alice\\secret.txt", "secret.txt"),
        (
            "foo\x1b[0m\\SystemRoot\\System32\\drivers\\secret.sys",
            "secret.sys",
        ),
        ("bad\x1b[0mfe80::1", "fe80::1"),
        ("fe80::1\x1b[0mdead", "fe80::1"),
        ("fe80::1\u{009b}0mdead", "fe80::1"),
        ("fe80::1\x1b[0m2000", "fe80::1"),
        (r#"{"s / n": "SN_SPACED_1"}"#, "SN_SPACED_1"),
        (huge_key_json.as_str(), "HUGE_KEY_SEC_66"),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "W4-v10 PII leak of '{forbidden}' on '{raw}' -> '{out}'"
        );
    }
    let y_hash = scrub_pii("secret: |\n  #HASH_SECRET_123\nother: SAFE_NEXT");
    assert!(y_hash.contains("SAFE_NEXT") && !y_hash.contains("HASH_SECRET_123"));
    let huge_val = scrub_json_value(&serde_json::json!({
        format!("{}_token", "a".repeat(260)): "HUGE_VAL_SEC",
        "s / n": "SPACED_SN_VAL"
    }));
    assert_eq!(huge_val[format!("{}_token", "a".repeat(260))], "<redacted>");
    assert_eq!(huge_val["s / n"], "<redacted>");

    // W4-v11 regressions: colon-delimited & unbracketed-port IPv6, multiline Authorization/Cookie headers,
    // >4096-byte & Unicode/punctuation/escaped-slash JSON keys, drive-relative & mixed-slash UNC paths.
    let key4097 = format!(r#"{{"{}_token": "KEY4097_SEC"}}"#, "a".repeat(4091));
    for (raw, forbidden) in [
        ("host:fe80::1 disconnected", "fe80::1"),
        ("addr:2a00:1450:4001:81a::200e ok", "2a00:1450"),
        ("2a00:1450:4001:81a::200e: connection reset", "2a00:1450"),
        ("peer fc00::abcd:1234: timeout", "fc00::abcd"),
        ("connect fe80::1:65535 failed", "fe80::1"),
        ("fe80::1\x1b[0m:65535", "fe80::1"),
        ("fe80::1\x1b[0m:gateway", "fe80::1"),
        (
            "Authorization: |\n  SUPER_YAML_AUTH_999\nother: ok",
            "SUPER_YAML_AUTH_999",
        ),
        (
            "Authorization: |\n  #HASH_AUTH_SEC_99\nother: ok",
            "HASH_AUTH_SEC_99",
        ),
        (
            "Cookie: |\n  sid=SUPER_YAML_COOKIE_999",
            "SUPER_YAML_COOKIE_999",
        ),
        ("Cookie:\n  - YAML_COOKIE_ITEM_999", "YAML_COOKIE_ITEM_999"),
        (
            "Proxy-Authorization: |\n  PROXY_YAML_SEC_99",
            "PROXY_YAML_SEC_99",
        ),
        ("Set-Cookie:\n  - SET_COOKIE_ITEM_99", "SET_COOKIE_ITEM_99"),
        (
            "Authorization: {\"scheme\": \"x\",\n \"raw\": \"ML_AUTH_OBJ_99\"}",
            "ML_AUTH_OBJ_99",
        ),
        ("Cookie: \"line1\nML_COOKIE_Q_99\"", "ML_COOKIE_Q_99"),
        (key4097.as_str(), "KEY4097_SEC"),
        (r#"{"$token": "DOLLAR_TOK_99"}"#, "DOLLAR_TOK_99"),
        (r#"{"auth[token]": "BRACKET_TOK_99"}"#, "BRACKET_TOK_99"),
        (r#"{"user(password)": "PAREN_PASS_99"}"#, "PAREN_PASS_99"),
        ("{\"пароль_token\": \"CYR_KEY_TOK_99\"}", "CYR_KEY_TOK_99"),
        ("{\"api\tkey\": \"TAB_KEY_99\"}", "TAB_KEY_99"),
        (r#"{"api\tkey": "ESC_TAB_KEY_99"}"#, "ESC_TAB_KEY_99"),
        (r#"{"a\/token": "SLASH_ESC_TOK_99"}"#, "SLASH_ESC_TOK_99"),
        ("open C:Users\\Alice\\secret.txt failed", "Alice"),
        ("\\/filesrv\\share\\Alice\\key.pem", "filesrv"),
        ("**token**: BOLD_MD_SEC_123", "BOLD_MD_SEC_123"),
        ("token=b'PY_BYTES_SEC_1'", "PY_BYTES_SEC_1"),
        (r#"password=r"PY_RAW_SEC_2""#, "PY_RAW_SEC_2"),
        (
            r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\Users\Alice\a.txt",
            "12345678",
        ),
        (r#"Bearer "QUOTED_BEARER_99""#, "QUOTED_BEARER_99"),
        // W4-v12 regressions: full-8 colon-delimited IPv6 & ANSI :word cuts, JSON \f/\b IPv6,
        // Python string prefixes & triple quotes across dicts/Bearer, multiline same-indent JSON,
        // Markdown bold quoted keys, backtick/guillemet multi-word values, hash-delimited keys,
        // \xXX/\UXXXXXXXX key escapes, and ANSI-glued drive-relative paths.
        (
            "source:2001:0db8:85a3:0000:0000:8a2e:0370:cafe",
            "2001:0db8",
        ),
        ("node:2001:0db8:85a3:0000:0000:8a2e:0370:cafe", "2001:0db8"),
        ("2001:0db8:85a3:0000:0000:8a2e:0370:7334:error", "2001:0db8"),
        (
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334:disconnected",
            "2001:0db8",
        ),
        (
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334\x1b[0m:disconnected",
            "2001:0db8",
        ),
        (
            "2001:0db8:85a3:0000:0000:8a2e:0370:cafe\x1b[0m:fail",
            "2001:0db8",
        ),
        (
            "peer:2001:0db8:85a3:0000:0000:8a2e:0370:7334:fail",
            "2001:0db8",
        ),
        ("2001:0db8:85a3:0000:0000:8a2e:0370:7334:0", "2001:0db8"),
        ("host::2001:db8::1", "2001:db8"),
        (r"\ffe80::1 and \bfe80::1", "fe80::1"),
        (
            r#"{'token': b'py_dict_bytes_secret', 'password': r"py_dict_raw_secret"}"#,
            "py_dict_bytes_secret",
        ),
        (
            r#"{'token': b'py_dict_bytes_secret', 'password': r"py_dict_raw_secret"}"#,
            "py_dict_raw_secret",
        ),
        (
            r"{'Cookie': b'sid=py_bytes_cookie_99'}",
            "py_bytes_cookie_99",
        ),
        (
            r#"{"Authorization": r"RawToken_py_auth_99"}"#,
            "RawToken_py_auth_99",
        ),
        (
            r#"{\"token\": b\"py_esc_bytes_secret\"}"#,
            "py_esc_bytes_secret",
        ),
        ("Bearer b'py_bearer_secret'", "py_bearer_secret"),
        (
            r#"token="""triple_dq_secret_val""""#,
            "triple_dq_secret_val",
        ),
        (
            "password='''triple_sq_secret_val'''",
            "triple_sq_secret_val",
        ),
        ("token=b'''py_triple_secret'''", "py_triple_secret"),
        (
            "{\"Cookie\":\n\"sid=secret_same_indent_999\"}",
            "secret_same_indent_999",
        ),
        (
            "{\"Set-Cookie\":\r\n\"sid=crlf_secret_99\"}",
            "crlf_secret_99",
        ),
        (
            "\"Authorization\":\n\"RawSecretSameIndent\"",
            "RawSecretSameIndent",
        ),
        ("{\"token\":\n\"secret_tok_nl_123\"}", "secret_tok_nl_123"),
        (
            "Authorization: \"unclosed_line1\nunclosed_line2_sec",
            "unclosed_line2_sec",
        ),
        (r#"**"token"**: md_q_secret"#, "md_q_secret"),
        ("token: `multi word backtick sec`", "backtick sec"),
        ("token: «multi word guillemet sec»", "guillemet sec"),
        ("err\x1b[0mC:Users\\Alice\\secret.txt", "Alice"),
        ("err\x1b[0mC:Users/Alice/secret.txt", "Alice"),
        (
            "serial#SN_HASH_99 mac#aabbccddeeff s/n#SN_SLASH_HASH",
            "SN_HASH_99",
        ),
        (
            "serial#SN_HASH_99 mac#aabbccddeeff s/n#SN_SLASH_HASH",
            "aabbccddeeff",
        ),
        (
            "serial#SN_HASH_99 mac#aabbccddeeff s/n#SN_SLASH_HASH",
            "SN_SLASH_HASH",
        ),
        (r#"{"\x74oken": "HEX_KEY_SEC"}"#, "HEX_KEY_SEC"),
        (r#"{"\U00000074oken": "U8_KEY_SEC"}"#, "U8_KEY_SEC"),
        ("2001:db8:1:2:3:4:5:6:65536", "2001:db8"),
        ("[fe80::1%беспроводная сеть]:8080", "fe80::1"),
        (
            "serial #: synth_ser_f123456789abcdef",
            "synth_ser_f123456789abcdef",
        ),
        ("api_key := synth_secret_999", "synth_secret_999"),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "W4-v11 PII leak of '{forbidden}' on '{raw}' -> '{out}'"
        );
    }
    let big_k = format!("{}_token", "a".repeat(4091));
    let big_obj = scrub_json_value(&serde_json::json!({ big_k.clone(): "KEY4097_JSON_VAL" }));
    assert_eq!(big_obj[&big_k], "<redacted>");
    // Non-blocking nit check: JSON-escaped HTTPS URL must not be over-redacted as a mixed-slash UNC path
    let esc_url = scrub_pii(r#"{"url":"https:\/\/example.com\/api\/v1"}"#);
    assert!(
        esc_url.contains("example.com"),
        "JSON-escaped HTTPS URL must remain intact: {esc_url}"
    );

    // BUG-021: quoted HTML anchor href boundary preserved while following email scrubs to <email>
    let html_anchor = r#"<a href="https://example.com">user@example.com</a>"#;
    let scrubbed_html = scrub_pii(html_anchor);
    assert!(
        scrubbed_html.contains(r#"href="https://example.com""#),
        "HTML href must remain intact: {scrubbed_html}"
    );
    assert!(
        scrubbed_html.contains("<email>") && !scrubbed_html.contains("user@example.com"),
        "following email must scrub to <email>: {scrubbed_html}"
    );

    // BUG-024: combined Windows path + PnP HWID + MMDevice GUID scrubbed completely
    let audio_err = r"Failed C:\Users\Alice\app.log on SWD\MMDEVAPI\{0.0.0.00000000}.{12345678-1234-1234-1234-123456789abc} HID\VID_054C&PID_0CE6\8&abc";
    let clean_audio = sanitize_audio_error(audio_err);
    assert!(!clean_audio.contains("Alice"), "path leaked: {clean_audio}");
    assert!(
        !clean_audio.contains("12345678-1234"),
        "MMDevice GUID leaked: {clean_audio}"
    );
    assert!(
        !clean_audio.contains("054C"),
        "PnP HWID leaked: {clean_audio}"
    );

    assert!(scrub_pii("Bound to 127.0.0.1:8765 and [::1]:8765").contains("127.0.0.1:8765"));
    assert!(scrub_pii("Bound to [::1]:8765").contains("::1"));
    for v6 in ["fe80::1", "2a00:1450::1", "fc00::1", "fe80::abcd:1234%eth0"] {
        let out = scrub_pii(&format!("peer {v6} disconnected"));
        assert!(!out.contains("fe80") && !out.contains("2a00") && !out.contains("fc00"));
        assert!(out.contains("<ip>"));
    }

    let j = json!({
        "ok": true,
        "api_key": "super_secret_123",
        "mac_address": "11:22:33:44:55:66",
        "path": r"C:\Users\Bob\Games\Test",
        "nested": { "serial_number": "SN-99999" }
    });
    let sj = scrub_json_value(&j);
    let dumped = sj.to_string();
    assert!(!dumped.contains("super_secret_123"));
    assert!(!dumped.contains("11:22:33:44:55:66"));
    assert!(!dumped.contains("Bob"));
    assert!(!dumped.contains("SN-99999"));
    Ok(())
}

#[test]
fn zip_guard_blocks_zip_slip_executables_and_bombs() -> TestResult {
    assert!(validate_zip_entry_path("../evil.dll").is_err());
    assert!(validate_zip_entry_path("/etc/passwd").is_err());
    assert!(validate_zip_entry_path("C:\\evil.txt").is_err());
    assert!(validate_zip_entry_path("bin/malware.exe").is_err());
    assert!(validate_zip_entry_path("bin/dropper.ps1").is_err());
    assert!(validate_zip_entry_path("fw/pico.uf2").is_err());
    assert!(validate_zip_entry_path("dir/CON.ini").is_err());
    assert!(validate_zip_entry_path("mods/dualsense/config.ini").is_ok());

    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        zw.start_file("mods/test.ini", SimpleFileOptions::default())?;
        zw.write_all(b"[DualSense]\nEnabled=1\n")?;
        zw.finish()?;
    }
    let tmp = tempfile::tempdir()?;
    let extracted = extract_zip_bounded(
        Cursor::new(buf.into_inner()),
        tmp.path(),
        ZipExtractLimits::default(),
    )?;
    assert_eq!(extracted.len(), 1);
    assert!(tmp.path().join("mods/test.ini").is_file());

    let mut bomb = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut bomb);
        zw.start_file("mods/big.bin", SimpleFileOptions::default())?;
        zw.write_all(&vec![0u8; 4096])?;
        zw.finish()?;
    }
    let tight = ZipExtractLimits {
        max_total_bytes: 1024,
        ..Default::default()
    };
    let tmp2 = tempfile::tempdir()?;
    assert!(extract_zip_bounded(Cursor::new(bomb.into_inner()), tmp2.path(), tight).is_err());

    // W4 regression: Local File Header vs Central Directory filename mismatch MUST be rejected by validate_header_consistency!
    let mut spoof_buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut spoof_buf);
        zw.start_file("mods/aaaa.ini", SimpleFileOptions::default())?;
        zw.write_all(b"[ok]\n")?;
        zw.finish()?;
    }
    let mut raw_spoof = spoof_buf.into_inner();
    // Mutate only the Local File Header entry name bytes (offset 30..) while leaving Central Directory intact.
    if let Some(pos) = raw_spoof.windows(13).position(|w| w == b"mods/aaaa.ini") {
        raw_spoof[pos + 5..pos + 9].copy_from_slice(b"evil");
    }
    let tmp3 = tempfile::tempdir()?;
    assert!(
        extract_zip_bounded(
            Cursor::new(raw_spoof),
            tmp3.path(),
            ZipExtractLimits::default()
        )
        .is_err(),
        "LFH vs CD filename spoofing must fail header-consistency guard"
    );

    // W4 regression: Windows 8.3 short-path aliases (`C:\PROGRA~1`, `C:\PROGRA~3`) MUST NOT bypass system-dir guards!
    #[cfg(windows)]
    {
        for short_cand in [r"C:\PROGRA~1\RandomApp", r"C:\PROGRA~3\SomeData"] {
            let parent = Path::new(short_cand).parent().unwrap_or(Path::new(r"C:\"));
            if parent.exists() {
                assert!(
                    is_protected_system_dir(Path::new(short_cand)),
                    "8.3 alias {short_cand} must be recognized as protected system dir"
                );
                assert!(validate_safe_game_dir(Path::new(short_cand)).is_err());
                assert!(validate_user_data_dir(Path::new(short_cand)).is_err());
            }
        }
    }
    Ok(())
}

#[test]
fn zero_pii_w4_v13_linear_ipv6_and_full_corpus_regressions() {
    // 1. PERF-005 linear O(N) IPv6 scaling on 24 KB colon-hex DoS payload + multi-IPv6 colon run
    let dos_24kb = "12345:".repeat(4000);
    let t0 = std::time::Instant::now();
    let dos_out = scrub_pii(&dos_24kb);
    let elapsed_ms = t0.elapsed().as_millis();
    assert_eq!(dos_out.len(), dos_24kb.len());
    assert!(
        elapsed_ms < 500,
        "24KB colon-hex payload must scrub in linear O(N) time (<500ms), took {elapsed_ms}ms"
    );
    let multi_v6 = format!("{}2001:db8::1", "2001:".repeat(40));
    let multi_out = scrub_pii(&multi_v6);
    assert!(
        !multi_out.contains("2001:db8::1") && !multi_out.contains("2001:2001"),
        "multi-IPv6 colon run must scrub all embedded IPv6 literals: {multi_out}"
    );

    // 2. Pass-order secrets/Bearer/HWID/MAC-lists/JSON-escape boundaries + IPv4-in-IPv6 + Unicode zone
    //    + comma/paren paths + ANSI multi-escape splits + URL userinfo edge cases
    for (raw, forbidden) in [
        ("Token: Bearer tok_ui_jwt_999", "tok_ui_jwt_999"),
        ("auth_token: Bearer eyJhbGci.payload.sig999", "sig999"),
        (
            "\"token\": Bearer my_real_jwt_secret_999",
            "my_real_jwt_secret_999",
        ),
        ("token=AWS4-HMAC-SHA256 cred_aws4_999", "cred_aws4_999"),
        ("api_key=prod live_key_999", "live_key_999"),
        (
            r"serial: USB\VID_054C&PID_0CE6\my_serial_999",
            "my_serial_999",
        ),
        ("bt_mac=aabbccddeeff;112233445566", "112233445566"),
        ("bt_mac='aabbccddeeff' / '112233445566'", "112233445566"),
        (
            r#"{"log": "req failed\ns/n: synth_json_sn_999"}"#,
            "synth_json_sn_999",
        ),
        (
            r#"{"raw": "Authori\u200bzation: Basic tok1 {\"k\": \"v\"} synth_nested_auth_999"}"#,
            "synth_nested_auth_999",
        ),
        (
            r#"Header="Authorization: Digest username="alice", response="synth_dig_555"""#,
            "synth_dig_555",
        ),
        (
            r#"{"{\"\\u0073ecret\": \"synth_dictkey_u_999\"}": "ok"}"#,
            "synth_dictkey_u_999",
        ),
        ("2001:db8:1:2:3:4:192.168.1.50:8080", "2001:db8"),
        ("fe80::1%Беспроводная_Алиса", "Беспроводная_Алиса"),
        (r"err\f:::fe80::1%eth0", "eth0"),
        (
            r"C:\Users\Alice\Backups (Alice, 2025)\Private\wallet.dat",
            "wallet.dat",
        ),
        ("/home/alice/Backups (Alice, 2025)/Private/id_rsa", "id_rsa"),
        (
            "C:/Users/Alice/Backups, 2025/Notes, Private/wallet.dat",
            "wallet.dat",
        ),
        (
            r#"{"log": "failed\nD:/AlicePrivate/wallet.txt\nD:\\AlicePrivate\\secret.txt"}"#,
            "AlicePrivate",
        ),
        (
            r#"{"p": "\\\\\\\\fileserver\\\\share\\\\alice\\\\doc.txt"}"#,
            "fileserver",
        ),
        ("error\x1b[31mD\x1b[0m:\\AlicePriv\\k.txt", "AlicePriv"),
        ("error\x1b[31m/ho\x1b[0mme/alice/.ssh/id_rsa", "id_rsa"),
        (
            "err\x1b[31msk\x1b[0m-proj-SynthKey1234567890",
            "SynthKey1234567890",
        ),
        (
            "api_key=tok1\x1b[0mD:\\Alice Private\\secret.txt",
            "secret.txt",
        ),
        ("api_key=tok1\x1b[0mbt_mac: aabbccddeeff", "aabbccddeeff"),
        (
            "192.168.1.50\x1b[0mfi\u{200b}le://srv/Alice Private/secret.txt",
            "Alice",
        ),
        (
            "err\x1b[31mBe\u{200b}arer\x00synth_jwt_999",
            "synth_jwt_999",
        ),
        (
            "https://u:pw_u2028_999\u{2028}@example.com/p",
            "pw_u2028_999",
        ),
        ("https://alice_arr_u:p[1]@host.test/api", "alice_arr_u"),
        (
            r#"GET https://alice_sq_priv:p'{"k":"v"}'w@ex.test/p"#,
            "alice_sq_priv",
        ),
        (
            "https://alice:<very-long-custom-html-tag-name>pw99</very-long-custom-html-tag-name>@example.com/api",
            "pw99",
        ),
        (
            "'https://alice:1234',secret_pw_999@localhost/api'",
            "secret_pw_999",
        ),
        (
            "<b>https://alice:pw99@example.com</b><p>alice@private-corp.internal</p>",
            "private-corp.internal",
        ),
        (
            "https://example.com<br/>alice@private-corp.internal",
            "private-corp.internal",
        ),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "W4-v13 PII leak of '{forbidden}' on input '{raw}' -> '{out}'"
        );
    }

    // 3. Preserve non-PII JSON-escaped HTTPS URL verbatim (no UNC over-redaction)
    let json_url = r#"{"url":"https:\/\/example.com\/api\/v1"}"#;
    assert_eq!(scrub_pii(json_url), json_url);
}

#[test]
fn zero_pii_w4_v14_utf8_panic_freedom_and_credential_regressions() {
    // 1. P0 UTF-8 & slice-bounds crash repros from w4-v14-p4-c (must never panic AND must scrub!)
    for (raw, forbidden) in [
        ("secret: ``привет`` ok", "привет"),
        ("secret: ```привет\nсекрет``` ok", "секрет"),
        ("Bearer ``секрет`` ok", "секрет"),
        ("bt_mac=aabbccddeeff; \"\ntoken=123", "123"),
        ("bt_mac=aabbccddeeff; \"привет\ntoken=123", "123"),
        ("https://alice:p'привет'@example.com/api", "привет"),
        ("https://alice:p[\"привет\"]@example.com/api", "привет"),
        // 2. P0 Token/secret Bearer/Basic pass-order & Base64 `=`/`==` / `:` / `(...)` / short token repros
        ("Token: Bearer c2VjcmV0X3Rva2VuX3ZhbHVl=", "c2VjcmV0"),
        ("Token: Bearer dG9rZW5fMTIzNDU2==", "dG9rZW5f"),
        ("secret: Bearer org1:super_secret_key", "super_secret_key"),
        (
            "Token: Bearer (\n  my_secret_line1\n  my_secret_line2\n) ok",
            "my_secret_line1",
        ),
        ("Token: Bearer jwt", "jwt"),
        ("Token: Bearer 1234", "1234"),
        ("Token: Basic YWRtaW46U3VwZXJTZWNyZXRQYXNz==", "YWRtaW46"),
        ("token=JWT c2VjcmV0X3Rva2Vu==", "c2VjcmV0"),
        // 3. P0 JSON-escaped URL userinfo (`https:\/\/...\/v1`)
        (
            r#"{"url":"https:\/\/alice:Super$ecret!Pass@api.example.com\/v1"}"#,
            "Super$ecret",
        ),
        (
            r#"{"url":"https:\/\/alice:p@ss!word@api.example.com\/v1"}"#,
            "alice",
        ),
        // 4. P1 RFC 6874 %20 Unicode IPv6 zone, punycode TLD email, compact hex/decimal multi-MAC lists
        ("fe80::1%Беспроводная%20Алиса connected", "Алиса"),
        (
            "peer fe80::1%eth0~my_workstation disconnected",
            "my_workstation",
        ),
        ("alice@example.xn--p1ai", "--p1ai"),
        ("bt_mac=0x11223344; 0xAABBCCDD", "0xAABBCCDD"),
        ("bt_mac=281474976710655; 1234567890", "1234567890"),
        // 5. W4-v15 regressions: quoted value followed by ': prose', single-bs Windows paths after \n/\r/\t,
        //    multi-tag & closing-tag URL userinfo
        (r#"token="live_token_abc123": expired"#, "live_token_abc123"),
        (
            r#"password="my_password_2026": authentication failed"#,
            "my_password_2026",
        ),
        (
            r#"serial="ds5_serial_998877": disconnected"#,
            "ds5_serial_998877",
        ),
        (
            r#"Error "token": "my_token_val_999": "expired""#,
            "my_token_val_999",
        ),
        (
            r#""api_key": "api_key_live_999": {"reason": "revoked"}"#,
            "api_key_live_999",
        ),
        (
            r#"Error: password="synth_pwd_colon_999": invalid format"#,
            "synth_pwd_colon_999",
        ),
        (r"err\nC:\Users\Alice\temp\secrets.txt", "secrets.txt"),
        (r"log\tC:\Users\Alice\notes.txt", "notes.txt"),
        (r"log\rC:\Users\Alice\resume.pdf", "resume.pdf"),
        (
            "https://alice:<a>1</a><b>SuperSecret99</b>@example.com/api",
            "SuperSecret99",
        ),
        (
            "https://alice.smith</b>:synth_secret_999@localhost/api",
            "synth_secret_999",
        ),
        ("https://alice.smith:1234</b>@example.com/api", "1234"),
        // 6. W4-v16 regressions: 10 URL HTML/delimiter/IPv6/IDN cases + 4 triple-colon IPv6 cases
        (
            "https://alice:SecretPass99<br/>@example.com/api",
            "SecretPass99",
        ),
        (
            "https://alice:SecretPass99<br>@example.com/api",
            "SecretPass99",
        ),
        (
            "https://alice:SuperSecret99>@example.com/api",
            "SuperSecret99",
        ),
        (
            "https://alice:pw<br/>base64Secret==@example.com/api",
            "base64Secret",
        ),
        (
            "https://<b>alice</b>:SuperSecret99@example.com/api",
            "SuperSecret99",
        ),
        (
            "https://alice:1234<a>SuperSecret99</a>@example.com/api",
            "SuperSecret99",
        ),
        ("https://alice:secret<b/>x/y@example.com/v1", "secret"),
        ("https://alice:pw<foo>@example.com/api/@mention", "alice"),
        (
            "https://alice:SuperSecret99</b>@[2001:db8::1]/api",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99</b>@пример.рф/api",
            "SuperSecret99",
        ),
        ("host:::2001:db8:1", "2001:db8:1"),
        (r"err\f:::dead:beef", "dead:beef"),
        (r"err\b:::dead:beef", "dead:beef"),
        ("peer:::ffff:192.168.1.50", "ffff"),
        // 7. W4-v17 regressions: no-path HTML/delimiter/IDN URL userinfo & nested closing HTML tags
        ("https://u:SecretPass99<br>@example.com", "SecretPass99"),
        ("https://u:SecretPass99>@example.com", "SecretPass99"),
        (
            "https://<b>alice</b>:SuperSecret99@example.com",
            "SuperSecret99",
        ),
        (
            "https://<b>alice:SuperSecret99</b>@example.com",
            "SuperSecret99",
        ),
        (
            "https://<b>alice:SuperSecret99</b>@пример.рф",
            "SuperSecret99",
        ),
        (
            "https://user:SuperSecret99<b/>x/y@example.com",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99<foo>@example.com",
            "SuperSecret99",
        ),
        (
            "https://u:SecretPass99</i></b>@example.com/api",
            "SecretPass99",
        ),
        (
            "https://<b><i>alice:SuperSecret99</i></b>@пример.рф/api",
            "SuperSecret99",
        ),
        (
            "https://alice:pw_leak_777<b><i>/</i></b>@example.com/v1",
            "pw_leak_777",
        ),
        (
            "https://alice:<b>pw@a.co/synth_tail_777</b>@example.com/api",
            "synth_tail_777",
        ),
        (
            "('https://example.com'),alice@private-corp.internal",
            "private-corp.internal",
        ),
        (
            "„https://example.com“;alice@private-corp.internal",
            "private-corp.internal",
        ),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden),
            "W4-v14 PII leak of '{forbidden}' on input '{raw}' -> '{out}'"
        );
    }
    // Verify linear O(N) scaling on 48KB URL HTML/br/delimiter floods, 48KB escaped-quote flood, & 96KB dense ANSI flood (PERF-005)
    let url_br_48k = format!("https://alice:{}@example.com/api", "<br/>".repeat(9600));
    let url_html_48k = format!("https://alice:{}@example.com/api", "<a>1</a>".repeat(6000));
    let url_gt_48k = format!("https://{}a@example.com/api", ">".repeat(48000));
    let url_semi_48k = format!("https://{}a@example.com/api", ";".repeat(48000));
    let url_comma_48k = format!("https://{}a@example.com/api", ",".repeat(48000));
    let esc_quote_48k = format!("token=\"{}\"", r#"\" ,"#.repeat(12000));
    let esc_bs2_quote_48k = format!(r#"\"token\": \"{}{}"#, r#"\\\" ,"#.repeat(8000), "");
    let unclosed_obj_48k = "token={abc\n".repeat(4400);
    let unclosed_bearer_48k = "Bearer (abc\n".repeat(4000);
    let inner_paren_close_48k = format!("token={{({}", "}".repeat(48000));
    let nonsens_esc_quote_48k = format!(r#""{}": 1"#, r#"\" ,"#.repeat(12000));
    let mismatch_tok_192k = format!("{}{}", "token={(}} ".repeat(8000), "a".repeat(104000));
    let mismatch_bearer_192k = format!("{}{}", "Bearer {(}} ".repeat(8000), "a".repeat(96000));
    let apostrophe_path_192k = format!("a'C:\\x.txt {}", "a".repeat(300)).repeat(620);
    let rep_esc_quote_192k = r#"token="\" , \" , "#.repeat(11_000);
    let rep_bearer_esc_192k = r#"Bearer "\" , \" , "#.repeat(10_500);
    let rep_esc_json_192k = r#"token=\"\\\" , \\\" , "#.repeat(9_000);
    let rep_bearer_esc_json_192k =
        format!("{} token=x", r#"Bearer \"\\\" , \\\" , "#.repeat(8_000));
    let chained_tok_192k = r#""token": "#.repeat(21_000);
    let url_query_slash_at_192k = format!(
        "https://u:p@example.com?{}/{}",
        "q".repeat(96_000),
        "@a".repeat(48_000)
    );
    let yaml_comment_192k = "# token:\n".repeat(21_300);
    let yaml_comment_brace_192k = "# token: {\n".repeat(17_400);
    let yaml_comment_blank_192k = "# token:\n\n".repeat(19_200);
    let ansi_96k = "ok\x1b[31m".repeat(13700);
    for (label, payload) in [
        ("url_br_48k", url_br_48k.as_str()),
        ("url_html_48k", url_html_48k.as_str()),
        ("url_gt_48k", url_gt_48k.as_str()),
        ("url_semi_48k", url_semi_48k.as_str()),
        ("url_comma_48k", url_comma_48k.as_str()),
        ("esc_quote_48k", esc_quote_48k.as_str()),
        ("esc_bs2_quote_48k", esc_bs2_quote_48k.as_str()),
        ("unclosed_obj_48k", unclosed_obj_48k.as_str()),
        ("unclosed_bearer_48k", unclosed_bearer_48k.as_str()),
        ("inner_paren_close_48k", inner_paren_close_48k.as_str()),
        ("nonsens_esc_quote_48k", nonsens_esc_quote_48k.as_str()),
        ("mismatch_tok_192k", mismatch_tok_192k.as_str()),
        ("mismatch_bearer_192k", mismatch_bearer_192k.as_str()),
        ("apostrophe_path_192k", apostrophe_path_192k.as_str()),
        ("rep_esc_quote_192k", rep_esc_quote_192k.as_str()),
        ("rep_bearer_esc_192k", rep_bearer_esc_192k.as_str()),
        ("rep_esc_json_192k", rep_esc_json_192k.as_str()),
        (
            "rep_bearer_esc_json_192k",
            rep_bearer_esc_json_192k.as_str(),
        ),
        ("chained_tok_192k", chained_tok_192k.as_str()),
        ("url_query_slash_at_192k", url_query_slash_at_192k.as_str()),
        ("yaml_comment_192k", yaml_comment_192k.as_str()),
        ("yaml_comment_brace_192k", yaml_comment_brace_192k.as_str()),
        ("yaml_comment_blank_192k", yaml_comment_blank_192k.as_str()),
        ("ansi_96k", ansi_96k.as_str()),
    ] {
        let t0 = std::time::Instant::now();
        let out = scrub_pii(payload);
        let ms = t0.elapsed().as_millis();
        let ci_scale: u128 = if std::env::var_os("CI").is_some() { 3 } else { 1 };
        let budget_ms: u128 = (if payload.len() >= 100_000 { 1500 } else { 500 }) * ci_scale;
        assert!(!out.is_empty());
        assert!(
            ms < budget_ms,
            "PERF-005 O(N) regression on {label}: took {ms}ms (must be <{budget_ms}ms)"
        );
    }

    // 4d. W4-v18 regressions: UTF-8 char-boundary safety around +256 / +16 caps in delim_continues_url_userinfo,
    // and HTML tags immediately after '@' in credentialed URLs (DELTA-003).
    for mb in ["я", "秘", "🔐"] {
        for pad in 252..=258 {
            let s1 = format!("https://{}{}@a.co;b@example.com", "a".repeat(pad), mb);
            let _ = scrub_pii(&s1);
            let s2 = format!("(https://{}{}:pw@a.co,b@example.com)", "a".repeat(pad), mb);
            let _ = scrub_pii(&s2);
        }
        for pad in 12..=18 {
            let s3 = format!(
                "(https://u:pw@a.co,b@example.com,{}{}zzzz)",
                "x".repeat(pad),
                mb
            );
            let _ = scrub_pii(&s3);
        }
    }
    for (raw, forbidden) in [
        (
            "https://alice:SuperSecret99<b>@</b>example.com",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99@<b>example.com</b>",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99@<br>example.com",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99<b>@</b>пример.рф/api",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99<b>@</b><i>example.com</i>",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99@<b>[2001:db8::1]</b>/api",
            "SuperSecret99",
        ),
        (
            "https://<b>alice</b>:<b>SuperSecret99</b><b>@</b><b>example.com</b>/api",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99@<!--c-->example.com",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99@<!-- c -->example.com",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99@<!-- hello world -->example.com/api",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99<b>@</b><!-- c -->example.com",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99@</b >example.com",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99@</span >example.com",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99@<![CDATA[x]]>example.com",
            "SuperSecret99",
        ),
        (
            "https://alice:SuperSecret99@<?xml?>example.com",
            "SuperSecret99",
        ),
        (
            r#"https://alice:SuperSecret99@<span class="h">example.com</span>/api"#,
            "SuperSecret99",
        ),
        ("https://example.com@<b></b>", "example.com"),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden) && !out.contains("alice"),
            "W4-v18 HTML-@ URL leak on '{raw}' -> '{out}'"
        );
    }
    let html_host_then_email =
        scrub_pii("https://alice:SuperSecret99@<b>example.com</b>,bob@private-corp.internal");
    assert!(
        !html_host_then_email.contains("SuperSecret99")
            && !html_host_then_email.contains("bob@private-corp.internal")
            && html_host_then_email.contains("example.com"),
        "HTML-@ host followed by comma email must preserve host and redact both: {html_host_then_email}"
    );
    let html_host_then_path =
        scrub_pii("https://alice:SuperSecret99@<b>example.com</b>/api/@mention");
    assert!(
        !html_host_then_path.contains("SuperSecret99")
            && html_host_then_path.contains("example.com</b>/api/@mention"),
        "HTML-@ host followed by closing tag + /api/@mention must preserve host+path: {html_host_then_path}"
    );
    let bare_url_br_email = scrub_pii("https://example.com<br/>alice@private-corp.internal");
    assert!(
        bare_url_br_email == "https://example.com<br/><email>",
        "bare URL + <br/> + email must not cross into email: {bare_url_br_email}"
    );
    let unquoted_port_anchor = scrub_pii("<a href=https://example.com:8443>alice@corp.example</a>");
    assert!(
        unquoted_port_anchor == "<a href=https://example.com:8443><email></a>",
        "unquoted port HTML anchor must preserve URL and scrub email: {unquoted_port_anchor}"
    );
    // 4e. W4-v21 regressions: RFC 3986 reg-name hosts, malformed angle/empty host after '@',
    // space-separated Bluetooth MACs, and JSON-embedded Authorization header preservation.
    for (raw, forbidden) in [
        ("https://admin:SecretPass@%65xample.com/api", "SecretPass"),
        ("https://admin:SecretPass@_internal.corp/api", "SecretPass"),
        ("https://admin:SecretPass@~host/api", "SecretPass"),
        ("https://admin:SecretPass@%31%32%37.0.0.1/api", "SecretPass"),
        (
            r#"{"url": "https:\/\/admin:SecretPass@_internal.corp\/v1"}"#,
            "SecretPass",
        ),
        ("https://admin:p@ss@%65xample.com/api", "ss"),
        ("https://admin:SecretPass@<1bad>example.com", "SecretPass"),
        ("https://admin:SecretPass@<>example.com", "SecretPass"),
        ("https://admin:SecretPass@", "SecretPass"),
        ("https://admin:SecretPass@!sub.delim/api", "SecretPass"),
        ("https://admin:SecretPass@$host/api", "SecretPass"),
        ("https://admin:SecretPass@;host/api", "SecretPass"),
        ("https://admin:SecretPass@=host/api", "SecretPass"),
        ("https://admin:SecretPass@+host/api", "SecretPass"),
        ("bt_mac: AA BB CC DD EE FF", "BB"),
        ("bt_mac: AA BB CC DD EE FF", "FF"),
        ("mac=11 22 33 44 55 66 ok", "66"),
        ("mac: AA BB CC DD EE FF, 11 22 33 44 55 66 ok", "55"),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden) && !out.contains("admin"),
            "W4-v21 PII leak of '{forbidden}' on '{raw}' -> '{out}'"
        );
    }
    assert_eq!(
        scrub_pii("https://example.com/@alice"),
        "https://example.com/@alice"
    );
    assert_eq!(
        scrub_pii("https://u:p@example.com;bob@corp.example"),
        "https://<redacted>@example.com;<email>"
    );
    assert_eq!(
        scrub_pii("mac: AA BB CC DD EE FF, 11 22 33 44 55 66 ok"),
        "mac: <redacted> ok"
    );
    let inline_auth_json = scrub_pii(r#"{"msg": "Authorization: Bearer secret_jwt_999"}"#);
    assert_eq!(inline_auth_json, r#"{"msg": "Authorization: <redacted>"}"#);
    let prefixed_auth_json =
        scrub_pii(r#"{"msg": "hdr Authorization: CustomScheme S10", "status": "ok"}"#);
    assert_eq!(
        prefixed_auth_json,
        r#"{"msg": "hdr Authorization: <redacted>", "status": "ok"}"#
    );
    // 4f. W4-v22 regressions: UTF-8 char-boundary safety around actual_start + 64 in scan_url_host on unclosed '@<...'
    for mb in ["я", "秘", "🔥"] {
        for pad in 58..=65 {
            let s = format!("https://u:p@<1{}{}z", "a".repeat(pad), mb);
            let out = scrub_pii(&s);
            assert!(!out.contains("u:p"), "angle-host UTF-8 leak: {out}");
        }
    }
    // Verify diagnostic prose preserved on quoted value + ': error'
    assert!(scrub_pii(r#"token="live_token_abc123": expired"#).contains("expired"));
    assert!(scrub_pii(r#"Error "token": "my_token_val_999": "expired""#).contains("\"expired\""));
    assert!(
        scrub_pii(r#""api_key": "api_key_live_999": {"reason": "revoked"}"#)
            .contains("\"revoked\"")
    );
    // Verify chained keys STILL scrub the chained secret
    assert!(
        !scrub_pii(r#""token": "private_key_1": "synth_chain_pk1_999""#)
            .contains("synth_chain_pk1_999")
    );
    assert!(
        !scrub_pii(r#""token": "my_api_key": "actual_secret_value_999""#)
            .contains("actual_secret_value_999")
    );
    assert!(!scrub_pii("\"token\":\n\"sha256_secret\": \"real_sha_val\"").contains("real_sha_val"));
    assert!(
        !scrub_pii(r#""token": "db_password": expired live_pass_999"#).contains("live_pass_999")
    );

    // 5. Deterministic 2,000-case multibyte UTF-8 / Cyrillic / CJK / emoji / control-char panic-freedom fuzz
    let frags: &[&str] = &[
        "secret: ",
        "token=",
        "bt_mac=",
        "Bearer ",
        "Basic ",
        "Authorization: ",
        "``",
        "```",
        "`",
        "\"",
        "'",
        "\\\"",
        "\\'",
        "\n",
        "\r\n",
        "; ",
        ", ",
        "привет",
        "секрет",
        "Беспроводная%20Алиса",
        "「秘密」",
        "🔐🚀",
        "https://",
        r"https:\/\/",
        "fe80::1%",
        "2001:db8::1",
        "C:\\Users\\Алиса\\",
        "/home/алиса/",
        "\x1b[31m",
        "\u{200b}",
        "\u{2028}",
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        "@example.xn--p1ai",
        "\\/",
        "\\",
        "0xAABBCCDD",
        "1234567890",
        "==",
    ];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for _ in 0..2000 {
        let len = {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state as usize % 12) + 2
        };
        let mut s = String::with_capacity(128);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            s.push_str(frags[state as usize % frags.len()]);
        }
        let _ = scrub_pii(&s);
    }
}
