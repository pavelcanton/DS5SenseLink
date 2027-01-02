use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

type TestResult = Result<(), Box<dyn Error>>;

fn workspace_root() -> PathBuf {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    let cand = manifest_dir.join("../..");
    cand.canonicalize().unwrap_or(cand)
}

fn find_semgrep_exe() -> Option<PathBuf> {
    if let Ok(out) = Command::new("semgrep").arg("--version").output()
        && out.status.success()
    {
        return Some(PathBuf::from("semgrep"));
    }
    if let Some(home) = std::env::var_os("USERPROFILE") {
        let cand = PathBuf::from(home)
            .join(".gemini")
            .join("config")
            .join("plugins")
            .join("semgrep-mcp")
            .join(".venv")
            .join("Scripts")
            .join("semgrep.exe");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn read_workspace_text(rel: &str) -> Result<String, Box<dyn Error>> {
    let p = workspace_root().join(rel);
    Ok(fs::read_to_string(&p)?)
}

#[test]
fn tdd_legal_001_mandatory_mit_runtime_copyrights_and_no_dev_mpl2() -> TestResult {
    let root = workspace_root();
    let tpl = read_workspace_text("THIRD_PARTY_LICENSES.txt")?;
    let notice = read_workspace_text("NOTICE")?;
    let combined = format!("{notice}\n{tpl}");

    // Dev-only `colored 2.2.0` (MPL-2.0) is never linked into DS5SenseLink.exe and must not be
    // bundled as runtime license text in THIRD_PARTY_LICENSES.txt.
    assert!(
        !tpl.contains("Mozilla Public License Version 2.0"),
        "LEGAL-001: dev-only MPL-2.0 text must be stripped from runtime THIRD_PARTY_LICENSES.txt"
    );
    assert!(
        !tpl.contains("colored 2.2.0 (MPL-2.0)"),
        "LEGAL-001: dev-only colored 2.2.0 (MPL-2.0) must not appear in runtime THIRD_PARTY_LICENSES.txt"
    );

    // Inspect cargo tree for ds5-app on x86_64-pc-windows-msvc normal edges to verify every
    // MIT-mandatory crate is represented in Section 4 of THIRD_PARTY_LICENSES.txt.
    let out = Command::new("cargo")
        .args([
            "tree",
            "--locked",
            "--target",
            "x86_64-pc-windows-msvc",
            "-p",
            "ds5-app",
            "--edges",
            "normal",
            "--prefix",
            "none",
            "--format",
            "{p} ||| {l}",
        ])
        .current_dir(&root)
        .output()?;
    assert!(
        out.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut mit_mandatory_crates = BTreeSet::new();
    for line in stdout.lines() {
        let Some((pkg, raw_lic)) = line.split_once("|||") else {
            continue;
        };
        if pkg.contains("ports\\rust\\crates") || pkg.contains("ports/rust/crates") {
            continue;
        }
        let lic = raw_lic.trim().trim_end_matches("(*)").trim();
        let has_apache_or_unlicense_opt_out = lic.contains("OR Apache-2.0")
            || lic.contains("Apache-2.0 OR")
            || lic.contains("MIT/Apache-2.0")
            || lic.contains("Apache-2.0/MIT")
            || lic.contains("Apache-2.0 / MIT")
            || lic.contains("MIT / Apache-2.0")
            || lic.contains("Unlicense OR");
        if lic.contains("MIT") && !has_apache_or_unlicense_opt_out {
            let mut parts = pkg.split_whitespace();
            if let (Some(name), Some(ver)) = (parts.next(), parts.next()) {
                let clean_ver = ver.trim_start_matches('v');
                mit_mandatory_crates.insert((
                    name.to_string(),
                    clean_ver.to_string(),
                    lic.to_string(),
                ));
            }
        }
    }

    assert!(
        mit_mandatory_crates.len() >= 38,
        "expected >= 38 MIT-mandatory Windows normal crates, found {}",
        mit_mandatory_crates.len()
    );

    for (name, ver, lic) in &mit_mandatory_crates {
        let sec4_header = format!("=== {name} {ver} ({lic}) ===");
        assert!(
            tpl.contains(&sec4_header),
            "LEGAL-001: missing Section 4 entry `{sec4_header}` in THIRD_PARTY_LICENSES.txt"
        );
    }

    // Authentic upstream copyright holder lines from the linked crates (independent golden notices).
    let expected_copyright_notices = [
        "Copyright (c) Tokio Contributors",
        "Copyright (c) 2019 axum Contributors",
        "Copyright (c) 2019–2025 axum Contributors",
        "Copyright (c) 2018 Carl Lerche",
        "Copyright (c) 2015-2020 Julien Cretin",
        "Copyright (c) 2017-2020 Google Inc.",
        "Copyright (c) 2018 Jorge Aparicio",
        "Copyright © 2005-2020 Rich Felker, et al.",
        "Copyright (c) 2015 Bartłomiej Kamiński",
        "Copyright © 2022 Kirill Chibisov",
        "Copyright (c) 2017 h2 authors",
        "Copyright (c) HarfBuzz developers",
        "Copyright (c) 2020 Yevhenii Reizner",
        "Copyright (c) 2019-2026 Sean McArthur & Hyper Contributors",
        "Copyright (c) 2014-2026 Sean McArthur",
        "Copyright (c) 2023-2025 Sean McArthur",
        "Copyright (c) 2019 Eliza Weisman",
        "Copyright (c) 2014 Carl Lerche and other MIO contributors",
        "Copyright (c) 2014 Benjamin Sago",
        "Copyright (c) 2021-2022 The Nushell Project Developers",
        "Copyright (c) 2015 Jonathan Reem",
        "Copyright (c) [2021] [Marvin Countryman]",
        "Copyright (c) 2019 Carl Lerche",
        "Copyright (c) 2015 Danny Guo",
        "Copyright (c) 2016 Titus Wormer <tituswormer@gmail.com>",
        "Copyright (c) 2018 Akash Kurdekar",
        "Copyright 2016 Nika Layzell",
        "Copyright (c) 2019 Yoshua Wuyts",
        "Copyright (c) 2017 Daniel Abramov",
        "Copyright (c) 2017 Alexey Galakhov",
        "Copyright (c) 2019 Tower Contributors",
        "Copyright (c) 2019-2021 Tower Contributors",
        "Copyright (c) 2019 Tokio Contributors",
        "Copyright (c) 2014 Mathijs van de Nes",
        "Copyright (c) 2018-2023 Sean McArthur",
        "Copyright (c) 2016 Alex Crichton",
        "Copyright (c) 2018-2019 Sean McArthur",
    ];
    for holder in expected_copyright_notices {
        assert!(
            combined.contains(holder),
            "LEGAL-001: missing mandatory MIT copyright attribution `{holder}`"
        );
    }

    // Verify DS5SenseLink --licenses embeds these same files verbatim via include_str!.
    let gui_lib = read_workspace_text("crates/ds5-gui/src/lib.rs")?;
    assert!(
        gui_lib.contains("include_str!(\"../../../THIRD_PARTY_LICENSES.txt\")"),
        "ds5-gui must embed THIRD_PARTY_LICENSES.txt verbatim"
    );
    let app_main = read_workspace_text("crates/ds5-app/src/main.rs")?;
    let app_lib = read_workspace_text("crates/ds5-app/src/lib.rs")?;
    assert!(
        app_main.contains("BUNDLED_THIRD_PARTY_LICENSES")
            || (app_main.contains("ds5_app::run_main()")
                && app_lib.contains("BUNDLED_THIRD_PARTY_LICENSES")),
        "ds5-app --licenses must print BUNDLED_THIRD_PARTY_LICENSES"
    );
    Ok(())
}

#[test]
fn tdd_legal_002_ubuntu_font_licence_canonical_copyright_notice() -> TestResult {
    let tpl = read_workspace_text("THIRD_PARTY_LICENSES.txt")?;
    let notice = read_workspace_text("NOTICE")?;

    assert!(
        tpl.contains("UBUNTU FONT LICENCE Version 1.0"),
        "LEGAL-002: THIRD_PARTY_LICENSES.txt must contain UBUNTU FONT LICENCE Version 1.0"
    );
    assert!(
        tpl.contains("Copyright 2011 Canonical Ltd."),
        "LEGAL-002: THIRD_PARTY_LICENSES.txt must include `Copyright 2011 Canonical Ltd.` for Ubuntu-Light.ttf"
    );
    assert!(
        notice.contains("Copyright 2011 Canonical Ltd."),
        "LEGAL-002: NOTICE must include `Copyright 2011 Canonical Ltd.` alongside Ubuntu Font Licence 1.0"
    );
    Ok(())
}

#[test]
fn tdd_legal_003_ring_isc_holders_unicode_span_bsl_and_ofl_reconciliation() -> TestResult {
    let tpl = read_workspace_text("THIRD_PARTY_LICENSES.txt")?;
    let notice = read_workspace_text("NOTICE")?;

    // 1. All 14 ISC source files in ring 0.17.14 with non-Brian-Smith copyright holders.
    let ring_isc_files_and_holders = [
        ("crypto/fipsmodule/aes/aes_nohw.c", "Copyright (c) 2019, Google Inc."),
        ("crypto/fipsmodule/ec/ecp_nistz.c", "Copyright (c) 2014, Intel Corporation."),
        ("crypto/fipsmodule/ec/ecp_nistz.h", "Copyright (c) 2015, Google Inc."),
        ("crypto/fipsmodule/ec/ecp_nistz384.h", "Copyright (c) 2014, Intel Corporation."),
        ("crypto/poly1305/poly1305.c", "Copyright (c) 2014, Google Inc."),
        ("crypto/poly1305/poly1305_arm.c", "Copyright (c) 2014, Google Inc."),
        ("src/aead/chacha.rs", "Portions Copyright (c) 2016, Google Inc."),
        ("src/aead/chacha/fallback.rs", "Portions Copyright (c) 2014, Google Inc."),
        ("src/aead/gcm/fallback.rs", "Copyright (c) 2019, Google Inc."),
        ("src/aead/poly1305/ffi_arm_neon.rs", "Portions Copyright (c) 2014, 2015, Google Inc."),
        ("src/aead/poly1305/ffi_fallback.rs", "Portions Copyright (c) 2014, 2015, Google Inc."),
        ("src/debug.rs", "Copyright 2018 Trent Clarke."),
        ("src/digest/sha1.rs", "Copyright 2016 Simon Sapin."),
        ("src/limb.rs", "Copyright 2016 David Judd."),
    ];
    for (rel_file, holder) in ring_isc_files_and_holders {
        assert!(
            tpl.contains(rel_file) && tpl.contains(holder),
            "LEGAL-003: THIRD_PARTY_LICENSES.txt missing ring 0.17.14 ISC attribution for `{rel_file}` (`{holder}`)"
        );
    }

    // 2. Unicode-3.0 full year span covering unicode-ident (1991-2023) and unicode-properties (1991-2026).
    assert!(
        tpl.contains("1991-2023 Unicode, Inc.") && tpl.contains("1991-2026 Unicode, Inc."),
        "LEGAL-003: THIRD_PARTY_LICENSES.txt must preserve Unicode-3.0 1991-2023 and 1991-2026 copyright spans"
    );

    // 3. NOTICE must include BSL-1.0 (clipboard-win 5.5.0, error-code 3.4.0) and must not list OFL-1.1 as an active bundled font license.
    assert!(
        notice.contains("BSL-1.0"),
        "LEGAL-003: NOTICE must list BSL-1.0 for clipboard-win and error-code"
    );
    assert!(
        tpl.contains("clipboard-win 5.5.0 (BSL-1.0)"),
        "LEGAL-003: THIRD_PARTY_LICENSES.txt must include BSL-1.0 attribution for clipboard-win 5.5.0"
    );
    assert!(
        !notice.contains("Unicode-3.0, OFL-1.1, and Ubuntu Font Licence"),
        "LEGAL-003: NOTICE must not list inactive OFL-1.1 as an active bundled license when monochrome_emoji_fonts is disabled"
    );
    Ok(())
}

#[test]
fn tdd_arch_003_deny_deps_readme_ico_versions_and_semgrep_rust() -> TestResult {
    let root = workspace_root();

    // 1. deny.toml feature bans and cargo deny check 4/4
    let deny_toml = read_workspace_text("deny.toml")?;
    assert!(
        deny_toml.contains("[[bans.features]]")
            && deny_toml.contains("legacy-zip")
            && deny_toml.contains("monochrome_emoji_fonts"),
        "ARCH-003: deny.toml must enforce [[bans.features]] bans for legacy-zip and monochrome_emoji_fonts"
    );
    let has_cargo_deny = Command::new("cargo")
        .args(["deny", "--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if has_cargo_deny {
        let deny_out = Command::new("cargo")
            .args(["deny", "--offline", "check"])
            .current_dir(&root)
            .output()?;
        assert!(
            deny_out.status.success(),
            "ARCH-003: cargo deny --offline check failed:\n{}",
            String::from_utf8_lossy(&deny_out.stderr)
        );
    }

    // 2. Unused / mis-scoped dependencies pruned in 4 crates
    let mods_toml = read_workspace_text("crates/ds5-mods/Cargo.toml")?;
    assert!(
        !mods_toml.contains("sha2.workspace"),
        "ARCH-003: unused sha2 must be pruned from ds5-mods/Cargo.toml"
    );
    let doc_toml = read_workspace_text("crates/ds5-doctor/Cargo.toml")?;
    assert!(
        !doc_toml.contains("thiserror.workspace"),
        "ARCH-003: unused thiserror must be pruned from ds5-doctor/Cargo.toml"
    );
    let ov_toml = read_workspace_text("crates/ds5-overlay/Cargo.toml")?;
    assert!(
        !ov_toml.contains("reqwest.workspace"),
        "ARCH-003: unused dev-dependency reqwest must be pruned from ds5-overlay/Cargo.toml"
    );
    let gui_toml = read_workspace_text("crates/ds5-gui/Cargo.toml")?;
    let (gui_deps, gui_dev_deps) = gui_toml
        .split_once("[dev-dependencies]")
        .unwrap_or((&gui_toml, ""));
    assert!(
        !gui_deps.contains("accesskit.workspace") && gui_dev_deps.contains("accesskit.workspace"),
        "ARCH-003: accesskit in ds5-gui/Cargo.toml must live in [dev-dependencies], not [dependencies]"
    );

    // 3. README.md must not have doubled ports\rust paths after Set-Location ports\rust
    let readme = read_workspace_text("README.md")?;
    assert!(
        !readme.contains("ports\\rust\\build_release.ps1")
            && !readme.contains(".\\ports\\rust\\target\\release\\DS5SenseLink.exe"),
        "ARCH-003: README.md contains broken doubled ports\\rust paths after Set-Location ports\\rust"
    );

    // 4. LICENSE, NOTICE, build.rs copyright holder alignment & v1.0.0 version consistency
    let license_txt = read_workspace_text("LICENSE")?;
    let notice_txt = read_workspace_text("NOTICE")?;
    let build_rs = read_workspace_text("crates/ds5-app/build.rs")?;
    let tpl_txt = read_workspace_text("THIRD_PARTY_LICENSES.txt")?;
    assert!(
        license_txt.contains("DS5SenseLink Contributors")
            && notice_txt.contains("DS5SenseLink Contributors")
            && build_rs.contains("DS5SenseLink Contributors"),
        "ARCH-003: LICENSE, NOTICE, and build.rs must align on DS5SenseLink Contributors"
    );
    assert!(
        !build_rs.contains("version=\"1.0.0.0\"") && build_rs.contains("CARGO_PKG_VERSION"),
        "ARCH-003: build.rs Win32 assemblyIdentity version must derive from CARGO_PKG_VERSION"
    );
    assert!(
        tpl_txt.contains("DS5SenseLink v1.0.0"),
        "ARCH-003: THIRD_PARTY_LICENSES.txt header must state v1.0.0 (not v1.0)"
    );
    // Filter non-Windows cfg(unix) Linux D-Bus unmaintained crates from Windows runtime license bundle
    assert!(
        !tpl_txt.contains("- zbus_names ")
            && !tpl_txt.contains("- zvariant ")
            && !tpl_txt.contains("- zvariant_derive "),
        "ARCH-003: THIRD_PARTY_LICENSES.txt must filter non-Windows cfg(unix) D-Bus crates from Windows license notices"
    );

    // 5. Multi-resolution ds5senselink.ico (16, 24, 32, 48, 256 px)
    let ico_bytes = fs::read(root.join("assets/ds5senselink.ico"))?;
    assert!(ico_bytes.len() >= 22, "ICO header too short");
    let reserved = u16::from_le_bytes([ico_bytes[0], ico_bytes[1]]);
    let ico_type = u16::from_le_bytes([ico_bytes[2], ico_bytes[3]]);
    let count = u16::from_le_bytes([ico_bytes[4], ico_bytes[5]]) as usize;
    assert_eq!((reserved, ico_type), (0, 1), "invalid ICONDIR header");
    assert!(
        count >= 5,
        "ARCH-003: ds5senselink.ico must contain >= 5 multi-DPI frames, got {count}"
    );
    let mut dims = BTreeSet::new();
    for i in 0..count {
        let base = 6 + i * 16;
        let w = if ico_bytes[base] == 0 {
            256
        } else {
            u16::from(ico_bytes[base])
        };
        let h = if ico_bytes[base + 1] == 0 {
            256
        } else {
            u16::from(ico_bytes[base + 1])
        };
        let size = u32::from_le_bytes([
            ico_bytes[base + 8],
            ico_bytes[base + 9],
            ico_bytes[base + 10],
            ico_bytes[base + 11],
        ]) as usize;
        let offset = u32::from_le_bytes([
            ico_bytes[base + 12],
            ico_bytes[base + 13],
            ico_bytes[base + 14],
            ico_bytes[base + 15],
        ]) as usize;
        assert!(
            size > 0 && offset >= 6 + count * 16 && offset + size <= ico_bytes.len(),
            "ICO frame {i} ({w}x{h}) out of bounds"
        );
        if w == 256 {
            assert_eq!(
                &ico_bytes[offset..offset + 8],
                b"\x89PNG\r\n\x1a\n",
                "256x256 ICO frame must be PNG-encoded"
            );
        }
        dims.insert((w, h));
    }
    for req in [(16, 16), (24, 24), (32, 32), (48, 48), (256, 256)] {
        assert!(
            dims.contains(&req),
            "ARCH-003: ds5senselink.ico missing {:?} frame (have {:?})",
            req,
            dims
        );
    }

    // 6. Rust Semgrep invariants inside ports/rust/.semgrep/dualsense_invariants.yml
    let semgrep_path = root.join(".semgrep/dualsense_invariants.yml");
    let semgrep_yml = read_workspace_text(".semgrep/dualsense_invariants.yml")?;
    for required_token in [
        "languages: [rust]",
        "\"**/crates/*/src/**\"",
        "\"**/crates/ds5-protocol/src/**\"",
        "\"**/.semgrep/**\"",
        "\"**/tests/**\"",
        "metavariable-regex:",
        "pattern-not: '\"...\"'",
        "OpenProcess",
        "SendInput",
        "SetWindowsHookEx",
        "BluetoothRemoveDevice",
        "0xF6",
        "0xFA",
        "0xFB",
        "0xFC",
        "0xFD",
        "0xFE",
        "0.0.0.0",
        "3240",
        "languages: [javascript]",
        "languages: [python]",
    ] {
        assert!(
            semgrep_yml.contains(required_token),
            "ARCH-003: ports/rust/.semgrep/dualsense_invariants.yml missing `{required_token}`"
        );
    }
    assert!(
        !semgrep_yml.contains("pattern-regex: \"\\\\b0xF"),
        "ARCH-003: raw text pattern-regex for hex opcodes causes string/comment false positives; use AST metavariable-regex"
    );

    if let Some(semgrep_bin) = find_semgrep_exe() {
        let sg_out = Command::new(&semgrep_bin)
            .args([
                "scan",
                "--metrics=off",
                "--error",
                "--json",
                "--config",
                &semgrep_path.to_string_lossy(),
                ".",
            ])
            .current_dir(&root)
            .output()?;
        let sg_stdout = String::from_utf8_lossy(&sg_out.stdout);
        let sg_stderr = String::from_utf8_lossy(&sg_out.stderr);
        assert!(
            sg_out.status.success(),
            "ARCH-003: live semgrep scan --error failed on ports/rust:\nstdout:\n{sg_stdout}\nstderr:\n{sg_stderr}"
        );
        assert!(
            !sg_stderr.contains("Semgrepignore"),
            "ARCH-003: semgrep emitted unanchored Semgrepignore path warnings:\n{sg_stderr}"
        );
        let sg_json: serde_json::Value = serde_json::from_str(&sg_stdout)?;
        let scanned_len = sg_json["paths"]["scanned"]
            .as_array()
            .map_or(0, Vec::len);
        assert!(
            scanned_len >= 100,
            "ARCH-003: live semgrep scanned only {scanned_len} files in ports/rust (expected >= 100)"
        );
    }
    Ok(())
}

#[test]
fn tdd_sec_023_build_release_remap_order_env_scoping_and_ps51_stderr() -> TestResult {
    let root = workspace_root();
    let script = read_workspace_text("build_release.ps1")?;

    // 1. Broadest remap prefixes ($userHome, $repoRoot) must appear BEFORE specific child prefixes ($cargoHome, $rustupHome, $rustRoot)
    // because rustc evaluates --remap-path-prefix with last-match-wins!
    let idx_user = script
        .find("=/user")
        .ok_or("SEC-023: missing =/user remap in build_release.ps1")?;
    let idx_cargo = script
        .find("=/cargo")
        .ok_or("SEC-023: missing =/cargo remap in build_release.ps1")?;
    assert!(
        idx_user < idx_cargo,
        "SEC-023: general /user remap ({idx_user}) must precede specific /cargo remap ({idx_cargo}) for rustc last-match-wins"
    );

    let idx_workspace = script
        .find("=/workspace\"")
        .or_else(|| script.find("=/workspace`"))
        .or_else(|| script.find("=/workspace\r"))
        .or_else(|| script.find("=/workspace\n"))
        .ok_or("SEC-023: missing =/workspace remap in build_release.ps1")?;
    let idx_ports_rust = script
        .find("=/workspace/ports/rust")
        .ok_or("SEC-023: missing =/workspace/ports/rust remap")?;
    assert!(
        idx_workspace < idx_ports_rust,
        "SEC-023: general /workspace remap ({idx_workspace}) must precede specific /workspace/ports/rust remap ({idx_ports_rust})"
    );

    assert!(
        script.contains("RUSTUP_HOME") && script.contains("=/rustup"),
        "SEC-023: build_release.ps1 must remap RUSTUP_HOME to /rustup"
    );

    // 2. Execute build_release.ps1 in a child Windows PowerShell 5.1 process with a synthetic cargo shim
    // writing progress to stderr under `2>&1` redirection, verifying:
    //   a) 0 NativeCommandError abort under `2>&1` when shim exits 0
    //   b) caller's CARGO_ENCODED_RUSTFLAGS / RUSTFLAGS / CARGO_BUILD_JOBS are restored after invocation
    //   c) inside cargo, CARGO_ENCODED_RUSTFLAGS orders /user before /cargo and includes upper/lower drive variants
    let tmp_dir = std::env::temp_dir().join(format!(
        "cc7_sec023_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&tmp_dir)?;
    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = TempCleanup(tmp_dir.clone());

    let dump_file = tmp_dir.join("captured_rustflags.txt");
    let cargo_cmd = tmp_dir.join("cargo.cmd");
    let shim_body = format!(
        "@echo off\r\necho    Compiling ds5-app v1.0.0 1>&2\r\nset > \"{}\"\r\nexit /b 0\r\n",
        dump_file.display()
    );
    fs::write(&cargo_cmd, shim_body)?;

    let script_path = root.join("build_release.ps1");
    let ps_cmd = format!(
        "$ErrorActionPreference = 'Stop'; \
         $env:PATH = '{};' + $env:PATH; \
         $env:CARGO_ENCODED_RUSTFLAGS = 'ORIG_ENC_FLAG'; \
         $env:RUSTFLAGS = 'ORIG_RUSTFLAG'; \
         $out = & '{}' 2>&1; \
         $rc = $LASTEXITCODE; \
         Write-Output ('RC=' + $rc); \
         Write-Output ('AFTER_ENC=' + $env:CARGO_ENCODED_RUSTFLAGS); \
         Write-Output ('AFTER_RF=' + $env:RUSTFLAGS)",
        tmp_dir.display(),
        script_path.display()
    );
    let ps_out = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps_cmd])
        .output()?;
    let ps_stdout = String::from_utf8_lossy(&ps_out.stdout);
    let ps_stderr = String::from_utf8_lossy(&ps_out.stderr);
    assert!(
        ps_out.status.success() && ps_stdout.contains("RC=0"),
        "SEC-023: build_release.ps1 failed under PowerShell 5.1 `2>&1` redirection!\nstdout:\n{ps_stdout}\nstderr:\n{ps_stderr}"
    );
    assert!(
        ps_stdout.contains("AFTER_ENC=ORIG_ENC_FLAG") && ps_stdout.contains("AFTER_RF=ORIG_RUSTFLAG"),
        "SEC-023: build_release.ps1 leaked env var mutations into caller session:\n{ps_stdout}"
    );

    let captured_env = fs::read_to_string(&dump_file)?;
    let enc_line = captured_env
        .lines()
        .find(|l| l.starts_with("CARGO_ENCODED_RUSTFLAGS="))
        .ok_or_else(|| format!("SEC-023: CARGO_ENCODED_RUSTFLAGS not passed to cargo:\n{captured_env}"))?;
    let pos_user = enc_line.rfind("=/user").unwrap_or(0);
    let pos_cargo = enc_line.rfind("=/cargo").unwrap_or(0);
    assert!(
        pos_user < pos_cargo,
        "SEC-023: runtime CARGO_ENCODED_RUSTFLAGS has /user after /cargo: {enc_line}"
    );
    Ok(())
}

#[test]
fn tdd_hw_011_security_md_dongle_report_ids_match_protocol_constants() -> TestResult {
    let security_md = read_workspace_text("SECURITY.md")?;

    // Must match ds5_protocol::constants::{FEATURE_REPORT_DS5_DONGLE_*, FORBIDDEN_DS5_DONGLE_FLASH_IDS}
    assert_eq!(ds5_protocol::constants::FEATURE_REPORT_DS5_DONGLE_CONFIG_ID, 0xF7);
    assert_eq!(ds5_protocol::constants::FEATURE_REPORT_DS5_DONGLE_VERSION_ID, 0xF8);
    assert_eq!(ds5_protocol::constants::FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID, 0xF9);
    assert_eq!(
        ds5_protocol::constants::FORBIDDEN_DS5_DONGLE_FLASH_IDS,
        [0xF6, 0xFA, 0xFB]
    );

    for ro_hex in ["0xF7", "0xF8", "0xF9"] {
        assert!(
            security_md.contains(ro_hex),
            "HW-011: SECURITY.md must document read-only DS5Dongle feature report {ro_hex}"
        );
    }
    for blocked_hex in ["0xF0", "0xF6", "0xFA", "0xFB"] {
        assert!(
            security_md.contains(blocked_hex),
            "HW-011: SECURITY.md must document blocked DS5Dongle flash/config report {blocked_hex}"
        );
    }
    assert!(
        !security_md.contains("read-only `0xF7`/`0xF8` only"),
        "HW-011: SECURITY.md still contains stale `read-only 0xF7/0xF8 only` omission"
    );
    Ok(())
}

#[test]
fn tdd_bug_032_mods_catalog_companion_and_nexus_manual_exec_and_null_api_url() -> TestResult {
    let catalog_raw = read_workspace_text("assets/data/mods_catalog.json")?;
    let entries: Vec<serde_json::Value> = serde_json::from_str(&catalog_raw)?;
    assert!(!entries.is_empty());

    let mut by_id = BTreeMap::new();
    for entry in &entries {
        let id = entry["id"].as_str().unwrap_or("");
        by_id.insert(id.to_string(), entry);

        let tier = entry["tier"].as_str().unwrap_or("");
        let bridge_mode = entry["bridge_mode"].as_str().unwrap_or("");
        let games_empty = entry["games"].as_array().is_none_or(|g| g.is_empty());
        let requires_manual = entry["requires_manual_exec"].as_bool().unwrap_or(false);
        let api_url = entry["release_api_url"].as_str();

        if tier.eq_ignore_ascii_case("nexusmods") {
            assert!(
                requires_manual,
                "BUG-032: nexusmods entry `{id}` must set requires_manual_exec: true"
            );
            assert!(
                api_url.is_none(),
                "BUG-032: nexusmods entry `{id}` must set release_api_url: null, found {api_url:?}"
            );
        } else {
            let pin = entry["pinned_sha256"].as_str().unwrap_or("");
            assert!(
                pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()),
                "BUG-032: non-nexusmods entry `{id}` must have 64-hex pinned_sha256, found `{pin}`"
            );
        }
        let version = entry["version"].as_str().unwrap_or("");
        assert!(
            !version.eq_ignore_ascii_case("latest"),
            "BUG-032: entry `{id}` must not use floating version `latest`"
        );
        if bridge_mode.eq_ignore_ascii_case("companion") && games_empty {
            assert!(
                requires_manual,
                "BUG-032: standalone companion app `{id}` (games=[]) must set requires_manual_exec: true"
            );
        }
        if let Some(u) = api_url {
            assert!(
                !u.contains("api.nexusmods.com"),
                "BUG-032: non-allowlisted api.nexusmods.com URL embedded in `{id}`: {u}"
            );
            assert!(
                !u.to_ascii_lowercase().contains("/releases/latest"),
                "BUG-032: entry `{id}` must not use floating /releases/latest URL: {u}"
            );
        }
        if !requires_manual {
            let pin = entry["pinned_sha256"].as_str().unwrap_or("");
            assert!(
                pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()),
                "BUG-032: auto-downloadable entry `{id}` must have 64-hex pinned_sha256"
            );
        }
    }

    let pinned_count = entries
        .iter()
        .filter(|e| {
            e["pinned_sha256"]
                .as_str()
                .is_some_and(|p| p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .count();
    assert_eq!(
        pinned_count, 22,
        "expected 22/25 SHA-256 pinned entries synced from v0.8.4, got {pinned_count}"
    );

    for required_manual_id in [
        "osyka_inputnext",
        "sundaymoments_ds5_bridge",
        "wujekfoliarz_dualsensey",
        "tpetsas_dualsensitive",
        "nexus_rdr2_ps_icons",
        "nexus_cp2077_4156",
        "nexus_skyrim_dsx",
    ] {
        let item = by_id
            .get(required_manual_id)
            .ok_or_else(|| format!("missing catalog entry {required_manual_id}"))?;
        assert_eq!(
            item["requires_manual_exec"].as_bool(),
            Some(true),
            "BUG-032: `{required_manual_id}` must have requires_manual_exec == true"
        );
    }

    for auto_loader_id in ["lemonui", "ultimate_asi_loader"] {
        let item = by_id
            .get(auto_loader_id)
            .ok_or_else(|| format!("missing catalog entry {auto_loader_id}"))?;
        assert_eq!(
            item["requires_manual_exec"].as_bool(),
            Some(false),
            "pinned mod loader `{auto_loader_id}` must allow Mod Hub auto-download"
        );
        let pin = item["pinned_sha256"].as_str().unwrap_or("");
        assert_eq!(
            pin.len(),
            64,
            "pinned mod loader `{auto_loader_id}` must carry 64-hex pinned_sha256"
        );
    }
    Ok(())
}

#[test]
fn tdd_perf_007_workspace_trims_unused_tokio_multi_thread_and_emoji_font_bloat() -> TestResult {
    let root = workspace_root();
    let root_cargo = read_workspace_text("Cargo.toml")?;

    // 1. Workspace Cargo.toml must drop unused `rt-multi-thread` from tokio features
    assert!(
        !root_cargo.contains("\"rt-multi-thread\""),
        "PERF-007: workspace Cargo.toml must drop unused tokio `rt-multi-thread` feature"
    );
    assert!(
        !root_cargo.contains("monochrome_emoji_fonts"),
        "PERF-007: workspace Cargo.toml must not enable monochrome_emoji_fonts"
    );

    // 2. Verify cargo tree for ds5-app on x86_64-pc-windows-msvc resolves tokio WITHOUT rt-multi-thread
    //    and epaint_default_fonts WITHOUT monochrome_emoji_fonts under --locked!
    let tok_out = Command::new("cargo")
        .args([
            "tree",
            "--locked",
            "--target",
            "x86_64-pc-windows-msvc",
            "-p",
            "ds5-app",
            "--edges",
            "normal",
            "-i",
            "tokio",
            "-f",
            "{p} [{f}]",
        ])
        .current_dir(&root)
        .output()?;
    assert!(tok_out.status.success());
    let tok_first = String::from_utf8_lossy(&tok_out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    assert!(
        tok_first.starts_with("tokio v") && !tok_first.contains("rt-multi-thread"),
        "PERF-007: tokio in ds5-app still activates rt-multi-thread: `{tok_first}`"
    );

    let font_out = Command::new("cargo")
        .args([
            "tree",
            "--locked",
            "--target",
            "x86_64-pc-windows-msvc",
            "-p",
            "ds5-app",
            "--edges",
            "normal",
            "-i",
            "epaint_default_fonts",
            "-f",
            "{p} [{f}]",
        ])
        .current_dir(&root)
        .output()?;
    assert!(font_out.status.success());
    let font_first = String::from_utf8_lossy(&font_out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    assert!(
        font_first.starts_with("epaint_default_fonts v")
            && !font_first.contains("monochrome_emoji_fonts"),
        "PERF-007: epaint_default_fonts in ds5-app activates monochrome_emoji_fonts: `{font_first}`"
    );
    Ok(())
}
