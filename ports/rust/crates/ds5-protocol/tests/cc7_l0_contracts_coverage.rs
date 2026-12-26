use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use proptest::prelude::*;

type TestResult = Result<(), Box<dyn Error>>;

fn workspace_root() -> PathBuf {
    let manifest_dir = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    let cand = manifest_dir.join("../..");
    cand.canonicalize().unwrap_or(cand)
}

#[test]
fn build_release_ps1_propagates_nonzero_cargo_exit_under_2_gt_1_and_restores_env() -> TestResult {
    let root = workspace_root();
    let tmp_dir = std::env::temp_dir().join(format!(
        "cc7_sec023_fail_{}_{}",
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

    let cargo_cmd = tmp_dir.join("cargo.cmd");
    fs::write(
        &cargo_cmd,
        "@echo off\r\necho error[E0425]: simulated compile error 1>&2\r\nexit /b 42\r\n",
    )?;

    let script_path = root.join("build_release.ps1");
    let ps_cmd = format!(
        "$ErrorActionPreference = 'Stop'; \
         $env:PATH = '{};' + $env:PATH; \
         Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue; \
         $out = & '{}' 2>&1; \
         $rc = $LASTEXITCODE; \
         $hasEnc = Test-Path Env:CARGO_ENCODED_RUSTFLAGS; \
         Write-Output ('RC=' + $rc); \
         Write-Output ('HAS_ENC=' + $hasEnc)",
        tmp_dir.display(),
        script_path.display()
    );
    let ps_out = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps_cmd])
        .output()?;
    let ps_stdout = String::from_utf8_lossy(&ps_out.stdout);
    assert!(
        ps_stdout.contains("RC=42") && ps_stdout.contains("HAS_ENC=False"),
        "expected exit code 42 propagation and clean env restoration, got:\n{ps_stdout}"
    );
    Ok(())
}

#[test]
fn ico_all_frames_have_valid_png_ihdr_dimensions_matching_icondir_entries() -> TestResult {
    let root = workspace_root();
    let ico = fs::read(root.join("assets/ds5senselink.ico"))?;
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    assert_eq!(count, 5);
    let mut seen = BTreeSet::new();
    for i in 0..count {
        let base = 6 + i * 16;
        let dir_w = if ico[base] == 0 {
            256u32
        } else {
            u32::from(ico[base])
        };
        let dir_h = if ico[base + 1] == 0 {
            256u32
        } else {
            u32::from(ico[base + 1])
        };
        let size = u32::from_le_bytes([ico[base + 8], ico[base + 9], ico[base + 10], ico[base + 11]])
            as usize;
        let off =
            u32::from_le_bytes([ico[base + 12], ico[base + 13], ico[base + 14], ico[base + 15]])
                as usize;
        let frame = &ico[off..off + size];
        assert_eq!(&frame[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&frame[12..16], b"IHDR");
        let ihdr_w = u32::from_be_bytes([frame[16], frame[17], frame[18], frame[19]]);
        let ihdr_h = u32::from_be_bytes([frame[20], frame[21], frame[22], frame[23]]);
        assert_eq!((dir_w, dir_h), (ihdr_w, ihdr_h));
        seen.insert(dir_w);
    }
    assert_eq!(seen, BTreeSet::from([16, 24, 32, 48, 256]));
    Ok(())
}

fn simulate_rustc_last_match_remap<'a>(
    input_path: &'a str,
    rules: &[(&str, &'a str)],
) -> String {
    for (from, to) in rules.iter().rev() {
        if let Some(rest) = input_path.strip_prefix(from) {
            return format!("{to}{rest}");
        }
    }
    input_path.to_string()
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 200,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop_remap_last_match_wins_never_leaks_username_across_drive_cases(
        drive_upper in prop::bool::ANY,
        user_name in "[A-Za-z][A-Za-z0-9_]{2,14}",
        subkind in 0u8..4u8,
        rel_file in "[a-z0-9_]{2,10}\\.rs",
    ) {
        let user_home_env = format!("C:\\Users\\{user_name}");
        let cargo_home_env = format!("{user_home_env}\\.cargo");
        let rustup_home_env = format!("{user_home_env}\\.rustup");
        let repo_env = format!("{user_home_env}\\Projects\\DualSense");
        let rust_env = format!("{repo_env}\\ports\\rust");

        let mk_variants = |p: &str| -> Vec<String> {
            let rest = &p[1..];
            vec![
                p.to_string(),
                format!("C{rest}"),
                format!("c{rest}"),
                p.to_ascii_lowercase(),
            ]
        };

        let mut rules_owned: Vec<(String, &'static str)> = Vec::new();
        for v in mk_variants(&user_home_env) {
            rules_owned.push((v, "/user"));
        }
        for v in mk_variants(&repo_env) {
            rules_owned.push((v, "/workspace"));
        }
        for v in mk_variants(&rustup_home_env) {
            rules_owned.push((v, "/rustup"));
        }
        for v in mk_variants(&cargo_home_env) {
            rules_owned.push((v, "/cargo"));
        }
        for v in mk_variants(&rust_env) {
            rules_owned.push((v, "/workspace/ports/rust"));
        }
        let rules_ref: Vec<(&str, &str)> =
            rules_owned.iter().map(|(f, t)| (f.as_str(), *t)).collect();

        let disk_drive = if drive_upper { "C:" } else { "c:" };
        let (disk_path, expected_prefix) = match subkind {
            0 => (
                format!("{disk_drive}\\Users\\{user_name}\\.cargo\\registry\\src\\{rel_file}"),
                "/cargo\\",
            ),
            1 => (
                format!("{disk_drive}\\Users\\{user_name}\\.rustup\\toolchains\\stable\\{rel_file}"),
                "/rustup\\",
            ),
            2 => (
                format!("{disk_drive}\\Users\\{user_name}\\Projects\\DualSense\\ports\\rust\\src\\{rel_file}"),
                "/workspace/ports/rust\\",
            ),
            _ => (
                format!("{disk_drive}\\Users\\{user_name}\\Desktop\\{rel_file}"),
                "/user\\",
            ),
        };

        let remapped = simulate_rustc_last_match_remap(&disk_path, &rules_ref);
        let user_segment = format!("\\users\\{}", user_name.to_ascii_lowercase());
        prop_assert!(
            !remapped.to_ascii_lowercase().contains(&user_segment),
            "user home segment `{user_segment}` leaked in remapped path `{remapped}` from `{disk_path}`"
        );
        prop_assert!(
            remapped.starts_with(expected_prefix),
            "expected `{remapped}` to start with `{expected_prefix}`"
        );
    }
}
