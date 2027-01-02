use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), nanos));
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn cli_offline_licenses_prints_notice_and_third_party_legal_001() -> TestResult {
    let exe = env!("CARGO_BIN_EXE_DS5SenseLink");
    let out = Command::new(exe).arg("--licenses").output()?;
    if !out.status.success() {
        return Err(format!("--licenses exited with {:?}", out.status.code()).into());
    }
    let stdout = String::from_utf8(out.stdout)?;
    if !stdout.contains("DS5SenseLink")
        || !stdout.contains("MIT License")
        || !stdout.contains("egui")
        || !stdout.contains("tokio")
        || !stdout.contains("ring 0.17.14 / LICENSE-other-bits")
        || stdout.contains("aws-lc-sys")
    {
        return Err(
            "--licenses output missing expected bundled LICENSE/NOTICE/third-party entries or contains unlocked crate".into(),
        );
    }
    Ok(())
}

#[test]
fn cli_oracle_batch_evaluates_protocol_and_pii_deterministically() -> TestResult {
    let exe = env!("CARGO_BIN_EXE_DS5SenseLink");
    let mut child = Command::new(exe)
        .arg("oracle")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(
            br#"[
              {"op":"firewall_check","args":{"opcode":254}},
              {"op":"pii_scrub","args":{"input":"C:\\Users\\Alice\\secret.txt"}},
              {"op":"overlay_url","args":{"port":8765,"theme":"dark","layout":"full","lang":"ru","show":["triggers","pad"],"show_exe":true}}
            ]"#,
        )?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(format!("oracle failed: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    let arr: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout)?;
    if arr.len() != 3 {
        return Err(format!("expected 3 oracle results, got {}", arr.len()).into());
    }
    if arr[0]["allowed"] != false {
        return Err("firewall_check must reject 0xFE".into());
    }
    if arr[1]["scrubbed"] != "<path>" {
        return Err(format!("unexpected pii_scrub output: {}", arr[1]).into());
    }
    let url = arr[2]["url"].as_str().unwrap_or("");
    if !url.contains("show=triggers,pad") || !url.contains("show_exe=1") {
        return Err(format!("BUG-031 overlay_url failed: {url}").into());
    }
    Ok(())
}

#[test]
fn live_headless_serve_named_pipe_ctl_overlay_and_clean_shutdown() -> TestResult {
    let exe = env!("CARGO_BIN_EXE_DS5SenseLink");
    let unique_pipe = format!("test_ipc_{}", std::process::id());
    let sandbox = TempDirGuard::new("ds5_ipc_test")?;
    let data_dir = sandbox.path();

    let cmd_in_sandbox = || {
        let mut c = Command::new(exe);
        c.env("DUALSENSE_DATA_DIR", data_dir);
        c
    };

    // 1. Legacy v0.8.3 port 3240 rejection check
    let bad_port = cmd_in_sandbox()
        .args([
            "serve",
            "--headless",
            "--mock",
            "--port",
            "3240",
            "--pipe-name",
            &unique_pipe,
        ])
        .output()?;
    if bad_port.status.success() {
        return Err("port 3240 must be hard-rejected".into());
    }

    // 2. Launch real DS5SenseLink.exe in headless mock mode with isolated Named Pipe & DUALSENSE_DATA_DIR
    let child = cmd_in_sandbox()
        .args(["serve", "--headless", "--mock", "--pipe-name", &unique_pipe])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut guard = ChildGuard(Some(child));

    // 3. Wait ready via Named Pipe IPC
    let ready = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "wait-ready",
            "--timeout-s",
            "8",
        ])
        .output()?;
    if !ready.status.success() {
        let child_diag = if let Some(mut c) = guard.0.take() {
            let _ = c.kill();
            match c.wait_with_output() {
                Ok(out) => format!(
                    " | serve exit={:?} stdout={} stderr={}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
                Err(e) => format!(" | serve wait_with_output error: {e}"),
            }
        } else {
            String::new()
        };
        return Err(format!(
            "wait-ready failed: stdout={} stderr={}{child_diag}",
            String::from_utf8_lossy(&ready.stdout),
            String::from_utf8_lossy(&ready.stderr)
        )
        .into());
    }

    // 4. Query status JSON (OBS overlay OFF by default = 0 sockets)
    let st = cmd_in_sandbox()
        .args(["ctl", "--pipe-name", &unique_pipe, "--json", "status"])
        .output()?;
    if !st.status.success() {
        return Err("ctl status failed".into());
    }
    let st_json: serde_json::Value = serde_json::from_slice(&st.stdout)?;
    if st_json["ok"] != true || st_json["data"]["overlay_running"] != false {
        return Err(format!("unexpected status payload: {st_json}").into());
    }

    // 4b. BUG-031: ctl overlay-url allowlists valid sections (`triggers,pad` + `show_exe=1`)
    //     and strictly rejects unknown/injected section names (`bogus_section`).
    let ov_url = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "overlay-url",
            "--show",
            "triggers,pad",
            "--show-exe",
        ])
        .output()?;
    if !ov_url.status.success() {
        return Err(format!(
            "ctl overlay-url failed: {}",
            String::from_utf8_lossy(&ov_url.stderr)
        )
        .into());
    }
    let ov_url_json: serde_json::Value = serde_json::from_slice(&ov_url.stdout)?;
    let url_str = ov_url_json["data"]["url"].as_str().unwrap_or("");
    if !url_str.contains("show=triggers,pad") || !url_str.contains("show_exe=1") {
        return Err(format!("BUG-031 ctl overlay-url validation failed: {url_str}").into());
    }
    let bad_ov_url = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "overlay-url",
            "--show",
            "triggers,bogus_section",
        ])
        .output()?;
    if bad_ov_url.status.success() {
        return Err("BUG-031 ctl overlay-url must reject unknown show sections".into());
    }

    // 4c. BUG-017: ctl doctor over IPC
    let doc = cmd_in_sandbox()
        .args(["ctl", "--pipe-name", &unique_pipe, "--json", "doctor"])
        .output()?;
    if !doc.status.success() {
        return Err("ctl doctor failed".into());
    }

    // 5. Hot-start OBS overlay on ephemeral port 0, then hot-stop
    let ov_on = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "overlay",
            "on",
            "--port",
            "0",
        ])
        .output()?;
    if !ov_on.status.success() {
        return Err("ctl overlay on failed".into());
    }
    let ov_json: serde_json::Value = serde_json::from_slice(&ov_on.stdout)?;
    let ov_port = ov_json["data"]["port"]
        .as_u64()
        .ok_or("missing overlay port")?;
    if ov_port == 0 || ov_port == 3240 {
        return Err(format!("invalid bound overlay port: {ov_port}").into());
    }

    let ov_off = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "overlay",
            "off",
        ])
        .output()?;
    if !ov_off.status.success() {
        return Err("ctl overlay off failed".into());
    }

    // 5b. W4 regression: `ctl backup export` + `ctl backup import <json>` works without clap --json collision!
    let bk_exp = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "backup",
            "export",
        ])
        .output()?;
    if !bk_exp.status.success() {
        return Err(format!(
            "ctl backup export failed: {}",
            String::from_utf8_lossy(&bk_exp.stderr)
        )
        .into());
    }
    let bk_exp_json: serde_json::Value = serde_json::from_slice(&bk_exp.stdout)?;
    let payload_str = bk_exp_json["data"]["backup"]
        .as_str()
        .ok_or("missing backup export json payload")?;
    let bk_imp = cmd_in_sandbox()
        .args([
            "ctl",
            "--pipe-name",
            &unique_pipe,
            "--json",
            "backup",
            "import",
            payload_str,
        ])
        .output()?;
    if !bk_imp.status.success() {
        return Err(format!(
            "ctl backup import failed (exit={:?}): {}",
            bk_imp.status.code(),
            String::from_utf8_lossy(&bk_imp.stderr)
        )
        .into());
    }

    // 6. Clean remote shutdown via Named Pipe `ctl stop`
    let stop = cmd_in_sandbox()
        .args(["ctl", "--pipe-name", &unique_pipe, "stop"])
        .output()?;
    if !stop.status.success() {
        return Err("ctl stop failed".into());
    }

    let child_ref = guard.0.as_mut().ok_or("missing child handle")?;
    for _ in 0..30 {
        if let Ok(Some(exit)) = child_ref.try_wait() {
            if !exit.success() {
                return Err(format!("headless child exited non-zero: {exit}").into());
            }
            guard.0 = None;
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("headless DS5SenseLink.exe did not exit cleanly after `ctl stop`".into())
}

#[test]
fn bundled_catalogs_cross_reference_integrity() -> TestResult {
    let builtins = ds5_core::profiles::builtin_profiles();
    let catalogs = ds5_mods::CatalogManager::load_bundled(None)?;
    let games = catalogs.games_snapshot();
    let mods = catalogs.mods_snapshot();
    if games.is_empty() || mods.is_empty() {
        return Err("bundled games/mods catalogs must not be empty".into());
    }

    let mut game_ids = BTreeSet::new();
    let mut exe_owners: BTreeMap<String, String> = BTreeMap::new();
    for g in &games {
        if !game_ids.insert(g.id.clone()) {
            return Err(format!("duplicate game id: {}", g.id).into());
        }
        if !builtins.contains_key(&g.profile_id) {
            return Err(format!(
                "game '{}' references unknown built-in profile_id '{}'",
                g.id, g.profile_id
            )
            .into());
        }
        for exe in &g.exe_names {
            let lower = exe.to_ascii_lowercase();
            if exe_owners.insert(lower.clone(), g.id.clone()).is_some() {
                return Err(format!("duplicate exe_name '{lower}' across games").into());
            }
        }
    }

    let mut mod_ids = BTreeSet::new();
    let mut req_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for m in &mods {
        if !mod_ids.insert(m.id.clone()) {
            return Err(format!("duplicate mod id: {}", m.id).into());
        }
        for gid in &m.games {
            if !game_ids.contains(gid) {
                return Err(format!("mod '{}' references unknown game_id '{gid}'", m.id).into());
            }
        }
        req_map.insert(m.id.clone(), m.requires.clone());
    }

    for g in &games {
        for mid in &g.recommended_mods {
            if !mod_ids.contains(mid) {
                return Err(
                    format!("game '{}' references unknown recommended_mod '{mid}'", g.id).into(),
                );
            }
        }
    }

    for (mid, reqs) in &req_map {
        for dep in reqs {
            if !mod_ids.contains(dep) {
                return Err(format!("mod '{mid}' requires unknown mod_id '{dep}'").into());
            }
        }
    }

    fn dfs(
        node: &str,
        graph: &BTreeMap<String, Vec<String>>,
        color: &mut BTreeMap<String, u8>,
    ) -> Result<(), String> {
        color.insert(node.to_string(), 1);
        if let Some(deps) = graph.get(node) {
            for dep in deps {
                let st = color.get(dep).copied().unwrap_or(0);
                if st == 1 {
                    return Err(format!("cyclic mod requires dependency: {node} -> {dep}"));
                }
                if st == 0 {
                    dfs(dep, graph, color)?;
                }
            }
        }
        color.insert(node.to_string(), 2);
        Ok(())
    }
    let mut color = BTreeMap::new();
    for mid in req_map.keys() {
        if color.get(mid).copied().unwrap_or(0) == 0 {
            dfs(mid, &req_map, &mut color)?;
        }
    }
    Ok(())
}
