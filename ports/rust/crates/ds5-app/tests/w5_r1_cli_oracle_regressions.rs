use std::io::Write;
use std::process::{Command, Stdio};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn w5_r1_oracle_parses_audio_control_and_dsu_version_24b() -> TestResult {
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
              {
                "op": "usb_output",
                "args": {
                  "motor_left": 90,
                  "motor_right": 45,
                  "headphone_volume": 80,
                  "speaker_volume": 100,
                  "mic_volume": 32,
                  "audio_control": 40,
                  "mute_led": 2,
                  "player_leds": 4,
                  "lightbar_rgb": [0, 112, 243],
                  "right_trigger": {"mode": "weapon", "position": 2, "end_position": 5, "strength": 7},
                  "left_trigger": {"mode": "feedback", "zones": [0,1,2,3,4,5,6,7,8,8]}
                }
              },
              {
                "op": "bt31_output",
                "args": {
                  "seq": 7,
                  "motor_left": 90,
                  "motor_right": 45,
                  "headphone_volume": 80,
                  "speaker_volume": 100,
                  "mic_volume": 32,
                  "audio_control": 40,
                  "mute_led": 2,
                  "player_leds": 4,
                  "lightbar_rgb": [0, 112, 243],
                  "right_trigger": {"mode": "weapon", "position": 2, "end_position": 5, "strength": 7},
                  "left_trigger": {"mode": "feedback", "zones": [0,1,2,3,4,5,6,7,8,8]}
                }
              },
              {"op": "dsu_version_packet", "args": {}}
            ]"#,
        )?;
    }
    let out = child.wait_with_output()?;
    assert!(out.status.success(), "oracle failed: {}", String::from_utf8_lossy(&out.stderr));
    let arr: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout)?;
    assert_eq!(
        arr[0]["hex"].as_str(),
        Some("02fe152d5a506420280200252400060000000000000021fe034034d63f000000000000000000000500000000240070f3"),
        "usb_output must preserve audio_control=0x28"
    );
    assert_eq!(
        arr[1]["hex"].as_str(),
        Some("317010fe152d5a506420280200252400060000000000000021fe034034d63f000000000000000000000500000000240070f300000000000000000000000000000000000000000000000045239534"),
        "bt31_output must preserve audio_control=0x28"
    );
    let dsu_hex = arr[2]["hex"].as_str().unwrap_or("");
    assert_eq!(
        dsu_hex.len(),
        48,
        "dsu_version_packet must emit 24-byte (48 hex chars) padded VersionResponse matching DsuServer"
    );
    Ok(())
}

#[test]
fn w5_r1_cli_doctor_bundle_flag_supported() -> TestResult {
    let exe = env!("CARGO_BIN_EXE_DS5SenseLink");
    let tmp_dir = std::env::temp_dir().join(format!("cc7_r1_doc_bundle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir)?;
    let out = Command::new(exe)
        .env("DUALSENSE_DATA_DIR", &tmp_dir)
        .args(["doctor", "--bundle"])
        .output()?;
    let ok = out.status.success();
    let has_zip = tmp_dir.join("support_bundle.zip").is_file();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert!(
        ok,
        "doctor --bundle must succeed, stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        has_zip,
        "doctor --bundle must create support_bundle.zip in data dir"
    );
    Ok(())
}
