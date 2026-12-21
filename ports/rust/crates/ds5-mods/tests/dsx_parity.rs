use std::error::Error;
use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ds5_mods::{DsxServerCallbacks, DsxUdpServer, decode_dsx_packet, prevalidate_base64_wav};
use ds5_protocol::triggers::TriggerMode;

type TestResult = Result<(), Box<dyn Error>>;

fn sample_pcm_wav_b64() -> String {
    let mut wav = Vec::with_capacity(48);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&40u32.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&2u16.to_le_bytes()); // stereo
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
fn dsx_codec_translates_all_types_proto_002_proto_006_and_firewall() -> TestResult {
    let pkt = serde_json::json!({
        "instructions": [
            {"type": 1, "parameters": [0, 2, 16, 2, 5, 7]},
            {"type": 2, "parameters": [0, 10, 200, 255]},
            {"type": 4, "parameters": [0, 1, 128]},
            {"type": 5, "parameters": [0, 1]},
            {"type": 6, "parameters": [0, 2]},
            {"type": 8, "parameters": [0, 120, 80]},
            {"type": 10, "parameters": [0, sample_pcm_wav_b64()]},
            {"type": 11, "parameters": [0]}
        ]
    })
    .to_string();

    let dec = decode_dsx_packet(pkt.as_bytes())?;
    assert_eq!(dec.blocked_opcodes, 0);
    assert_eq!(dec.applied_count, 8);
    assert!(dec.status_requested);
    assert!(dec.wav_audio.is_some());
    // PROTO-002: Type 4 TRIGGER_THRESHOLD applied both to command & decoded threshold field
    assert_eq!(dec.trigger_threshold_left, Some(128));
    let cmd = dec.command.ok_or("missing decoded command")?;
    assert_eq!(
        cmd.left_trigger.ok_or("missing left trigger")?.mode,
        TriggerMode::Feedback
    );
    assert_eq!(
        cmd.right_trigger.ok_or("missing right trigger")?.mode,
        TriggerMode::Weapon
    );
    assert_eq!(cmd.lightbar_rgb, Some([10, 200, 255]));
    assert_eq!(cmd.player_leds, Some(0x15));
    assert_eq!(cmd.motor_left, 120);

    // PROTO-006: Type 2 optional 5th brightness parameter scales RGB (brightness=0 -> [0,0,0])
    let dim_pkt = serde_json::json!({
        "instructions": [
            {"type": 2, "parameters": [0, 255, 100, 50, 0]}
        ]
    })
    .to_string();
    let dec_dim = decode_dsx_packet(dim_pkt.as_bytes())?;
    assert_eq!(
        dec_dim.command.ok_or("missing dim cmd")?.lightbar_rgb,
        Some([0, 0, 0])
    );

    let half_pkt = serde_json::json!({
        "instructions": [
            {"type": 2, "parameters": [0, 200, 100, 50, 128]}
        ]
    })
    .to_string();
    let dec_half = decode_dsx_packet(half_pkt.as_bytes())?;
    let rgb = dec_half
        .command
        .ok_or("missing half cmd")?
        .lightbar_rgb
        .ok_or("missing rgb")?;
    assert!(rgb[0] >= 99 && rgb[0] <= 101);

    // Dangerous factory/debug opcodes 0xFC, 0xFD, 0xFE and unmapped 0xFF MUST be blocked!
    for bad_op in [0xFC, 0xFD, 0xFE, 0xFF] {
        let bad = serde_json::json!({
            "instructions": [
                {"type": 1, "parameters": [0, 2, 12, bad_op, 1, 2, 3]}
            ]
        })
        .to_string();
        let res = decode_dsx_packet(bad.as_bytes())?;
        assert_eq!(
            res.blocked_opcodes, 1,
            "opcode 0x{bad_op:02X} must be blocked"
        );
        assert_eq!(res.applied_count, 0);
        assert!(res.command.is_none());
    }
    // Paliverse CustomTriggerValueMode enum 0..=16 maps cleanly to safe official 10-zone effects (1:1 legacy Python parity).
    for pal_mode in [0, 1, 2, 6, 12] {
        let ok_pkt = serde_json::json!({
            "instructions": [
                {"type": 1, "parameters": [0, 2, 12, pal_mode, 2, 6, 25]}
            ]
        })
        .to_string();
        let res = decode_dsx_packet(ok_pkt.as_bytes())?;
        assert_eq!(res.blocked_opcodes, 0);
        assert_eq!(res.applied_count, 1);
    }

    // Malformed RIFF WAV header, truncated WAVEFORMATEXTENSIBLE, bad nBlockAlign, and >48k frame cap must be rejected (SEC-007).
    assert!(prevalidate_base64_wav(&STANDARD.encode(b"RIFF1234XXXX")).is_err());
    assert!(prevalidate_base64_wav(&STANDARD.encode(b"RAW_PCM_BYTES")).is_ok());
    let mut bad_ext = vec![0u8; 44];
    bad_ext[0..4].copy_from_slice(b"RIFF");
    bad_ext[4..8].copy_from_slice(&36u32.to_le_bytes());
    bad_ext[8..12].copy_from_slice(b"WAVE");
    bad_ext[12..16].copy_from_slice(b"fmt ");
    bad_ext[16..20].copy_from_slice(&16u32.to_le_bytes());
    bad_ext[20..22].copy_from_slice(&0xFFFEu16.to_le_bytes());
    bad_ext[36..40].copy_from_slice(b"data");
    assert!(prevalidate_base64_wav(&STANDARD.encode(&bad_ext)).is_err());

    // W4-v5 DSX 1:1 parity: Mode 8 single-frequency form, Type 7 supersedes prior staged commands, coalesced Type 10 count=1.
    let m8_single = decode_dsx_packet(br#"{"instructions":[{"type":1,"parameters":[0,2,8,30]}]}"#)?;
    let rt8 = m8_single
        .command
        .ok_or("missing mode 8 cmd")?
        .right_trigger
        .ok_or("missing right trigger")?;
    assert_eq!((rt8.position, rt8.strength, rt8.frequency), (0, 6, 30));
    let reset_super = decode_dsx_packet(
        br#"{"instructions":[{"type":2,"parameters":[0,255,0,0]},{"type":7,"parameters":[0]}]}"#,
    )?;
    assert!(reset_super.reset_to_user && reset_super.command.is_none());
    let two_wav = serde_json::json!({
        "instructions": [
            {"type": 10, "parameters": [0, sample_pcm_wav_b64()]},
            {"type": 10, "parameters": [0, sample_pcm_wav_b64()]}
        ]
    })
    .to_string();
    assert_eq!(decode_dsx_packet(two_wav.as_bytes())?.applied_count, 1);

    // W4-v6 DSX 1:1 parity: rumble [0,0,0] keeps enable_rumble=true to stop motors; depth-16 container w/ scalar passes;
    // whitespace-only & form-feed 0x0C Type 10 payloads rejected; Type 10 + Type 7 -> applied_count=1.
    let stop_rumble = decode_dsx_packet(br#"{"instructions":[{"type":8,"parameters":[0,0,0]}]}"#)?;
    assert!(
        stop_rumble
            .command
            .ok_or("missing rumble stop cmd")?
            .enable_rumble
    );
    assert!(decode_dsx_packet(br#"{"a":[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]}"#).is_ok());
    assert!(prevalidate_base64_wav("   \t\n  ").is_err());
    assert!(prevalidate_base64_wav("AA==\x0c").is_err());
    let wav_then_reset = serde_json::json!({
        "instructions": [
            {"type": 10, "parameters": [0, sample_pcm_wav_b64()]},
            {"type": 7, "parameters": [0]}
        ]
    })
    .to_string();
    let d_wr = decode_dsx_packet(wav_then_reset.as_bytes())?;
    assert_eq!(d_wr.applied_count, 1);
    assert!(d_wr.wav_audio.is_none());
    let null_fallback = decode_dsx_packet(
        br#"{"instructions":null,"Instructions":[{"Type":7,"Parameters":[0]}]}"#,
    )?;
    assert!(null_fallback.reset_to_user && null_fallback.applied_count == 1);
    // W4-v9 DSX 1:1 parity: per-instruction explicit null `type` rejects whole packet (no PascalCase fallback),
    // explicit null `parameters` does not fall back to `Parameters`, and custom 0x25 defaults end_position to s+1.
    assert!(
        decode_dsx_packet(br#"{"instructions":[{"type":null,"Type":7,"parameters":[0]}]}"#)
            .is_err()
    );
    let null_params_pkt =
        decode_dsx_packet(br#"{"instructions":[{"type":7,"parameters":null,"Parameters":[0]}]}"#)?;
    assert_eq!(null_params_pkt.applied_count, 0);
    assert!(!null_params_pkt.errors.is_empty());
    let custom_wep_pkt =
        decode_dsx_packet(br#"{"instructions":[{"type":1,"parameters":[0,2,12,37,3]}]}"#)?;
    let custom_wep = custom_wep_pkt
        .command
        .ok_or("missing custom 0x25 cmd")?
        .right_trigger
        .ok_or("missing custom 0x25 right trigger")?;
    assert_eq!((custom_wep.position, custom_wep.end_position), (3, 4));
    assert!(prevalidate_base64_wav("AB==").is_ok());

    // W4 DSX 1:1 Python parity regressions: whole-packet rejection on unknown type 99,
    // invalid trigger sides (0, 3, -1) on Type 1 & Type 4, and missing controllerIndex on Type 7.
    assert!(
        decode_dsx_packet(
            br#"{"instructions":[{"type":99,"parameters":["\u043a\u0438\u0440\u0438\u043b\u043b\u0438\u0446\u0430"]}]}"#
        )
        .is_err()
    );
    assert!(
        decode_dsx_packet(
            br#"{"instructions":[{"type":99,"parameters":[0]},{"type":2,"parameters":[0,1,2,3]}]}"#
        )
        .is_err()
    );
    for bad_side in [0, 3, -1] {
        let p1 = serde_json::json!({"instructions":[{"type":1,"parameters":[0,bad_side,4]}]})
            .to_string();
        let d1 = decode_dsx_packet(p1.as_bytes())?;
        assert_eq!(d1.applied_count, 0);
        assert_eq!(d1.errors.len(), 1);
    }
    let p4 = serde_json::json!({"instructions":[{"type":4,"parameters":[0,3,100]}]}).to_string();
    let d4 = decode_dsx_packet(p4.as_bytes())?;
    assert_eq!(d4.applied_count, 0);
    assert_eq!(d4.errors.len(), 1);
    let p7_missing = serde_json::json!({"instructions":[{"type":7,"parameters":[]}]}).to_string();
    let d7 = decode_dsx_packet(p7_missing.as_bytes())?;
    assert_eq!(d7.applied_count, 0);
    assert_eq!(d7.errors.len(), 1);

    // W4-v3 DSX 1:1 Python parity regressions: empty object `{}`, `"parameters": null`,
    // nested non-scalar parameters rejected upfront, non-int Mode 12 opcode increments blocked_opcodes,
    // and malformed string params on Types 3/5/6/8/9 never silently fabricate defaults!
    let empty_obj = decode_dsx_packet(b"{}")?;
    assert_eq!(empty_obj.instruction_count, 0);
    assert_eq!(empty_obj.applied_count, 0);
    assert!(empty_obj.errors.is_empty());
    let null_params = decode_dsx_packet(br#"{"instructions":[{"type":11,"parameters":null}]}"#)?;
    assert_eq!(null_params.applied_count, 1);
    assert!(
        decode_dsx_packet(br#"{"instructions":[{"type":2,"parameters":[0,{"nested":1},2,3]}]}"#)
            .is_err()
    );
    let non_int_custom =
        decode_dsx_packet(br#"{"instructions":[{"type":1,"parameters":[0,2,12,"bad_op"]}]}"#)?;
    assert_eq!(non_int_custom.blocked_opcodes, 1);
    assert_eq!(non_int_custom.applied_count, 0);
    for bad_pkt in [
        r#"{"instructions":[{"type":3,"parameters":[0,"not_bool"]}]}"#,
        r#"{"instructions":[{"type":5,"parameters":[0,"not_int"]}]}"#,
        r#"{"instructions":[{"type":6,"parameters":[0,"not_int"]}]}"#,
        r#"{"instructions":[{"type":8,"parameters":[0,"not_int",50]}]}"#,
        r#"{"instructions":[{"type":9,"parameters":[0,50,"not_int"]}]}"#,
    ] {
        let dec = decode_dsx_packet(bad_pkt.as_bytes())?;
        assert_eq!(dec.applied_count, 0, "malformed {bad_pkt} must not apply");
        assert_eq!(dec.errors.len(), 1, "malformed {bad_pkt} must record error");
    }
    Ok(())
}

#[test]
fn dsx_udp_server_loopback_roundtrip_wiretap_and_port_3240_block() -> TestResult {
    let srv = DsxUdpServer::new(5.0);
    assert!(
        srv.start(
            "127.0.0.1",
            3240,
            dummy_callbacks(Arc::new(AtomicUsize::new(0)))
        )
        .is_err()
    );
    assert!(
        srv.start("0.0.0.0", 0, dummy_callbacks(Arc::new(AtomicUsize::new(0))))
            .is_err()
    );

    let cmd_hits = Arc::new(AtomicUsize::new(0));
    let port = srv.start("127.0.0.1", 0, dummy_callbacks(Arc::clone(&cmd_hits)))?;

    let cli = UdpSocket::bind("127.0.0.1:0")?;
    cli.set_read_timeout(Some(Duration::from_millis(500)))?;

    // Send trigger update + status request (Type 1 + Type 11)
    let payload = serde_json::json!({
        "instructions": [
            {"type": 1, "parameters": [0, 2, 4]},
            {"type": 11, "parameters": [0]}
        ]
    })
    .to_string();
    cli.send_to(payload.as_bytes(), ("127.0.0.1", port))?;
    let mut rx = [0u8; 512];
    let (n, _) = cli.recv_from(&mut rx)?;
    let reply_str = String::from_utf8_lossy(&rx[..n]);
    assert!(reply_str.contains("DSX Received UDP Instructions"));
    assert!(cmd_hits.load(Ordering::SeqCst) >= 1);

    // Send forbidden 0xFE custom opcode and confirm blocked counter increments.
    let bad = r#"{"instructions":[{"type":1,"parameters":[0,2,12,254]}]}"#;
    cli.send_to(bad.as_bytes(), ("127.0.0.1", port))?;
    std::thread::sleep(Duration::from_millis(40));
    assert_eq!(srv.status().blocked_opcodes, 1);

    srv.stop();
    assert!(!srv.status().running);
    Ok(())
}

fn dummy_callbacks(hits: Arc<AtomicUsize>) -> DsxServerCallbacks {
    DsxServerCallbacks {
        on_command: Arc::new(move |_, _| {
            hits.fetch_add(1, Ordering::SeqCst);
        }),
        on_reset: Arc::new(|| {}),
        status_provider: Arc::new(|| (true, 90, false)),
        wiretap: Some(Arc::new(|_| {})),
    }
}
