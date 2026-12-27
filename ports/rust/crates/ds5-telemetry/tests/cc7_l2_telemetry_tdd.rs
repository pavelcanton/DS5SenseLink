//! Wave A (L2) TDD RED->GREEN regression tests for `ds5-telemetry`:
//! SEC-015, CONCURRENCY-005, BUG-010, MATH-009, MATH-010, MATH-017,
//! PERF-012, PROTO-011, PROTO-012, PROTO-013, PROTO-036.

use std::error::Error;
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crc32fast::Hasher;
use ds5_protocol::reports::InputState;
use ds5_telemetry::dsu_server::{
    DSU_DEFAULT_SERVER_ID, DSU_MSG_PAD_DATA, DSU_MSG_PORTS_INFO, DSU_MSG_VERSION,
    DSU_PAD_DATA_PACKET_SIZE, DSU_PROTOCOL_VERSION, DsuPadFrame, DsuServer, build_pad_data_packet,
    build_port_info_packet, parse_dsu_client_packet,
};
use ds5_telemetry::imu_fusion::{GyroActivationGate, ImuFilterConfig, MahonyAhrs, OneEuroFilter3};
use ds5_telemetry::models::{
    TelemetryFrame, TelemetrySource, clamp_unit, finite_float, telemetry_to_output_command,
};
use ds5_telemetry::parsers::{parse_ac_physics, parse_codemasters_udp, parse_forza_packet};
use ds5_telemetry::receivers::{FrameCallback, TelemetryManager};
use ds5_telemetry::shm_win32::read_named_shm;
use ds5_transport::ConnectionMode;

type TestResult = Result<(), Box<dyn Error>>;

fn make_dsu_req(msg_type: u32, payload: &[u8]) -> Vec<u8> {
    let body_len = (4 + payload.len()) as u16;
    let mut buf = vec![0u8; 20 + payload.len()];
    buf[0..4].copy_from_slice(b"DSUC");
    buf[4..6].copy_from_slice(&DSU_PROTOCOL_VERSION.to_le_bytes());
    buf[6..8].copy_from_slice(&body_len.to_le_bytes());
    buf[12..16].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes());
    buf[16..20].copy_from_slice(&msg_type.to_le_bytes());
    buf[20..].copy_from_slice(payload);
    let mut h = Hasher::new();
    h.update(&buf);
    buf[8..12].copy_from_slice(&h.finalize().to_le_bytes());
    buf
}

#[cfg(windows)]
#[test]
fn sec_015_shm_rejects_embedded_nul_and_uncommitted_sec_reserve() -> TestResult {
    use windows::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::System::Memory::{
        CreateFileMappingW, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile,
        PAGE_READWRITE, SEC_RESERVE, UnmapViewOfFile,
    };
    use windows::core::HSTRING;

    struct TestSection {
        handle: HANDLE,
        view: Option<MEMORY_MAPPED_VIEW_ADDRESS>,
    }
    impl Drop for TestSection {
        fn drop(&mut self) {
            if let Some(v) = self.view.take() {
                // SAFETY: Test cleanup unmaps committed view created below.
                let _ = unsafe { UnmapViewOfFile(v) };
            }
            // SAFETY: Test cleanup closes section handle created below.
            let _ = unsafe { CloseHandle(self.handle) };
        }
    }

    let pid = std::process::id();
    let base_name = format!("Local\\ds5_cc7_sec015_commit_{pid}");
    let wide_commit = HSTRING::from(base_name.as_str());
    // SAFETY: Creating a 4096-byte pagefile-backed committed test mapping in Local\ namespace.
    let h_commit = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            None,
            PAGE_READWRITE,
            0,
            4096,
            &wide_commit,
        )
    }?;
    // SAFETY: Mapping writable view to seed recognizable test bytes.
    let v_commit = unsafe { MapViewOfFile(h_commit, FILE_MAP_WRITE, 0, 0, 64) };
    let _guard_commit = TestSection {
        handle: h_commit,
        view: if v_commit.Value.is_null() {
            None
        } else {
            Some(v_commit)
        },
    };
    assert!(!v_commit.Value.is_null());
    // SAFETY: Writing 16 bytes into our freshly committed 4096B mapping.
    unsafe {
        std::ptr::write_bytes(v_commit.Value.cast::<u8>(), 0xAB, 16);
    }

    // Valid name works:
    let ok_bytes = read_named_shm(&base_name, 16).ok_or("expected committed SHM read")?;
    assert_eq!(ok_bytes, vec![0xAB; 16]);

    // 1. Embedded NUL injection MUST be rejected (never silently truncated to `base_name`!).
    let nul_injected = format!("{base_name}\0evil_suffix");
    assert!(
        read_named_shm(&nul_injected, 16).is_none(),
        "read_named_shm must reject embedded NUL mapping names"
    );

    // 2. Uncommitted SEC_RESERVE mapping MUST be rejected via VirtualQuery without crashing!
    let reserve_name = format!("Local\\ds5_cc7_sec015_reserve_{pid}");
    let wide_res = HSTRING::from(reserve_name.as_str());
    // SAFETY: Creating an uncommitted SEC_RESERVE section to simulate a malicious local squatter.
    let h_res = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            None,
            PAGE_READWRITE | SEC_RESERVE,
            0,
            8192,
            &wide_res,
        )
    }?;
    let _guard_res = TestSection {
        handle: h_res,
        view: None,
    };
    assert!(
        read_named_shm(&reserve_name, 64).is_none(),
        "read_named_shm must reject uncommitted MEM_RESERVE pages instead of dereferencing"
    );
    Ok(())
}

#[test]
fn concurrency_005_telemetry_manager_clears_last_frame_and_recovers_worker_panic() -> TestResult {
    let mgr = TelemetryManager::new();
    let cb: FrameCallback = Arc::new(|_| {});
    mgr.start(TelemetrySource::Forza, Some(0), cb)?;
    let port = mgr.status().bound_port.ok_or("missing bound port")?;

    let tx = UdpSocket::bind("127.0.0.1:0")?;
    let mut forza = vec![0u8; 324];
    forza[0..4].copy_from_slice(&1i32.to_le_bytes());
    tx.send_to(&forza, ("127.0.0.1", port))?;

    let deadline = Instant::now() + Duration::from_millis(400);
    while Instant::now() < deadline && mgr.status().packets_received == 0 {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(mgr.status().last_frame.is_some());

    // Stopping MUST clear stale last_frame and packets_received.
    mgr.stop();
    let stopped = mgr.status();
    assert!(!stopped.running);
    assert!(
        stopped.last_frame.is_none(),
        "stop() retained stale last_frame"
    );
    assert_eq!(
        stopped.packets_received, 0,
        "stop() retained stale packets_received"
    );

    // Worker panic MUST clear status.running via RAII Drop guard.
    let panic_cb: FrameCallback = Arc::new(|_| {
        #[allow(clippy::panic)]
        {
            std::panic::panic_any("simulated callback failure");
        }
    });
    mgr.start(TelemetrySource::Forza, Some(0), panic_cb)?;
    let p_port = mgr.status().bound_port.ok_or("missing bound port 2")?;
    tx.send_to(&forza, ("127.0.0.1", p_port))?;

    let panic_deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < panic_deadline && mgr.status().running {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !mgr.status().running,
        "panicked telemetry worker left status.running == true!"
    );
    Ok(())
}

#[test]
fn bug_010_and_proto_013_dsu_validation_empty_mask_dos_immediate_snapshot_and_drift_order()
-> TestResult {
    // 1. Slot >= 4 rejected in packet builders
    assert!(
        build_port_info_packet(
            4,
            true,
            ConnectionMode::Usb,
            &InputState::default(),
            DSU_DEFAULT_SERVER_ID
        )
        .is_err()
    );
    assert!(
        build_pad_data_packet(&DsuPadFrame {
            slot_id: 4,
            connected: true,
            mode: ConnectionMode::Usb,
            state: &InputState::default(),
            packet_counter: 0,
            timestamp_us: 0,
            accel_g: [0.0; 3],
            gyro_dps: [0.0; 3],
            server_id: DSU_DEFAULT_SERVER_ID,
        })
        .is_err()
    );

    let srv = DsuServer::new();
    // 2. Sanitize NaN/Inf in set_filter_config
    srv.set_filter_config(ImuFilterConfig {
        gyro_deadzone_dps: f64::NAN,
        gyro_tare_bias_dps: [f64::INFINITY, f64::NEG_INFINITY, f64::NAN],
        ..ImuFilterConfig::default()
    });
    let clean_cfg = srv.status().filter_config;
    assert!(clean_cfg.gyro_deadzone_dps.is_finite());
    assert!(clean_cfg.gyro_tare_bias_dps.iter().all(|v| v.is_finite()));

    // 3. Untrimmed loopback host binds cleanly
    let port = srv.start(" 127.0.0.1 ", 0)?;

    // 4. 16 empty-mask subscribe packets MUST NOT exhaust DSU_MAX_CLIENTS_PER_IP (16)
    let mut attackers = Vec::with_capacity(18);
    for _ in 0..18 {
        let s = UdpSocket::bind("127.0.0.1:0")?;
        // flags=0x01 (slot-based) with invalid slot 99 -> empty mask [false; 4]
        let empty_sub = make_dsu_req(DSU_MSG_PAD_DATA, &[0x01, 99, 0, 0, 0, 0, 0, 0]);
        s.send_to(&empty_sub, ("127.0.0.1", port))?;
        attackers.push(s);
    }
    std::thread::sleep(Duration::from_millis(40));
    assert_eq!(
        srv.status().active_clients,
        0,
        "empty-mask packets must not insert into active_clients"
    );

    // 5. Real client subscribing when no frame is dirty MUST receive an immediate snapshot (PROTO-013)
    let cli = UdpSocket::bind("127.0.0.1:0")?;
    cli.set_read_timeout(Some(Duration::from_millis(250)))?;
    let valid_sub = make_dsu_req(DSU_MSG_PAD_DATA, &[0x01, 0, 0, 0, 0, 0, 0, 0]);
    cli.send_to(&valid_sub, ("127.0.0.1", port))?;
    let mut rx = [0u8; 256];
    let (n, _) = cli.recv_from(&mut rx)?;
    assert_eq!(n, DSU_PAD_DATA_PACKET_SIZE);
    assert_eq!(srv.status().active_clients, 1);

    // 6. Duplicate slot IDs in DSU_MSG_PORTS_INFO must be deduplicated (PROTO-013)
    let mut dup_ports = [0u8; 7];
    dup_ports[0..4].copy_from_slice(&3i32.to_le_bytes());
    dup_ports[4..7].copy_from_slice(&[0, 0, 0]);
    cli.send_to(
        &make_dsu_req(DSU_MSG_PORTS_INFO, &dup_ports),
        ("127.0.0.1", port),
    )?;
    let (n_info, _) = cli.recv_from(&mut rx)?;
    assert_eq!(n_info, 32);
    cli.set_read_timeout(Some(Duration::from_millis(40)))?;
    assert!(
        cli.recv_from(&mut rx).is_err(),
        "duplicate slot IDs in PORTS_INFO must emit only one reply per unique slot"
    );

    // 7. Drift estimator runs BEFORE deadzone and learns even while L2Hold gate is idle (BUG-010)
    cli.set_read_timeout(Some(Duration::from_millis(250)))?;
    srv.set_filter_config(ImuFilterConfig {
        drift_calibration: true,
        one_euro_filter: false,
        activation_gate: GyroActivationGate::L2Hold,
        gyro_deadzone_dps: 1.0,
        gyro_tare_bias_dps: [0.0; 3],
    });
    // Feed 120 stationary frames at +0.75 dps (12 LSB @ 1/16 dps/LSB) with L2=0 (gate idle) and 1g accel Z (8192 LSB).
    for i in 0..120u32 {
        srv.push_slot_input(
            0,
            &InputState {
                l2: 0,
                gyro: [12, 0, 0],
                accel: [0, 0, 8192],
                sensor_timestamp: i * 12_000,
                ..InputState::default()
            },
            true,
            ConnectionMode::Usb,
            None,
        );
        let _ = cli.recv_from(&mut rx)?;
    }
    // Now press L2 (gate active) with +3.0 dps (48 LSB): corrected gyro must be ~2.25 dps (NOT 3.0 dps!).
    srv.push_slot_input(
        0,
        &InputState {
            l2: 220,
            gyro: [48, 0, 0],
            accel: [0, 0, 8192],
            sensor_timestamp: 121 * 12_000,
            ..InputState::default()
        },
        true,
        ConnectionMode::Usb,
        None,
    );
    let (n_act, _) = cli.recv_from(&mut rx)?;
    assert_eq!(n_act, DSU_PAD_DATA_PACKET_SIZE);
    let pitch_dps = f32::from_le_bytes([rx[88], rx[89], rx[90], rx[91]]);
    assert!(
        (pitch_dps - 2.25).abs() < 0.20,
        "expected ~2.25 dps after idle-gate drift learning, got {pitch_dps}"
    );

    srv.stop();
    Ok(())
}

#[test]
fn math_009_and_math_017_inf_nan_sanitization_and_negative_zero_normalization() {
    // MATH-017: -0.0 normalized to +0.0
    let fz = finite_float(-0.0_f32, 0.0);
    assert!(!fz.is_sign_negative(), "finite_float preserved -0.0");
    let cz = clamp_unit(-0.0_f64);
    assert!(!cz.is_sign_negative(), "clamp_unit preserved -0.0");

    // MATH-009: +Inf fields must NEVER drive max trigger strength (8/7) or full 255 rumble
    let mut bad = TelemetryFrame::inactive(TelemetrySource::Forza, "fuzz");
    bad.is_race_on = true;
    bad.abs_vibration = f64::INFINITY;
    bad.wheel_slip_front = f64::INFINITY;
    bad.wheel_slip_rear = f64::INFINITY;
    bad.brake = f64::INFINITY;
    bad.brake_pressure = f64::INFINITY;
    bad.rpm = f64::INFINITY;
    bad.max_rpm = f64::INFINITY;
    bad.kerb_vibration = f64::INFINITY;
    bad.impact_g = f64::INFINITY;

    let cmd = telemetry_to_output_command(&bad);
    let l2 = cmd.left_trigger.unwrap_or_default();
    let r2 = cmd.right_trigger.unwrap_or_default();
    assert!(
        l2.strength <= 2,
        "+Inf drove L2 strength to {}",
        l2.strength
    );
    assert!(
        r2.strength <= 2,
        "+Inf drove R2 strength to {}",
        r2.strength
    );
    assert_eq!(cmd.motor_left, 0, "+Inf drove motor_left to full rumble");
    assert_eq!(cmd.motor_right, 0, "+Inf drove motor_right to full rumble");

    // MATH-009: f32::MAX in UDP packets must not overflow to Infinity upon f32 narrowing
    let mut cm = vec![0u8; 264];
    cm[28..32].copy_from_slice(&f32::MAX.to_le_bytes()); // speed_ms
    cm[148..152].copy_from_slice(&f32::MAX.to_le_bytes()); // rpm / 10
    cm[252..256].copy_from_slice(&f32::MAX.to_le_bytes()); // max_rpm / 10
    if let Some(cm_f) = parse_codemasters_udp(&cm) {
        assert!((cm_f.speed_kmh as f32).is_finite());
        assert!((cm_f.rpm as f32).is_finite());
        assert!((cm_f.max_rpm as f32).is_finite());
    }

    let mut fz_pkt = vec![0u8; 232];
    fz_pkt[0..4].copy_from_slice(&1i32.to_le_bytes());
    fz_pkt[32..36].copy_from_slice(&f32::MAX.to_le_bytes());
    fz_pkt[36..40].copy_from_slice(&f32::MAX.to_le_bytes());
    fz_pkt[40..44].copy_from_slice(&f32::MAX.to_le_bytes());
    if let Some(fz_f) = parse_forza_packet(&fz_pkt) {
        assert!((fz_f.speed_kmh as f32).is_finite());
    }
}

#[test]
fn math_010_one_euro_and_mahony_reject_non_positive_dt_and_nan_gyro() {
    let mut euro = OneEuroFilter3::default();
    let initial = euro.filter([10.0, -5.0, 2.0], 0.01);
    // Non-positive dt_s MUST return previous output without mutating state!
    let bad_dt = euro.filter([500.0, 500.0, 500.0], -0.01);
    assert_eq!(bad_dt, initial, "OneEuroFilter3 mutated state on dt_s < 0");
    let zero_dt = euro.filter([500.0, 500.0, 500.0], 0.0);
    assert_eq!(
        zero_dt, initial,
        "OneEuroFilter3 mutated state on dt_s == 0"
    );

    let mut ahrs = MahonyAhrs::default();
    let q0 = ahrs.quaternion();
    for _ in 0..25 {
        let q = ahrs.update([0.5, 0.0, 0.866], [f64::NAN, 0.0, 0.0], 0.01);
        assert_eq!(q, q0, "MahonyAhrs mutated quaternion on NaN gyro");
    }
    // Subsequent stationary step at flat 1g Z must have zero integral_fb bias drift:
    let q_after = ahrs.update([0.0, 0.0, 1.0], [0.0, 0.0, 0.0], 0.01);
    assert!(
        (q_after.w - 1.0).abs() < 1e-12
            && q_after.x.abs() < 1e-12
            && q_after.y.abs() < 1e-12
            && q_after.z.abs() < 1e-12,
        "MahonyAhrs leaked NaN-step integral_fb into subsequent orientation: {q_after:?}"
    );
}

#[test]
fn proto_011_parse_ac_physics_reads_extended_fields_on_592_to_799_byte_ac1_buffers() -> TestResult {
    let mut ac1 = vec![0u8; 740]; // < 800 B!
    ac1[0..4].copy_from_slice(&12i32.to_le_bytes()); // packetId > 0
    ac1[20..24].copy_from_slice(&8800i32.to_le_bytes()); // rpms
    ac1[588..592].copy_from_slice(&9200i32.to_le_bytes()); // max_rpm (end 592)
    ac1[640..644].copy_from_slice(&0.85f32.to_le_bytes()); // slipRatio FL (end 656)
    ac1[644..648].copy_from_slice(&0.85f32.to_le_bytes()); // slipRatio FR
    ac1[672..676].copy_from_slice(&1i32.to_le_bytes()); // tcInAction (end 676)
    ac1[676..680].copy_from_slice(&1i32.to_le_bytes()); // absInAction (end 680)
    ac1[716..720].copy_from_slice(&0.92f32.to_le_bytes()); // brakePressure FL (end 732)

    let f = parse_ac_physics(&ac1, TelemetrySource::AcAcc).ok_or("missing AC1 frame")?;
    assert_eq!(f.max_rpm, 9200.0);
    assert!(f.tc_active, "dropped tcInAction on 740B AC1 buffer");
    assert!(f.abs_active, "dropped absInAction on 740B AC1 buffer");
    assert!((f.wheel_slip_front - 0.85).abs() < 1e-5);
    assert!((f.brake_pressure - 0.92).abs() < 1e-5);
    Ok(())
}

#[test]
fn proto_012_and_perf_012_dsu_unwraps_32bit_timestamp_and_streams_above_250hz() -> TestResult {
    let srv = DsuServer::new();
    let port = srv.start("127.0.0.1", 0)?;
    let cli = UdpSocket::bind("127.0.0.1:0")?;
    cli.set_read_timeout(Some(Duration::from_millis(250)))?;

    cli.send_to(
        &make_dsu_req(DSU_MSG_PAD_DATA, &[0x01, 0, 0, 0, 0, 0, 0, 0]),
        ("127.0.0.1", port),
    )?;
    let mut rx = [0u8; 256];
    // Drain initial subscribe snapshot if sent
    cli.set_read_timeout(Some(Duration::from_millis(40)))?;
    let _ = cli.recv_from(&mut rx);
    cli.set_read_timeout(Some(Duration::from_millis(250)))?;

    // 1. PROTO-012: 32-bit sensor_timestamp rollover across u32::MAX -> 9_000
    let ts_before_wrap = u32::MAX - 3_000;
    srv.push_slot_input(
        0,
        &InputState {
            sensor_timestamp: ts_before_wrap,
            ..InputState::default()
        },
        true,
        ConnectionMode::Usb,
        None,
    );
    let (n1, _) = cli.recv_from(&mut rx)?;
    assert_eq!(n1, DSU_PAD_DATA_PACKET_SIZE);
    let us1 = u64::from_le_bytes([
        rx[68], rx[69], rx[70], rx[71], rx[72], rx[73], rx[74], rx[75],
    ]);

    srv.push_slot_input(
        0,
        &InputState {
            sensor_timestamp: 9_000, // +12_001 ticks = +4000 us across 2^32 wrap!
            ..InputState::default()
        },
        true,
        ConnectionMode::Usb,
        None,
    );
    let (n2, _) = cli.recv_from(&mut rx)?;
    assert_eq!(n2, DSU_PAD_DATA_PACKET_SIZE);
    let us2 = u64::from_le_bytes([
        rx[68], rx[69], rx[70], rx[71], rx[72], rx[73], rx[74], rx[75],
    ]);
    assert!(
        us2 > us1 && (us2 - us1) >= 4_000,
        "sensor_timestamp rollover jumped backwards: us1={us1}, us2={us2}"
    );

    // 2. PERF-012: push 24 frames over ~24 ms (~1000 Hz burst) -> must NOT drop 75% behind 15.6ms recv_from!
    let mut cur_ts = 9_000u32;
    for _ in 0..24 {
        cur_ts = cur_ts.wrapping_add(3_000);
        srv.push_slot_input(
            0,
            &InputState {
                sensor_timestamp: cur_ts,
                ..InputState::default()
            },
            true,
            ConnectionMode::Usb,
            None,
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    cli.set_read_timeout(Some(Duration::from_millis(50)))?;
    let mut received = 0usize;
    while cli.recv_from(&mut rx).is_ok() {
        received += 1;
    }
    assert!(
        received >= 20,
        "PERF-012: DSU server dropped frames behind recv_from timeout (got only {received}/24)"
    );

    srv.stop();
    Ok(())
}

#[test]
fn proto_036_parse_dsu_client_packet_accepts_trailing_udp_padding() -> TestResult {
    let mut padded = make_dsu_req(DSU_MSG_VERSION, &[]);
    padded.extend_from_slice(&[0x00; 16]); // 16 trailing padding bytes
    let pkt = parse_dsu_client_packet(&padded)?;
    assert_eq!(pkt.msg_type, DSU_MSG_VERSION);
    assert!(pkt.payload.is_empty());
    Ok(())
}
