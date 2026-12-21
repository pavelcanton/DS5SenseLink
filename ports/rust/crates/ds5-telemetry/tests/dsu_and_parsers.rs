use std::error::Error;
use std::net::UdpSocket;
use std::time::Duration;

use crc32fast::Hasher;
use ds5_protocol::reports::{BatteryStatus, InputState, TouchPoint};
use ds5_telemetry::dsu_server::{
    DSU_DEFAULT_SERVER_ID, DSU_MSG_PAD_DATA, DSU_MSG_PORTS_INFO, DSU_MSG_VERSION,
    DSU_PAD_DATA_PACKET_SIZE, DSU_PROTOCOL_VERSION, DsuPadFrame, DsuServer, build_pad_data_packet,
    build_port_info_packet,
};
use ds5_telemetry::imu_fusion::{
    GyroActivationGate, ImuFilterConfig, MahonyAhrs, OneEuroFilter3, StationaryGyroDriftEstimator,
    apply_gyro_gate_and_deadzone,
};
use ds5_telemetry::models::{TelemetrySource, telemetry_to_output_command};
use ds5_telemetry::parsers::{
    F1TelemetryAssembler, parse_ac_physics, parse_beamng_outgauge, parse_codemasters_udp,
    parse_forza_packet, parse_scs_telemetry,
};
use ds5_telemetry::receivers::TelemetryManager;
use ds5_transport::ConnectionMode;

type TestResult = Result<(), Box<dyn Error>>;

fn build_client_req(msg_type: u32, payload: &[u8]) -> Vec<u8> {
    let body_len = (4 + payload.len()) as u16;
    let mut buf = vec![0u8; 20 + payload.len()];
    buf[0..4].copy_from_slice(b"DSUC");
    buf[4..6].copy_from_slice(&DSU_PROTOCOL_VERSION.to_le_bytes());
    buf[6..8].copy_from_slice(&body_len.to_le_bytes());
    buf[12..16].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    buf[16..20].copy_from_slice(&msg_type.to_le_bytes());
    buf[20..].copy_from_slice(payload);
    let mut h = Hasher::new();
    h.update(&buf);
    buf[8..12].copy_from_slice(&h.finalize().to_le_bytes());
    buf
}

#[test]
fn golden_v083_dsu_byte_parity() -> TestResult {
    const GOLDEN: &str = include_str!("golden/dsu_v083_vectors.json");
    let val: serde_json::Value = serde_json::from_str(GOLDEN)?;

    let state = InputState {
        lx: 140,
        ly: 90,
        rx: 200,
        ry: 50,
        l2: 180,
        r2: 240,
        dpad: 2,
        buttons_0: 0x30,
        buttons_1: 0x0F,
        buttons_2: 0x03,
        touch_0: TouchPoint {
            active: true,
            contact_id: 5,
            x: 960,
            y: 540,
        },
        battery_percent: 75,
        battery_status: BatteryStatus::Discharging,
        ..InputState::default()
    };

    let rust_port_pkt =
        build_port_info_packet(0, true, ConnectionMode::Usb, &state, DSU_DEFAULT_SERVER_ID)?;
    let rust_pad_pkt = build_pad_data_packet(&DsuPadFrame {
        slot_id: 0,
        connected: true,
        mode: ConnectionMode::Usb,
        state: &state,
        packet_counter: 42,
        timestamp_us: 1_234_567,
        accel_g: [0.1, -0.98, 0.05],
        gyro_dps: [12.5, -4.25, 3.0],
        server_id: DSU_DEFAULT_SERVER_ID,
    })?;
    assert_eq!(rust_pad_pkt.len(), DSU_PAD_DATA_PACKET_SIZE);

    let rust_port_hex: String = rust_port_pkt.iter().map(|b| format!("{b:02x}")).collect();
    let rust_pad_hex: String = rust_pad_pkt.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        rust_port_hex,
        val["port_info_hex"]
            .as_str()
            .ok_or("missing port_info_hex")?
    );
    assert_eq!(
        rust_pad_hex,
        val["pad_data_hex"].as_str().ok_or("missing pad_data_hex")?
    );
    Ok(())
}

#[test]
fn dsu_server_live_udp_roundtrip_security_concurrency_009_and_qw_feat_03() -> TestResult {
    let srv = DsuServer::new();
    // Port 3240 and non-loopback hosts must be rejected.
    assert!(srv.start("127.0.0.1", 3240).is_err());
    assert!(srv.start("0.0.0.0", 0).is_err());

    let port = srv.start("127.0.0.1", 0)?;
    // CONCURRENCY-009: immediate re-bind on the same port succeeds deterministically after stop_locked joins.
    let port2 = srv.start("127.0.0.1", port)?;
    assert_eq!(port, port2);

    srv.push_slot_input(0, &InputState::default(), true, ConnectionMode::Usb, None);

    let cli = UdpSocket::bind("127.0.0.1:0")?;
    cli.set_read_timeout(Some(Duration::from_millis(500)))?;

    // 1. Version query
    let req_ver = build_client_req(DSU_MSG_VERSION, &[]);
    cli.send_to(&req_ver, ("127.0.0.1", port))?;
    let mut rx = [0u8; 256];
    let (n, _) = cli.recv_from(&mut rx)?;
    assert_eq!(&rx[0..4], b"DSUS");
    assert!(n >= 24);

    // 2. Ports info query for slot 0
    let mut p_payload = [0u8; 5];
    p_payload[0..4].copy_from_slice(&1i32.to_le_bytes());
    p_payload[4] = 0;
    cli.send_to(
        &build_client_req(DSU_MSG_PORTS_INFO, &p_payload),
        ("127.0.0.1", port),
    )?;
    let (n, _) = cli.recv_from(&mut rx)?;
    assert_eq!(n, 32);

    // 3. Subscribe to slot 0 pad data and receive pushed frame with QW-FEAT-03 L2 gate + tare
    srv.set_filter_config(ImuFilterConfig {
        activation_gate: GyroActivationGate::L2Hold,
        gyro_deadzone_dps: 1.0,
        ..ImuFilterConfig::default()
    });
    srv.set_slot_gyro_tare(0, [2.0, 0.0, 0.0]);

    let sub_payload = [0x01u8, 0, 0, 0, 0, 0, 0, 0];
    cli.send_to(
        &build_client_req(DSU_MSG_PAD_DATA, &sub_payload),
        ("127.0.0.1", port),
    )?;
    // Drain the initial dirty frame pushed at line 100 before our L2-gated push.
    let (n, _) = cli.recv_from(&mut rx)?;
    assert_eq!(n, DSU_PAD_DATA_PACKET_SIZE);

    // L2 released -> gyro must be gated to 0.0
    srv.push_slot_input(
        0,
        &InputState {
            l2: 0,
            gyro: [160, 0, 0], // 10 dps raw
            ..InputState::default()
        },
        true,
        ConnectionMode::Usb,
        None,
    );
    let (n, _) = cli.recv_from(&mut rx)?;
    assert_eq!(n, DSU_PAD_DATA_PACKET_SIZE);
    let pitch_gated = f32::from_le_bytes([rx[88], rx[89], rx[90], rx[91]]);
    assert!(
        pitch_gated.abs() < 1e-6,
        "L2Hold gate must zero gyro when L2=0, got {pitch_gated}"
    );

    // L2 held -> gyro passes with software tare subtracted (10.0 - 2.0 = 8.0 dps)
    srv.push_slot_input(
        0,
        &InputState {
            l2: 200,
            gyro: [160, 0, 0],
            ..InputState::default()
        },
        true,
        ConnectionMode::Usb,
        None,
    );
    let (n, _) = cli.recv_from(&mut rx)?;
    assert_eq!(n, DSU_PAD_DATA_PACKET_SIZE);
    let pitch_open = f32::from_le_bytes([rx[88], rx[89], rx[90], rx[91]]);
    assert!(
        (pitch_open - 8.0).abs() < 0.05,
        "expected ~8.0 dps after 2.0 tare, got {pitch_open}"
    );

    // Pure deadzone & tare helper verification
    let cfg_dz = ImuFilterConfig {
        gyro_deadzone_dps: 2.0,
        gyro_tare_bias_dps: [0.5, -0.5, 0.0],
        ..ImuFilterConfig::default()
    };
    assert_eq!(
        apply_gyro_gate_and_deadzone([1.0, -0.5, 0.0], true, &cfg_dz),
        [0.0, 0.0, 0.0]
    );
    let active_out = apply_gyro_gate_and_deadzone([5.5, -0.5, 0.0], true, &cfg_dz);
    assert!((active_out[0] - 5.0).abs() < 1e-9);

    srv.stop();
    assert!(!srv.status().running);
    Ok(())
}

#[test]
fn six_racing_parsers_and_imu_sensor_fusion() -> TestResult {
    // 1. Forza FH5 324B packet
    let mut forza = vec![0u8; 324];
    forza[0..4].copy_from_slice(&1i32.to_le_bytes()); // is_race_on
    forza[8..12].copy_from_slice(&8000.0f32.to_le_bytes());
    forza[16..20].copy_from_slice(&7200.0f32.to_le_bytes());
    forza[84..88].copy_from_slice(&0.85f32.to_le_bytes());
    forza[88..92].copy_from_slice(&0.85f32.to_le_bytes());
    forza[244 + 12..244 + 16].copy_from_slice(&40.0f32.to_le_bytes()); // 144 km/h
    forza[244 + 71] = 200; // accel
    forza[244 + 72] = 180; // brake -> ABS active
    forza[244 + 75] = 4; // gear 4
    let fz = parse_forza_packet(&forza).ok_or("missing Forza frame")?;
    assert!(fz.is_race_on && fz.abs_active && fz.shift_light);
    assert_eq!(fz.gear, 4);
    let cmd = telemetry_to_output_command(&fz);
    assert!(cmd.left_trigger.is_some() && cmd.right_trigger.is_some());

    // 2. F1 24 CarTelemetry
    let mut f1_pkt = vec![0u8; 29 + 22 * 60 + 3];
    f1_pkt[0..2].copy_from_slice(&2024u16.to_le_bytes());
    f1_pkt[6] = 6; // CarTelemetry
    f1_pkt[19..23].copy_from_slice(&10u32.to_le_bytes());
    f1_pkt[27] = 0; // player index
    f1_pkt[29..31].copy_from_slice(&285u16.to_le_bytes()); // speed
    f1_pkt[29 + 2..29 + 6].copy_from_slice(&0.9f32.to_le_bytes()); // throttle
    f1_pkt[29 + 15] = 7; // gear 7
    f1_pkt[29 + 16..29 + 18].copy_from_slice(&11800u16.to_le_bytes());
    f1_pkt[29 + 19] = 92; // rev_pct >= 88 -> shift_light
    let mut f1 = F1TelemetryAssembler::default();
    let f1_frame = f1.ingest(&f1_pkt).ok_or("missing F1 frame")?;
    assert!(f1_frame.is_race_on && f1_frame.shift_light && f1_frame.gear == 7);

    // 3. Assetto Corsa 800B SHM
    let mut ac = vec![0u8; 800];
    ac[0..4].copy_from_slice(&5i32.to_le_bytes());
    ac[4..8].copy_from_slice(&0.7f32.to_le_bytes());
    ac[8..12].copy_from_slice(&0.6f32.to_le_bytes());
    ac[16..20].copy_from_slice(&4i32.to_le_bytes()); // gear 3
    ac[20..24].copy_from_slice(&6500i32.to_le_bytes());
    ac[28..32].copy_from_slice(&150.0f32.to_le_bytes());
    ac[676..680].copy_from_slice(&1i32.to_le_bytes()); // abs in action
    let ac_frame = parse_ac_physics(&ac, TelemetrySource::AcAcc).ok_or("missing AC frame")?;
    assert!(ac_frame.is_race_on && ac_frame.abs_active && ac_frame.gear == 3);

    // 4. BeamNG 96B OutGauge
    let mut bng = vec![0u8; 96];
    bng[10] = 3; // gear 2
    bng[12..16].copy_from_slice(&25.0f32.to_le_bytes()); // 90 km/h
    bng[44..48].copy_from_slice(&0x0401u32.to_le_bytes()); // ABS + SHIFT
    let bng_frame = parse_beamng_outgauge(&bng).ok_or("missing BeamNG frame")?;
    assert!(bng_frame.abs_active && bng_frame.shift_light && bng_frame.gear == 2);

    // 5. Codemasters 264B UDP
    let mut cm = vec![0u8; 264];
    cm[28..32].copy_from_slice(&30.0f32.to_le_bytes());
    cm[116..120].copy_from_slice(&0.8f32.to_le_bytes());
    cm[132..136].copy_from_slice(&3.0f32.to_le_bytes());
    cm[148..152].copy_from_slice(&650.0f32.to_le_bytes()); // 6500 rpm
    let cm_frame = parse_codemasters_udp(&cm).ok_or("missing Codemasters frame")?;
    assert!(cm_frame.is_race_on && cm_frame.gear == 3);

    // 6. SCS ETS2 2000B SHM
    let mut scs = vec![0u8; 2000];
    scs[0] = 1; // sdk active
    scs[4] = 0; // not paused
    scs[52..56].copy_from_slice(&1u32.to_le_bytes()); // ETS2
    scs[504..508].copy_from_slice(&8i32.to_le_bytes());
    scs[948..952].copy_from_slice(&22.0f32.to_le_bytes());
    scs[1569] = 1; // air emergency
    let scs_frame = parse_scs_telemetry(&scs).ok_or("missing SCS frame")?;
    assert!(scs_frame.is_race_on && scs_frame.abs_active && scs_frame.format_tag == "scs_ets2_shm");

    // 7. Mahony AHRS tilt convergence + Drift estimator + 1-Euro filter
    let mut ahrs = MahonyAhrs::default();
    let tilt_rad = 30.0_f64.to_radians();
    for _ in 0..400 {
        ahrs.update([0.0, tilt_rad.sin(), tilt_rad.cos()], [0.0, 0.0, 0.0], 0.01);
    }
    let e = ahrs.euler_deg();
    assert!(
        (e.roll_deg - 30.0).abs() < 3.0,
        "expected ~30 deg roll, got {}",
        e.roll_deg
    );

    let mut drift = StationaryGyroDriftEstimator::default();
    let mut corr = [0.0; 3];
    for _ in 0..100 {
        corr = drift.update_and_correct([0.0, 0.0, 1.0], [0.4, -0.3, 0.2]);
    }
    assert!(corr[0].abs() < 0.08 && corr[1].abs() < 0.08);

    let mut euro = OneEuroFilter3::default();
    let filtered = euro.filter([10.0, -5.0, 2.0], 0.004);
    assert!(filtered.iter().all(|v| v.is_finite()));
    Ok(())
}

#[test]
fn telemetry_manager_lifecycle_clears_source_and_handles_failed_bind() -> TestResult {
    use std::sync::Arc;
    let mgr = TelemetryManager::new();
    let cb: ds5_telemetry::receivers::FrameCallback =
        Arc::new(|_frame: ds5_telemetry::models::TelemetryFrame| {});

    // 1. Start on ephemeral port -> status reports running=true and exact source + bound_port.
    mgr.start(TelemetrySource::Forza, Some(0), Arc::clone(&cb))?;
    let st_on = mgr.status();
    assert!(st_on.running);
    assert_eq!(st_on.source, Some(TelemetrySource::Forza));
    assert!(st_on.bound_port.is_some());

    // 2. Stop -> running=false, source=None, bound_port=None (never leaves stale source stuck!).
    mgr.stop();
    let st_off = mgr.status();
    assert!(!st_off.running);
    assert_eq!(st_off.source, None);
    assert_eq!(st_off.bound_port, None);

    // 3. Restart after stop works cleanly.
    mgr.start(TelemetrySource::Beamng, Some(0), Arc::clone(&cb))?;
    assert!(mgr.status().running);
    assert_eq!(mgr.status().source, Some(TelemetrySource::Beamng));

    // 4. Attempting to start on forbidden port 3240 rejects BEFORE tearing down active state.
    assert!(
        mgr.start(TelemetrySource::Forza, Some(3240), Arc::clone(&cb))
            .is_err()
    );
    assert!(mgr.status().running);
    assert_eq!(mgr.status().source, Some(TelemetrySource::Beamng));

    // 5. Attempting to bind an already-occupied UDP port returns Err and leaves clean stopped state (never stuck running=true!).
    let occupied = UdpSocket::bind("127.0.0.1:0")?;
    let occ_port = occupied.local_addr()?.port();
    assert!(
        mgr.start(TelemetrySource::Forza, Some(occ_port), Arc::clone(&cb))
            .is_err()
    );
    let st_after_fail = mgr.status();
    assert!(!st_after_fail.running);
    assert_eq!(st_after_fail.source, None);
    assert_eq!(st_after_fail.bound_port, None);
    drop(occupied);
    Ok(())
}
