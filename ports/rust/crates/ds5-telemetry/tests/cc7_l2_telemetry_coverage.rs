//! Comprehensive coverage & invariant suite for `ds5-telemetry` (`TEST-005` >= 95% across all 6 files):
//! Covers `shm_win32`, `receivers` (injectable `ShmReader` + `TelemetryClock`),
//! `models`, `parsers` (including F1 2024/2026 Packet 6/7/13 state machine), `imu_fusion`, and `dsu_server`.

use std::collections::HashMap;
use std::error::Error;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crc32fast::Hasher;
use ds5_protocol::reports::{BatteryStatus, InputState, TouchPoint};
use ds5_protocol::triggers::TriggerMode;
use ds5_telemetry::dsu_server::{
    DSU_DEFAULT_SERVER_ID, DSU_MSG_PAD_DATA, DSU_MSG_VERSION, DSU_PAD_DATA_PACKET_SIZE,
    DSU_PROTOCOL_VERSION, DSU_VIRTUAL_SLOT_MACS, DsuPadFrame, DsuServer, SensorTimestampUnwrapper,
    build_dsu_packet, build_pad_data_packet, build_port_info_packet, encode_dsu_battery,
    parse_dsu_client_packet,
};
use ds5_telemetry::imu_fusion::{
    GyroActivationGate, ImuFilterConfig, MahonyAhrs, OneEuroFilter3, Quaternion,
    StationaryGyroDriftEstimator, apply_gyro_gate_and_deadzone,
};
use ds5_telemetry::models::{
    TelemetryFrame, TelemetrySource, clamp_unit, finite_float, telemetry_to_output_command,
};
use ds5_telemetry::parsers::{
    F1_HEADER_LEN, F1_PACKET_CAR_STATUS, F1_PACKET_CAR_TELEMETRY, F1_PACKET_MOTION_EX,
    F1TelemetryAssembler, parse_ac_physics, parse_beamng_outgauge, parse_codemasters_udp,
    parse_f1_header, parse_forza_packet, parse_scs_telemetry,
};
use ds5_telemetry::receivers::{
    FrameCallback, TelemetryClock, TelemetryManager, UdpRecvErrorAction, classify_udp_recv_error,
    lock_unpoisoned,
};
use ds5_telemetry::shm_win32::{
    AC_EVO_SHM_NAME, AC_GRAPHICS_SHM_NAME, AC_SHM_NAME, MAX_SHM_READ_BYTES, SCS_SHM_NAME,
    ShmReader, Win32ShmReader, is_readable_page_protection, read_consistent_seqlock_with,
    read_named_shm,
};
use ds5_transport::ConnectionMode;

type TestResult = Result<(), Box<dyn Error>>;

struct ManualClock {
    now: Mutex<Instant>,
}

impl ManualClock {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            now: Mutex::new(Instant::now()),
        })
    }

    fn advance(&self, dt: Duration) {
        let mut g = self.now.lock().unwrap_or_else(|p| p.into_inner());
        *g += dt;
    }
}

impl TelemetryClock for ManualClock {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[derive(Default)]
struct FakeShmMap {
    sections: Mutex<HashMap<String, Vec<u8>>>,
}

impl FakeShmMap {
    fn set(&self, name: &str, data: Vec<u8>) {
        self.sections
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(name.to_string(), data);
    }

    fn remove(&self, name: &str) {
        self.sections
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(name);
    }
}

impl ShmReader for FakeShmMap {
    fn read_shm(&self, name: &str, byte_len: usize) -> Option<Vec<u8>> {
        let g = self.sections.lock().unwrap_or_else(|p| p.into_inner());
        let data = g.get(name)?;
        Some(data[..data.len().min(byte_len)].to_vec())
    }
}

fn build_dsu_client_pkt(msg_type: u32, payload: &[u8]) -> Vec<u8> {
    let body_len = (4 + payload.len()) as u16;
    let mut buf = vec![0u8; 20 + payload.len()];
    buf[0..4].copy_from_slice(b"DSUC");
    buf[4..6].copy_from_slice(&DSU_PROTOCOL_VERSION.to_le_bytes());
    buf[6..8].copy_from_slice(&body_len.to_le_bytes());
    buf[12..16].copy_from_slice(&0x9988_7766u32.to_le_bytes());
    buf[16..20].copy_from_slice(&msg_type.to_le_bytes());
    buf[20..].copy_from_slice(payload);
    let mut h = Hasher::new();
    h.update(&buf);
    buf[8..12].copy_from_slice(&h.finalize().to_le_bytes());
    buf
}

#[test]
fn shm_win32_seqlock_protection_masks_and_edge_bounds() -> TestResult {
    // 1. Page protection bitmask classifier
    assert!(!is_readable_page_protection(0x00));
    assert!(!is_readable_page_protection(0x01)); // PAGE_NOACCESS
    assert!(!is_readable_page_protection(0x102)); // PAGE_READONLY | PAGE_GUARD
    assert!(is_readable_page_protection(0x02)); // PAGE_READONLY
    assert!(is_readable_page_protection(0x04)); // PAGE_READWRITE
    assert!(is_readable_page_protection(0x08)); // PAGE_WRITECOPY
    assert!(is_readable_page_protection(0x20)); // PAGE_EXECUTE_READ
    assert!(is_readable_page_protection(0x40)); // PAGE_EXECUTE_READWRITE
    assert!(is_readable_page_protection(0x80)); // PAGE_EXECUTE_WRITECOPY

    // 2. Seqlock bounds, single-tear recovery, and persistent-tear rejection
    assert!(read_consistent_seqlock_with(0, 4, |_| {}).is_none());
    assert!(read_consistent_seqlock_with(MAX_SHM_READ_BYTES + 1, 4, |_| {}).is_none());

    let pass = AtomicUsize::new(0);
    let recovered = read_consistent_seqlock_with(8, 4, |dst| {
        let p = pass.fetch_add(1, Ordering::SeqCst);
        // Pass 0 tears (0x11), pass 1 & 2 stabilize (0x22)
        dst.fill(if p == 0 { 0x11 } else { 0x22 });
    });
    assert_eq!(recovered, Some(vec![0x22; 8]));

    let thrash = AtomicUsize::new(0);
    let rejected = read_consistent_seqlock_with(8, 3, |dst| {
        let p = thrash.fetch_add(1, Ordering::SeqCst);
        dst.fill((p & 0xFF) as u8);
    });
    assert!(rejected.is_none());

    // 3. Input validation & Win32ShmReader wrapper
    let reader = Win32ShmReader;
    assert!(reader.read_shm("", 16).is_none());
    assert!(read_named_shm("Local\\nonexistent_ds5_cc7_section", 0).is_none());
    assert!(read_named_shm("Local\\nonexistent_ds5_cc7_section", MAX_SHM_READ_BYTES + 1).is_none());
    assert!(reader.read_shm("Local\\nonexistent_ds5_cc7_section", 64).is_none());

    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows::Win32::System::Memory::{CreateFileMappingW, PAGE_READWRITE};
        use windows::core::HSTRING;

        let name = format!("Local\\ds5_cc7_short_map_{}", std::process::id());
        let wide = HSTRING::from(name.as_str());
        // SAFETY: Creating a 4096-byte test mapping to test MapViewOfFile requesting > section size (16384 B).
        let h = unsafe {
            CreateFileMappingW(INVALID_HANDLE_VALUE, None, PAGE_READWRITE, 0, 4096, &wide)
        }?;
        // Requesting 16384 bytes on a 4096-byte section causes MapViewOfFile to return NULL cleanly!
        assert!(reader.read_shm(&name, 16_384).is_none());
        assert!(reader.read_shm(&name, 32).is_some());
        // SAFETY: Closing test mapping handle.
        let _ = unsafe { CloseHandle(h) };
    }
    Ok(())
}

#[test]
fn receivers_shm_pause_dedup_stale_timeout_and_udp_flood_coalescing() -> TestResult {
    let shm = Arc::new(FakeShmMap::default());
    let clock = ManualClock::new();
    let mgr = TelemetryManager::with_backends(
        Arc::clone(&shm) as Arc<dyn ShmReader>,
        Arc::clone(&clock) as Arc<dyn TelemetryClock>,
        Duration::from_millis(2),
        Duration::from_millis(500),
    );

    let frames: Arc<Mutex<Vec<TelemetryFrame>>> = Arc::new(Mutex::new(Vec::new()));
    let frames_cb = Arc::clone(&frames);
    let cb: FrameCallback = Arc::new(move |f| {
        frames_cb
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(f);
    });

    let lock_frames = || frames.lock().unwrap_or_else(|p| p.into_inner());
    let wait_len = |target: usize| {
        let dl = Instant::now() + Duration::from_millis(300);
        while Instant::now() < dl && lock_frames().len() < target {
            std::thread::sleep(Duration::from_millis(2));
        }
    };

    // 1. AC/ACC: absent -> short buf -> inactive pkt_id=0 -> short gfx -> pkt_id=1 -> dedup -> graphics pause -> resume pkt_id=2 -> stale timeout -> disappear
    shm.set(AC_SHM_NAME, vec![0u8; 32]); // short buffer while !active
    mgr.start(TelemetrySource::AcAcc, None, Arc::clone(&cb))?;
    std::thread::sleep(Duration::from_millis(8));
    let mut ac_zero = vec![0u8; 800];
    ac_zero[0..4].copy_from_slice(&0i32.to_le_bytes());
    shm.set(AC_SHM_NAME, ac_zero); // pkt_id <= 0 while !active
    shm.set(AC_GRAPHICS_SHM_NAME, vec![0u8; 4]); // short graphics buffer (< 8)
    std::thread::sleep(Duration::from_millis(8));
    shm.remove(AC_SHM_NAME);
    std::thread::sleep(Duration::from_millis(6));
    assert!(lock_frames().is_empty());

    let make_ac = |pkt_id: i32, rpm: i32| {
        let mut b = vec![0u8; 800];
        b[0..4].copy_from_slice(&pkt_id.to_le_bytes());
        b[20..24].copy_from_slice(&rpm.to_le_bytes());
        b
    };
    let make_ac_gfx = |status: i32| {
        let mut g = vec![0u8; 8];
        g[4..8].copy_from_slice(&status.to_le_bytes());
        g
    };
    // Exercise `is_ac_graphics_paused` with absent graphics SHM (`None`) and short graphics SHM (`len < 8`) while `pkt_id > 0`!
    shm.remove(AC_GRAPHICS_SHM_NAME);
    shm.set(AC_SHM_NAME, make_ac(90, 4800));
    wait_len(1);
    shm.set(AC_GRAPHICS_SHM_NAME, vec![0u8; 4]);
    shm.set(AC_SHM_NAME, make_ac(91, 4900));
    wait_len(2);
    shm.remove(AC_SHM_NAME);
    wait_len(3);
    lock_frames().clear();

    shm.set(AC_GRAPHICS_SHM_NAME, make_ac_gfx(2)); // AC_STATUS_LIVE = 2
    shm.set(AC_SHM_NAME, make_ac(1, 5000));
    wait_len(1);
    std::thread::sleep(Duration::from_millis(15));
    assert_eq!(
        lock_frames().len(),
        1,
        "unchanged AC packetId=1 must be deduplicated"
    );
    assert!(lock_frames()[0].is_race_on);

    // AC graphics transitions to pause (status = 1 != 2) -> emits ONE inactive frame!
    shm.set(AC_GRAPHICS_SHM_NAME, make_ac_gfx(1));
    wait_len(2);
    assert!(!lock_frames()[1].is_race_on);

    // Stage pkt_id=2 while graphics is still paused (status=1), then resume live graphics (status=2)
    // so the poller cannot observe an extra intermediate (live, pkt_id=1) frame before pkt_id=2.
    shm.set(AC_SHM_NAME, make_ac(2, 6200));
    shm.set(AC_GRAPHICS_SHM_NAME, make_ac_gfx(2));
    wait_len(3);
    assert!(lock_frames()[2].is_race_on);

    clock.advance(Duration::from_millis(600));
    wait_len(4);
    assert!(
        !lock_frames()[3].is_race_on,
        "frozen AC SHM past stale timeout must emit one disarm frame"
    );
    std::thread::sleep(Duration::from_millis(15));
    assert_eq!(
        lock_frames().len(),
        4,
        "frozen SHM must remain silent after disarm"
    );

    // Re-activate pkt_id=3 then remove SHM (game exit) -> emits inactive frame!
    shm.set(AC_SHM_NAME, make_ac(3, 7000));
    wait_len(5);
    shm.remove(AC_SHM_NAME);
    wait_len(6);
    assert!(!lock_frames()[5].is_race_on);

    // 2. AC EVO: active -> short buffer deactivation
    lock_frames().clear();
    shm.set(AC_EVO_SHM_NAME, make_ac(10, 4500));
    mgr.start(TelemetrySource::AcEvo, None, Arc::clone(&cb))?;
    wait_len(1);
    shm.set(AC_EVO_SHM_NAME, vec![0u8; 32]); // < AC_PHYSICS_MIN_LEN
    wait_len(2);
    assert!(!lock_frames()[1].is_race_on);

    // 3. SCS: active -> dedup -> stale timeout -> resume -> pause byte -> disappear
    lock_frames().clear();
    let make_scs = |scs_time: u64, paused: u8| {
        let mut s = vec![0u8; 2000];
        s[0] = 1;
        s[4] = paused;
        s[8..16].copy_from_slice(&scs_time.to_le_bytes());
        s[52..56].copy_from_slice(&2u32.to_le_bytes()); // ATS
        s[948..952].copy_from_slice(&20.0f32.to_le_bytes());
        s
    };
    shm.set(SCS_SHM_NAME, make_scs(100, 0));
    mgr.start(TelemetrySource::Scs, None, Arc::clone(&cb))?;
    wait_len(1);
    assert!(lock_frames()[0].is_race_on);
    clock.advance(Duration::from_millis(600));
    wait_len(2);
    assert!(!lock_frames()[1].is_race_on);

    shm.set(SCS_SHM_NAME, make_scs(200, 0));
    wait_len(3);
    shm.set(SCS_SHM_NAME, make_scs(201, 1)); // paused = 1
    wait_len(4);
    assert!(!lock_frames()[3].is_race_on);

    shm.set(SCS_SHM_NAME, make_scs(300, 0));
    wait_len(5);
    shm.set(SCS_SHM_NAME, vec![0u8; 32]); // short SCS buffer while active -> inactive frame!
    wait_len(6);
    assert!(!lock_frames()[5].is_race_on);
    // Inactive short & paused SCS buffers while !active
    std::thread::sleep(Duration::from_millis(8));
    shm.set(SCS_SHM_NAME, make_scs(301, 1));
    std::thread::sleep(Duration::from_millis(8));
    shm.set(SCS_SHM_NAME, make_scs(400, 0));
    wait_len(7);
    shm.remove(SCS_SHM_NAME);
    wait_len(8);
    assert!(!lock_frames()[7].is_race_on);

    // 4. UDP flood coalescing + oversized WSAEMSGSIZE packet + Drop while running!
    let sys_mgr = TelemetryManager::default();
    let udp_dispatches = Arc::new(AtomicUsize::new(0));
    let cnt_cl = Arc::clone(&udp_dispatches);
    sys_mgr.start(
        TelemetrySource::Beamng,
        Some(0),
        Arc::new(move |_| {
            cnt_cl.fetch_add(1, Ordering::Relaxed);
        }),
    )?;
    let b_port = sys_mgr.status().bound_port.ok_or("missing beamng port")?;
    let tx = UdpSocket::bind("127.0.0.1:0")?;
    // Oversized 3000B UDP datagram triggers WSAEMSGSIZE (10040) on 2048B recv buffer without killing worker!
    let _ = tx.send_to(&vec![0xAA; 3_000], ("127.0.0.1", b_port));
    std::thread::sleep(Duration::from_millis(5));
    let mut bng = vec![0u8; 92];
    bng[10] = 2;
    for i in 0..25u8 {
        bng[10] = (i % 6) + 1;
        tx.send_to(&bng, ("127.0.0.1", b_port))?;
    }
    let dl = Instant::now() + Duration::from_millis(300);
    while Instant::now() < dl && sys_mgr.status().packets_received < 25 {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(sys_mgr.status().packets_received, 25);
    assert!(
        udp_dispatches.load(Ordering::Relaxed) < 25,
        "UDP flood was not coalesced"
    );

    // Codemasters & F1 UDP receiver branches
    for (src, pkt) in [
        (TelemetrySource::Codemasters, {
            let mut cm = vec![0u8; 264];
            cm[28..32].copy_from_slice(&20.0f32.to_le_bytes());
            cm
        }),
        (TelemetrySource::F1, {
            let mut f1 = vec![0u8; 29 + 22 * 60 + 3];
            f1[0..2].copy_from_slice(&2024u16.to_le_bytes());
            f1[6] = F1_PACKET_CAR_TELEMETRY;
            f1[19..23].copy_from_slice(&1u32.to_le_bytes());
            f1
        }),
    ] {
        let got = Arc::new(AtomicUsize::new(0));
        let got_cl = Arc::clone(&got);
        sys_mgr.start(
            src,
            Some(0),
            Arc::new(move |_| {
                got_cl.fetch_add(1, Ordering::Relaxed);
            }),
        )?;
        let p = sys_mgr.status().bound_port.ok_or("port")?;
        tx.send_to(&pkt, ("127.0.0.1", p))?;
        let dl2 = Instant::now() + Duration::from_millis(250);
        while Instant::now() < dl2 && got.load(Ordering::Relaxed) == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(got.load(Ordering::Relaxed), 1);
    }
    // Exercise classify_udp_recv_error across Timeout, WSAEMSGSIZE, bounded backoff, and 16-error ExitWorker!
    let mut err_cnt = 0u32;
    let to_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout");
    assert_eq!(
        classify_udp_recv_error(&to_err, &mut err_cnt),
        UdpRecvErrorAction::Timeout
    );
    let msgsize_err = std::io::Error::from_raw_os_error(10040);
    assert_eq!(
        classify_udp_recv_error(&msgsize_err, &mut err_cnt),
        UdpRecvErrorAction::Backoff(Duration::from_millis(1))
    );
    let fatal_io = std::io::Error::new(std::io::ErrorKind::BrokenPipe, "broken");
    for _ in 0..15 {
        assert!(matches!(
            classify_udp_recv_error(&fatal_io, &mut err_cnt),
            UdpRecvErrorAction::Backoff(_)
        ));
    }
    assert_eq!(
        classify_udp_recv_error(&fatal_io, &mut err_cnt),
        UdpRecvErrorAction::ExitWorker
    );

    // Exercise poisoned-mutex recovery in `lock_unpoisoned`
    let pm = Arc::new(Mutex::new(7u32));
    let pm2 = Arc::clone(&pm);
    let _ = std::thread::spawn(move || {
        let _g = pm2.lock();
        #[allow(clippy::panic)]
        {
            std::panic::panic_any("poison");
        }
    })
    .join();
    assert_eq!(*lock_unpoisoned(&pm), 7);

    drop(sys_mgr); // Exercise TelemetryManager::drop while live worker is running!
    mgr.stop();
    Ok(())
}

#[test]
fn models_parsers_f1_state_machine_and_imu_fusion_exhaustive_branches() -> TestResult {
    // 1. TelemetrySource parse/as_str/default_udp_port + finite_float + telemetry_to_output_command branches
    for (alias, expected, port) in [
        ("forza", TelemetrySource::Forza, Some(5300)),
        ("F1", TelemetrySource::F1, Some(20777)),
        ("acc", TelemetrySource::AcAcc, None),
        ("ac_evo", TelemetrySource::AcEvo, None),
        ("beamng", TelemetrySource::Beamng, Some(4444)),
        ("wrc", TelemetrySource::Codemasters, Some(20778)),
        ("ats", TelemetrySource::Scs, None),
    ] {
        assert_eq!(TelemetrySource::parse(alias), Some(expected));
        assert!(!expected.as_str().is_empty());
        assert_eq!(expected.default_udp_port(), port);
    }
    assert!(TelemetrySource::parse("unknown_sim").is_none());
    assert_eq!(finite_float(f32::NAN, f64::INFINITY), 0.0);
    assert_eq!(finite_float(f32::NAN, 42.5), 42.5);
    assert_eq!(clamp_unit(f64::NAN), 0.0);

    // Inactive frame -> triggers off
    let idle_cmd = telemetry_to_output_command(&TelemetryFrame::inactive(TelemetrySource::Forza, "x"));
    assert_eq!(idle_cmd.left_trigger.ok_or("l2")?.mode, TriggerMode::Off);

    // Active TC + ABS + impact > 1.5g without shift_light -> orange ABS lightbar
    let mut race = TelemetryFrame::inactive(TelemetrySource::AcAcc, "ac");
    race.is_race_on = true;
    race.abs_active = true;
    race.tc_active = true;
    race.wheel_slip_front = 0.8;
    race.wheel_slip_rear = 0.9;
    race.impact_g = 3.0;
    let tc_cmd = telemetry_to_output_command(&race);
    assert_eq!(tc_cmd.left_trigger.ok_or("l2")?.mode, TriggerMode::Vibration);
    assert_eq!(tc_cmd.right_trigger.ok_or("r2")?.mode, TriggerMode::Vibration);
    assert_eq!(tc_cmd.lightbar_rgb, Some([255, 165, 0]));

    // Normal cruise (`max_rpm <= 100` branch & cyan lightbar)
    let mut cruise = TelemetryFrame::inactive(TelemetrySource::Scs, "scs");
    cruise.is_race_on = true;
    cruise.max_rpm = 50.0;
    cruise.brake = 0.4;
    let cr_cmd = telemetry_to_output_command(&cruise);
    assert_eq!(cr_cmd.left_trigger.ok_or("l2")?.mode, TriggerMode::Feedback);
    assert_eq!(cr_cmd.right_trigger.ok_or("r2")?.mode, TriggerMode::Feedback);
    assert_eq!(cr_cmd.lightbar_rgb, Some([0, 180, 216]));

    // 2. Forza: invalid len, inactive, 232B Sled, 311B FM7 (reverse=0, neutral=11), 331B FM2023
    assert!(parse_forza_packet(&[0u8; 100]).is_none());
    let fz_off = parse_forza_packet(&vec![0u8; 232]).ok_or("fz_off")?;
    assert!(!fz_off.is_race_on);

    let mut fm7 = vec![0u8; 311];
    fm7[0..4].copy_from_slice(&1i32.to_le_bytes());
    fm7[232 + 74] = 25; // handbrake > 20
    fm7[232 + 75] = 0; // reverse -> -1
    assert_eq!(parse_forza_packet(&fm7).ok_or("fm7")?.gear, -1);
    fm7[232 + 75] = 11; // neutral -> 0
    assert_eq!(parse_forza_packet(&fm7).ok_or("fm7_n")?.gear, 0);

    let mut fm23 = vec![0u8; 331];
    fm23[0..4].copy_from_slice(&1i32.to_le_bytes());
    assert_eq!(
        parse_forza_packet(&fm23).ok_or("fm23")?.format_tag,
        "forza_fm2023_331"
    );

    // 3. F1 2024 & 2026 Packet 7 (CarStatus) + Packet 13 (MotionEx) + Packet 6 (CarTelemetry) state machine
    assert!(parse_f1_header(&[0u8; 10]).is_none());
    let mut bad_hdr = [0u8; 29];
    bad_hdr[0..2].copy_from_slice(&2020u16.to_le_bytes());
    assert!(parse_f1_header(&bad_hdr).is_none());

    let set_f1_hdr = |buf: &mut [u8], fmt: u16, pkt_id: u8, uid: u64, frame: u32, car: u8| {
        buf[0..2].copy_from_slice(&fmt.to_le_bytes());
        buf[6] = pkt_id;
        buf[7..15].copy_from_slice(&uid.to_le_bytes());
        buf[19..23].copy_from_slice(&frame.to_le_bytes());
        buf[27] = car;
    };

    let mut f1 = F1TelemetryAssembler::default();
    // Unknown packet ID 2 -> None
    let mut unk = vec![0u8; 64];
    set_f1_hdr(&mut unk, 2026, 2, 0xABCD, 100, 0);
    assert!(f1.ingest(&unk).is_none());

    // MotionEx before any CarTelemetry -> caches slip, returns None
    let mut mex = vec![0u8; F1_HEADER_LEN + 96];
    set_f1_hdr(&mut mex, 2026, F1_PACKET_MOTION_EX, 0xABCD, 100, 0);
    mex[F1_HEADER_LEN + 64..F1_HEADER_LEN + 68].copy_from_slice(&0.8f32.to_le_bytes()); // RL
    mex[F1_HEADER_LEN + 68..F1_HEADER_LEN + 72].copy_from_slice(&0.8f32.to_le_bytes()); // RR
    mex[F1_HEADER_LEN + 72..F1_HEADER_LEN + 76].copy_from_slice(&0.8f32.to_le_bytes()); // FL
    mex[F1_HEADER_LEN + 76..F1_HEADER_LEN + 80].copy_from_slice(&0.8f32.to_le_bytes()); // FR
    assert!(f1.ingest(&mex).is_none());

    // F1 2026 CarStatus (24 cars * 59B): unpaused with max_rpm = 15000 -> updates max_rpm, returns None
    let mut st26 = vec![0u8; F1_HEADER_LEN + 24 * 59];
    set_f1_hdr(&mut st26, 2026, F1_PACKET_CAR_STATUS, 0xABCD, 100, 0);
    st26[F1_HEADER_LEN + 17..F1_HEADER_LEN + 19].copy_from_slice(&15_000u16.to_le_bytes());
    assert!(f1.ingest(&st26).is_none());

    // F1 2026 CarTelemetry (24 cars * 59B + 3): fuses cached slip + 15000 max_rpm!
    let mut tel26 = vec![0u8; F1_HEADER_LEN + 24 * 59 + 3];
    set_f1_hdr(&mut tel26, 2026, F1_PACKET_CAR_TELEMETRY, 0xABCD, 101, 0);
    tel26[F1_HEADER_LEN + 2..F1_HEADER_LEN + 6].copy_from_slice(&0.8f32.to_le_bytes()); // throttle
    tel26[F1_HEADER_LEN + 10..F1_HEADER_LEN + 14].copy_from_slice(&0.8f32.to_le_bytes()); // brake
    let fused = f1.ingest(&tel26).ok_or("f1_2026_telem")?;
    assert_eq!(fused.max_rpm, 15_000.0);
    assert!(fused.abs_active && fused.tc_active);

    // Out-of-order frame 99 (back = 2 <= 60 jitter window) -> rejected!
    set_f1_hdr(&mut tel26, 2026, F1_PACKET_CAR_TELEMETRY, 0xABCD, 99, 0);
    assert!(f1.ingest(&tel26).is_none());

    // MotionEx on frame 102 updates last_frame in-place!
    set_f1_hdr(&mut mex, 2026, F1_PACKET_MOTION_EX, 0xABCD, 102, 0);
    assert!(f1.ingest(&mex).is_some());

    // MotionEx with stale gap (> 5 frames ahead of last telemetry 101, e.g. frame 110) -> clears last_frame & returns None
    set_f1_hdr(&mut mex, 2026, F1_PACKET_MOTION_EX, 0xABCD, 110, 0);
    assert!(f1.ingest(&mex).is_none());

    // CarTelemetry at frame 120 (> 5 frames after slip_frame 110) -> expires stale slip to 0!
    set_f1_hdr(&mut tel26, 2026, F1_PACKET_CAR_TELEMETRY, 0xABCD, 120, 0);
    let expired_slip = f1.ingest(&tel26).ok_or("expired_slip")?;
    assert_eq!(expired_slip.wheel_slip_front, 0.0);

    // Large backward frame jump (> 60, e.g. flashback/restart to frame 10) resyncs cleanly!
    set_f1_hdr(&mut tel26, 2026, F1_PACKET_CAR_TELEMETRY, 0xABCD, 10, 0);
    assert!(f1.ingest(&tel26).is_some());

    // CarStatus with network_paused = 1 -> emits inactive frame, and subsequent CarTelemetry also emits inactive!
    st26[F1_HEADER_LEN + 58] = 1; // 2026 paused_off = 58
    set_f1_hdr(&mut st26, 2026, F1_PACKET_CAR_STATUS, 0xABCD, 11, 0);
    assert!(!f1.ingest(&st26).ok_or("paused_status")?.is_race_on);
    set_f1_hdr(&mut tel26, 2026, F1_PACKET_CAR_TELEMETRY, 0xABCD, 12, 0);
    assert!(!f1.ingest(&tel26).ok_or("paused_telem")?.is_race_on);
    f1.reset();

    // 4. AC, BeamNG, Codemasters, SCS edge branches
    assert!(parse_ac_physics(&[0u8; 100], TelemetrySource::AcAcc).is_none());
    let mut ac800 = vec![0u8; 800];
    ac800[0..4].copy_from_slice(&1i32.to_le_bytes());
    ac800[784..788].copy_from_slice(&0.5f32.to_le_bytes());
    ac800[788..792].copy_from_slice(&0.7f32.to_le_bytes());
    ac800[792..796].copy_from_slice(&0.6f32.to_le_bytes());
    ac800[796..800].copy_from_slice(&0.4f32.to_le_bytes());
    let ac_evo = parse_ac_physics(&ac800, TelemetrySource::AcEvo).ok_or("ac_evo")?;
    assert_eq!(ac_evo.format_tag, "ac_evo_shm");

    assert!(parse_beamng_outgauge(&[0u8; 50]).is_none());
    assert!(parse_codemasters_udp(&[0u8; 100]).is_none());
    let mut cm_rev = vec![0u8; 264];
    cm_rev[100..104].copy_from_slice(&15.0f32.to_le_bytes()); // wheel speed > 0.5 while car speed = 0
    cm_rev[132..136].copy_from_slice(&10.0f32.to_le_bytes()); // gear 10 -> reverse -1
    assert_eq!(parse_codemasters_udp(&cm_rev).ok_or("cm_rev")?.gear, -1);
    cm_rev[132..136].copy_from_slice(&0.0f32.to_le_bytes()); // neutral 0
    assert_eq!(parse_codemasters_udp(&cm_rev).ok_or("cm_n")?.gear, 0);

    assert!(parse_scs_telemetry(&[0u8; 500]).is_none());
    let mut scs_min = vec![0u8; 1640]; // < 1904 branch + retarder_steps==0 && retarder_brake>0 + air_warn + motor_brake
    scs_min[0] = 1;
    scs_min[52..56].copy_from_slice(&99u32.to_le_bytes()); // generic scs_shm
    scs_min[108..112].copy_from_slice(&3u32.to_le_bytes()); // retarder_brake > 0 with steps == 0
    scs_min[1567] = 1; // motor_brake
    scs_min[1568] = 1; // air_warn
    let scs_f = parse_scs_telemetry(&scs_min).ok_or("scs_min")?;
    assert_eq!(scs_f.format_tag, "scs_shm");
    assert!((scs_f.abs_vibration - 0.40).abs() < 1e-6);

    // 5. IMU fusion edge guards (`MahonyAhrs`, `StationaryGyroDriftEstimator`, `OneEuroFilter3`, `apply_gyro_gate_and_deadzone`)
    let q_def = Quaternion::default();
    assert_eq!(q_def.to_euler_deg().roll_deg, 0.0);
    let mut ahrs = MahonyAhrs::default();
    assert_eq!(ahrs.update([0.0, 0.0, 1.0], [10.0, 0.0, 0.0], 0.9), q_def); // dt > 0.5 rejected
    let _ = ahrs.update([0.0, 0.0, 0.0], [45.0, 0.0, 0.0], 0.01); // zero accel -> pure gyro integration
    ahrs.reset();
    assert_eq!(ahrs.quaternion(), q_def);

    let mut drift = StationaryGyroDriftEstimator::default();
    assert_eq!(drift.update_and_correct([0.0, 0.0, 1.0], [f64::NAN, 0.0, 0.0]), [0.0; 3]);
    let _ = drift.update_and_correct([f64::NAN, 0.0, 1.0], [0.1, 0.0, 0.0]);
    for _ in 0..60 {
        let _ = drift.update_and_correct([0.0, 0.0, 1.0], [0.2, -0.1, 0.05]);
    }
    assert!(drift.bias_dps()[0] > 0.05);
    drift.reset();
    assert_eq!(drift.bias_dps(), [0.0; 3]);

    let mut euro = OneEuroFilter3::default();
    assert_eq!(euro.filter([f64::NAN, 0.0, 0.0], 0.01)[0], 0.0);
    let _ = euro.filter([-1e307, 0.0, 0.0], 0.01);
    // Overflow dx (`1e307 - (-1e307)` / `1e-5` -> Inf) must return prev without poisoning state!
    let prev_safe = euro.filter([1e307, 0.0, 0.0], 1e-5);
    assert!(prev_safe[0].is_finite());
    euro.reset();

    let bad_cfg = ImuFilterConfig {
        gyro_deadzone_dps: f64::INFINITY,
        gyro_tare_bias_dps: [-1e308, f64::NAN, 0.0],
        ..ImuFilterConfig::default()
    };
    let gated_overflow = apply_gyro_gate_and_deadzone([1e308, f64::INFINITY, -0.0], true, &bad_cfg);
    assert_eq!(gated_overflow, [0.0, 0.0, 0.0]);
    Ok(())
}

#[test]
fn dsu_server_unwrapper_battery_ttl_eviction_ipv6_gates_and_bad_crc() -> TestResult {
    // 1. SensorTimestampUnwrapper branches
    let mut uw = SensorTimestampUnwrapper::default();
    assert_eq!(uw.unwrap_us(30_000_000), 10_000_000);
    assert_eq!(uw.unwrap_us(30_000_000), 10_000_000); // duplicate delta == 0
    assert_eq!(uw.unwrap_us(29_997_000), 10_000_000); // small <=1s backward jitter ignored
    // Large >1s backward jump (hardware counter reset to 3_000) monotonically advances by nominal 4_000 us!
    assert_eq!(uw.unwrap_us(3_000), 10_004_000);
    let before_disc = uw.unwrap_us(9_000);
    assert_eq!(before_disc, 10_006_000);
    uw.on_disconnect();
    let after_reconn = uw.unwrap_us(600);
    assert!(after_reconn > before_disc);
    uw.reset();
    assert_eq!(uw.unwrap_us(600), 200);

    // 2. encode_dsu_battery all branches
    let mut st = InputState::default();
    assert_eq!(encode_dsu_battery(&st, false), 0x00);
    st.battery_status = BatteryStatus::Error;
    assert_eq!(encode_dsu_battery(&st, true), 0x00);
    st.battery_status = BatteryStatus::Charging;
    assert_eq!(encode_dsu_battery(&st, true), 0xEE);
    st.battery_status = BatteryStatus::Full;
    st.usb_power = true;
    assert_eq!(encode_dsu_battery(&st, true), 0xEF);
    st.usb_power = false;
    assert_eq!(encode_dsu_battery(&st, true), 0x05);
    st.battery_status = BatteryStatus::Discharging;
    for (pct, code) in [(5, 0x01), (25, 0x02), (50, 0x03), (80, 0x04), (95, 0x05)] {
        st.battery_percent = pct;
        assert_eq!(encode_dsu_battery(&st, true), code);
    }

    // 3. Packet builder/parser error branches + disconnected / BT / D-pad / button combinations
    assert!(build_dsu_packet(DSU_MSG_VERSION, &vec![0u8; 70_000], DSU_DEFAULT_SERVER_ID).is_err());
    assert!(parse_dsu_client_packet(&[0u8; 10]).is_err());
    assert!(parse_dsu_client_packet(&[0u8; 20]).is_err()); // bad magic
    let mut bad_ver = build_dsu_client_pkt(DSU_MSG_VERSION, &[]);
    bad_ver[4..6].copy_from_slice(&999u16.to_le_bytes());
    assert!(parse_dsu_client_packet(&bad_ver).is_err());
    let mut bad_len = build_dsu_client_pkt(DSU_MSG_VERSION, &[]);
    bad_len[6..8].copy_from_slice(&2u16.to_le_bytes()); // payload_len < 4
    assert!(parse_dsu_client_packet(&bad_len).is_err());
    let mut bad_crc = build_dsu_client_pkt(DSU_MSG_VERSION, &[]);
    bad_crc[19] ^= 0xFF;
    assert!(parse_dsu_client_packet(&bad_crc).is_err());

    let disc_port = build_port_info_packet(1, false, ConnectionMode::Usb, &st, DSU_DEFAULT_SERVER_ID)?;
    assert_eq!(disc_port[21], 0);
    let bt_port = build_port_info_packet(2, true, ConnectionMode::Bluetooth, &st, DSU_DEFAULT_SERVER_ID)?;
    assert_eq!(bt_port[23], 2);

    let disc_pad = build_pad_data_packet(&DsuPadFrame {
        slot_id: 1,
        connected: false,
        mode: ConnectionMode::Bluetooth,
        state: &st,
        packet_counter: 1,
        timestamp_us: 0,
        accel_g: [f64::NAN; 3],
        gyro_dps: [f64::INFINITY; 3],
        server_id: DSU_DEFAULT_SERVER_ID,
    })?;
    assert_eq!(disc_pad.len(), DSU_PAD_DATA_PACKET_SIZE);

    let bt_full_state = InputState {
        dpad: 5,
        buttons_0: 0xF0,
        buttons_1: 0xFF,
        buttons_2: 0x03,
        ..InputState::default()
    };
    let bt_pad = build_pad_data_packet(&DsuPadFrame {
        slot_id: 3,
        connected: true,
        mode: ConnectionMode::Bluetooth,
        state: &bt_full_state,
        packet_counter: 9,
        timestamp_us: 500,
        accel_g: [f64::NAN, 0.0, 1.0],
        gyro_dps: [1e-42, 5.0, -5.0],
        server_id: DSU_DEFAULT_SERVER_ID,
    })?;
    assert_eq!(bt_pad.len(), DSU_PAD_DATA_PACKET_SIZE);

    // 4. DsuServer with ManualClock: TTL eviction after 16-client saturation, MAC & all-slot subscribe,
    // TouchpadTouch & EdgePaddle gates + 1-Euro + disconnect reset, bad CRC counter, IPv6 ::1 bind!
    let clock = ManualClock::new();
    let srv = DsuServer::default();
    // Push while server is stopped (`tx_socket == None`)
    srv.push_slot_input(0, &InputState::default(), true, ConnectionMode::Usb, None);
    drop(srv);

    let srv = DsuServer::with_clock(Arc::clone(&clock) as Arc<dyn TelemetryClock>);
    srv.set_slot_gyro_tare(99, [1.0; 3]); // out-of-bounds ignored
    srv.set_slot_gyro_tare(0, [f64::NAN, -0.0, 1.0]);
    let port = srv.start("127.0.0.1", 0)?;

    // Send 1 bad CRC packet, 1 oversized WSAEMSGSIZE packet, invalid PORTS_INFO count/slot, short PAD_DATA, and unknown msg_type
    let cli0 = UdpSocket::bind("127.0.0.1:0")?;
    cli0.set_read_timeout(Some(Duration::from_millis(200)))?;
    let _ = cli0.send_to(&vec![0xCC; 2_048], ("127.0.0.1", port));
    cli0.send_to(&bad_crc, ("127.0.0.1", port))?;
    cli0.send_to(b"INVALID_DSU_MAGIC_24BYTE", ("127.0.0.1", port))?;
    cli0.send_to(&build_dsu_client_pkt(DSU_MSG_VERSION, &[]), ("127.0.0.1", port))?;
    let mut rx0 = [0u8; 256];
    let _ = cli0.recv_from(&mut rx0)?;
    cli0.send_to(
        &build_dsu_client_pkt(0x0010_0001, &[5, 0, 0, 0, 0, 1, 2, 3, 4]),
        ("127.0.0.1", port),
    )?; // count=5 > 4 ignored
    cli0.send_to(
        &build_dsu_client_pkt(0x0010_0001, &[1, 0, 0, 0, 9]),
        ("127.0.0.1", port),
    )?; // slot 9 >= 4 ignored
    cli0.send_to(&build_dsu_client_pkt(DSU_MSG_PAD_DATA, &[0, 0, 0, 0]), ("127.0.0.1", port))?; // < 8B ignored
    cli0.send_to(&build_dsu_client_pkt(0x0010_0099, &[1, 2, 3, 4]), ("127.0.0.1", port))?;

    // Saturate DSU_MAX_CLIENTS_PER_IP (16) with valid subscribers, verify 17th is capped, then advance
    // ManualClock by 11s -> TTL evicts all 16 -> 17th client is immediately admitted!
    let mut subs = Vec::with_capacity(16);
    let mut rx = [0u8; 256];
    for i in 0..16 {
        let s = UdpSocket::bind("127.0.0.1:0")?;
        s.set_read_timeout(Some(Duration::from_millis(200)))?;
        let payload = if i == 0 {
            // flags=0 -> subscribe all 4 slots!
            [0u8; 8]
        } else if i == 1 {
            // flags=0x02 -> subscribe by virtual MAC for slot 2!
            let mut p = [0u8; 8];
            p[0] = 0x02;
            p[2..8].copy_from_slice(&DSU_VIRTUAL_SLOT_MACS[2]);
            p
        } else {
            [0x01, 0, 0, 0, 0, 0, 0, 0]
        };
        s.send_to(&build_dsu_client_pkt(DSU_MSG_PAD_DATA, &payload), ("127.0.0.1", port))?;
        let expected_initial_replies = if i == 0 { 4 } else { 1 };
        for _ in 0..expected_initial_replies {
            let _ = s.recv_from(&mut rx)?;
        }
        subs.push(s);
    }
    // Re-subscribe from subs[1] to exercise existing-subscriber mask merge branch
    subs[1].send_to(
        &build_dsu_client_pkt(DSU_MSG_PAD_DATA, &[0x01, 0, 0, 0, 0, 0, 0, 0]),
        ("127.0.0.1", port),
    )?;
    let _ = subs[1].recv_from(&mut rx)?;
    assert_eq!(srv.status().active_clients, 16);
    assert_eq!(srv.status().bad_crc_dropped, 1);

    // 17th client rejected while 16 are live
    let cli17 = UdpSocket::bind("127.0.0.1:0")?;
    cli17.set_read_timeout(Some(Duration::from_millis(40)))?;
    cli17.send_to(
        &build_dsu_client_pkt(DSU_MSG_PAD_DATA, &[0x01, 0, 0, 0, 0, 0, 0, 0]),
        ("127.0.0.1", port),
    )?;
    assert!(cli17.recv_from(&mut rx).is_err());

    // Partial expiry: advance clock 5s, refresh subs[0], advance another 6s -> 15 expire while subs[0] stays (`*cnt > 0`)!
    clock.advance(Duration::from_secs(5));
    subs[0].send_to(
        &build_dsu_client_pkt(DSU_MSG_PAD_DATA, &[0x01, 0, 0, 0, 0, 0, 0, 0]),
        ("127.0.0.1", port),
    )?;
    let _ = subs[0].recv_from(&mut rx)?;
    clock.advance(Duration::from_secs(6));
    assert_eq!(srv.status().active_clients, 1);

    // Advance virtual clock another 6s -> last subscriber expires too (`*cnt == 0`), admitting cli17!
    clock.advance(Duration::from_secs(6));
    assert_eq!(srv.status().active_clients, 0);
    cli17.set_read_timeout(Some(Duration::from_millis(250)))?;
    cli17.send_to(
        &build_dsu_client_pkt(DSU_MSG_PAD_DATA, &[0x01, 0, 0, 0, 0, 0, 0, 0]),
        ("127.0.0.1", port),
    )?;
    let (n17, _) = cli17.recv_from(&mut rx)?;
    assert_eq!(n17, DSU_PAD_DATA_PACKET_SIZE);
    assert_eq!(srv.status().active_clients, 1);

    // Exercise TouchpadTouch & EdgePaddle gates + 1-Euro filter + disconnect reset!
    for (gate, active_state) in [
        (
            GyroActivationGate::TouchpadTouch,
            InputState {
                touch_1: TouchPoint {
                    active: true,
                    ..TouchPoint::default()
                },
                gyro: [80, 0, 0],
                ..InputState::default()
            },
        ),
        (
            GyroActivationGate::EdgePaddle,
            InputState {
                buttons_2: 0x40,
                gyro: [80, 0, 0],
                ..InputState::default()
            },
        ),
    ] {
        srv.set_filter_config(ImuFilterConfig {
            drift_calibration: true,
            one_euro_filter: true,
            activation_gate: gate,
            gyro_deadzone_dps: 0.5,
            gyro_tare_bias_dps: [0.0; 3],
        });
        srv.push_slot_input(0, &InputState::default(), true, ConnectionMode::Usb, None);
        let _ = cli17.recv_from(&mut rx)?;
        srv.push_slot_input(0, &active_state, true, ConnectionMode::Usb, None);
        let _ = cli17.recv_from(&mut rx)?;
    }
    // Disconnect push resets filter & sends disconnected frame
    srv.push_slot_input(0, &InputState::default(), false, ConnectionMode::Usb, None);
    let _ = cli17.recv_from(&mut rx)?;
    srv.push_slot_input(99, &InputState::default(), false, ConnectionMode::Usb, None); // slot >= 4 ignored

    // TouchpadTouch via touch_0 + IPv6 "[::1]" bind test + Drop while running!
    srv.set_filter_config(ImuFilterConfig {
        activation_gate: GyroActivationGate::TouchpadTouch,
        ..ImuFilterConfig::default()
    });
    srv.push_slot_input(
        0,
        &InputState {
            touch_0: TouchPoint {
                active: true,
                ..TouchPoint::default()
            },
            ..InputState::default()
        },
        true,
        ConnectionMode::Usb,
        None,
    );
    if let Ok(v6_port) = srv.start("[::1]", 0) {
        assert!(v6_port > 0);
        if let Ok(v6_cli) = UdpSocket::bind("[::1]:0") {
            let _ = v6_cli.send_to(
                &build_dsu_client_pkt(DSU_MSG_VERSION, &[]),
                ("[::1]", v6_port),
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    drop(srv); // Exercise DsuServer::drop while running!
    Ok(())
}
