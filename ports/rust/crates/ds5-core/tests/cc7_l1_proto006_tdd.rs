use std::error::Error;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ds5_audio::LiveSinkMode;
use ds5_core::health_bench::ActuatorBenchStep;
use ds5_core::{EngineCommand, EngineConfig, EngineHandle, EngineRuntime, PrioritySource};
use ds5_protocol::constants::{LedBrightness, valid_flag0};
use ds5_protocol::reports::OutputCommand;
use ds5_telemetry::{TelemetryFrame, TelemetrySource};
use ds5_transport::{ConnectionMode, MockTransport};

type TestResult = Result<(), Box<dyn Error>>;

fn wait_for_snapshot(
    handle: &EngineHandle,
    pred: impl Fn(&ds5_core::EngineSnapshot) -> bool,
) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if pred(&handle.snapshot()) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    pred(&handle.snapshot())
}

#[test]
fn tdd_proto_006_rumble_stop_transition_and_live_vcm_exclusivity() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let transport = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let cfg = EngineConfig {
        data_dir: Some(tmp.path().to_path_buf()),
        ..EngineConfig::default()
    };

    let mut rt = EngineRuntime::start(Arc::clone(&transport) as _, cfg, None, None)?;
    let handle = rt.handle();

    // 1. Activate HID rumble (140, 90) -> must assert HAPTICS_SELECT (0x02) with motor bytes [90, 140].
    let mut rumble_on = OutputCommand::new();
    rumble_on.motor_left = 140;
    rumble_on.motor_right = 90;
    rumble_on.enable_rumble = true;
    rumble_on.lightbar_rgb = Some([10, 20, 30]);
    handle.request(|reply| EngineCommand::ApplyManualCommand {
        source: PrioritySource::ManualLab,
        command: Box::new(rumble_on),
        label: "rumble_on".into(),
        ttl_s: None,
        restore_previous: false,
        reply: Some(reply),
    })?;

    let after_on = transport.sent_reports();
    let last_on = after_on.last().ok_or("missing rumble_on report")?;
    assert_eq!(last_on.raw_bytes[1] & valid_flag0::HAPTICS_SELECT, valid_flag0::HAPTICS_SELECT);
    assert_eq!(last_on.raw_bytes[3], 90);
    assert_eq!(last_on.raw_bytes[4], 140);

    // 2. Transition to (0, 0) with enable_rumble=false (e.g. Pro Overview 0-0 apply) MUST emit a one-shot
    //    HID stop-rumble report (valid_flag0::HAPTICS_SELECT asserted with motor bytes [0, 0])!
    let prev_seq = last_on.sequence;
    let mut zero_cmd = OutputCommand::new();
    zero_cmd.motor_left = 0;
    zero_cmd.motor_right = 0;
    zero_cmd.enable_rumble = false;
    zero_cmd.lightbar_rgb = Some([10, 20, 31]);
    handle.request(|reply| EngineCommand::ApplyManualCommand {
        source: PrioritySource::ManualLab,
        command: Box::new(zero_cmd),
        label: "overview_zero".into(),
        ttl_s: None,
        restore_previous: false,
        reply: Some(reply),
    })?;

    let after_zero: Vec<_> = transport
        .sent_reports()
        .into_iter()
        .filter(|r| r.sequence > prev_seq)
        .collect();
    assert!(
        !after_zero.is_empty(),
        "PROTO-006: transitioning from active rumble to (0,0) emitted zero HID reports"
    );
    assert!(
        after_zero.iter().any(|r| {
            (r.raw_bytes[1] & valid_flag0::HAPTICS_SELECT) != 0
                && r.raw_bytes[3] == 0
                && r.raw_bytes[4] == 0
        }),
        "PROTO-006: transition to (0,0) failed to assert valid_flag0::HAPTICS_SELECT stop-rumble update on wire"
    );

    // 3. Subsequent non-rumble report while motors remain (0, 0) MUST NOT keep HAPTICS_SELECT (0x02) latched!
    let seq_before_idle = transport
        .sent_reports()
        .last()
        .map_or(0, |r| r.sequence);
    let mut led_only = OutputCommand::new();
    led_only.lightbar_rgb = Some([40, 80, 160]);
    led_only.led_brightness = LedBrightness::Medium;
    led_only.explicit_led_brightness = true;
    handle.request(|reply| EngineCommand::ApplyManualCommand {
        source: PrioritySource::ManualLab,
        command: Box::new(led_only),
        label: "idle_led_change".into(),
        ttl_s: None,
        restore_previous: false,
        reply: Some(reply),
    })?;
    let idle_reports: Vec<_> = transport
        .sent_reports()
        .into_iter()
        .filter(|r| r.sequence > seq_before_idle)
        .collect();
    let last_idle = idle_reports.last().ok_or("missing idle_led_change report")?;
    assert_eq!(
        last_idle.raw_bytes[1] & valid_flag0::HAPTICS_SELECT,
        0,
        "PROTO-006: HAPTICS_SELECT (0x02) remained latched on subsequent idle report"
    );

    // 4. Bench RumbleLeft -> Bench L2Soft transition AND PanicReset MUST emit one-shot stop-rumble!
    handle.send(EngineCommand::RunActuatorBench {
        step: ActuatorBenchStep::RumbleLeft,
    })?;
    std::thread::sleep(Duration::from_millis(30));
    let seq_bench_on = transport.sent_reports().last().map_or(0, |r| r.sequence);
    handle.send(EngineCommand::RunActuatorBench {
        step: ActuatorBenchStep::L2Soft,
    })?;
    std::thread::sleep(Duration::from_millis(30));
    let bench_stop: Vec<_> = transport
        .sent_reports()
        .into_iter()
        .filter(|r| r.sequence > seq_bench_on)
        .collect();
    assert!(
        bench_stop.iter().any(|r| {
            (r.raw_bytes[1] & valid_flag0::HAPTICS_SELECT) != 0
                && r.raw_bytes[3] == 0
                && r.raw_bytes[4] == 0
        }),
        "PROTO-006: Bench RumbleLeft -> L2Soft trigger-only step failed to stop spinning rumble motor"
    );

    // Telemetry active rumble -> telemetry pause (is_race_on = false) MUST emit stop-rumble!
    let mut active_telem = TelemetryFrame::inactive(TelemetrySource::Forza, "forza_sled");
    active_telem.is_race_on = true;
    active_telem.kerb_vibration = 0.8;
    handle.send(EngineCommand::InjectTelemetryFrame {
        frame: active_telem,
    })?;
    std::thread::sleep(Duration::from_millis(30));
    let seq_telem_on = transport.sent_reports().last().map_or(0, |r| r.sequence);
    handle.send(EngineCommand::InjectTelemetryFrame {
        frame: TelemetryFrame::inactive(TelemetrySource::Forza, "forza_sled"),
    })?;
    std::thread::sleep(Duration::from_millis(30));
    let telem_pause_reports: Vec<_> = transport
        .sent_reports()
        .into_iter()
        .filter(|r| r.sequence > seq_telem_on)
        .collect();
    assert!(
        telem_pause_reports.iter().any(|r| {
            (r.raw_bytes[1] & valid_flag0::HAPTICS_SELECT) != 0
                && r.raw_bytes[3] == 0
                && r.raw_bytes[4] == 0
        }),
        "PROTO-006: Telemetry pause (is_race_on=false) failed to emit stop-rumble"
    );

    // 5. While LiveHapticsWorker is actively streaming VCM PCM audio, HID reports MUST NOT assert HAPTICS_SELECT (0x02)!
    handle.request(|reply| EngineCommand::StartHaptics {
        mode: LiveSinkMode::Mock,
        reply: Some(reply),
    })?;
    assert!(wait_for_snapshot(&handle, |s| s.haptics_status.running));
    let seq_vcm_start = transport.sent_reports().last().map_or(0, |r| r.sequence);

    let mut vcm_rumble = OutputCommand::new();
    vcm_rumble.motor_left = 150;
    vcm_rumble.motor_right = 110;
    vcm_rumble.enable_rumble = true;
    vcm_rumble.lightbar_rgb = Some([200, 100, 50]);
    handle.request(|reply| EngineCommand::ApplyManualCommand {
        source: PrioritySource::ManualLab,
        command: Box::new(vcm_rumble),
        label: "vcm_active_rumble".into(),
        ttl_s: None,
        restore_previous: false,
        reply: Some(reply),
    })?;
    let vcm_reports: Vec<_> = transport
        .sent_reports()
        .into_iter()
        .filter(|r| r.sequence > seq_vcm_start)
        .collect();
    let last_vcm = vcm_reports.last().ok_or("missing vcm_active_rumble report")?;
    assert_eq!(
        last_vcm.raw_bytes[1] & valid_flag0::HAPTICS_SELECT,
        0,
        "PROTO-006: HAPTICS_SELECT (0x02) asserted on HID wire while LiveHapticsWorker VCM audio was active"
    );

    handle.send(EngineCommand::StopHaptics)?;
    let _ = wait_for_snapshot(&handle, |s| !s.haptics_status.running);
    rt.stop();
    Ok(())
}
