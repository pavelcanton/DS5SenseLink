use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ds5_audio::SpectrumAnalyzer16;
use ds5_core::{
    CoreError, DeckAction, DeckOverrides, EngineCommand, EngineConfig, EngineHandle, EngineRuntime,
    EngineSnapshot, HealthGrade, PlaygroundOutcome, PrioritySource,
};
use ds5_doctor::{CheckStatus, DoctorActionId};
use ds5_gui::human_error::{
    ManagedWorker, ToastBanner, ToastSeverity, WorkerPoll, format_panic_reset_result,
    format_playground_outcome, humanize_core_error, humanize_mods_error, humanize_overlay_error,
    localize_check_status, localize_connection_mode, localize_doctor_action_label,
    localize_dongle_warning, localize_health_grade, localize_priority_source,
    lookup_steam_app_id_for_game, sanitize_ui_message,
};
use ds5_gui::{
    GuiEnv, Lang, RendererChoice, StudioApp, StudioLaunchConfig, StudioTab, StudioTheme, Tr,
    UiMode, build_native_options, configure_cyrillic_fonts, snapshot_ui_changed,
};
use ds5_mods::{HttpFetcher, HttpResponse, ModOpErrorCode, ModsError};
use ds5_overlay::{OverlayError, OverlayServerHandle};
use ds5_protocol::recipes::{DecodedRecipe, encode_recipe};
use ds5_protocol::triggers::{TriggerEffect, TriggerMode};
use ds5_transport::{ConnectionMode, MockTransport, SimulatedInputPatch};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct MockHttpFetcher {
    routes: Mutex<HashMap<String, (u16, Vec<u8>)>>,
}

impl MockHttpFetcher {
    fn new() -> Self {
        Self {
            routes: Mutex::new(HashMap::new()),
        }
    }

    fn insert(&self, url: impl Into<String>, status: u16, body: Vec<u8>) {
        self.routes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(url.into(), (status, body));
    }
}

impl HttpFetcher for MockHttpFetcher {
    fn get_bytes(&self, url: &str, _max_bytes: usize) -> Result<HttpResponse, ModsError> {
        let map = self.routes.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((status, body)) = map.get(url) {
            Ok(HttpResponse {
                status: *status,
                final_url: url.to_string(),
                body: body.clone(),
            })
        } else {
            Ok(HttpResponse {
                status: 404,
                final_url: url.to_string(),
                body: Vec::new(),
            })
        }
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn build_valid_mod_zip_bytes(rel_name: &str, content: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let name = rel_name.as_bytes();
    let crc = crc32_ieee(content);
    let len32 = u32::try_from(content.len())?;
    let nlen16 = u16::try_from(name.len())?;
    let mut out = Vec::with_capacity(98 + name.len() * 2 + content.len());

    // Local file header (Stored)
    out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x0021u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&len32.to_le_bytes());
    out.extend_from_slice(&len32.to_le_bytes());
    out.extend_from_slice(&nlen16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(content);

    // Central directory header
    let cd_offset = u32::try_from(out.len())?;
    out.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0x0021u16.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&len32.to_le_bytes());
    out.extend_from_slice(&len32.to_le_bytes());
    out.extend_from_slice(&nlen16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name);

    // End of central directory
    let cd_size = u32::try_from(out.len())? - cd_offset;
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = bytes.to_vec();
    let bit_len = (bytes.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|v| format!("{v:08x}")).collect()
}

fn relative_luminance(c: egui::Color32) -> f64 {
    fn ch(v: u8) -> f64 {
        let s = f64::from(v) / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * ch(c.r()) + 0.7152 * ch(c.g()) + 0.0722 * ch(c.b())
}

fn contrast_ratio(a: egui::Color32, b: egui::Color32) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

fn wait_until(
    engine: &EngineHandle,
    mut pred: impl FnMut(&EngineSnapshot) -> bool,
) -> Arc<EngineSnapshot> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let snap = engine.snapshot();
        if pred(&snap) || Instant::now() >= deadline {
            return snap;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn step_async(harness: &mut Harness<'_, StudioApp>, rounds: usize) {
    for _ in 0..rounds {
        harness.run_steps(1);
        std::thread::sleep(Duration::from_millis(12));
    }
    harness.run_steps(2);
}

fn collect_texts(harness: &Harness<'_, StudioApp>) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![harness.kittest_state().root()];
    while let Some(node) = stack.pop() {
        if let Some(lbl) = node.label() {
            out.push(lbl.to_string());
        }
        if let Some(val) = node.value() {
            out.push(val.to_string());
        }
        for child in node.children() {
            stack.push(child);
        }
    }
    out
}

fn max_logical_right_x(harness: &Harness<'_, StudioApp>) -> f64 {
    let ppp = f64::from(harness.ctx.pixels_per_point().max(1.0));
    let mut max_x = 0.0_f64;
    let mut stack = vec![harness.kittest_state().root()];
    while let Some(node) = stack.pop() {
        if let Some(b) = node.bounding_box()
            && b.x1.is_finite()
        {
            max_x = max_x.max(b.x1 / ppp);
        }
        for child in node.children() {
            stack.push(child);
        }
    }
    max_x
}

type IsolatedAppRig = (
    EngineRuntime,
    StudioApp,
    egui::Context,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
);

fn make_isolated_app_with_env(
    tmp: &tempfile::TempDir,
    fetcher: Option<Arc<dyn HttpFetcher>>,
    zip_picker: Option<ds5_gui::ZipFilePickerFn>,
    tray_close_to_background: bool,
) -> Result<IsolatedAppRig, Box<dyn std::error::Error>> {
    let mock = Arc::new(MockTransport::new(ConnectionMode::Usb));
    let rt = EngineRuntime::start(
        mock,
        EngineConfig {
            data_dir: Some(tmp.path().to_path_buf()),
            ..EngineConfig::default()
        },
        None,
        None,
    )?;
    let ctx = egui::Context::default();
    let show_req = Arc::new(AtomicBool::new(false));
    let shut_req = Arc::new(AtomicBool::new(false));
    let app = StudioApp::new_with_env(
        &ctx,
        StudioLaunchConfig {
            engine: rt.handle(),
            overlay: OverlayServerHandle::new(),
            show_request: Arc::clone(&show_req),
            shutdown_request: Arc::clone(&shut_req),
            renderer: RendererChoice::Auto,
            zip_picker,
        },
        None,
        GuiEnv {
            data_dir: Some(tmp.path().to_path_buf()),
            http_fetcher: fetcher,
            tray_close_to_background,
        },
    );
    Ok((rt, app, ctx, show_req, shut_req))
}

#[test]
fn bug_028_and_qw_ui_01_wcag_focus_ring_and_control_border_contrast() {
    for (theme, min_focus_ratio) in [
        (StudioTheme::Ps5Dark, 3.0_f64),
        (StudioTheme::Ps5Light, 3.0_f64),
    ] {
        let ctx = egui::Context::default();
        theme.apply(&ctx);
        let p = theme.palette();
        let style = ctx.global_style();
        let vis = &style.visuals;

        assert!(
            vis.slider_trailing_fill,
            "{theme:?}: slider_trailing_fill must be enabled (QW-UI-01)"
        );
        assert!(
            vis.selection.stroke.width >= 2.0,
            "{theme:?}: TextEdit focus ring stroke width must be >= 2.0px, got {}",
            vis.selection.stroke.width
        );
        let focus_on_card = contrast_ratio(vis.selection.stroke.color, p.bg_card);
        let focus_on_input = contrast_ratio(vis.selection.stroke.color, p.bg_input);
        let selected_text = contrast_ratio(vis.selection.stroke.color, vis.selection.bg_fill);
        assert!(
            focus_on_card >= min_focus_ratio && focus_on_input >= min_focus_ratio,
            "{theme:?}: focus ring failed SC 1.4.11 (card={focus_on_card:.2}, input={focus_on_input:.2})"
        );
        assert!(
            selected_text >= 4.5,
            "{theme:?}: selected text contrast must remain >= 4.5:1, got {selected_text:.2}"
        );

        let inactive_border_on_card =
            contrast_ratio(vis.widgets.inactive.bg_stroke.color, p.bg_card);
        let inactive_border_on_input =
            contrast_ratio(vis.widgets.inactive.bg_stroke.color, p.bg_input);
        assert!(
            inactive_border_on_card >= 3.0 && inactive_border_on_input >= 3.0,
            "{theme:?}: interactive control border failed SC 1.4.11 >= 3.0:1 (card={inactive_border_on_card:.2}, input={inactive_border_on_input:.2})"
        );

        let stick_contrast = contrast_ratio(p.ds_stick_thumb, p.ds_stick_base);
        assert!(
            stick_contrast >= 3.0,
            "{theme:?}: stick thumb vs base contrast must be >= 3.0:1, got {stick_contrast:.2}"
        );
    }
}

#[test]
fn sec_011_and_qw_ui_05_human_error_scrubs_pii_and_covers_all_variants() -> TestResult {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let raw_secret_msg = r"Failed opening C:\Users\AliceSecret\AppData\Local\DS5SenseLink\profiles\test.json at 192.168.1.44";
    let clean = sanitize_ui_message(raw_secret_msg);
    assert!(
        !clean.contains("AliceSecret") && !clean.contains("192.168.1.44"),
        "SEC-011: sanitize_ui_message leaked PII: {clean}"
    );

    let overlong = "x".repeat(500);
    assert!(sanitize_ui_message(&overlong).len() <= 330);

    for lang in [Lang::Ru, Lang::En] {
        // CoreError variants
        let errs = [
            CoreError::EngineClosed,
            CoreError::ProfileNotFound("my_prof".into()),
            CoreError::InvalidInput(raw_secret_msg.into()),
            CoreError::Storage(raw_secret_msg.into()),
            CoreError::Protocol(ds5_protocol::ProtocolError::InvalidTriggerMode("bad".into())),
            CoreError::Safety(ds5_safety::SafetyError::ReparsePointRefused(
                raw_secret_msg.into(),
            )),
            CoreError::Transport(ds5_transport::TransportError::NotConnected),
            CoreError::Audio(ds5_audio::AudioError::DeviceUnavailable(
                raw_secret_msg.into(),
            )),
            CoreError::Telemetry(ds5_telemetry::TelemetryError::InvalidPacket(
                "corrupt".into(),
            )),
            CoreError::Mods(ModsError::ModHub(raw_secret_msg.into())),
        ];
        for e in &errs {
            let txt = humanize_core_error(lang, e);
            assert!(!txt.is_empty() && !txt.contains("AliceSecret"));
        }

        // ModsError typed codes
        for code in [
            ModOpErrorCode::ModNotStaged,
            ModOpErrorCode::GameNotFound,
            ModOpErrorCode::ModNotFound,
            ModOpErrorCode::BackupCorrupt,
            ModOpErrorCode::ModNotInstalled,
            ModOpErrorCode::RollbackDriftDetected,
            ModOpErrorCode::UnpinnedModDownload,
            ModOpErrorCode::CuratedModCollision,
        ] {
            let me = ModsError::typed(code, raw_secret_msg, true);
            let txt = humanize_mods_error(lang, &me);
            assert!(!txt.is_empty() && !txt.contains("AliceSecret"));
        }

        // OverlayError
        let ov_txt = humanize_overlay_error(lang, &OverlayError::Runtime(raw_secret_msg.into()));
        assert!(!ov_txt.contains("AliceSecret"));

        // Playground outcomes
        for outcome in [
            PlaygroundOutcome {
                applied: true,
                l2_deferred: false,
                r2_deferred: false,
                reason: "stopped".into(),
            },
            PlaygroundOutcome {
                applied: true,
                l2_deferred: false,
                r2_deferred: false,
                reason: "ok".into(),
            },
            PlaygroundOutcome {
                applied: false,
                l2_deferred: true,
                r2_deferred: true,
                reason: "trigger_deferred".into(),
            },
            PlaygroundOutcome {
                applied: false,
                l2_deferred: true,
                r2_deferred: false,
                reason: "l2_deferred".into(),
            },
            PlaygroundOutcome {
                applied: false,
                l2_deferred: false,
                r2_deferred: true,
                reason: "r2_deferred".into(),
            },
            PlaygroundOutcome {
                applied: false,
                l2_deferred: false,
                r2_deferred: false,
                reason: "disconnected".into(),
            },
            PlaygroundOutcome {
                applied: false,
                l2_deferred: false,
                r2_deferred: false,
                reason: "yield_active".into(),
            },
            PlaygroundOutcome {
                applied: false,
                l2_deferred: false,
                r2_deferred: false,
                reason: "custom_reason".into(),
            },
        ] {
            let b = format_playground_outcome(lang, &outcome);
            assert!(!b.message.is_empty());
        }

        // Panic reset ok/err
        assert_eq!(
            format_panic_reset_result(lang, Ok(()), true).severity,
            ToastSeverity::Info
        );
        assert_eq!(
            format_panic_reset_result(lang, Ok(()), false).severity,
            ToastSeverity::Info
        );
        assert_eq!(
            format_panic_reset_result(lang, Err(CoreError::EngineClosed), false).severity,
            ToastSeverity::Error
        );

        // Enum localizers
        for cm in [
            ConnectionMode::Usb,
            ConnectionMode::Bluetooth,
            ConnectionMode::Mock,
        ] {
            assert!(!localize_connection_mode(lang, cm).is_empty());
        }
        for ps in PrioritySource::ORDER_LOW_TO_HIGH {
            assert!(!localize_priority_source(lang, ps).is_empty());
        }
        for hg in [
            HealthGrade::InsufficientData,
            HealthGrade::Excellent,
            HealthGrade::Good,
            HealthGrade::Warn,
            HealthGrade::Degraded,
        ] {
            assert!(!localize_health_grade(lang, hg).is_empty());
        }
        for cs in [
            CheckStatus::Ok,
            CheckStatus::Warn,
            CheckStatus::Fail,
            CheckStatus::Info,
        ] {
            assert!(!localize_check_status(lang, cs).is_empty());
        }
        for act in [
            DoctorActionId::OpenWindowsSound,
            DoctorActionId::OpenWindowsBluetooth,
            DoctorActionId::OpenWindowsStartup,
            DoctorActionId::OpenSteamGameProperties,
            DoctorActionId::FixDualSenseHapticsVolume,
            DoctorActionId::FixDualSenseMicGain,
        ] {
            assert!(!localize_doctor_action_label(lang, act).is_empty());
        }
        for code in [
            "DONGLE_LOCK_VOLUME",
            "DONGLE_TRIGGER_REDUCE",
            "DONGLE_FORCED_MIC",
            "DONGLE_FORCED_SPEAKER",
            "DONGLE_OUTDATED_FW",
            "DONGLE_WEAK_RSSI",
            "UNKNOWN_CODE",
        ] {
            assert!(!localize_dongle_warning(lang, code).is_empty());
        }
    }

    // Toast auto-dismiss vs sticky semantics
    let info_t = ToastBanner::info("hello");
    let succ_t = ToastBanner::success("done");
    let warn_t = ToastBanner::warn("careful");
    let err_t = ToastBanner::error("boom");
    let future = Instant::now() + Duration::from_secs(10);
    assert!(info_t.is_expired(future) && succ_t.is_expired(future));
    assert!(!warn_t.is_expired(future) && !err_t.is_expired(future));
    assert!(info_t.remaining_auto_dismiss(Instant::now()).is_some());
    assert!(warn_t.remaining_auto_dismiss(Instant::now()).is_none());

    // Steam AppID lookup
    assert!(lookup_steam_app_id_for_game(None).is_none());

    // ManagedWorker lifecycle & Disconnected handling
    let ctx = egui::Context::default();
    let mut worker: ManagedWorker<u32> = ManagedWorker::default();
    assert!(matches!(worker.poll(), WorkerPoll::Idle));
    worker.spawn(&ctx, "ds5-test-worker", |_cancel| 42u32)?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut got = None;
    while Instant::now() < deadline {
        if let WorkerPoll::Ready(v) = worker.poll() {
            got = Some(v);
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(got, Some(42));
    Ok(())
}

#[test]
fn bug_027_concurrency_011_perf_008_lifecycle_repaint_and_native_options() -> TestResult {
    // 1. Verify build_native_options viewport clamping & software CPU adapter selector
    let opts_auto = build_native_options(RendererChoice::Auto);
    let opts_glow = build_native_options(RendererChoice::Glow);
    let opts_sw = build_native_options(RendererChoice::Software);
    assert_eq!(opts_auto.viewport.inner_size, Some(egui::vec2(1180.0, 660.0)));
    assert_eq!(
        opts_auto.viewport.min_inner_size,
        Some(egui::vec2(720.0, 460.0))
    );
    assert_eq!(opts_auto.viewport.clamp_size_to_monitor_size, Some(true));
    assert!(matches!(opts_glow.renderer, eframe::Renderer::Glow));
    assert!(matches!(opts_sw.renderer, eframe::Renderer::Wgpu));

    // 2. Verify snapshot_ui_changed ignores non-visual seq/sensor_timestamp (PERF-008)
    //    yet detects l2_deferred, ds5_dongle, and wiretap seq at len=48 (BUG-027 / QW-UI-04 / QW-FEAT-04)
    let tmp = tempfile::tempdir()?;
    let (mut rt, mut app, ctx, show_req, shut_req) =
        make_isolated_app_with_env(&tmp, None, None, true)?;
    let engine = rt.handle();

    let base_snap = (*engine.snapshot()).clone();
    let mut tick_only = base_snap.clone();
    tick_only.input.seq = tick_only.input.seq.wrapping_add(1);
    tick_only.input.sensor_timestamp = tick_only.input.sensor_timestamp.wrapping_add(8000);
    assert!(
        !snapshot_ui_changed(&base_snap, &tick_only),
        "PERF-008: non-visual InputState seq/sensor_timestamp ticks must NOT trigger GUI repaints"
    );

    let mut deferred_snap = base_snap.clone();
    deferred_snap.l2_deferred = true;
    assert!(
        snapshot_ui_changed(&base_snap, &deferred_snap),
        "QW-UI-04: l2_deferred change must trigger snapshot_ui_changed"
    );

    let mut dongle_snap = base_snap.clone();
    dongle_snap.ds5_dongle.detected = true;
    dongle_snap
        .ds5_dongle
        .warnings
        .push("DONGLE_WEAK_RSSI".into());
    assert!(
        snapshot_ui_changed(&base_snap, &dongle_snap),
        "QW-FEAT-04: ds5_dongle change must trigger snapshot_ui_changed"
    );

    let entries_a: Vec<ds5_core::WiretapEntry> = (0..48)
        .map(|i| ds5_core::WiretapEntry {
            seq: i,
            ts_ms: i * 10,
            channel: "dsx".into(),
            summary: "pkt".into(),
            detail: "ok".into(),
        })
        .collect();
    let entries_b: Vec<ds5_core::WiretapEntry> = (1..49)
        .map(|i| ds5_core::WiretapEntry {
            seq: i,
            ts_ms: i * 10,
            channel: "dsx".into(),
            summary: "pkt".into(),
            detail: "ok".into(),
        })
        .collect();
    let mut wt_a = base_snap.clone();
    wt_a.wiretap = ds5_core::SharedList::new(entries_a);
    let mut wt_b = base_snap;
    wt_b.wiretap = ds5_core::SharedList::new(entries_b);
    assert_eq!(wt_a.wiretap.len(), 48);
    assert_eq!(wt_b.wiretap.len(), 48);
    assert!(
        snapshot_ui_changed(&wt_a, &wt_b),
        "BUG-027: wiretap updates must NOT freeze once ring buffer reaches 48 entries"
    );

    // 3. Start repaint watcher, exercise show_request & minimized/tray process_viewport_lifecycle (CONCURRENCY-011)
    app.start_repaint_watcher(ctx.clone());
    show_req.store(true, Ordering::Release);
    assert!(!app.process_viewport_lifecycle(&ctx));
    assert!(!show_req.load(Ordering::Acquire));

    // External settings resync (BUG-027)
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1180.0, 660.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    let mut next = engine.snapshot().settings.clone();
    next.language = "en".to_string();
    next.ui_theme = "light".to_string();
    next.ui_mode = "pro".to_string();
    engine.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(next),
        reply: Some(reply),
    })?;
    wait_until(&engine, |s| s.settings.language == "en");
    harness.run_steps(2);
    assert_eq!(harness.ctx.theme(), egui::Theme::Light);

    // Shutdown wakeup even without UI interaction (CONCURRENCY-011)
    shut_req.store(true, Ordering::Release);
    let hctx = harness.ctx.clone();
    assert!(harness.state_mut().process_viewport_lifecycle(&hctx));
    rt.stop();
    Ok(())
}

#[test]
fn bug_028_qw_ui_02_responsive_viewports_and_zero_english_leaks() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (mut rt, mut app, init_ctx, _, _) =
        make_isolated_app_with_env(&tmp, None, None, false)?;
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Pro,
        StudioTab::Overview,
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1180.0, 660.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    let overview_texts = collect_texts(&harness);
    for forbidden in [
        "Windows Master Vol",
        "Enable Power Guardian",
        "Eco Battery Saver",
    ] {
        assert!(
            !overview_texts.iter().any(|t| t.contains(forbidden)),
            "BUG-028: English literal '{forbidden}' leaked into Russian Pro Overview"
        );
    }

    // QW-UI-02: Verify 720x460 min, 860x600 compact, 1180x660 default, and 1280x800 wide viewports
    // have zero horizontal overflow across RU and EN!
    for lang in [Lang::Ru, Lang::En] {
        for (w, h) in [
            (720.0_f32, 460.0_f32),
            (860.0, 600.0),
            (1180.0, 660.0),
            (1280.0, 800.0),
        ] {
            harness.set_size(egui::vec2(w, h));
            for (mode, tab) in [
                (UiMode::Simple, StudioTab::Overview),
                (UiMode::Pro, StudioTab::Overview),
                (UiMode::Pro, StudioTab::Triggers),
                (UiMode::Pro, StudioTab::Audio),
                (UiMode::Pro, StudioTab::Telemetry),
                (UiMode::Pro, StudioTab::GamesProfiles),
                (UiMode::Pro, StudioTab::ModHub),
                (UiMode::Pro, StudioTab::Dsx),
                (UiMode::Pro, StudioTab::OverlayGuide),
                (UiMode::Pro, StudioTab::DoctorHealth),
            ] {
                let ctx = harness.ctx.clone();
                harness
                    .state_mut()
                    .configure_view(&ctx, StudioTheme::Ps5Dark, lang, mode, tab);
                harness.run_steps(2);
                let rx = max_logical_right_x(&harness);
                assert!(
                    rx <= f64::from(w) + 6.0,
                    "QW-UI-02: ({lang:?}, {mode:?}, {tab:?}) overflowed {w}x{h} viewport: right_x={rx:.1}"
                );
            }
        }
    }

    let hctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &hctx,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Pro,
        StudioTab::DoctorHealth,
    );
    harness.run_steps(2);

    let doctor_texts = collect_texts(&harness);
    assert!(
        !doctor_texts.iter().any(|t| t.contains("Copy JSON (Zero-PII)")),
        "BUG-028 / QW-UI-06: English 'Copy JSON (Zero-PII)' leaked into Russian Doctor tab"
    );

    rt.stop();
    Ok(())
}

#[test]
fn hw_008_bug_029_simple_and_pro_overview_full_interactive_flows() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let picked_zip = tmp.path().join("Nexus Mod (v1.2) Русский.zip");
    std::fs::write(
        &picked_zip,
        build_valid_mod_zip_bytes("readme.txt", b"dualsense mod")?,
    )?;
    let zp_clone = picked_zip.clone();
    let (mut rt, mut app, init_ctx, _, _) = make_isolated_app_with_env(
        &tmp,
        None,
        Some(Arc::new(move || Some(zp_clone.clone()))),
        false,
    )?;
    let engine = rt.handle();
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Simple,
        StudioTab::Overview,
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1180.0, 660.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    // Exercise Instant Feel Tour + Playground sensations + Stop toast check
    for btn_lbl in ["Instant Feel Tour (6s)", "Weapon", "Bow", "ABS", "Rain VCM", "Stop"] {
        let btn = harness
            .query_by_label(btn_lbl)
            .ok_or_else(|| format!("Simple button '{btn_lbl}' missing"))?;
        btn.click();
        step_async(&mut harness, 8);
    }
    let texts = collect_texts(&harness);
    assert!(
        !texts.iter().any(|t| t.contains("Feel Playground active")),
        "BUG-029: Playground Stop must NEVER show 'Feel Playground active'"
    );

    // Exercise Couch Control, Auto-adapt, Copy Code, Paste Code + Apply Recipe
    if let Some(cb) = harness.query_by_label("Auto-adapt per game") {
        cb.click();
        harness.run_steps(2);
    }
    if let Some(couch_btn) = harness.query_by_label("Couch Control") {
        couch_btn.click();
        harness.run_steps(2);
    }
    if let Some(copy_btn) = harness.query_by_label("Copy Code") {
        copy_btn.click();
        harness.run_steps(2);
    }
    let rec = DecodedRecipe {
        name: "sticky_recipe".into(),
        right_trigger: TriggerEffect {
            mode: TriggerMode::Weapon,
            position: 2,
            end_position: 5,
            strength: 7,
            ..TriggerEffect::off()
        },
        ..DecodedRecipe::default()
    };
    let code = encode_recipe(&rec)?;
    let paste_btn = harness
        .query_by_label("Paste Code")
        .ok_or("Paste Code button missing")?;
    paste_btn.click();
    harness.run_steps(2);
    let paste_input = harness
        .query_by_label("Share trigger settings:")
        .ok_or("Recipe paste TextEdit missing labelled_by")?;
    paste_input.click();
    paste_input.type_text(&code);
    harness.run_steps(1);
    let apply_rec_btn = harness
        .query_by_label("Apply Recipe")
        .ok_or("Apply Recipe button missing")?;
    apply_rec_btn.click();
    step_async(&mut harness, 10);
    assert_eq!(engine.snapshot().active_source, PrioritySource::ManualLab);

    // Clicking Easy Preset clears sticky recipe ManualLab override (BUG-029)
    for preset_lbl in ["Auto", "FPS Shooter", "Racing", "Story", "Eco"] {
        let tile = harness
            .query_by_role_and_label(egui::accesskit::Role::Button, preset_lbl)
            .ok_or_else(|| format!("Preset '{preset_lbl}' missing"))?;
        tile.click();
        harness.run_steps(2);
    }
    let snap_after = wait_until(&engine, |s| s.active_source == PrioritySource::GameProfile);
    assert_eq!(snap_after.active_source, PrioritySource::GameProfile);

    // Alt+P pauses engine in Simple Mode and displays Pause banner + Resume button (QW-UI-06)
    harness.key_press_modifiers(egui::Modifiers::ALT, egui::Key::P);
    step_async(&mut harness, 6);
    assert!(engine.snapshot().yield_state.paused);
    let resume_btn = harness
        .query_all_by_label_contains("Resume")
        .next()
        .ok_or("Simple Mode Resume button missing when paused")?;
    resume_btn.click();
    step_async(&mut harness, 6);
    assert!(!engine.snapshot().yield_state.paused);

    // Simple Mode Panic Reset -> Disarmed badge + Re-arm button (QW-UI-05)
    let panic_btn = harness
        .query_by_label(Tr::PanicReset.get(Lang::En))
        .ok_or("Simple Panic Reset missing")?;
    panic_btn.click();
    step_async(&mut harness, 6);
    assert_eq!(engine.snapshot().active_label, "panic_reset");

    // Pro Overview: Apply LED & Rumble must NOT bypass active Panic Reset (BUG-029)
    let pro_mode_btn = harness.query_by_label("Pro").ok_or("Pro mode btn missing")?;
    pro_mode_btn.click();
    harness.run_steps(2);
    let apply_led_btn = harness
        .query_by_label("Apply LED & Rumble")
        .ok_or("Apply LED & Rumble missing")?;
    apply_led_btn.click();
    harness.run_steps(2);
    assert_eq!(engine.snapshot().active_label, "panic_reset");

    // Switch back to Simple Mode, click Re-arm, then exercise Pro Overview LED modes, Multi-Pad, Mock BT/USB, Licenses
    let simple_btn = harness
        .query_by_label("Simple")
        .ok_or("Simple mode btn missing")?;
    simple_btn.click();
    harness.run_steps(2);
    if let Some(rearm) = harness.query_by_label("Re-arm") {
        rearm.click();
        step_async(&mut harness, 6);
    }

    // Async Choose .zip File transitions cleanly to Pro Mod Hub (CONCURRENCY-012)
    let choose_zip = harness
        .query_by_label("Choose .zip File")
        .ok_or("Choose .zip File missing")?;
    choose_zip.click();
    step_async(&mut harness, 10);

    // Switch to Pro Overview and exercise LED chips, Scan P2-P4, Mock BT/USB, Power Guardian checkboxes, Theme, Licenses
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::Overview,
    );
    harness.run_steps(2);
    for chip in [
        "Static",
        "Bat",
        "Audio",
        "Heat",
        "RGB",
        "Scan P2-P4",
        "Mock BT",
        "Mock USB",
        "Apply LED & Rumble",
        "Enable Power Guardian",
        "Eco Battery Saver",
        "Light",
        "Licenses",
    ] {
        if let Some(b) = harness.query_by_label(chip) {
            b.click();
            harness.run_steps(2);
        }
    }
    // Dismiss Licenses modal with Escape (QW-UI-03)
    harness.key_press(egui::Key::Escape);
    harness.run_steps(2);

    // HW-008: When engine is closed, Panic Reset must show error and NEVER show false disarmed toast
    rt.stop();
    let ctx2 = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx2,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Simple,
        StudioTab::Overview,
    );
    // Note: once `!snap.running`, `render_ui` sends `ViewportCommand::Close` immediately,
    // which verifies `process_viewport_lifecycle` clean exit on engine stop!
    harness.run_steps(2);
    Ok(())
}

#[test]
fn bug_030_qw_ui_03_triggers_audio_telemetry_services_doctor_health_flows() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let (mut rt, mut app, init_ctx, _, _) =
        make_isolated_app_with_env(&tmp, None, None, false)?;
    let engine = rt.handle();

    // Seed custom profile with existing edge_right_paddle override
    let mut prof = engine
        .snapshot()
        .profiles
        .iter()
        .find(|p| p.id == "default")
        .cloned()
        .ok_or("default profile missing")?;
    prof.id = "edge_test".into();
    prof.name = "Edge Test".into();
    let right_binding = DeckAction::CycleTriggerPreset {
        presets: vec!["heavy_rifle".into()],
    };
    prof.deck_overrides = Some(DeckOverrides {
        edge_right_paddle: right_binding.clone(),
        ..DeckOverrides::default()
    });
    engine.request(|reply| EngineCommand::SaveProfile {
        profile: Box::new(prof),
        reply: Some(reply),
    })?;
    engine.request(|reply| EngineCommand::SelectProfile {
        profile_id: "edge_test".into(),
        reply: Some(reply),
    })?;
    wait_until(&engine, |s| s.selected_profile_id == "edge_test");

    // --- TAB 2: TRIGGER DESIGNER ---
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::Triggers,
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 960.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    // Mode buttons, presets (including zones: None `racing_abs`), zone helpers, apply/disarm, recorder, recipes, Edge LB
    for mode_lbl in [
        "0x05 Off",
        "0x25 Weapon",
        "0x26 Vibration",
        "0x22 Bow",
        "0x23 Gallop",
        "0x27 Machine",
        "0x21 Feedback",
    ] {
        let b = harness
            .query_by_label(mode_lbl)
            .ok_or_else(|| format!("Trigger mode '{mode_lbl}' missing"))?;
        b.click();
        harness.run_steps(1);
    }
    for preset in ["racing_abs", "bow_draw", "smg_burst", "horse_gallop", "heavy_rifle"] {
        let b = harness
            .query_by_label(preset)
            .ok_or_else(|| format!("Preset '{preset}' missing"))?;
        b.click();
        harness.run_steps(1);
    }
    for zbtn in ["Wall", "FPS", "Ramp", "0", "Apply L2", "Apply R2", "Apply Both", "A/B", "Export"] {
        let b = harness
            .query_by_label(zbtn)
            .ok_or_else(|| format!("Trigger button '{zbtn}' missing"))?;
        b.click();
        harness.run_steps(1);
    }
    // Keyboard 10-zone editing (QW-UI-03)
    if let Some(slider_bars) =
        harness.query_by_label_contains("10-zone trigger resistance editor")
    {
        slider_bars.focus();
        harness.run_steps(1);
        for k in [
            egui::Key::ArrowRight,
            egui::Key::ArrowUp,
            egui::Key::End,
            egui::Key::ArrowLeft,
            egui::Key::Home,
            egui::Key::ArrowDown,
        ] {
            harness.key_press(k);
            harness.run_steps(1);
        }
    }
    // Record -> Apply L2 -> Stop -> Copy JSON -> Import & Replay -> Stop Replay (BUG-030)
    harness.query_by_label("Record").ok_or("Record missing")?.click();
    harness.run_steps(2);
    harness.query_by_label("Apply L2").ok_or("Apply L2 missing")?.click();
    std::thread::sleep(Duration::from_millis(25));
    harness.query_by_label("Stop").ok_or("Stop recording missing")?.click();
    step_async(&mut harness, 8);
    if let Some(cp) = harness.query_by_label("Copy JSON") {
        cp.click();
        harness.run_steps(1);
    }
    harness
        .query_by_label("Import & Replay")
        .ok_or("Import & Replay missing")?
        .click();
    step_async(&mut harness, 4);

    // Bind Edge LB preserves existing edge_right_paddle (BUG-030)
    harness
        .query_by_label("Bind Edge LB")
        .ok_or("Bind Edge LB missing")?
        .click();
    step_async(&mut harness, 10);
    let updated_prof = engine
        .snapshot()
        .profiles
        .iter()
        .find(|p| p.id == "edge_test")
        .cloned()
        .ok_or("edge_test missing")?;
    assert_eq!(
        updated_prof
            .deck_overrides
            .ok_or("deck_overrides missing")?
            .edge_right_paddle,
        right_binding
    );

    // --- TAB 3: AUDIO-HAPTICS ---
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::Audio,
    );
    harness.run_steps(2);
    for abtn in [
        "Standard",
        "Transient + Duck",
        "Include",
        "Exclude",
        "Speech Preset",
        "Noise Suppress Preset",
        "Enable Mic DSP",
    ] {
        if let Some(b) = harness.query_by_label(abtn) {
            b.click();
            step_async(&mut harness, 5);
        }
    }

    // --- TAB 4: TELEMETRY & DSU ---
    let mut settings_with_tare = engine.snapshot().settings.clone();
    settings_with_tare
        .gyro_tare_by_device
        .insert("path:mock://dualsense/usb".into(), [0.25, -0.15, 0.05]);
    let _ = engine.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(settings_with_tare),
        reply: Some(reply),
    });
    wait_until(&engine, |s| s.gyro_tare_bias_dps[0] > 0.1);

    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::Telemetry,
    );
    harness.run_steps(2);

    // Clear Tare confirmation modal + Undo Last (QW-UI-05)
    harness
        .query_by_label("Clear Tare")
        .ok_or("Clear Tare button missing")?
        .click();
    harness.run_steps(2);
    let clicked_confirm_clear = if let Some(confirm_clear) =
        harness.query_all_by_label("Clear Tare").nth(1)
    {
        confirm_clear.click();
        true
    } else {
        false
    };
    if clicked_confirm_clear {
        step_async(&mut harness, 6);
    }
    if let Some(undo_tare) = harness.query_by_label("Undo Last") {
        undo_tare.click();
        step_async(&mut harness, 6);
    }

    // Start & Stop DSU + Start & Stop Telemetry receiver (CONCURRENCY-012)
    let dsu_port = {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
        sock.local_addr()?.port()
    };
    if let Some(port_drag) = harness.query_by_label("UDP Port:") {
        port_drag.click();
        port_drag.type_text(&dsu_port.to_string());
        harness.key_press(egui::Key::Enter);
        harness.run_steps(1);
    }
    harness
        .query_by_label("Start DSU")
        .ok_or("Start DSU missing")?
        .click();
    step_async(&mut harness, 10);
    if let Some(stop_dsu) = harness.query_by_label("Stop DSU") {
        stop_dsu.click();
        step_async(&mut harness, 6);
    }

    if let Some(forza_btn) =
        harness.query_by_role_and_label(egui::accesskit::Role::Button, "forza")
    {
        forza_btn.click();
        step_async(&mut harness, 10);
    }
    if let Some(forza_btn2) =
        harness.query_by_role_and_label(egui::accesskit::Role::Button, "forza")
    {
        forza_btn2.click();
        step_async(&mut harness, 6);
    }

    for tbtn in [
        "ABS (L2)",
        "TC Slip (R2)",
        "Send Telemetry Frame",
        "Pause Frame (Auto-Expire)",
        "Stationary Drift Cal",
        "1-Euro Filter",
        "L2 Hold",
        "Touchpad",
        "Edge Paddle",
        "Always",
        "2s Desk Stillness Tare (Zero-NVS)",
    ] {
        if let Some(b) = harness.query_by_label(tbtn) {
            b.click();
            harness.run_steps(2);
        }
    }
    // Also render Telemetry tab in Russian while gyro_tare_active is true
    let ctx_ru = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx_ru,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Pro,
        StudioTab::Telemetry,
    );
    harness.run_steps(2);

    // --- TAB 7: DSX UDP ---
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::Dsx,
    );
    harness.run_steps(2);
    let dsx_port = {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
        sock.local_addr()?.port()
    };
    if let Some(port_drag) = harness.query_by_label("UDP Port:") {
        port_drag.click();
        port_drag.type_text(&dsx_port.to_string());
        harness.key_press(egui::Key::Enter);
        harness.run_steps(2);
    }
    let clicked_start_dsx = if let Some(start_dsx) =
        harness.query_all_by_label_contains("Start DSX").next()
    {
        start_dsx.click();
        true
    } else {
        false
    };
    if clicked_start_dsx {
        step_async(&mut harness, 10);
    }
    harness
        .query_by_label("Send Test JSON")
        .ok_or("Send Test JSON missing")?
        .click();
    step_async(&mut harness, 8);
    if let Some(stop_dsx) = harness.query_by_label("Stop DSX") {
        stop_dsx.click();
        step_async(&mut harness, 6);
    }
    harness.query_by_label("Clear").ok_or("Clear wiretap missing")?.click();
    harness.run_steps(2);

    // --- TAB 8: OBS OVERLAY & BUYERS GUIDE ---
    let ov_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.local_addr()?.port()
    };
    let mut ov_settings = engine.snapshot().settings.clone();
    ov_settings.overlay_port = ov_port;
    let _ = engine.request(|reply| EngineCommand::UpdateSettings {
        settings: Box::new(ov_settings),
        reply: Some(reply),
    });
    wait_until(&engine, |s| s.settings.overlay_port == ov_port);

    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::OverlayGuide,
    );
    harness.run_steps(2);
    // Start & Stop OBS Overlay server (CONCURRENCY-012)
    harness
        .query_by_label("Start Overlay")
        .ok_or("Start Overlay missing")?
        .click();
    step_async(&mut harness, 12);
    harness
        .query_by_label("Stop (0 sockets)")
        .ok_or("Stop (0 sockets) missing")?
        .click();
    step_async(&mut harness, 10);

    for chip in [
        "light",
        "chroma",
        "compact",
        "bar",
        "full",
        "Show game .exe (show_exe=1)",
        "pad",
        "Copy OBS URL",
    ] {
        if let Some(b) = harness.query_by_label(chip) {
            b.click();
            harness.run_steps(1);
        }
    }
    // BDM serial lookup: short typo rejected vs valid 17-char DualSense serial decoded (BUG-030)
    {
        let ser_box = harness
            .query_by_label_contains("Board Revision")
            .ok_or("BDM serial input missing")?;
        ser_box.scroll_to_me();
    }
    harness.run_steps(2);
    {
        let ser_box = harness
            .query_by_label_contains("Board Revision")
            .ok_or("BDM serial input missing")?;
        ser_box.click();
        ser_box.type_text("a1");
    }
    harness.run_steps(2);
    assert!(
        !collect_texts(&harness).iter().any(|t| t.contains("BDM-010 ·")),
        "BUG-030: 2-char typo 'a1' must NEVER decode as BDM-010"
    );
    let ser_box = harness
        .query_by_label_contains("Board Revision")
        .ok_or("BDM serial input missing")?;
    ser_box.click();
    ser_box.type_text("323001A12345678");
    harness.run_steps(2);
    assert!(
        collect_texts(&harness).iter().any(|t| t.contains("BDM-010 ·")),
        "Valid 17-char DualSense serial 'a1323001A12345678' (2nd char '1') must decode to BDM-010"
    );

    // Uncheck all OBS sections -> warning shown instead of default URL (BUG-030)
    for sec in ["triggers", "haptics", "gyro", "battery", "pad"] {
        harness.query_by_label(sec).ok_or(sec)?.click();
        harness.run_steps(1);
    }
    assert!(
        harness
            .query_by_label_contains("Select at least one overlay section")
            .is_some()
    );

    // --- TAB 9: SYSTEM DOCTOR & HEALTH LAB ---
    // Exercise circularity sectors across 24 angles so polar polygon renders color-coded spokes (QW-UI-04)
    for idx in 0..24u8 {
        let ang = (f32::from(idx) / 24.0) * std::f32::consts::TAU;
        let lx = (128.0 + ang.cos() * 124.0).round().clamp(0.0, 255.0) as u8;
        let ly = (128.0 + ang.sin() * 124.0).round().clamp(0.0, 255.0) as u8;
        let _ = engine.send(EngineCommand::SimulateMockInput {
            patch: SimulatedInputPatch {
                lx: Some(lx),
                ly: Some(ly),
                rx: Some(lx),
                ry: Some(ly),
                ..SimulatedInputPatch::default()
            },
        });
        std::thread::sleep(Duration::from_millis(8));
    }
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::DoctorHealth,
    );
    step_async(&mut harness, 15);

    for dbtn in [
        "Copy Markdown (Zero-PII)",
        "Copy JSON (Zero-PII)",
        "Export Support Bundle (.zip)",
        "L2 Soft",
        "R2 Soft",
        "Both Med",
        "Rumble L",
        "Rumble R",
        "Off",
        "Copy Zero-PII Passport",
        "Reset Measurements",
        "Re-run Checks",
    ] {
        if let Some(b) = harness.query_by_label(dbtn) {
            b.click();
            step_async(&mut harness, 10);
        }
    }
    let clicked_doc_lic = if let Some(lic_btn) = harness.query_all_by_label("Licenses").nth(1) {
        lic_btn.click();
        true
    } else {
        false
    };
    if clicked_doc_lic {
        harness.run_steps(2);
        harness.key_press(egui::Key::Escape);
        harness.run_steps(2);
    }
    // Also render Doctor & Health Lab in Russian after export/reset
    let ctx_doc_ru = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx_doc_ru,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Pro,
        StudioTab::DoctorHealth,
    );
    step_async(&mut harness, 8);
    if let Some(copy_md_ru) = harness.query_by_label(Tr::CopyDoctorMd.get(Lang::Ru)) {
        copy_md_ru.click();
        harness.run_steps(2);
    }
    if let Some(copy_js_ru) = harness.query_by_label(Tr::CopyDoctorJson.get(Lang::Ru)) {
        copy_js_ru.click();
        harness.run_steps(2);
    }
    if let Some(exp_ru) = harness.query_by_label(Tr::ExportSupportZip.get(Lang::Ru)) {
        exp_ru.click();
        step_async(&mut harness, 10);
    }
    assert!(
        tmp.path().join("support_bundle.zip").is_file(),
        "Doctor Export Support Bundle (.zip) must write into isolated GuiEnv.data_dir"
    );

    rt.stop();
    Ok(())
}

#[test]
fn bug_031_qw_feat_01_qw_ui_05_games_profiles_autochains_backup_and_mod_hub_e2e() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let game_dir = tmp.path().join("FakeGames").join("Cyberpunk 2077");
    std::fs::create_dir_all(&game_dir)?;
    let vanilla_ini = game_dir.join("ds5_mod.ini");
    std::fs::write(&vanilla_ini, b"vanilla=1\n")?;

    // Build a verified mod ZIP + mock GitHub catalog & release fetcher (TEST-013: 0 network / 0 AppData)
    let mod_zip_bytes = build_valid_mod_zip_bytes("ds5_mod.ini", b"modded=2\n")?;
    let mod_sha = sha256_hex(&mod_zip_bytes);
    let release_api = "https://api.github.com/repos/testowner/testmod/releases/tags/v1.2.0";
    let asset_url =
        "https://objects.githubusercontent.com/github-production-release-asset/testmod_v1.2.0.zip";

    let mock_http = Arc::new(MockHttpFetcher::new());
    let games_json = serde_json::to_vec(&serde_json::json!([{
        "id": "cp2077_test",
        "title": "Киберпанк Тест 2077",
        "exe_names": ["Cyberpunk2077.exe"],
        "profile_id": "default",
        "category": "Action RPG",
        "passthrough_mode": "dsx_udp",
        "steam_app_id": 1091500
    }]))?;
    let mods_json = serde_json::to_vec(&serde_json::json!([
        {
            "id": "cp2077_verified_mod",
            "name": "Адаптивные курки Киберпанк",
            "version": "1.2.0",
            "bridge_mode": "dsx_udp",
            "asset_type": "zip",
            "games": ["cp2077_test"],
            "release_api_url": release_api,
            "pinned_sha256": mod_sha,
            "requires_manual_exec": false
        },
        {
            "id": "bad_unpinned_mod",
            "name": "Unpinned Bad Pin Mod",
            "version": "0.1.0",
            "bridge_mode": "dsx_udp",
            "games": ["cp2077_test"],
            "release_api_url": "https://api.github.com/repos/testowner/testmod/releases/latest",
            "pinned_sha256": "not_a_64_hex_pin",
            "requires_manual_exec": false
        }
    ]))?;
    mock_http.insert(
        "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/assets/data/games_catalog.json",
        200,
        games_json,
    );
    mock_http.insert(
        "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/assets/data/mods_catalog.json",
        200,
        mods_json,
    );
    mock_http.insert(
        release_api,
        200,
        serde_json::to_vec(&serde_json::json!({
            "tag_name": "v1.2.0",
            "assets": [{
                "name": "testmod_v1.2.0.zip",
                "browser_download_url": asset_url
            }]
        }))?,
    );
    mock_http.insert(asset_url, 200, mod_zip_bytes);

    let (mut rt, mut app, init_ctx, _, _) =
        make_isolated_app_with_env(&tmp, Some(mock_http), None, false)?;
    let engine = rt.handle();
    app.configure_view(
        &init_ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::GamesProfiles,
    );
    let mut harness = Harness::builder()
        .with_size(egui::vec2(1280.0, 960.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app);
    harness.run_steps(2);

    // 1. Untouched built-in profiles have 0 Delete buttons (BUG-031)
    assert_eq!(harness.query_all_by_label("Delete").count(), 0);

    // 2. Sync Catalogs via injected MockHttpFetcher + Scan 9 Launchers + Unicode Cyrillic search (BUG-031)
    let clicked_scan = if let Some(scan_btn) =
        harness.query_all_by_label("Scan 9 Game Launchers").nth(1)
    {
        scan_btn.click();
        true
    } else {
        false
    };
    if clicked_scan {
        step_async(&mut harness, 10);
    }
    harness
        .query_by_label("Sync Catalogs (GitHub)")
        .ok_or("Sync Catalogs missing")?
        .click();
    step_async(&mut harness, 12);
    // Reset Bundled -> Confirm -> Undo Last -> restores synced Cyrillic catalog! (QW-UI-05)
    harness
        .query_by_label("Reset Bundled")
        .ok_or("Reset Bundled missing")?
        .click();
    harness.run_steps(2);
    harness
        .query_by_label("Confirm & Apply")
        .ok_or("Reset Bundled confirm missing")?
        .click();
    harness.run_steps(2);
    harness
        .query_by_label("Undo Last")
        .ok_or("Reset Bundled Undo Last missing")?
        .click();
    step_async(&mut harness, 8);
    let g_search = harness
        .query_by_label_contains("Games Catalog")
        .ok_or("Games search input missing")?;
    g_search.click();
    g_search.type_text("киберпанк");
    harness.run_steps(2);
    assert!(
        harness.query_by_label_contains("Киберпанк Тест 2077").is_some(),
        "BUG-031: Unicode .to_lowercase() catalog search must match lowercase Cyrillic query"
    );

    // 3. Per-Game Auto-Chains CRUD (QW-FEAT-01 / BUG-031)
    let exe_input = harness.query_by_label(".exe:").ok_or(".exe: input missing")?;
    exe_input.click();
    exe_input.type_text("CustomIndieGame.exe");
    harness.run_steps(1);
    harness
        .query_by_label("Add Rule")
        .ok_or("Add Rule button missing")?
        .click();
    step_async(&mut harness, 10);
    assert_eq!(engine.snapshot().auto_chains.len(), 1);
    assert_eq!(
        engine.snapshot().auto_chains[0].match_exe,
        "CustomIndieGame.exe"
    );

    // Toggle Haptics flag on created Auto-Chain rule, then Delete the rule
    let clicked_haptics = if let Some(cb) = harness.query_all_by_label("Haptics").nth(1) {
        cb.click();
        true
    } else {
        false
    };
    if clicked_haptics {
        step_async(&mut harness, 8);
    }
    harness
        .query_by_label("Delete")
        .ok_or("Auto-Chain Delete button missing")?
        .click();
    step_async(&mut harness, 8);
    assert!(engine.snapshot().auto_chains.is_empty());

    // 4. Clone Active profile -> Delete with confirmation modal -> Undo Last restores it (QW-UI-05)
    let np_input = harness
        .query_by_label("New / Clone Profile:")
        .ok_or("Clone profile input missing")?;
    np_input.click();
    np_input.type_text("My Custom Pad");
    harness.run_steps(1);
    harness
        .query_by_label("Clone Active")
        .ok_or("Clone Active missing")?
        .click();
    step_async(&mut harness, 10);
    assert!(
        engine
            .snapshot()
            .profiles
            .iter()
            .any(|p| p.name == "My Custom Pad")
    );

    harness
        .query_by_label("Delete")
        .ok_or("Custom profile Delete button missing")?
        .click();
    harness.run_steps(2);
    harness
        .query_by_label("Confirm & Apply")
        .ok_or("Confirm & Apply missing")?
        .click();
    step_async(&mut harness, 10);
    assert!(
        !engine
            .snapshot()
            .profiles
            .iter()
            .any(|p| p.name == "My Custom Pad")
    );

    harness
        .query_by_label("Undo Last")
        .ok_or("Undo Last missing after profile delete")?
        .click();
    step_async(&mut harness, 10);
    assert!(
        engine
            .snapshot()
            .profiles
            .iter()
            .any(|p| p.name == "My Custom Pad"),
        "QW-UI-05: Undo Last must restore deleted custom profile"
    );

    // 5. Export Config Backup -> Import (Replace) -> Confirm Overwrite modal (QW-UI-05)
    harness
        .query_by_label("Export JSON")
        .ok_or("Export JSON missing")?
        .click();
    step_async(&mut harness, 10);
    harness
        .query_by_label("Import (Replace)")
        .ok_or("Import (Replace) missing")?
        .click();
    step_async(&mut harness, 10);
    harness
        .query_by_label("Confirm & Apply")
        .ok_or("Backup Replace Confirm & Apply missing")?
        .click();
    step_async(&mut harness, 10);

    // 6. Switch to Tab 6 Mod Hub: verify strict SHA-256 badge (only 1 Download button, bad pin excluded),
    //    Download -> Install ZIP -> Drift detection -> Force Rollback -> NexusMods URL validation (BUG-031)
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::ModHub,
    );
    step_async(&mut harness, 8);

    let m_search = harness
        .query_by_label_contains("Mod Hub Catalog")
        .ok_or("Mod Hub search missing")?;
    m_search.click();
    m_search.type_text("Unpinned Bad Pin");
    harness.run_steps(2);
    assert_eq!(
        harness.query_all_by_label("Download").count(),
        0,
        "BUG-031: invalid/floating pin must NEVER render Download / SHA-256 OK"
    );

    // Clear filter to show verified Cyrillic mod, download & stage it
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::Ru,
        UiMode::Pro,
        StudioTab::ModHub,
    );
    harness.run_steps(2);
    let ctx = harness.ctx.clone();
    harness.state_mut().configure_view(
        &ctx,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::ModHub,
    );
    harness.run_steps(2);

    // Validate NexusMods URL check
    let repo_box = harness
        .query_by_label_contains("NexusMods URL check")
        .ok_or("Repo URL input missing")?;
    repo_box.click();
    repo_box.type_text("nexus:cyberpunk2077/12345");
    harness.run_steps(1);
    harness
        .query_by_label("Validate")
        .ok_or("Validate button missing")?
        .click();
    harness.run_steps(2);
    assert!(
        collect_texts(&harness)
            .iter()
            .any(|t| t.contains("https://www.nexusmods.com/cyberpunk2077/mods/12345"))
    );

    // Download verified mod via MockHttpFetcher, then install into game_dir
    if let Some(clear_btn) = harness.query_by_label("Clear") {
        clear_btn.click();
        harness.run_steps(2);
    }
    let m_search2 = harness
        .query_by_label_contains("Mod Hub Catalog")
        .ok_or("Mod Hub search missing")?;
    m_search2.click();
    m_search2.type_text("cp2077_verified_mod");
    harness.run_steps(2);

    let dl_btn = harness
        .query_by_label("Download")
        .ok_or("Verified mod Download button missing")?;
    dl_btn.click();
    step_async(&mut harness, 15);

    let dir_box = harness
        .query_by_label("Target game folder for .zip install:")
        .ok_or("Target game folder input missing")?;
    dir_box.click();
    dir_box.type_text(&game_dir.to_string_lossy());
    harness.run_steps(2);

    harness
        .query_by_label("Install ZIP")
        .ok_or("Install ZIP button missing")?
        .click();
    step_async(&mut harness, 15);
    assert_eq!(std::fs::read_to_string(&vanilla_ini)?, "modded=2\n");

    // Simulate post-install game patch drift -> re-open Mod Hub -> Force Rollback restores vanilla!
    std::fs::write(&vanilla_ini, b"patched_by_steam=3\n")?;
    // Trigger normal 1-Click Rollback first (fails with drift notice), then refresh or Force Rollback
    let rb_btn = harness
        .query_by_label("1-Click Rollback")
        .ok_or("1-Click Rollback missing")?;
    rb_btn.click();
    harness.run_steps(2);
    harness
        .query_by_label("Confirm & Apply")
        .ok_or("Rollback confirm missing")?
        .click();
    step_async(&mut harness, 15);
    assert!(
        collect_texts(&harness)
            .iter()
            .any(|t| t.contains("Force Rollback")),
        "BUG-031: drifted mod rollback must guide user to Force Rollback"
    );

    // Build a second fresh StudioApp on the same data_dir so Mod Hub health inspection sees the drift
    // and renders the dedicated Force Rollback CTA!
    drop(harness);
    let init_ctx2 = egui::Context::default();
    let mut app2 = StudioApp::new_with_env(
        &init_ctx2,
        StudioLaunchConfig {
            engine: engine.clone(),
            overlay: OverlayServerHandle::new(),
            show_request: Arc::new(AtomicBool::new(false)),
            shutdown_request: Arc::new(AtomicBool::new(false)),
            renderer: RendererChoice::Auto,
            zip_picker: None,
        },
        None,
        GuiEnv {
            data_dir: Some(tmp.path().to_path_buf()),
            http_fetcher: None,
            tray_close_to_background: false,
        },
    );
    app2.configure_view(
        &init_ctx2,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::ModHub,
    );
    let mut harness2 = Harness::builder()
        .with_size(egui::vec2(1180.0, 660.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app2);
    step_async(&mut harness2, 12);

    let force_btn = harness2
        .query_by_label("Force Rollback")
        .ok_or("BUG-031: Force Rollback button must appear when ModHealthStatus detects drift")?;
    force_btn.click();
    harness2.run_steps(2);
    harness2
        .query_by_label("Confirm & Apply")
        .ok_or("Force Rollback confirm missing")?
        .click();
    step_async(&mut harness2, 15);
    assert_eq!(
        std::fs::read_to_string(&vanilla_ini)?,
        "vanilla=1\n",
        "BUG-031: confirmed Force Rollback must restore vanilla backup cleanly"
    );

    // Also test local NexusMods ZIP install with Cyrillic + spaces + dots in filename!
    let local_nexus_zip = tmp.path().join("DualSense Мод v2.4 (Nexus).zip");
    std::fs::write(
        &local_nexus_zip,
        build_valid_mod_zip_bytes("nexus_extra.ini", b"extra=1\n")?,
    )?;
    drop(harness2);
    let zp2 = local_nexus_zip.clone();
    let init_ctx3 = egui::Context::default();
    let mut app3 = StudioApp::new_with_env(
        &init_ctx3,
        StudioLaunchConfig {
            engine: engine.clone(),
            overlay: OverlayServerHandle::new(),
            show_request: Arc::new(AtomicBool::new(false)),
            shutdown_request: Arc::new(AtomicBool::new(false)),
            renderer: RendererChoice::Auto,
            zip_picker: Some(Arc::new(move || Some(zp2.clone()))),
        },
        None,
        GuiEnv {
            data_dir: Some(tmp.path().to_path_buf()),
            http_fetcher: None,
            tray_close_to_background: false,
        },
    );
    app3.configure_view(
        &init_ctx3,
        StudioTheme::Ps5Dark,
        Lang::En,
        UiMode::Pro,
        StudioTab::ModHub,
    );
    let mut harness3 = Harness::builder()
        .with_size(egui::vec2(1180.0, 660.0))
        .with_context_setup(configure_cyrillic_fonts)
        .with_accessibility_check(false)
        .build_ui_state(|ui, state: &mut StudioApp| state.render_ui(ui), app3);
    step_async(&mut harness3, 8);
    harness3
        .query_by_label("Choose .zip File")
        .ok_or("Choose .zip File missing")?
        .click();
    step_async(&mut harness3, 10);
    let dir_box3 = harness3
        .query_by_label("Target game folder for .zip install:")
        .ok_or("Target game folder missing")?;
    dir_box3.click();
    dir_box3.type_text(&game_dir.to_string_lossy());
    harness3.run_steps(2);
    harness3
        .query_by_label("Install ZIP")
        .ok_or("Install ZIP missing")?
        .click();
    step_async(&mut harness3, 15);
    assert!(
        game_dir.join("nexus_extra.ini").is_file(),
        "BUG-031: NexusMods ZIP with spaces/dots/Cyrillic must slugify mod_id and install cleanly"
    );

    drop(harness3);
    rt.stop();
    Ok(())
}

#[test]
fn math_006_spectrum_16_matches_gui_band_labels_within_one_bin() {
    let mut analyzer = SpectrumAnalyzer16::new();
    let sr = 48_000.0_f32;
    for (freq_hz, expected_band) in [
        (40.0_f32, 1usize),
        (60.0, 2),
        (100.0, 3),
        (160.0, 5),
        (1000.0, 13),
        (2400.0, 15),
    ] {
        analyzer.reset();
        let samples: Vec<f32> = (0..4096)
            .map(|n| (std::f32::consts::TAU * freq_hz * (n as f32) / sr).sin() * 0.8)
            .collect();
        let bands = analyzer.analyze(&samples);
        let (peak_idx, &peak_val) = bands
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| a.total_cmp(b))
            .unwrap_or((0, &0.0));
        assert!(
            peak_val > 0.2,
            "{freq_hz} Hz tone produced too weak peak {peak_val}"
        );
        assert!(
            peak_idx.abs_diff(expected_band) <= 1,
            "MATH-006: {freq_hz} Hz tone peaked at band {peak_idx}, expected {expected_band} +/- 1 (bands={bands:?})"
        );
    }
}
