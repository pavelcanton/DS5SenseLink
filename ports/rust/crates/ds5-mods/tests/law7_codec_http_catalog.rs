use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::error::Error;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ds5_mods::catalog::{
    CatalogGame, CatalogManager, ModCatalogEntry, merge_user_mods, resolve_mod_page_url,
    resolve_repo_page_url, sanitize_mod_id, sync_catalogs_from_github,
};
use ds5_mods::downloader::{ModDownloader, StagedModRecord};
use ds5_mods::dsx_codec::{
    DsxInstructionType, build_dsx_status_reply, decode_dsx_packet, prevalidate_base64_wav,
    translate_dsx_trigger,
};
use ds5_mods::error::ModsError;
use ds5_mods::http_safe::{
    HttpFetcher, HttpResponse, RawHttpHop, RawHttpTransport, SafeRustlsFetcher,
    SsrfSafeDnsResolver, is_floating_latest_release_url, validate_allowlisted_https_url,
    validate_redirect_chain,
};
use reqwest::dns::{Name, Resolve};
use serde_json::{Value, json};
use url::Url;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

type TestResult = Result<(), Box<dyn Error>>;

fn make_zip_bytes(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cur);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for &(name, data) in entries {
            zw.start_file(name, opts)?;
            zw.write_all(data)?;
        }
        zw.finish()?;
    }
    Ok(cur.into_inner())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

#[allow(clippy::too_many_arguments)]
fn build_wav(
    fmt_tag: u16,
    channels: u16,
    sample_rate: u32,
    block_align: u16,
    bits: u16,
    extra_fmt: &[u8],
    data_len: usize,
    include_junk_odd: bool,
) -> Vec<u8> {
    let mut fmt = Vec::with_capacity(16 + extra_fmt.len());
    fmt.extend_from_slice(&fmt_tag.to_le_bytes());
    fmt.extend_from_slice(&channels.to_le_bytes());
    fmt.extend_from_slice(&sample_rate.to_le_bytes());
    fmt.extend_from_slice(&(sample_rate.saturating_mul(u32::from(block_align))).to_le_bytes());
    fmt.extend_from_slice(&block_align.to_le_bytes());
    fmt.extend_from_slice(&bits.to_le_bytes());
    fmt.extend_from_slice(extra_fmt);

    let mut body = Vec::new();
    body.extend_from_slice(b"WAVE");
    if include_junk_odd {
        body.extend_from_slice(b"JUNK");
        body.extend_from_slice(&3u32.to_le_bytes());
        body.extend_from_slice(&[1, 2, 3, 0]); // 3 bytes + 1 pad byte
    }
    body.extend_from_slice(b"fmt ");
    body.extend_from_slice(&(fmt.len() as u32).to_le_bytes());
    body.extend_from_slice(&fmt);
    if fmt.len() & 1 != 0 {
        body.push(0);
    }
    body.extend_from_slice(b"data");
    body.extend_from_slice(&(data_len as u32).to_le_bytes());
    body.resize(body.len() + data_len, 0u8);

    let mut riff = Vec::with_capacity(8 + body.len());
    riff.extend_from_slice(b"RIFF");
    riff.extend_from_slice(&(body.len() as u32).to_le_bytes());
    riff.extend_from_slice(&body);
    riff
}

// =========================================================================
// 1. dsx_codec.rs — All 19 Trigger Modes, Custom/Paliverse/Firewall, WAV, JSON
// =========================================================================

#[test]
fn law7_dsx_codec_all_19_modes_custom_opcodes_wav_and_packet_edges() -> TestResult {
    // Instruction enum coverage
    for v in 0..=11u8 {
        assert!(DsxInstructionType::from_u8(v).is_some());
    }
    assert!(DsxInstructionType::from_u8(12).is_none());

    // Modes 0..=18 including default and custom parameter combinations
    for mode in [0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11] {
        let _ = translate_dsx_trigger(mode, &[])?;
    }
    // Mode 8: 0-arg, 1-arg, and 3-arg
    let _ = translate_dsx_trigger(8, &[])?;
    let _ = translate_dsx_trigger(8, &[json!(40)])?;
    let _ = translate_dsx_trigger(8, &[json!(2), json!(6), json!(50)])?;

    // Modes 13..=18
    let _ = translate_dsx_trigger(13, &[json!(2), json!(7)])?;
    let _ = translate_dsx_trigger(14, &[json!(1), json!(6), json!(5), json!(6)])?;
    let _ = translate_dsx_trigger(15, &[json!(1), json!(7), json!(2), json!(5), json!(12)])?;
    let _ = translate_dsx_trigger(16, &[json!(2), json!(6), json!(7)])?;
    let _ = translate_dsx_trigger(17, &[json!(1), json!(5), json!(30)])?;
    // Mode 18: int period, u64 period, float < 25.5, float >= 25.5, negative float Err, string Err
    let _ = translate_dsx_trigger(18, &[])?;
    let _ = translate_dsx_trigger(
        18,
        &[json!(1), json!(6), json!(3), json!(7), json!(24), json!(u64::MAX)],
    )?;
    let m18_f1 =
        translate_dsx_trigger(18, &[json!(1), json!(6), json!(3), json!(7), json!(24), json!(1.5)])?;
    assert_eq!(m18_f1.period, 15);
    let m18_f2 = translate_dsx_trigger(
        18,
        &[json!(1), json!(6), json!(3), json!(7), json!(24), json!(30.0)],
    )?;
    assert_eq!(m18_f2.period, 255);
    assert!(
        translate_dsx_trigger(
            18,
            &[json!(1), json!(6), json!(3), json!(7), json!(24), json!(-1.0)]
        )
        .is_err()
    );
    assert!(
        translate_dsx_trigger(
            18,
            &[json!(1), json!(6), json!(3), json!(7), json!(24), json!("bad")]
        )
        .is_err()
    );
    assert!(translate_dsx_trigger(19, &[]).is_err());
    assert!(translate_dsx_trigger(-5, &[]).is_err());

    // Mode 12: empty extra, out-of-range opcodes, Paliverse 0..=16, official/extended 0x21..0x27, deprecated
    let _ = translate_dsx_trigger(12, &[])?;
    assert!(translate_dsx_trigger(12, &[json!(-1)]).is_err());
    assert!(translate_dsx_trigger(12, &[json!(300)]).is_err());
    assert!(translate_dsx_trigger(12, &[json!(u64::MAX)]).is_err());
    for pal in [0, 2, 7, 10, 15] {
        let _ = translate_dsx_trigger(12, &[json!(pal), json!(2), json!(6), json!(30)])?;
    }
    for ext_op in [0x21, 0x22, 0x23, 0x25, 0x26, 0x27] {
        let _ = translate_dsx_trigger(
            12,
            &[
                json!(ext_op),
                json!(2),
                json!(6),
                json!(4),
                json!(6),
                json!(20),
                json!(3),
            ],
        )?;
    }
    for blocked in [0x11, 0x20, 0xFC, 0xFD, 0xFE, 0xFF] {
        assert!(translate_dsx_trigger(12, &[json!(blocked)]).is_err());
    }

    // WAV prevalidation branches
    assert!(prevalidate_base64_wav("").is_err());
    let over_b64 = "A".repeat(70_000);
    assert!(prevalidate_base64_wav(&over_b64).is_err());
    assert!(prevalidate_base64_wav("@@@not_b64@@@").is_err());
    assert!(prevalidate_base64_wav(&STANDARD.encode(b"RIFFshort")).is_err());

    // Truncated non-data chunk (body_end > raw.len()) -> missing fmt/data
    let trunc_chunk = b"RIFF\x20\x00\x00\x00WAVEfmt \xFF\x00\x00\x001234";
    assert!(prevalidate_base64_wav(&STANDARD.encode(trunc_chunk)).is_err());

    // Truncated fmt (< 16 bytes)
    let short_fmt =
        b"RIFF\x18\x00\x00\x00WAVEfmt \x04\x00\x00\x00\x01\x00\x02\x00data\x00\x00\x00\x00";
    assert!(prevalidate_base64_wav(&STANDARD.encode(short_fmt)).is_err());

    // Odd JUNK chunk + PCM 24-bit valid
    let pcm24 = build_wav(0x0001, 2, 48_000, 6, 24, &[], 12, true);
    assert!(prevalidate_base64_wav(&STANDARD.encode(&pcm24)).is_ok());

    // IEEE Float 32-bit valid vs 16-bit invalid
    let flt32 = build_wav(0x0003, 2, 48_000, 8, 32, &[], 16, false);
    assert!(prevalidate_base64_wav(&STANDARD.encode(&flt32)).is_ok());
    let flt16 = build_wav(0x0003, 2, 48_000, 4, 16, &[], 8, false);
    assert!(prevalidate_base64_wav(&STANDARD.encode(&flt16)).is_err());

    // WAVEFORMATEXTENSIBLE (0xFFFE): valid PCM, valid Float, bad cbSize, unknown GUID, bad valid_bits
    let sub_pcm: [u8; 16] = [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B,
        0x71,
    ];
    let sub_flt: [u8; 16] = [
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B,
        0x71,
    ];
    let mut ext_pcm_tail = Vec::new();
    ext_pcm_tail.extend_from_slice(&22u16.to_le_bytes()); // cbSize
    ext_pcm_tail.extend_from_slice(&16u16.to_le_bytes()); // wValidBitsPerSample
    ext_pcm_tail.extend_from_slice(&3u32.to_le_bytes()); // dwChannelMask
    ext_pcm_tail.extend_from_slice(&sub_pcm);
    let ext_pcm = build_wav(0xFFFE, 2, 48_000, 4, 16, &ext_pcm_tail, 8, false);
    assert!(prevalidate_base64_wav(&STANDARD.encode(&ext_pcm)).is_ok());

    let mut ext_flt_tail = Vec::new();
    ext_flt_tail.extend_from_slice(&22u16.to_le_bytes());
    ext_flt_tail.extend_from_slice(&32u16.to_le_bytes());
    ext_flt_tail.extend_from_slice(&3u32.to_le_bytes());
    ext_flt_tail.extend_from_slice(&sub_flt);
    let ext_flt = build_wav(0xFFFE, 2, 48_000, 8, 32, &ext_flt_tail, 16, false);
    assert!(prevalidate_base64_wav(&STANDARD.encode(&ext_flt)).is_ok());

    // Float valid_bits mismatch (24 != 32)
    let mut ext_flt_bad_vb = ext_flt_tail.clone();
    ext_flt_bad_vb[2..4].copy_from_slice(&24u16.to_le_bytes());
    let bad_vb_wav = build_wav(0xFFFE, 2, 48_000, 8, 32, &ext_flt_bad_vb, 16, false);
    assert!(prevalidate_base64_wav(&STANDARD.encode(&bad_vb_wav)).is_err());

    // PCM valid_bits == 0
    let mut ext_pcm_zero_vb = ext_pcm_tail.clone();
    ext_pcm_zero_vb[2..4].copy_from_slice(&0u16.to_le_bytes());
    let zero_vb_wav = build_wav(0xFFFE, 2, 48_000, 4, 16, &ext_pcm_zero_vb, 8, false);
    assert!(prevalidate_base64_wav(&STANDARD.encode(&zero_vb_wav)).is_err());

    // Bad cbSize (10 < 22)
    let mut ext_bad_cb = ext_pcm_tail.clone();
    ext_bad_cb[0..2].copy_from_slice(&10u16.to_le_bytes());
    let bad_cb_wav = build_wav(0xFFFE, 2, 48_000, 4, 16, &ext_bad_cb, 8, false);
    assert!(prevalidate_base64_wav(&STANDARD.encode(&bad_cb_wav)).is_err());

    // Unknown extensible SubFormat GUID
    let mut ext_bad_guid = ext_pcm_tail;
    ext_bad_guid[8..24].fill(0xAA);
    let bad_guid_wav = build_wav(0xFFFE, 2, 48_000, 4, 16, &ext_bad_guid, 8, false);
    assert!(prevalidate_base64_wav(&STANDARD.encode(&bad_guid_wav)).is_err());

    // Unsupported format tag, channels, sample rate, bit depth, block_align, and > 48000 resampled frames
    assert!(
        prevalidate_base64_wav(&STANDARD.encode(build_wav(0x0055, 2, 48_000, 4, 16, &[], 8, false)))
            .is_err()
    );
    assert!(
        prevalidate_base64_wav(&STANDARD.encode(build_wav(0x0001, 0, 48_000, 4, 16, &[], 8, false)))
            .is_err()
    );
    assert!(
        prevalidate_base64_wav(&STANDARD.encode(build_wav(0x0001, 2, 4_000, 4, 16, &[], 8, false)))
            .is_err()
    );
    assert!(
        prevalidate_base64_wav(&STANDARD.encode(build_wav(0x0001, 2, 48_000, 4, 12, &[], 8, false)))
            .is_err()
    );
    assert!(
        prevalidate_base64_wav(&STANDARD.encode(build_wav(0x0001, 2, 48_000, 5, 16, &[], 8, false)))
            .is_err()
    );
    // 8001 frames @ 8000 Hz => 48006 resampled frames (> 48000 cap!)
    let over_frames = build_wav(0x0001, 1, 8_000, 1, 8, &[], 8_001, false);
    assert!(prevalidate_base64_wav(&STANDARD.encode(&over_frames)).is_err());

    // Packet validation & instruction branches
    assert!(decode_dsx_packet(b"").is_err());
    let oversize_pkt = vec![b' '; 65_536];
    assert!(decode_dsx_packet(&oversize_pkt).is_err());
    assert!(decode_dsx_packet(b"{bad").is_err());
    assert!(decode_dsx_packet(b"[1,2,3]").is_err());
    assert!(decode_dsx_packet(br#"{"a":[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]}"#).is_err());
    assert!(
        decode_dsx_packet(
            br#"{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":{"i":{"j":{"k":{"l":{"m":{"n":{"o":{"p":{"q":1}}}}}}}}}}}}}}}}}"#
        )
        .is_err()
    );
    assert!(decode_dsx_packet(br#"{"instructions":123}"#).is_err());
    let many_instrs = json!({"instructions": vec![json!({"type": 0}); 65]}).to_string();
    assert!(decode_dsx_packet(many_instrs.as_bytes()).is_err());
    assert!(decode_dsx_packet(br#"{"instructions":[123]}"#).is_err());
    assert!(decode_dsx_packet(br#"{"instructions":[{}]}"#).is_err());
    assert!(decode_dsx_packet(br#"{"instructions":[{"type":"str"}]}"#).is_err());
    assert!(decode_dsx_packet(br#"{"instructions":[{"type":1,"parameters":"bad"}]}"#).is_err());
    let many_params =
        json!({"instructions": [{"type": 0, "parameters": vec![json!(0); 33]}]}).to_string();
    assert!(decode_dsx_packet(many_params.as_bytes()).is_err());
    let long_str =
        json!({"instructions": [{"type": 1, "parameters": [0, "x".repeat(300)]}]}).to_string();
    assert!(decode_dsx_packet(long_str.as_bytes()).is_err());

    // Per-instruction runtime branches inside decode_dsx_packet
    let mixed = json!({
        "instructions": [
            {"type": 0, "parameters": []},
            {"type": 1, "parameters": [0, "bad_side", 1]},
            {"type": 1, "parameters": [0, 1, "bad_mode"]},
            {"type": 1, "parameters": [0, 1, 99]},
            {"type": 1, "parameters": [0, 1, 3]},
            {"type": 4, "parameters": [0, 1, 100]},
            {"type": 4, "parameters": [0, "bad_side", 100]},
            {"type": 4, "parameters": [0, 2, "bad_thresh"]},
            {"type": 4, "parameters": [0, 2, 200]},
            {"type": 2, "parameters": [0, "bad_r", 0, 0]},
            {"type": 3, "parameters": [0, true, false, 1, 0, true]},
            {"type": 5, "parameters": [0, 0]},
            {"type": 5, "parameters": [0, 2]},
            {"type": 6, "parameters": [0, 0]},
            {"type": 6, "parameters": [0, 1]},
            {"type": 6, "parameters": [0, 3]},
            {"type": 6, "parameters": [0, 4]},
            {"type": 6, "parameters": [0, 5]},
            {"type": 6, "parameters": [0, 99]},
            {"type": 9, "parameters": [0, 100, 150]},
            {"type": 10, "parameters": [0, 12345]},
            {"type": 10, "parameters": [0, "not_valid_base64@@@"]},
            {"type": 11, "parameters": []}
        ]
    })
    .to_string();
    let dec = decode_dsx_packet(mixed.as_bytes())?;
    assert!(dec.status_requested);
    assert!(dec.applied_count >= 12);
    assert!(dec.errors.len() >= 8);

    // Status reply USB connected case
    let usb_reply: Value = serde_json::from_slice(&build_dsx_status_reply(true, 75, false))?;
    assert_eq!(usb_reply["Devices"][0]["ConnectionType"].as_str(), Some("USB"));
    Ok(())
}

// =========================================================================
// 2. http_safe.rs — Off-reactor DNS seam, Redirects, Content-Length, Deadlines
// =========================================================================

#[derive(Default)]
struct NotifyWake {
    notified: Mutex<bool>,
    cvar: Condvar,
}

impl std::task::Wake for NotifyWake {
    fn wake(self: Arc<Self>) {
        let mut g = self.notified.lock().unwrap_or_else(|p| p.into_inner());
        *g = true;
        self.cvar.notify_all();
    }
}

fn block_on_resolving(mut fut: reqwest::dns::Resolving) -> Result<Vec<SocketAddr>, String> {
    let notify = Arc::new(NotifyWake::default());
    let waker: Waker = Arc::clone(&notify).into();
    let mut cx = Context::from_waker(&waker);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(addrs)) => return Ok(addrs.collect()),
            Poll::Ready(Err(e)) => return Err(e.to_string()),
            Poll::Pending => {
                let g = notify.notified.lock().unwrap_or_else(|p| p.into_inner());
                let (mut g2, _) = notify
                    .cvar
                    .wait_timeout_while(g, Duration::from_millis(50), |n| !*n)
                    .unwrap_or_else(|p| p.into_inner());
                *g2 = false;
            }
        }
    }
}

struct ScriptedHop {
    status: u16,
    location: Option<Result<String, &'static str>>,
    content_length: Option<u64>,
    body: Box<dyn Read + Send>,
}

struct ScriptedTransport {
    hops: Mutex<VecDeque<Result<ScriptedHop, ModsError>>>,
}

impl ScriptedTransport {
    fn new(hops: Vec<Result<ScriptedHop, ModsError>>) -> Self {
        Self {
            hops: Mutex::new(hops.into()),
        }
    }
}

impl RawHttpTransport for ScriptedTransport {
    fn send_get(&self, _url: &Url, _remaining: Duration) -> Result<RawHttpHop, ModsError> {
        let mut g = self.hops.lock().unwrap_or_else(|p| p.into_inner());
        match g.pop_front() {
            Some(Ok(h)) => Ok(RawHttpHop {
                status: h.status,
                location: h.location,
                content_length: h.content_length,
                body: h.body,
            }),
            Some(Err(e)) => Err(e),
            None => Err(ModsError::Io("no more scripted hops".into())),
        }
    }
}

struct ForbiddenBodyReader {
    was_read: Arc<AtomicBool>,
}

impl Read for ForbiddenBodyReader {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        self.was_read.store(true, Ordering::SeqCst);
        Err(std::io::Error::other(
            "read failure at https://objects.githubusercontent.com/secret.zip?X-Amz-Signature=TOPSECRET#frag",
        ))
    }
}

struct SlowDripReader {
    sleep_per_chunk: Duration,
}

impl Read for SlowDripReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        thread::sleep(self.sleep_per_chunk);
        if buf.is_empty() {
            return Ok(0);
        }
        buf[0] = b'x';
        Ok(1)
    }
}

#[test]
fn law7_http_safe_dns_resolver_transport_redirects_caps_and_deadlines() -> TestResult {
    // 1. URL prevalidation & floating latest checks
    for bad in [
        "",
        "github.com/no-scheme",
        "ftp://github.com/a",
        "https:///missing-host",
        "https://github.com./trailing-dot",
        "https://git%68ub.com/a",
        "https://github.com/a/%2",
        "https://github.com/a/%ZZ",
        "https://github.com/a/%2f/b",
        "https://github.com/a/%5c/b",
        "https://github.com/a/%00/b",
        "https://github.com/a/../b",
        "https://github.com/a/./b",
    ] {
        assert!(
            validate_allowlisted_https_url(bad).is_err(),
            "expected '{bad}' to fail URL validation"
        );
    }
    let parsed_latest = Url::parse("https://api.github.com/repos/o/r/releases/%6Catest")?;
    assert!(is_floating_latest_release_url(&parsed_latest));
    let parsed_tag = Url::parse("https://api.github.com/repos/o/r/releases/tags/v1.0")?;
    assert!(!is_floating_latest_release_url(&parsed_tag));

    // Redirect chain validation edge cases
    assert!(validate_redirect_chain(&[]).is_err());
    assert!(
        validate_redirect_chain(&[
            "https://github.com/1",
            "https://github.com/2",
            "https://github.com/3",
            "https://github.com/4",
            "https://github.com/5",
            "https://github.com/6",
            "https://github.com/7",
        ])
        .is_err()
    );
    assert!(validate_redirect_chain(&["https://github.com/a", ""]).is_err());
    assert!(validate_redirect_chain(&["https://github.com/a", " https://github.com/b"]).is_err());
    assert!(validate_redirect_chain(&["https://github.com/a", "https://@github.com/b"]).is_err());
    assert!(validate_redirect_chain(&["https://github.com/a", "//user@github.com/b"]).is_err());
    assert!(validate_redirect_chain(&["https://github.com/a", "../b"]).is_err());
    assert!(validate_redirect_chain(&["https://github.com/a", "/org/repo/mod.zip"]).is_ok());
    assert!(
        validate_redirect_chain(&[
            "https://github.com/a",
            "//objects.githubusercontent.com/pkg.zip"
        ])
        .is_ok()
    );

    // 2. SsrfSafeDnsResolver off-reactor future tests
    let ok_dns = SsrfSafeDnsResolver::with_custom_lookup(
        Arc::new(|_| Ok(vec![SocketAddr::from(([140, 82, 121, 4], 443))])),
        Duration::from_secs(2),
    );
    let resolved = block_on_resolving(ok_dns.resolve("github.com".parse::<Name>()?))?;
    assert_eq!(resolved.len(), 1);

    let empty_dns = SsrfSafeDnsResolver::with_custom_lookup(
        Arc::new(|_| Ok(Vec::new())),
        Duration::from_secs(2),
    );
    assert!(block_on_resolving(empty_dns.resolve("github.com".parse::<Name>()?)).is_err());

    let loopback_dns = SsrfSafeDnsResolver::with_custom_lookup(
        Arc::new(|_| Ok(vec![SocketAddr::from(([127, 0, 0, 1], 443))])),
        Duration::from_secs(2),
    );
    let lb_err = block_on_resolving(loopback_dns.resolve("github.com".parse::<Name>()?));
    assert!(lb_err.is_err());

    // Hung DNS times out cleanly within ~40ms!
    let hung_dns = SsrfSafeDnsResolver::with_custom_lookup(
        Arc::new(|_| {
            thread::sleep(Duration::from_millis(250));
            Ok(vec![SocketAddr::from(([140, 82, 121, 4], 443))])
        }),
        Duration::from_millis(30),
    );
    let t0 = Instant::now();
    let tmo_res = block_on_resolving(hung_dns.resolve("github.com".parse::<Name>()?));
    assert!(tmo_res.is_err());
    assert!(t0.elapsed() < Duration::from_millis(200));

    // Dropping a hung DNS future cancels immediately without blocking!
    let t_drop = Instant::now();
    {
        let fut = hung_dns.resolve("github.com".parse::<Name>()?);
        drop(fut);
    }
    assert!(t_drop.elapsed() < Duration::from_millis(50));
    thread::sleep(Duration::from_millis(260)); // let detached mock thread finish cleanly

    // 3. SafeRustlsFetcher with injected RawHttpTransport
    // 3a. Multi-hop redirect -> 200 + presigned query token stripped from final_url
    let fetcher_ok = SafeRustlsFetcher::with_raw_transport(
        Arc::new(ScriptedTransport::new(vec![
            Ok(ScriptedHop {
                status: 302,
                location: Some(Ok(
                    "https://objects.githubusercontent.com/asset/mod.zip?X-Amz-Signature=SECRET123#frag"
                        .into(),
                )),
                content_length: None,
                body: Box::new(Cursor::new(Vec::new())),
            }),
            Ok(ScriptedHop {
                status: 200,
                location: None,
                content_length: Some(5),
                body: Box::new(Cursor::new(b"HELLO".to_vec())),
            }),
        ])),
        Duration::from_secs(5),
    );
    let resp_ok = fetcher_ok.get_bytes(
        "https://github.com/org/repo/releases/download/v1.0/mod.zip",
        1024,
    )?;
    assert_eq!(resp_ok.status, 200);
    assert_eq!(resp_ok.body, b"HELLO");
    assert_eq!(
        resp_ok.final_url,
        "https://objects.githubusercontent.com/asset/mod.zip"
    );

    // 3b. Non-200 response MUST NOT read body!
    let was_read_404 = Arc::new(AtomicBool::new(false));
    let fetcher_404 = SafeRustlsFetcher::with_raw_transport(
        Arc::new(ScriptedTransport::new(vec![Ok(ScriptedHop {
            status: 404,
            location: None,
            content_length: Some(99_999_999),
            body: Box::new(ForbiddenBodyReader {
                was_read: Arc::clone(&was_read_404),
            }),
        })])),
        Duration::from_secs(5),
    );
    let r404 = fetcher_404.get_bytes(
        "https://github.com/org/repo/releases/download/v1/x.zip?tok=1",
        64,
    )?;
    assert_eq!(r404.status, 404);
    assert!(r404.body.is_empty());
    assert!(!was_read_404.load(Ordering::SeqCst));
    assert!(!r404.final_url.contains("tok=1"));

    // 3c. Content-Length > max_bytes fails fast BEFORE reading body!
    let was_read_cl = Arc::new(AtomicBool::new(false));
    let fetcher_cl = SafeRustlsFetcher::with_raw_transport(
        Arc::new(ScriptedTransport::new(vec![Ok(ScriptedHop {
            status: 200,
            location: None,
            content_length: Some(2048),
            body: Box::new(ForbiddenBodyReader {
                was_read: Arc::clone(&was_read_cl),
            }),
        })])),
        Duration::from_secs(5),
    );
    assert!(fetcher_cl.get_bytes("https://github.com/org/repo", 1024).is_err());
    assert!(!was_read_cl.load(Ordering::SeqCst));

    // 3d. Streaming body exceeds max_bytes without Content-Length
    let fetcher_over = SafeRustlsFetcher::with_raw_transport(
        Arc::new(ScriptedTransport::new(vec![Ok(ScriptedHop {
            status: 200,
            location: None,
            content_length: None,
            body: Box::new(Cursor::new(vec![b'A'; 100])),
        })])),
        Duration::from_secs(5),
    );
    assert!(fetcher_over.get_bytes("https://github.com/org/repo", 50).is_err());

    // 3e. Body read I/O error scrubs presigned query tokens!
    let fetcher_io_err = SafeRustlsFetcher::with_raw_transport(
        Arc::new(ScriptedTransport::new(vec![Ok(ScriptedHop {
            status: 200,
            location: None,
            content_length: None,
            body: Box::new(ForbiddenBodyReader {
                was_read: Arc::new(AtomicBool::new(false)),
            }),
        })])),
        Duration::from_secs(5),
    );
    let err_msg = match fetcher_io_err.get_bytes("https://github.com/org/repo", 1024) {
        Ok(_) => return Err("expected body read error".into()),
        Err(e) => e.to_string(),
    };
    assert!(!err_msg.contains("TOPSECRET"), "leaked query secret: {err_msg}");

    // 3f. Slow-drip reader exceeds overall wall-clock deadline!
    let fetcher_slow = SafeRustlsFetcher::with_raw_transport(
        Arc::new(ScriptedTransport::new(vec![Ok(ScriptedHop {
            status: 200,
            location: None,
            content_length: None,
            body: Box::new(SlowDripReader {
                sleep_per_chunk: Duration::from_millis(25),
            }),
        })])),
        Duration::from_millis(35),
    );
    assert!(fetcher_slow.get_bytes("https://github.com/org/repo", 1024).is_err());

    // 3g. Missing Location, non-ASCII Location, and > 5 redirects
    let fetcher_no_loc = SafeRustlsFetcher::with_raw_transport(
        Arc::new(ScriptedTransport::new(vec![Ok(ScriptedHop {
            status: 301,
            location: None,
            content_length: None,
            body: Box::new(Cursor::new(Vec::new())),
        })])),
        Duration::from_secs(2),
    );
    assert!(fetcher_no_loc.get_bytes("https://github.com/org/repo", 1024).is_err());

    let fetcher_bad_loc = SafeRustlsFetcher::with_raw_transport(
        Arc::new(ScriptedTransport::new(vec![Ok(ScriptedHop {
            status: 301,
            location: Some(Err("non-ASCII Location header")),
            content_length: None,
            body: Box::new(Cursor::new(Vec::new())),
        })])),
        Duration::from_secs(2),
    );
    assert!(fetcher_bad_loc.get_bytes("https://github.com/org/repo", 1024).is_err());

    let mut loop_hops = Vec::new();
    for _ in 0..7 {
        loop_hops.push(Ok(ScriptedHop {
            status: 302,
            location: Some(Ok("https://github.com/org/repo".into())),
            content_length: None,
            body: Box::new(Cursor::new(Vec::new())),
        }));
    }
    let fetcher_loop = SafeRustlsFetcher::with_raw_transport(
        Arc::new(ScriptedTransport::new(loop_hops)),
        Duration::from_secs(2),
    );
    assert!(fetcher_loop.get_bytes("https://github.com/org/repo", 1024).is_err());
    Ok(())
}

// =========================================================================
// 3. downloader.rs & catalog.rs — Asset Ranking, Manifests, Catalog Sync & Merging
// =========================================================================

struct DictFetcher {
    map: HashMap<String, (u16, Vec<u8>, String)>,
}

impl HttpFetcher for DictFetcher {
    fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<HttpResponse, ModsError> {
        validate_allowlisted_https_url(url)?;
        if let Some((status, body, final_url)) = self.map.get(url) {
            if body.len() > max_bytes {
                return Err(ModsError::ModHub("exceeds max_bytes".into()));
            }
            return Ok(HttpResponse {
                status: *status,
                final_url: final_url.clone(),
                body: body.clone(),
            });
        }
        Ok(HttpResponse {
            status: 404,
            final_url: url.to_string(),
            body: Vec::new(),
        })
    }
}

#[test]
fn law7_downloader_release_ranking_manifest_roundtrip_and_catalog_full() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dl = ModDownloader::new(tmp.path().join("staging"))?;

    let zip_bytes = make_zip_bytes(&[("plugins/mod.asi", b"MOD_ASI")])?;
    let zip_sha = sha256_hex(&zip_bytes);

    let api_url = "https://api.github.com/repos/owner/repo/releases/12345";
    let best_url = "https://github.com/owner/repo/releases/download/v2.0/Mod-win64-en.zip";
    let release_payload = json!({
        "tag_name": "v2.0.0",
        "assets": [
            {"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/owner/repo/releases/download/v2.0/SHA256SUMS.txt"},
            {"name": "Mod-win64-en.zip.sha256", "browser_download_url": "https://github.com/owner/repo/releases/download/v2.0/Mod-win64-en.zip.sha256"},
            {"name": "", "browser_download_url": ""},
            {"name": "Mod-symbols.zip", "browser_download_url": "https://github.com/owner/repo/releases/download/v2.0/Mod-symbols.zip"},
            {"name": "Mod-win32-cn.zip", "browser_download_url": "https://github.com/owner/repo/releases/download/v2.0/Mod-win32-cn.zip"},
            {"name": "Mod-neutral.zip", "browser_download_url": "https://github.com/owner/repo/releases/download/v2.0/Mod-neutral.zip"},
            {"name": "Mod-win64-zh.zip", "browser_download_url": "https://github.com/owner/repo/releases/download/v2.0/Mod-win64-zh.zip"},
            {"name": "Mod-win64-en.zip", "browser_download_url": best_url}
        ]
    });

    let mut map = HashMap::new();
    map.insert(
        api_url.to_string(),
        (200, serde_json::to_vec(&release_payload)?, api_url.to_string()),
    );
    map.insert(
        best_url.to_string(),
        (200, zip_bytes, format!("{best_url}?token=redacted")),
    );
    let fetcher = DictFetcher { map };

    let mut entry = ModCatalogEntry {
        id: "ranked_mod".into(),
        name: "Ranked".into(),
        tier: "github_release".into(),
        category: "mods".into(),
        games: vec!["rdr2".into()],
        repo: Some("owner/repo".into()),
        version: "1.0.0".into(),
        license: "MIT".into(),
        bridge_mode: "dsx_udp".into(),
        asset_type: ".ZIP".into(),
        release_api_url: Some(api_url.into()),
        page_url: Some("https://github.com/owner/repo".into()),
        pinned_sha256: Some(zip_sha.clone()),
        requires_manual_exec: false,
        story_only: false,
        summary_ru: String::new(),
        notes: String::new(),
        requires: vec![],
        extra: BTreeMap::new(),
    };

    // Guard error branches on download_and_stage
    assert!(dl.download_and_stage(&fetcher, &entry, 0).is_err());
    let mut manual_e = entry.clone();
    manual_e.requires_manual_exec = true;
    assert!(dl.download_and_stage(&fetcher, &manual_e, 1024).is_err());
    let mut exe_type_e = entry.clone();
    exe_type_e.asset_type = "exe".into();
    assert!(dl.download_and_stage(&fetcher, &exe_type_e, 1024).is_err());
    let mut no_url_e = entry.clone();
    no_url_e.release_api_url = None;
    assert!(dl.download_and_stage(&fetcher, &no_url_e, 1024).is_err());

    // Happy-path ranked download & read_stage_manifest round-trip
    let rec = dl.download_and_stage(&fetcher, &entry, 1024 * 1024)?;
    assert_eq!(rec.version, "v2.0.0");
    assert_eq!(rec.release_tag.as_deref(), Some("v2.0.0"));
    assert!(!rec.source_url.contains("token="));
    let loaded_rec = dl.read_stage_manifest("ranked_mod")?;
    assert_eq!(loaded_rec, rec);

    // Mismatched mod_id in stage_manifest.json
    let bad_stage_dir = tmp.path().join("staging").join("mismatch_mod");
    fs::create_dir_all(&bad_stage_dir)?;
    fs::write(
        bad_stage_dir.join("stage_manifest.json"),
        serde_json::to_string(&rec)?,
    )?;
    assert!(dl.read_stage_manifest("mismatch_mod").is_err());

    // Release API error branches (non-200 API, bad JSON, missing assets, non-200 ZIP, redirect to /releases/latest)
    let mut err_map = HashMap::new();
    err_map.insert(
        "https://api.github.com/repos/o/r/releases/1".into(),
        (502, Vec::new(), "https://api.github.com/repos/o/r/releases/1".into()),
    );
    err_map.insert(
        "https://api.github.com/repos/o/r/releases/2".into(),
        (200, b"{bad".to_vec(), "https://api.github.com/repos/o/r/releases/2".into()),
    );
    err_map.insert(
        "https://api.github.com/repos/o/r/releases/3".into(),
        (200, b"{}".to_vec(), "https://api.github.com/repos/o/r/releases/3".into()),
    );
    err_map.insert(
        "https://github.com/o/r/releases/download/v1/bad500.zip".into(),
        (
            500,
            Vec::new(),
            "https://github.com/o/r/releases/download/v1/bad500.zip".into(),
        ),
    );
    err_map.insert(
        "https://github.com/o/r/releases/download/v1/redir.zip".into(),
        (
            200,
            b"PK".to_vec(),
            "https://github.com/o/r/releases/latest/download/redir.zip".into(),
        ),
    );
    let err_fetcher = DictFetcher { map: err_map };
    for u in [
        "https://api.github.com/repos/o/r/releases/1",
        "https://api.github.com/repos/o/r/releases/2",
        "https://api.github.com/repos/o/r/releases/3",
        "https://github.com/o/r/releases/download/v1/bad500.zip",
        "https://github.com/o/r/releases/download/v1/redir.zip",
    ] {
        entry.release_api_url = Some(u.into());
        assert!(dl.download_and_stage(&err_fetcher, &entry, 1024 * 1024).is_err());
    }

    // StagedModRecord custom timestamp/bool deserializers
    let null_ts_stage: StagedModRecord = serde_json::from_value(json!({
        "mod_id": "m",
        "filename": "m.zip",
        "staged_path": r"C:\Games\m.zip",
        "size_bytes": 10,
        "sha256": zip_sha,
        "sha256_verified": null,
        "staged_at": null
    }))?;
    assert!(!null_ts_stage.pinned_verified);
    assert_eq!(null_ts_stage.staged_at, 0);

    assert!(
        serde_json::from_value::<StagedModRecord>(json!({
            "mod_id": "m", "filename": "m.zip", "staged_path": r"C:\m.zip",
            "size_bytes": 1, "sha256": "0".repeat(64), "staged_at": -5
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<StagedModRecord>(json!({
            "mod_id": "m", "filename": "m.zip", "staged_path": r"C:\m.zip",
            "size_bytes": 1, "sha256": "0".repeat(64), "staged_at": "bad"
        }))
        .is_err()
    );

    // Catalog full branch coverage
    assert!(sanitize_mod_id("").is_err());
    assert!(sanitize_mod_id(&"a".repeat(65)).is_err());
    assert!(sanitize_mod_id("bad/slash").is_err());
    assert!(sanitize_mod_id("CON").is_err());

    let cat_dir = tmp.path().join("cat_overlay");
    fs::create_dir_all(&cat_dir)?;
    fs::write(
        cat_dir.join("games_catalog.json"),
        serde_json::to_vec(&vec![
            CatalogGame {
                id: "RDR2".into(),
                title: "Red Dead 2 Synced".into(),
                exe_names: vec!["RDR2.exe".into()],
                profile_id: "default".into(),
                category: "Action".into(),
                native_dualsense_usb: false,
                native_dualsense_bt: false,
                passthrough_mode: String::new(),
                telemetry_source: None,
                recommended_mods: vec![],
                steam_app_id: None,
                notes: String::new(),
                extra: BTreeMap::new(),
            },
            CatalogGame {
                id: "   ".into(),
                title: "EmptySkipped".into(),
                exe_names: vec![],
                profile_id: "default".into(),
                category: String::new(),
                native_dualsense_usb: false,
                native_dualsense_bt: false,
                passthrough_mode: String::new(),
                telemetry_source: None,
                recommended_mods: vec![],
                steam_app_id: None,
                notes: String::new(),
                extra: BTreeMap::new(),
            },
            CatalogGame {
                id: "brand_new_game".into(),
                title: "Brand New".into(),
                exe_names: vec!["BrandNew.exe".into()],
                profile_id: "default".into(),
                category: String::new(),
                native_dualsense_usb: false,
                native_dualsense_bt: false,
                passthrough_mode: String::new(),
                telemetry_source: None,
                recommended_mods: vec![],
                steam_app_id: None,
                notes: String::new(),
                extra: BTreeMap::new(),
            },
        ])?,
    )?;

    let mut synced_mod = entry.clone();
    synced_mod.id = "synced_curated_mod".into();
    let mut invalid_synced = entry.clone();
    invalid_synced.id = "CON".into();
    fs::write(
        cat_dir.join("mods_catalog.json"),
        serde_json::to_vec(&vec![synced_mod, invalid_synced])?,
    )?;

    let mut user_ok_v1 = entry.clone();
    user_ok_v1.id = "my_user_mod".into();
    let mut user_ok_v2 = user_ok_v1.clone();
    user_ok_v2.version = "2.2.2".into();
    let mut user_collide = entry.clone();
    user_collide.id = "SYNCED_CURATED_MOD".into();
    let mut user_bad_id = entry.clone();
    user_bad_id.id = "bad/id".into();
    fs::write(
        cat_dir.join("user_mods.json"),
        serde_json::to_vec(&vec![user_ok_v1, user_ok_v2, user_collide, user_bad_id])?,
    )?;

    let mgr = CatalogManager::load_bundled(Some(&cat_dir))?;
    assert!(mgr.buyers_guide_json().is_object() || mgr.buyers_guide_json().is_array());
    assert_eq!(
        mgr.find_mod("my_user_mod").map(|m| m.version),
        Some("2.2.2".to_string())
    );
    let mut valid_user_check = entry.clone();
    valid_user_check.id = "fresh_user_entry".into();
    let checked = mgr.validate_user_mod_entry(&valid_user_check)?;
    assert_eq!(
        checked.extra.get("trust").and_then(Value::as_str),
        Some("user")
    );

    // Direct merge_user_mods test
    let mut base = Vec::new();
    let curated = HashSet::from(["curated_one".to_string()]);
    let rejected = merge_user_mods(&mut base, &curated, vec![checked]);
    assert!(rejected.is_empty() && base.len() == 1);

    // Page & repo URL helpers
    let mut page_e = entry;
    page_e.page_url = Some("https://www.nexusmods.com/cyberpunk2077/mods/10".into());
    assert_eq!(
        resolve_mod_page_url(&page_e).as_deref(),
        Some("https://www.nexusmods.com/cyberpunk2077/mods/10")
    );
    page_e.page_url = Some("http://insecure.example.com".into());
    page_e.repo = Some("nexusmods:witcher3/99".into());
    assert_eq!(
        resolve_mod_page_url(&page_e).as_deref(),
        Some("https://www.nexusmods.com/witcher3/mods/99")
    );
    assert_eq!(
        resolve_repo_page_url("nexus/rdr2/77").as_deref(),
        Some("https://www.nexusmods.com/rdr2/mods/77")
    );
    assert!(resolve_repo_page_url("nexus:rdr2/not_digits").is_none());
    assert!(resolve_repo_page_url("single_segment").is_none());

    // reset_synced_catalogs edge cases
    assert_eq!(
        CatalogManager::reset_synced_catalogs(&tmp.path().join("does_not_exist"))?,
        0
    );
    let not_a_dir = tmp.path().join("plain_file.txt");
    fs::write(&not_a_dir, b"hi")?;
    assert!(CatalogManager::reset_synced_catalogs(&not_a_dir).is_err());
    fs::write(cat_dir.join(".games_catalog.json.w.1.1.ds5tmp"), b"tmp")?;
    let _ = CatalogManager::reset_synced_catalogs(&cat_dir)?;
    assert!(!cat_dir.join(".games_catalog.json.w.1.1.ds5tmp").exists());

    // sync_catalogs_from_github primary 200 & error branches
    let primary_g = "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/assets/data/games_catalog.json";
    let primary_m = "https://raw.githubusercontent.com/pavelcanton/DS5SenseLink/main/assets/data/mods_catalog.json";
    let mut sync_map = HashMap::new();
    sync_map.insert(
        primary_g.to_string(),
        (200, b"[]".to_vec(), primary_g.to_string()),
    );
    sync_map.insert(
        primary_m.to_string(),
        (200, b"[]".to_vec(), primary_m.to_string()),
    );
    let rep =
        sync_catalogs_from_github(&DictFetcher { map: sync_map }, &tmp.path().join("sync_ok"))?;
    assert!(!rep.used_fallback_path);

    let mut sync_500 = HashMap::new();
    sync_500.insert(
        primary_g.to_string(),
        (500, Vec::new(), primary_g.to_string()),
    );
    assert!(
        sync_catalogs_from_github(&DictFetcher { map: sync_500 }, &tmp.path().join("sync_500"))
            .is_err()
    );
    assert!(
        sync_catalogs_from_github(
            &DictFetcher {
                map: HashMap::new()
            },
            &tmp.path().join("sync_404")
        )
        .is_err()
    );
    Ok(())
}
