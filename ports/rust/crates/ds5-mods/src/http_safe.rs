//! SSRF-hardened HTTPS fetcher using rustls (ZERO OpenSSL), off-reactor bounded DNS-to-IP pinning,
//! `redirect::Policy::none()` manual hop-by-hop allowlist validation, `Content-Length` & non-200
//! fast short-circuits, overall transfer deadlines, and query-token diagnostic scrubbing.

use std::future::Future;
use std::io::Read;
use std::net::{SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use ds5_safety::net::{validate_global_ip, validate_port};
use ds5_safety::pii::scrub_pii;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use url::Url;

use crate::error::ModsError;

pub const ALLOWED_HTTPS_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
];

pub const MAX_REDIRECT_HOPS: usize = 5;
pub const MAX_HTTP_URL_LEN: usize = 2048;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_INFLIGHT_DNS_LOOKUPS: usize = 16;

static INFLIGHT_DNS_COUNT: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub final_url: String,
    pub body: Vec<u8>,
}

/// Abstract safe HTTP fetcher (mockable in adversarial security tests).
pub trait HttpFetcher: Send + Sync {
    fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<HttpResponse, ModsError>;
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_segment(seg: &str) -> Result<String, ModsError> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
                    "truncated percent-encoding in URL path".into(),
                )));
            };
            let (Some(v1), Some(v2)) = (hex_nibble(h1), hex_nibble(h2)) else {
                return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
                    "invalid percent-encoding in URL path".into(),
                )));
            };
            let dec = (v1 << 4) | v2;
            if dec == 0 || dec == b'/' || dec == b'\\' || dec < 0x20 || dec == 0x7F {
                return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
                    "encoded slash, backslash, or control byte refused in URL path".into(),
                )));
            }
            out.push(dec);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
            "non-UTF-8 percent-encoded URL path".into(),
        ))
    })
}

/// Returns `true` iff canonical `url.path()` targets a floating GitHub `/releases/latest` endpoint
/// (defeating percent-encoding such as `%6Catest` and dot-segment normalization).
pub fn is_floating_latest_release_url(url: &Url) -> bool {
    let mut decoded_segments: Vec<String> = Vec::new();
    for raw_seg in url.path().split('/').filter(|s| !s.is_empty()) {
        match percent_decode_segment(raw_seg) {
            Ok(s) => decoded_segments.push(s.to_ascii_lowercase()),
            Err(_) => decoded_segments.push(raw_seg.to_ascii_lowercase()),
        }
    }
    decoded_segments
        .windows(2)
        .any(|w| w[0] == "releases" && w[1] == "latest")
}

/// Pre-check whether `raw_url` targets `/releases/latest` even after percent-decoding or `..` collapse.
pub(crate) fn raw_url_targets_floating_latest(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.to_ascii_lowercase().contains("/releases/latest") {
        return true;
    }
    if let Ok(parsed) = Url::parse(trimmed)
        && is_floating_latest_release_url(&parsed)
    {
        return true;
    }
    false
}

/// Strip userinfo, query parameters, and fragments so presigned CDN tokens never leak in URLs/logs.
pub(crate) fn redact_url_query_and_fragment(url: &Url) -> String {
    let mut clean = url.clone();
    clean.set_query(None);
    clean.set_fragment(None);
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    clean.into()
}

fn scrub_http_diagnostic(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    for token in msg.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        if (token.starts_with("https://") || token.starts_with("http://"))
            && let Some(cut) = token.find(['?', '#'])
        {
            out.push_str(&token[..cut]);
            continue;
        }
        out.push_str(token);
    }
    scrub_pii(&out)
}

fn prevalidate_raw_https_url(raw_url: &str) -> Result<(), ModsError> {
    if raw_url.is_empty() || raw_url.len() > MAX_HTTP_URL_LEN {
        return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
            "URL empty or exceeds 2048-character cap".into(),
        )));
    }
    if raw_url != raw_url.trim()
        || raw_url.contains('\\')
        || !raw_url.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
            "URL contains forbidden whitespace, control characters, or backslashes".into(),
        )));
    }
    let Some(scheme_sep) = raw_url.find("://") else {
        return Err(ModsError::ModHub("invalid URL: missing scheme".into()));
    };
    let scheme = &raw_url[..scheme_sep];
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
            "only HTTPS scheme is allowed".into(),
        )));
    }
    let after_scheme = &raw_url[scheme_sep + 3..];
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
            "URL userinfo, empty authority, or percent-encoded host is forbidden".into(),
        )));
    }
    let host_part = authority.split(':').next().unwrap_or(authority);
    if host_part.is_empty() || host_part.ends_with('.') {
        return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
            "empty or trailing-dot hostname refused".into(),
        )));
    }
    let rest = &after_scheme[auth_end..];
    let path_part = rest.split(['?', '#']).next().unwrap_or(rest);
    for seg in path_part.split('/').filter(|s| !s.is_empty()) {
        let decoded = percent_decode_segment(seg)?;
        if decoded == "." || decoded == ".." {
            return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
                "dot-segment path traversal refused in allowlisted URL".into(),
            )));
        }
    }
    Ok(())
}

fn validate_raw_location_header(loc: &str) -> Result<(), ModsError> {
    if loc.is_empty() || loc.len() > MAX_HTTP_URL_LEN {
        return Err(ModsError::ModHub(
            "redirect Location header empty or exceeds 2048 bytes".into(),
        ));
    }
    if loc != loc.trim()
        || loc.contains('\\')
        || !loc.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
            "redirect Location contains forbidden whitespace, control characters, or backslashes"
                .into(),
        )));
    }
    if let Some(after) = loc
        .strip_prefix("https://")
        .or_else(|| loc.strip_prefix("http://"))
        .or_else(|| loc.strip_prefix("//"))
    {
        let auth_end = after.find(['/', '?', '#']).unwrap_or(after.len());
        let auth = &after[..auth_end];
        if auth.is_empty() || auth.contains('@') || auth.contains('%') {
            return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
                "redirect Location authority contains userinfo or invalid encoding".into(),
            )));
        }
    }
    let path_only = loc.split(['?', '#']).next().unwrap_or(loc);
    let rel_path = if let Some(idx) = path_only.find("://") {
        let after = &path_only[idx + 3..];
        after.find('/').map_or("", |p| &after[p..])
    } else if let Some(after) = path_only.strip_prefix("//") {
        after.find('/').map_or("", |p| &after[p..])
    } else {
        path_only
    };
    for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
        let decoded = percent_decode_segment(seg)?;
        if decoded == "." || decoded == ".." {
            return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
                "dot-segment path traversal refused in redirect Location".into(),
            )));
        }
    }
    Ok(())
}

/// Validates that `raw_url` is strict HTTPS on an allowlisted GitHub host, has no userinfo,
/// no control/whitespace/backslash/dot-segment desync characters, and never targets non-443/3240 ports.
pub fn validate_allowlisted_https_url(raw_url: &str) -> Result<Url, ModsError> {
    prevalidate_raw_https_url(raw_url)?;
    let parsed = Url::parse(raw_url).map_err(|e| ModsError::ModHub(format!("invalid URL: {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| {
            ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl("missing host".into()))
        })?
        .to_ascii_lowercase();
    if !ALLOWED_HTTPS_HOSTS.contains(&host.as_str()) {
        return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
            format!("host '{host}' is not on the GitHub allowlist"),
        )));
    }
    if let Some(explicit_port) = parsed.port() {
        validate_port(explicit_port, false)?;
        return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
            format!("non-443 HTTPS port {explicit_port} rejected"),
        )));
    }
    Ok(parsed)
}

type BoxStdError = Box<dyn std::error::Error + Send + Sync>;
pub(crate) type DnsLookupFn =
    Arc<dyn Fn(&str) -> std::io::Result<Vec<SocketAddr>> + Send + Sync>;

struct InflightDnsGuard;

impl Drop for InflightDnsGuard {
    fn drop(&mut self) {
        INFLIGHT_DNS_COUNT.fetch_sub(1, Ordering::AcqRel);
    }
}

struct DnsAsyncSlot {
    outcome: Option<std::io::Result<Vec<SocketAddr>>>,
    cancelled: bool,
    waker: Option<Waker>,
}

struct DnsResolveFuture {
    shared: Arc<(Mutex<DnsAsyncSlot>, Condvar)>,
}

impl Future for DnsResolveFuture {
    type Output = Result<Addrs, BoxStdError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut g = self.shared.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(res) = g.outcome.take() {
            return match res {
                Ok(addrs) => {
                    let iter: Addrs = Box::new(addrs.into_iter());
                    Poll::Ready(Ok(iter))
                }
                Err(e) => Poll::Ready(Err(Box::new(e) as BoxStdError)),
            };
        }
        g.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for DnsResolveFuture {
    fn drop(&mut self) {
        let mut g = self.shared.0.lock().unwrap_or_else(|p| p.into_inner());
        g.cancelled = true;
        g.waker = None;
        self.shared.1.notify_all();
    }
}

fn validate_resolved_addrs(addrs: Vec<SocketAddr>) -> std::io::Result<Vec<SocketAddr>> {
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "DNS resolved zero addresses",
        ));
    }
    for addr in &addrs {
        validate_global_ip(addr.ip()).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
        })?;
    }
    Ok(addrs)
}

/// Off-reactor pre-connect DNS resolver enforcing `ds5_safety::net::validate_global_ip` on every
/// resolved IP with bounded timeout and instant cancellation (`CONCURRENCY-008`).
#[doc(hidden)]
pub struct SsrfSafeDnsResolver {
    lookup: DnsLookupFn,
    timeout: Duration,
}

impl Default for SsrfSafeDnsResolver {
    fn default() -> Self {
        Self {
            lookup: Arc::new(|host: &str| Ok((host, 443).to_socket_addrs()?.collect())),
            timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }
}

impl SsrfSafeDnsResolver {
    #[doc(hidden)]
    pub fn with_custom_lookup(lookup: DnsLookupFn, timeout: Duration) -> Self {
        Self { lookup, timeout }
    }
}

impl Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let lookup = Arc::clone(&self.lookup);
        let timeout = self.timeout;

        let prev = INFLIGHT_DNS_COUNT.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_INFLIGHT_DNS_LOOKUPS {
            INFLIGHT_DNS_COUNT.fetch_sub(1, Ordering::AcqRel);
            return Box::pin(async {
                Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "too many concurrent DNS lookups",
                )) as BoxStdError)
            });
        }
        let inflight_guard = InflightDnsGuard;

        let shared = Arc::new((
            Mutex::new(DnsAsyncSlot {
                outcome: None,
                cancelled: false,
                waker: None,
            }),
            Condvar::new(),
        ));

        let worker_shared = Arc::clone(&shared);
        let spawn_res = std::thread::Builder::new()
            .name("ds5-ssrf-dns".to_string())
            .spawn(move || {
                let _guard = inflight_guard;
                let res = (lookup)(&host).and_then(validate_resolved_addrs);
                let waker = {
                    let mut g = worker_shared.0.lock().unwrap_or_else(|p| p.into_inner());
                    if g.outcome.is_none() && !g.cancelled {
                        g.outcome = Some(res);
                    }
                    worker_shared.1.notify_all();
                    g.waker.take()
                };
                if let Some(w) = waker {
                    w.wake();
                }
            });

        if let Err(e) = spawn_res {
            return Box::pin(async move { Err(Box::new(e) as BoxStdError) });
        }

        let timer_shared = Arc::clone(&shared);
        let _ = std::thread::Builder::new()
            .name("ds5-ssrf-dns-tmo".to_string())
            .spawn(move || {
                let guard = timer_shared.0.lock().unwrap_or_else(|p| p.into_inner());
                let (mut g, wait_res) = timer_shared
                    .1
                    .wait_timeout_while(guard, timeout, |s| s.outcome.is_none() && !s.cancelled)
                    .unwrap_or_else(|p| p.into_inner());
                if wait_res.timed_out() && g.outcome.is_none() && !g.cancelled {
                    g.outcome = Some(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "DNS resolution timed out",
                    )));
                    let waker = g.waker.take();
                    drop(g);
                    if let Some(w) = waker {
                        w.wake();
                    }
                }
            });

        Box::pin(DnsResolveFuture { shared })
    }
}

#[derive(Debug)]
struct RingClientProvider;

impl rustls::crypto::SecureRandom for RingClientProvider {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        use ring::rand::SecureRandom;
        ring::rand::SystemRandom::new()
            .fill(buf)
            .map_err(|_| rustls::crypto::GetRandomFailed)
    }
}

impl rustls::crypto::KeyProvider for RingClientProvider {
    fn load_private_key(
        &self,
        key_der: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn rustls::sign::SigningKey>, rustls::Error> {
        rustls::crypto::ring::sign::any_supported_type(&key_der)
    }
}

const RING_SIG_ALGS: rustls::crypto::WebPkiSupportedAlgorithms =
    rustls::crypto::WebPkiSupportedAlgorithms {
        all: &[
            webpki::ring::ECDSA_P256_SHA256,
            webpki::ring::ECDSA_P256_SHA384,
            webpki::ring::ECDSA_P384_SHA256,
            webpki::ring::ECDSA_P384_SHA384,
            webpki::ring::ED25519,
            webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
            webpki::ring::RSA_PKCS1_2048_8192_SHA256,
            webpki::ring::RSA_PKCS1_2048_8192_SHA384,
            webpki::ring::RSA_PKCS1_2048_8192_SHA512,
            webpki::ring::RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
            webpki::ring::RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
            webpki::ring::RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        ],
        mapping: &[
            (
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                &[
                    webpki::ring::ECDSA_P384_SHA384,
                    webpki::ring::ECDSA_P256_SHA384,
                ],
            ),
            (
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                &[
                    webpki::ring::ECDSA_P256_SHA256,
                    webpki::ring::ECDSA_P384_SHA256,
                ],
            ),
            (rustls::SignatureScheme::ED25519, &[webpki::ring::ED25519]),
            (
                rustls::SignatureScheme::RSA_PSS_SHA512,
                &[webpki::ring::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
            ),
            (
                rustls::SignatureScheme::RSA_PSS_SHA384,
                &[webpki::ring::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
            ),
            (
                rustls::SignatureScheme::RSA_PSS_SHA256,
                &[webpki::ring::RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
            ),
            (
                rustls::SignatureScheme::RSA_PKCS1_SHA512,
                &[webpki::ring::RSA_PKCS1_2048_8192_SHA512],
            ),
            (
                rustls::SignatureScheme::RSA_PKCS1_SHA384,
                &[webpki::ring::RSA_PKCS1_2048_8192_SHA384],
            ),
            (
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
                &[webpki::ring::RSA_PKCS1_2048_8192_SHA256],
            ),
        ],
    };

fn ensure_rustls_crypto_provider() {
    let provider = rustls::crypto::CryptoProvider {
        cipher_suites: rustls::crypto::ring::DEFAULT_CIPHER_SUITES.to_vec(),
        kx_groups: rustls::crypto::ring::DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: RING_SIG_ALGS,
        secure_random: &RingClientProvider,
        key_provider: &RingClientProvider,
    };
    let _ = provider.install_default();
}

/// Low-level single-hop HTTP response abstraction enabling deterministic Tier-1 tests (`TEST-006`).
#[doc(hidden)]
pub struct RawHttpHop {
    pub status: u16,
    pub location: Option<Result<String, &'static str>>,
    pub content_length: Option<u64>,
    pub body: Box<dyn Read + Send>,
}

/// Injectable single-hop transport seam (`TEST-006`).
#[doc(hidden)]
pub trait RawHttpTransport: Send + Sync {
    fn send_get(&self, url: &Url, remaining: Duration) -> Result<RawHttpHop, ModsError>;
}

struct ReqwestBlockingTransport {
    client: reqwest::blocking::Client,
}

impl RawHttpTransport for ReqwestBlockingTransport {
    fn send_get(&self, url: &Url, remaining: Duration) -> Result<RawHttpHop, ModsError> {
        let resp = self
            .client
            .get(url.as_str())
            .timeout(remaining)
            .send()
            .map_err(|e| {
                let clean = scrub_http_diagnostic(&e.without_url().to_string());
                ModsError::Io(format!("HTTPS GET failed: {clean}"))
            })?;
        let status = resp.status().as_u16();
        let location = resp.headers().get(reqwest::header::LOCATION).map(|hv| {
            hv.to_str()
                .map(str::to_string)
                .map_err(|_| "non-ASCII Location header")
        });
        let content_length = resp.content_length().or_else(|| {
            resp.headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
        });
        Ok(RawHttpHop {
            status,
            location,
            content_length,
            body: Box::new(resp),
        })
    }
}

pub struct SafeRustlsFetcher {
    transport: Arc<dyn RawHttpTransport>,
    total_timeout: Duration,
}

impl SafeRustlsFetcher {
    pub fn new() -> Result<Self, ModsError> {
        Self::with_dns_resolver(SsrfSafeDnsResolver::default())
    }

    #[doc(hidden)]
    pub fn with_dns_resolver(resolver: SsrfSafeDnsResolver) -> Result<Self, ModsError> {
        ensure_rustls_crypto_provider();
        let client = reqwest::blocking::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(Policy::none())
            .dns_resolver(Arc::new(resolver))
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_TOTAL_TIMEOUT)
            .user_agent("DS5SenseLink/1.0 (Native Rust; MIT)")
            .build()
            .map_err(|e| {
                ModsError::Io(format!(
                    "build rustls HTTP client: {}",
                    scrub_http_diagnostic(&e.to_string())
                ))
            })?;
        Ok(Self {
            transport: Arc::new(ReqwestBlockingTransport { client }),
            total_timeout: DEFAULT_TOTAL_TIMEOUT,
        })
    }

    #[doc(hidden)]
    pub fn with_raw_transport(
        transport: Arc<dyn RawHttpTransport>,
        total_timeout: Duration,
    ) -> Self {
        Self {
            transport,
            total_timeout,
        }
    }
}

impl HttpFetcher for SafeRustlsFetcher {
    fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<HttpResponse, ModsError> {
        let mut current = validate_allowlisted_https_url(url)?;
        let deadline = Instant::now() + self.total_timeout;

        for _hop in 0..=MAX_REDIRECT_HOPS {
            let now = Instant::now();
            if now >= deadline {
                return Err(ModsError::Io(
                    "HTTPS transfer exceeded overall wall-clock deadline".into(),
                ));
            }
            let remaining = deadline.saturating_duration_since(now);
            let mut hop_resp = self.transport.send_get(&current, remaining)?;
            let status = hop_resp.status;

            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let loc = match hop_resp.location {
                    None => {
                        return Err(ModsError::ModHub(
                            "redirect missing Location header".into(),
                        ));
                    }
                    Some(Err(reason)) => {
                        return Err(ModsError::ModHub(format!("invalid redirect: {reason}")));
                    }
                    Some(Ok(raw_loc)) => raw_loc,
                };
                validate_raw_location_header(&loc)?;
                let next = current.join(&loc).map_err(|e| {
                    ModsError::ModHub(format!(
                        "invalid redirect URL: {}",
                        scrub_http_diagnostic(&e.to_string())
                    ))
                })?;
                current = validate_allowlisted_https_url(next.as_str())?;
                continue;
            }

            let redacted_final = redact_url_query_and_fragment(&current);

            // PERF-015: Fail fast without buffering up to 100 MiB of 403/404/500 error bodies!
            if status != 200 {
                return Ok(HttpResponse {
                    status,
                    final_url: redacted_final,
                    body: Vec::new(),
                });
            }

            // PERF-015: Reject oversized Content-Length before allocating or reading body bytes!
            if let Some(clen) = hop_resp.content_length
                && clen > max_bytes as u64
            {
                return Err(ModsError::ModHub(format!(
                    "Content-Length ({clen}) exceeds max size limit of {max_bytes} bytes"
                )));
            }

            let mut body = Vec::new();
            let mut chunk = [0u8; 16 * 1024];
            loop {
                if Instant::now() >= deadline {
                    return Err(ModsError::Io(
                        "HTTPS body read exceeded overall wall-clock deadline".into(),
                    ));
                }
                let n = hop_resp.body.read(&mut chunk).map_err(|e| {
                    ModsError::Io(format!(
                        "read HTTPS body: {}",
                        scrub_http_diagnostic(&e.to_string())
                    ))
                })?;
                if n == 0 {
                    break;
                }
                if body.len().saturating_add(n) > max_bytes {
                    return Err(ModsError::ModHub(format!(
                        "download exceeded max size limit of {max_bytes} bytes"
                    )));
                }
                body.extend_from_slice(&chunk[..n]);
            }

            return Ok(HttpResponse {
                status,
                final_url: redacted_final,
                body,
            });
        }

        Err(ModsError::ModHub("too many HTTP redirects (> 5)".into()))
    }
}

/// Validate manual hop-by-hop redirect chain syntax and allowlist compliance.
pub fn validate_redirect_chain(hops: &[&str]) -> Result<Url, ModsError> {
    if hops.is_empty() || hops.len() > MAX_REDIRECT_HOPS + 1 {
        return Err(ModsError::ModHub("invalid redirect chain length".into()));
    }
    let mut cur = validate_allowlisted_https_url(hops[0])?;
    for &next_raw in &hops[1..] {
        validate_raw_location_header(next_raw)?;
        let next = cur
            .join(next_raw)
            .map_err(|e| ModsError::ModHub(format!("invalid redirect: {e}")))?;
        cur = validate_allowlisted_https_url(next.as_str())?;
    }
    Ok(cur)
}
