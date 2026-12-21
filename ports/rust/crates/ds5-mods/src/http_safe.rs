//! SSRF-hardened HTTPS fetcher using rustls (ZERO OpenSSL), pre-connect DNS-to-IP pinning,
//! `redirect::Policy::none()` manual hop-by-hop allowlist validation, and streaming size caps.

use std::io::Read;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use ds5_safety::net::{validate_global_ip, validate_port};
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

/// Validates that `raw_url` is strict HTTPS on an allowlisted GitHub host, has no userinfo,
/// and never targets forbidden port 3240.
pub fn validate_allowlisted_https_url(raw_url: &str) -> Result<Url, ModsError> {
    let parsed = Url::parse(raw_url).map_err(|e| ModsError::ModHub(format!("invalid URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
            "only HTTPS scheme is allowed".into(),
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
            "URL userinfo is forbidden".into(),
        )));
    }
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
    let port = parsed.port_or_known_default().unwrap_or(443);
    validate_port(port, false)?;
    if port != 443 {
        return Err(ModsError::Safety(ds5_safety::SafetyError::UnsafeUrl(
            format!("non-443 HTTPS port {port} rejected"),
        )));
    }
    Ok(parsed)
}

/// Pre-connect DNS resolver enforcing `ds5_safety::net::validate_global_ip` on every resolved IP
/// before `reqwest` opens a TCP socket (prevents SSRF & DNS rebinding to loopback/private/CGNAT).
struct SsrfSafeDnsResolver;

impl Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = (host.as_str(), 443)
                .to_socket_addrs()
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "DNS resolved zero addresses",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &addrs {
                validate_global_ip(addr.ip()).map_err(|e| {
                    Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        e.to_string(),
                    )) as Box<dyn std::error::Error + Send + Sync>
                })?;
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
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

pub struct SafeRustlsFetcher {
    client: reqwest::blocking::Client,
}

impl SafeRustlsFetcher {
    pub fn new() -> Result<Self, ModsError> {
        ensure_rustls_crypto_provider();
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .dns_resolver(Arc::new(SsrfSafeDnsResolver))
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .user_agent("DS5SenseLink/1.0 (Native Rust; MIT)")
            .build()
            .map_err(|e| ModsError::Io(format!("build rustls HTTP client: {e}")))?;
        Ok(Self { client })
    }
}

impl HttpFetcher for SafeRustlsFetcher {
    fn get_bytes(&self, url: &str, max_bytes: usize) -> Result<HttpResponse, ModsError> {
        let mut current = validate_allowlisted_https_url(url)?;

        for _hop in 0..=MAX_REDIRECT_HOPS {
            let mut resp = self
                .client
                .get(current.as_str())
                .send()
                .map_err(|e| ModsError::Io(format!("HTTPS GET failed: {e}")))?;
            let status = resp.status().as_u16();

            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| ModsError::ModHub("redirect missing Location header".into()))?;
                let next = current
                    .join(loc)
                    .map_err(|e| ModsError::ModHub(format!("invalid redirect URL: {e}")))?;
                current = validate_allowlisted_https_url(next.as_str())?;
                continue;
            }

            let mut body = Vec::new();
            let mut chunk = [0u8; 16 * 1024];
            loop {
                let n = resp
                    .read(&mut chunk)
                    .map_err(|e| ModsError::Io(format!("read HTTPS body: {e}")))?;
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
                final_url: current.into(),
                body,
            });
        }

        Err(ModsError::ModHub("too many HTTP redirects (> 5)".into()))
    }
}

/// Follow manual hop-by-hop redirects using an injected `HttpFetcher` test oracle.
pub fn validate_redirect_chain(hops: &[&str]) -> Result<Url, ModsError> {
    if hops.is_empty() || hops.len() > MAX_REDIRECT_HOPS + 1 {
        return Err(ModsError::ModHub("invalid redirect chain length".into()));
    }
    let mut cur = validate_allowlisted_https_url(hops[0])?;
    for &next_raw in &hops[1..] {
        let next = cur
            .join(next_raw)
            .map_err(|e| ModsError::ModHub(format!("invalid redirect: {e}")))?;
        cur = validate_allowlisted_https_url(next.as_str())?;
    }
    Ok(cur)
}
