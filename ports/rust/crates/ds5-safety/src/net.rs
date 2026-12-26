//! Network safety: loopback host validation, port 3240 hard block, global IP SSRF filter (`SEC-010`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::SafetyError;

pub const FORBIDDEN_USBIP_PORT: u16 = 3240;
const MAX_HTTP_URL_LEN: usize = 2048;

pub fn validate_loopback_host(host: &str) -> Result<(), SafetyError> {
    let trimmed = host.trim();
    if matches!(trimmed, "127.0.0.1" | "::1" | "[::1]")
        || trimmed.eq_ignore_ascii_case("localhost")
    {
        Ok(())
    } else {
        Err(SafetyError::NonLoopbackHost(trimmed.to_string()))
    }
}

pub fn validate_port(port: u16, allow_zero: bool) -> Result<(), SafetyError> {
    if port == FORBIDDEN_USBIP_PORT {
        return Err(SafetyError::ForbiddenPort(port));
    }
    if port == 0 && !allow_zero {
        return Err(SafetyError::ForbiddenPort(0));
    }
    Ok(())
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_sixtofour_relay = o[0] == 192 && o[1] == 88 && o[2] == 99;
    let is_this_network = o[0] == 0;
    let is_benchmarking = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let is_reserved_future = o[0] >= 240;
    let is_ietf_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0;

    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_documentation()
        && !ip.is_multicast()
        && !ip.is_unspecified()
        && !is_cgnat
        && !is_sixtofour_relay
        && !is_this_network
        && !is_benchmarking
        && !is_reserved_future
        && !is_ietf_protocol
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_global_v4(v4);
    }
    let segs = ip.segments();
    // Deprecated IPv4-compatible `::/96` (e.g. `::127.0.0.1`)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        return false;
    }
    // SIIT IPv4-translated `::ffff:0:0:0/96` (RFC 2765 / RFC 6890)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        return false;
    }
    // NAT64 well-known prefix `64:ff9b::/96` and local-use `64:ff9b:1::/48`
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        if segs[2] == 0x0001 {
            return false;
        }
        if segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0 {
            let embedded = Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                (segs[6] & 0xFF) as u8,
                (segs[7] >> 8) as u8,
                (segs[7] & 0xFF) as u8,
            );
            return is_global_v4(embedded);
        }
        return false;
    }
    // 6to4 (`2002::/16`) embeds an IPv4 address in `segs[1..=2]`
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xFF) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xFF) as u8,
        );
        return is_global_v4(embedded);
    }
    // Teredo (`2001:0000::/32`)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return false;
    }
    // BMWG Benchmarking (`2001:0002::/48`, RFC 5180 / RFC 6890)
    if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0x0000 {
        return false;
    }
    // ORCHID / ORCHIDv2 (`2001:0010::/28` and `2001:0020::/28`)
    if segs[0] == 0x2001 && ((segs[1] & 0xFFF0) == 0x0010 || (segs[1] & 0xFFF0) == 0x0020) {
        return false;
    }
    // Documentation (`2001:db8::/32` and `3fff::/20` RFC 9637)
    if (segs[0] == 0x2001 && segs[1] == 0x0db8)
        || (segs[0] == 0x3fff && (segs[1] & 0xF000) == 0x0000)
    {
        return false;
    }
    // Segment Routing SRv6 SIDs (`5f00::/16`, RFC 9602)
    if segs[0] == 0x5f00 {
        return false;
    }
    let is_unique_local = (segs[0] & 0xFE00) == 0xFC00;
    let is_link_local = (segs[0] & 0xFFC0) == 0xFE80;
    let is_site_local = (segs[0] & 0xFFC0) == 0xFEC0;
    let is_discard = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;

    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !is_unique_local
        && !is_link_local
        && !is_site_local
        && !is_discard
}

/// Returns `true` iff `ip` is a globally routable public IP address (rejects all SSRF ranges).
pub fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => is_global_v6(v6),
    }
}

pub fn validate_global_ip(ip: IpAddr) -> Result<(), SafetyError> {
    if is_global_ip(ip) {
        Ok(())
    } else {
        Err(SafetyError::NonGlobalIp(ip.to_string()))
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn validate_url_path_no_traversal(path_part: &str) -> Result<(), SafetyError> {
    let bytes = path_part.as_bytes();
    let mut i = 0usize;
    let mut decoded = Vec::with_capacity(bytes.len());
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let Some(&h1) = bytes.get(i + 1) else {
                return Err(SafetyError::UnsafeUrl(
                    "truncated percent-encoding in URL path".into(),
                ));
            };
            let Some(&h2) = bytes.get(i + 2) else {
                return Err(SafetyError::UnsafeUrl(
                    "truncated percent-encoding in URL path".into(),
                ));
            };
            let (Some(v1), Some(v2)) = (hex_val(h1), hex_val(h2)) else {
                return Err(SafetyError::UnsafeUrl(
                    "invalid percent-encoding in URL path".into(),
                ));
            };
            let dec = (v1 << 4) | v2;
            if dec == 0 || dec == b'/' || dec == b'\\' || dec < 0x20 || dec == 0x7F {
                return Err(SafetyError::UnsafeUrl(
                    "encoded slash, backslash, or control byte refused in URL path".into(),
                ));
            }
            decoded.push(dec);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    let decoded_str = std::str::from_utf8(&decoded)
        .map_err(|_| SafetyError::UnsafeUrl("non-UTF-8 percent-encoded URL path".into()))?;
    for seg in decoded_str.split('/') {
        if seg == "." || seg == ".." {
            return Err(SafetyError::UnsafeUrl(
                "dot-segment path traversal refused in allowlisted URL".into(),
            ));
        }
    }
    Ok(())
}

fn is_non_canonical_numeric_ipv4_host(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() {
        return true;
    }
    // Single integer IP (`2130706433`) or hex (`0x7f000001`) or all-numeric/dot/hex labels:
    let parts: Vec<&str> = trimmed.split('.').collect();
    let all_numeric_or_hex = parts.iter().all(|label| {
        !label.is_empty()
            && (label.bytes().all(|b| b.is_ascii_digit())
                || label
                    .strip_prefix("0x")
                    .or_else(|| label.strip_prefix("0X"))
                    .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit())))
    });
    if !all_numeric_or_hex {
        return host.ends_with('.');
    }
    // If all labels are numeric/hex, it MUST be a canonical 4-octet decimal IPv4 without trailing dot or leading zeros!
    if host.ends_with('.') || parts.len() != 4 {
        return true;
    }
    for part in parts {
        if part.len() > 1 && part.starts_with('0') {
            return true;
        }
        if part.parse::<u8>().is_err() {
            return true;
        }
    }
    false
}

pub fn validate_https_allowlist_url(
    url: &str,
    allowed_prefixes: &[&str],
) -> Result<(), SafetyError> {
    if url.is_empty()
        || url.len() > MAX_HTTP_URL_LEN
        || url != url.trim()
        || url.contains('\\')
        || !url.bytes().all(|b| (0x21..=0x7E).contains(&b))
    {
        return Err(SafetyError::UnsafeUrl("malformed URL syntax".into()));
    }
    let Some(after_scheme) = url.strip_prefix("https://") else {
        return Err(SafetyError::UnsafeUrl(
            "only https:// URLs are permitted".into(),
        ));
    };
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let rest_after_auth = &after_scheme[auth_end..];
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return Err(SafetyError::UnsafeUrl(
            "invalid authority, userinfo, or zone/percent-encoding in URL host".into(),
        ));
    }

    let (host, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once(']') else {
            return Err(SafetyError::UnsafeUrl("unclosed IPv6 literal".into()));
        };
        if h.is_empty() || h.contains('%') {
            return Err(SafetyError::UnsafeUrl(
                "empty or zone-scoped IPv6 literal refused".into(),
            ));
        }
        let ip6 = h
            .parse::<Ipv6Addr>()
            .map_err(|_| SafetyError::UnsafeUrl("invalid IPv6 host literal".into()))?;
        if !is_global_v6(ip6) {
            return Err(SafetyError::NonGlobalIp(h.to_string()));
        }
        let p = if tail.is_empty() {
            None
        } else if let Some(port_s) = tail.strip_prefix(':') {
            Some(port_s)
        } else {
            return Err(SafetyError::UnsafeUrl(
                "unexpected trailing characters after IPv6 literal".into(),
            ));
        };
        (h, p)
    } else if authority.contains(']') {
        return Err(SafetyError::UnsafeUrl("unmatched bracket in host".into()));
    } else if let Some((h, p)) = authority.split_once(':') {
        if p.contains(':') {
            return Err(SafetyError::UnsafeUrl(
                "unbracketed multi-colon authority refused".into(),
            ));
        }
        (h, Some(p))
    } else {
        (authority, None)
    };

    if host.is_empty() {
        return Err(SafetyError::UnsafeUrl("empty URL host".into()));
    }
    if !authority.starts_with('[') {
        if is_non_canonical_numeric_ipv4_host(host) {
            return Err(SafetyError::UnsafeUrl(
                "non-canonical IPv4 or trailing-dot host refused".into(),
            ));
        }
        if !host.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
        }) || host.starts_with('.')
            || host.starts_with('-')
            || host.contains("..")
        {
            return Err(SafetyError::UnsafeUrl("invalid hostname characters".into()));
        }
        if let Ok(ip) = host.parse::<IpAddr>()
            && !is_global_ip(ip)
        {
            return Err(SafetyError::NonGlobalIp(host.to_string()));
        }
    }

    if let Some(p_str) = port_opt {
        if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(SafetyError::UnsafeUrl("invalid non-digit port".into()));
        }
        let p = p_str
            .parse::<u16>()
            .map_err(|_| SafetyError::UnsafeUrl("port out of u16 range".into()))?;
        validate_port(p, false)?;
    }

    let path_part = rest_after_auth
        .split(['?', '#'])
        .next()
        .unwrap_or(rest_after_auth);
    validate_url_path_no_traversal(path_part)?;

    let allowed = allowed_prefixes.iter().any(|pref| {
        if let Some(rest) = url.strip_prefix(pref) {
            pref.ends_with('/')
                || rest.is_empty()
                || rest.starts_with('/')
                || rest.starts_with('?')
                || rest.starts_with('#')
        } else {
            false
        }
    });
    if !allowed {
        return Err(SafetyError::UnsafeUrl(
            "URL host/prefix is not allowlisted".into(),
        ));
    }
    Ok(())
}
