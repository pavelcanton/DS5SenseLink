//! Network safety: loopback host validation, port 3240 hard block, global IP SSRF filter.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::SafetyError;

pub const FORBIDDEN_USBIP_PORT: u16 = 3240;
const MAX_HTTP_URL_LEN: usize = 2048;

pub fn validate_loopback_host(host: &str) -> Result<(), SafetyError> {
    let trimmed = host.trim();
    if matches!(trimmed, "127.0.0.1" | "localhost" | "::1" | "[::1]") {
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
    // Deprecated IPv4-compatible ::/96 (e.g. ::127.0.0.1)
    if segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0
    {
        return false;
    }
    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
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
    }
    // 6to4 (2002::/16) embeds an IPv4 address in segs[1..=2]
    if segs[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            (segs[1] & 0xFF) as u8,
            (segs[2] >> 8) as u8,
            (segs[2] & 0xFF) as u8,
        );
        return is_global_v4(embedded);
    }
    // Teredo (2001:0000::/32)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return false;
    }
    // ORCHID / ORCHIDv2 (2001:0010::/28 and 2001:0020::/28)
    if segs[0] == 0x2001 && (segs[1] & 0xFFF0) == 0x0010
        || segs[0] == 0x2001 && (segs[1] & 0xFFF0) == 0x0020
    {
        return false;
    }
    // Documentation (2001:db8::/32)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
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
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(SafetyError::UnsafeUrl(
            "invalid authority or userinfo in URL".into(),
        ));
    }
    // Extract optional explicit port and reject 3240
    let (host, port_opt) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once(']') else {
            return Err(SafetyError::UnsafeUrl("unclosed IPv6 literal".into()));
        };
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
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if let Some(p_str) = port_opt {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| SafetyError::UnsafeUrl("invalid port".into()))?;
        validate_port(p, false)?;
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && !is_global_ip(ip)
    {
        return Err(SafetyError::NonGlobalIp(host.to_string()));
    }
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
