//! Sensitive key unescaping, camelCase/punctuation policy normalization, and MAC/secret/JSON key classification.

use super::obf::strip_ansi_preserving_boundaries;

/// Decode `\uXXXX`, `\\uXXXX`, `\UXXXXXXXX`, `\xXX`, `\/`, `\t`, `\\` inside quoted JSON/Python keys.
pub(super) fn unescape_key_escapes(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    let b = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            let (base, dbl) = if b[i + 1] == b'\\' && i + 2 < b.len() {
                (i + 2, true)
            } else {
                (i + 1, false)
            };
            let hex_spec = match b.get(base) {
                Some(b'u') if base + 5 <= b.len() => Some((base + 1, base + 5)),
                Some(b'U') if base + 9 <= b.len() => Some((base + 1, base + 9)),
                Some(b'x') if base + 3 <= b.len() => Some((base + 1, base + 3)),
                _ => None,
            };
            if let Some((hs, he)) = hex_spec
                && let Ok(hex_str) = std::str::from_utf8(&b[hs..he])
                && let Ok(code) = u32::from_str_radix(hex_str, 16)
                && let Some(ch) = char::from_u32(code)
            {
                out.push(ch);
                i = he;
                continue;
            }
            if !dbl {
                match b[i + 1] {
                    b'/' => {
                        out.push('/');
                        i += 2;
                        continue;
                    }
                    b't' => {
                        out.push('\t');
                        i += 2;
                        continue;
                    }
                    b'\\' => {
                        out.push('\\');
                        i += 2;
                        continue;
                    }
                    _ => {}
                }
            }
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

pub(super) fn normalize_policy_key(raw: &str) -> String {
    if !raw.is_empty()
        && !raw.starts_with('_')
        && !raw.ends_with('_')
        && !raw.contains("__")
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
    {
        return raw.to_string();
    }
    let cleaned = strip_ansi_preserving_boundaries(raw);
    let decoded = unescape_key_escapes(&cleaned);
    let trimmed = decoded.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let mut out = String::with_capacity(trimmed.len() + 8);
    for (idx, &ch) in chars.iter().enumerate() {
        let prev = idx.checked_sub(1).map(|p| chars[p]);
        let next = chars.get(idx + 1).copied();
        let camel_split = (ch.is_ascii_uppercase()
            && prev.is_some_and(|p| p.is_ascii_lowercase() || p.is_ascii_digit()))
            || (ch.is_ascii_uppercase()
                && prev.is_some_and(|p| p.is_ascii_uppercase())
                && next.is_some_and(|n| n.is_ascii_lowercase()));
        if camel_split && !out.ends_with('_') && !out.ends_with('/') {
            out.push('_');
        }
        match ch {
            '/' | '\\' => out.push('/'),
            '-' | ' ' | '.' | '\t' | ':' | '"' | '\'' | '[' | ']' | '(' | ')' | '$' => {
                out.push('_')
            }
            _ => out.push(ch.to_ascii_lowercase()),
        }
    }
    let mut collapsed = String::with_capacity(out.len());
    let mut last_us = false;
    for ch in out.chars() {
        if ch == '_' {
            if !last_us {
                collapsed.push('_');
                last_us = true;
            }
        } else {
            collapsed.push(ch);
            last_us = false;
        }
    }
    collapsed
        .replace("_/_", "/")
        .replace("_/", "/")
        .replace("/_", "/")
        .trim_matches('_')
        .to_string()
}

fn is_mac_token(tok: &str) -> bool {
    if tok.is_empty()
        || matches!(
            tok,
            "tarmac"
                | "sumac"
                | "almanac"
                | "emacs"
                | "imac"
                | "imacs"
                | "macos"
                | "macbook"
                | "macbooks"
                | "machine"
                | "machines"
                | "macro"
                | "macros"
        )
    {
        return false;
    }
    if tok == "mac" || tok == "macs" {
        return true;
    }
    if let Some(rest) = tok.strip_prefix("mac") {
        if matches!(
            rest,
            "addr" | "addrs" | "address" | "addresses" | "id" | "hex"
        ) {
            return true;
        }
        if rest.len() <= 3 && rest.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    let stripped_digits = tok.trim_end_matches(|c: char| c.is_ascii_digit());
    let base = stripped_digits
        .strip_suffix("addresses")
        .or_else(|| stripped_digits.strip_suffix("address"))
        .or_else(|| stripped_digits.strip_suffix("addrs"))
        .or_else(|| stripped_digits.strip_suffix("addr"))
        .or_else(|| stripped_digits.strip_suffix('s'))
        .unwrap_or(stripped_digits);
    if let Some(prefix) = base.strip_suffix("mac") {
        if prefix.is_empty() {
            return true;
        }
        if matches!(prefix, "tar" | "su" | "alma" | "e" | "i") {
            return false;
        }
        if prefix.ends_with('h')
            && !(prefix.ends_with("th")
                || prefix.ends_with("ch")
                || prefix.ends_with("sh")
                || prefix.ends_with("wh"))
        {
            return false;
        }
        return prefix.bytes().all(|b| b.is_ascii_alphanumeric());
    }
    false
}

pub(super) fn is_sensitive_norm_key(norm: &str) -> bool {
    if norm.is_empty() {
        return false;
    }
    if norm == "s/n"
        || norm.ends_with("/s/n")
        || norm.contains("/s/n/")
        || norm.contains("_s/n")
        || norm.contains("s/n_")
    {
        return true;
    }
    const SECRET_SUBSTRS: &[&str] = &[
        "token",
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "private_key",
        "privatekey",
        "authorization",
        "cookie",
        "credential",
        "csrf",
        "serial",
    ];
    if SECRET_SUBSTRS.iter().any(|tok| norm.contains(tok)) {
        return true;
    }
    if norm == "s_n" || norm.contains("_s_n") || norm.starts_with("s_n_") || norm.contains("/s_n") {
        return true;
    }
    let mac_scrubbed = norm
        .replace("mac_os", "_")
        .replace("mac_book", "_")
        .replace("mac_mini", "_")
        .replace("mac_studio", "_")
        .replace("mac_pro", "_")
        .replace("i_mac", "_");
    for tok in mac_scrubbed.split(['_', '/']) {
        if tok.is_empty() {
            continue;
        }
        if let Some(rest) = tok.strip_prefix("pwd").or_else(|| tok.strip_prefix("sn"))
            && rest.len() <= 3
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
        if is_mac_token(tok) {
            return true;
        }
    }
    false
}

pub(super) fn is_sensitive_key_name(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.len() > 524_288 {
        return false;
    }
    let norm = normalize_policy_key(trimmed);
    is_sensitive_norm_key(&norm)
}

pub(super) fn is_sensitive_json_key(key: &str) -> bool {
    if is_sensitive_key_name(key) {
        return true;
    }
    let norm = normalize_policy_key(key);
    let leaf = if norm == "s/n" || norm.ends_with("/s/n") {
        "s/n"
    } else {
        norm.rsplit('/').next().unwrap_or(&norm).trim_matches('_')
    };
    if matches!(
        norm.as_str(),
        "user" | "pass" | "pwd" | "sn" | "s/n" | "s_n"
    ) || matches!(leaf, "user" | "pass" | "pwd" | "sn" | "s/n" | "s_n")
    {
        return true;
    }
    [
        "username",
        "user_name",
        "user_dir",
        "hostname",
        "host_name",
        "session_id",
        "sessionid",
        "endpoint_id",
        "endpointid",
        "instance_id",
        "instanceid",
        "install_dir",
        "installdir",
        "target_dir",
        "targetdir",
        "staged_path",
        "stagedpath",
        "backup_dir",
        "backupdir",
        "device_path",
        "devicepath",
        "hid_path",
        "hidpath",
        "client_host",
        "clienthost",
    ]
    .iter()
    .any(|tok| norm.contains(tok))
}
