//! Sensitive key unescaping, camelCase/punctuation policy normalization, whole-token Apple
//! product filtering, fail-closed >512 KiB key handling, and MAC/secret/JSON key classification.

use std::borrow::Cow;

use super::obf::strip_ansi_preserving_boundaries;

const MAX_POLICY_KEY_BYTES: usize = 524_288;

pub(super) fn is_oversized_policy_key(key: &str) -> bool {
    key.trim().len() > MAX_POLICY_KEY_BYTES
}

fn decode_hex_escape(b: &[u8], kind_pos: usize) -> Option<(char, usize)> {
    let (hs, he) = match b.get(kind_pos) {
        Some(b'u') if kind_pos + 5 <= b.len() => (kind_pos + 1, kind_pos + 5),
        Some(b'U') if kind_pos + 9 <= b.len() => (kind_pos + 1, kind_pos + 9),
        Some(b'x') if kind_pos + 3 <= b.len() => (kind_pos + 1, kind_pos + 3),
        _ => return None,
    };
    let hex_str = std::str::from_utf8(&b[hs..he]).ok()?;
    let code = u32::from_str_radix(hex_str, 16).ok()?;
    let ch = char::from_u32(code)?;
    Some((ch, he))
}

/// Decode `\uXXXX`, `\\uXXXX`, `\UXXXXXXXX`, `\xXX`, `\/`, `\t`, `\n`, `\r`, `\"`, `\'`, `\\` inside keys.
pub(super) fn unescape_key_escapes(raw: &str) -> Cow<'_, str> {
    if !raw.contains('\\') {
        return Cow::Borrowed(raw);
    }
    let b = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            // Double-encoded hex escape inside nested JSON string (`\\u0073ecret`)
            if b[i + 1] == b'\\'
                && matches!(b.get(i + 2), Some(b'u' | b'U' | b'x'))
                && let Some((ch, next_i)) = decode_hex_escape(b, i + 2)
            {
                out.push(ch);
                i = next_i;
                continue;
            }
            if let Some((ch, next_i)) = decode_hex_escape(b, i + 1) {
                out.push(ch);
                i = next_i;
                continue;
            }
            let mapped = match b[i + 1] {
                b'\\' => Some('\\'),
                b'/' => Some('/'),
                b't' => Some('\t'),
                b'n' => Some('\n'),
                b'r' => Some('\r'),
                b'"' => Some('"'),
                b'\'' => Some('\''),
                _ => None,
            };
            if let Some(ch) = mapped {
                out.push(ch);
                i += 2;
                continue;
            }
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    Cow::Owned(out)
}

pub(super) fn normalize_policy_key(raw: &str) -> Cow<'_, str> {
    if !raw.is_empty()
        && !raw.starts_with('_')
        && !raw.ends_with('_')
        && !raw.contains("__")
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
    {
        return Cow::Borrowed(raw);
    }
    // Unescape key escapes FIRST so escaped ZWSP/ANSI (`"pass\u200bword"`) are stripped below,
    // mapping line breaks (`\r`, `\n`, NEL, LS, PS) to spaces beforehand so `strip_ansi_preserving_boundaries`
    // never deletes standalone CR separators inside keys like `"mac\rprops"` (`SEC-006`).
    let decoded = unescape_key_escapes(raw);
    let line_sep_norm: Cow<'_, str> = if decoded
        .chars()
        .any(|c| matches!(c, '\r' | '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}'))
    {
        Cow::Owned(
            decoded
                .chars()
                .map(|c| {
                    if matches!(c, '\r' | '\n' | '\u{0085}' | '\u{2028}' | '\u{2029}') {
                        '_'
                    } else {
                        c
                    }
                })
                .collect(),
        )
    } else {
        decoded
    };
    let cleaned = strip_ansi_preserving_boundaries(&line_sep_norm);
    let trimmed = cleaned.trim();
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
            '-' | ' ' | '.' | '\t' | '\n' | '\r' | ':' | '"' | '\'' | '[' | ']' | '(' | ')'
            | '$' => out.push('_'),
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
    Cow::Owned(
        collapsed
            .replace("_/_", "/")
            .replace("_/", "/")
            .replace("/_", "/")
            .trim_matches('_')
            .to_string(),
    )
}

fn is_apple_product_token_pair(first: &str, second: &str) -> bool {
    matches!(
        (first, second),
        ("mac", "os" | "book" | "books" | "mini" | "studio" | "pro") | ("i", "mac" | "macs")
    )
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
                | "macmini"
                | "macstudio"
                | "macpro"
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
        .or_else(|| stripped_digits.strip_suffix("id"))
        .or_else(|| stripped_digits.strip_suffix("hex"))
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

    let tokens: Vec<&str> = norm.split(['_', '/']).filter(|t| !t.is_empty()).collect();
    let mut idx = 0usize;
    while idx < tokens.len() {
        if idx + 1 < tokens.len() && is_apple_product_token_pair(tokens[idx], tokens[idx + 1]) {
            idx += 2;
            continue;
        }
        let tok = tokens[idx];
        if let Some(rest) = tok.strip_prefix("pwd").or_else(|| tok.strip_prefix("sn"))
            && rest.len() <= 3
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
        if is_mac_token(tok) {
            return true;
        }
        idx += 1;
    }
    false
}

pub(super) fn is_sensitive_key_name(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Fail CLOSED on oversized keys exceeding the 512 KiB policy cap (`SEC-006`).
    if trimmed.len() > MAX_POLICY_KEY_BYTES {
        return true;
    }
    let norm = normalize_policy_key(trimmed);
    is_sensitive_norm_key(&norm)
}

pub(super) fn is_sensitive_json_key(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.len() > MAX_POLICY_KEY_BYTES {
        return true;
    }
    let norm = normalize_policy_key(trimmed);
    if is_sensitive_norm_key(&norm) {
        return true;
    }
    let leaf = norm.rsplit('/').next().unwrap_or(&norm).trim_matches('_');
    if matches!(norm.as_ref(), "user" | "pass" | "pwd" | "sn")
        || matches!(leaf, "user" | "pass" | "pwd" | "sn")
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
