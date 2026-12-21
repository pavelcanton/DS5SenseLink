//! Single-pass 7-bit/8-bit ANSI CSI/OSC, C0/C1 control, ZWSP/BiDi/NUL, NBSP, bare CR, and Unicode
//! line-separator obfuscation normalizer with context-aware boundary-glue recovery.

use std::net::Ipv6Addr;
use std::sync::LazyLock;

use regex::Regex;

// Coalesce consecutive 7-bit ANSI CSI/OSC/ESC, 8-bit C1 CSI/OSC (\u{009B}/\u{009D}), C0/C1 controls,
// NUL, BiDi controls, zero-width obfuscation chars, and Unicode line/paragraph separators in ONE pass.
static ANSI_ESC_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?:\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b\r\n]*(?:\x07|\x1b\\)?|[@-Z\\-_])|\u{009B}[0-?]*[ -/]*[@-~]|\u{009D}[^\u{009C}\x07\r\n]*(?:\u{009C}|\x07)?|[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\u{009F}\u{00AD}\u{061C}\u{200B}-\u{200F}\u{2028}-\u{202E}\u{2060}\u{2066}-\u{2069}\u{FEFF}])+",
    )
    .ok()
});

static TRAILING_IPV4_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]{1,5})?$").ok()
});

static TRAILING_MAC_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|[^0-9A-Fa-f])(?:[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})$",
    )
    .ok()
});

static TRAILING_BEARER_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|[^A-Za-z0-9_])(?:Bearer|Basic)$").ok());

static TRAILING_URL_SCHEME_COLON_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|[^A-Za-z0-9+.-])(?:https?|ftp|sftp|ws|wss|file|ssh|ldaps?|smtp|imap|pop3|redis|postgres(?:ql)?|mysql|mongodb|amqps?|socks5?|smb|rdp):$",
    )
    .ok()
});

static ACTIVE_URL_OR_PATH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:[A-Za-z][A-Za-z0-9+.-]{0,20}://[^\s'\x22/?#]+|(?:^|[\s'\x22(\[=,:])[A-Za-z]:\\[^\s'\x22,;)}\]]*)$"#,
    )
    .ok()
});

static ACTIVE_SECRET_TOKEN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:(?:Bearer|Basic)[ \t]+[^\s'\x22,;)}\]]+|(?:^|[\s,;&({\[?<'"\\])(?:"|')?(?:[A-Za-z0-9_./-]{0,32}(?:token|password|passwd|secret|api[ \t_-]?key|apikey|private[ \t_-]?key|privatekey|authorization|cookie|credential|csrf|serial|pwd|s/n|s_n|sn|mac)[A-Za-z0-9_.-]{0,24})(?:"|')?[ \t]*[:=#][ \t]*[^\s'\x22,;)}\]]+)$"#,
    )
    .ok()
});

// Complete secret/PII/path token starts (evaluated against escape-stripped preview of `after` so
// multi-escape split tokens like `error\x1b[31mD\x1b[0m:\Alice\k.txt` or `err\x1b[0m1\u200b0.0.0.1`
// cleanly separate from preceding prose).
static LEADING_PII_TOKEN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)^(?:[A-Za-z]:(?:[\\/]|[^\\/\r\n\s'\x22,;:|<>?*]+[\\/])|\\(?:Device|SystemRoot|Users|Windows|ProgramData|Program Files(?: \(x86\))?|\?\?)\\|/(?:Users|home|Device|mnt/[A-Za-z])/|~[\\/]|\\\\|//[^/\s'\x22]+/|(?:[1-9][0-9]{0,2}\.)(?:[0-9]{1,3}\.){2}[0-9]{1,3}(?:$|[^0-9.])|(?:[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})(?:$|[^0-9A-Fa-f])|(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}|sk-[A-Za-z0-9_-]{6,}|(?:Bearer|Basic)[ \t]+|[A-Za-z][A-Za-z0-9+.-]{0,20}://|(?:BTH(?:ENUM|HFENUM|LE(?:DEVICE)?|MODEM)?|HID|USB|SWD|HDAUDIO)[\\#]|[bBrRuUfF]{0,2}(?:"[^"\r\n]{1,64}"|'[^'\r\n]{1,64}')[ \t]*[:=]|[A-Za-z0-9_.-]{0,24}(?:token|password|passwd|secret|api[ \t_-]?key|apikey|private[ \t_-]?key|privatekey|authorization|proxy-authorization|set-cookie|cookie|credential|csrf|serial(?:[ \t_-]+(?:no|num|number))?|pwd|sn|s[ \t]*/[ \t]*n|s_n|mac(?:[ \t_-]+addr(?:ess)?|s|addr(?:ess(?:es)?|s)?|[0-9]{1,3})?)[A-Za-z0-9_.-]{0,16}[ \t]*(?:[:=#]))"#,
    )
    .ok()
});

// High-confidence leading token that even breaks away from an active secret/Bearer token (`api_key=tok1\x1b[0mD:\...`, `api_key=tok1\x1b[0mbt_mac: ...`)
static STRONG_NEXT_PII_START_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:[A-Za-z]:[\\/]|\\(?:Device|SystemRoot|Users|Windows|ProgramData|\?\?)\\|/(?:Users|home|Device|mnt/[A-Za-z])/|~[\\/]|\\\\|file://|[A-Za-z0-9_.-]{0,24}(?:token|password|passwd|secret|api[ \t_-]?key|apikey|private[ \t_-]?key|authorization|cookie|credential|serial|mac(?:[ \t_-]+addr(?:ess)?)?)[A-Za-z0-9_.-]{0,16}[ \t]*[:=])",
    )
    .ok()
});

fn tail_window(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

fn head_window(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end < s.len() && !s.is_char_boundary(end) {
        end += 1;
    }
    &s[..end]
}

fn starts_with_obf_bearer(after: &str, esc_re: &Regex) -> bool {
    let after = head_window(after, 192);
    for kw in ["bearer", "basic"] {
        let kb = kw.as_bytes();
        let mut pos = 0usize;
        let mut matched = 0usize;
        while matched < kb.len() && pos < after.len() {
            if let Some(m) = esc_re.find_at(after, pos)
                && m.start() == pos
            {
                pos = m.end();
                continue;
            }
            let b = after.as_bytes()[pos];
            if b.to_ascii_lowercase() == kb[matched] {
                pos += 1;
                matched += 1;
            } else {
                break;
            }
        }
        if matched == kb.len() && pos < after.len() {
            if matches!(after.as_bytes()[pos], b' ' | b'\t') {
                return true;
            }
            if let Some(m) = esc_re.find_at(after, pos)
                && m.start() == pos
            {
                return true;
            }
        }
    }
    false
}

fn is_split_known_url_scheme(out: &str, clean_after: &str) -> bool {
    let Some(col) = clean_after.find("://") else {
        return false;
    };
    if col == 0 || col > 16 {
        return false;
    }
    let right = &clean_after[..col];
    if !right
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-'))
    {
        return false;
    }
    let ob = out.as_bytes();
    let mut ls = ob.len();
    while ls > 0
        && ob.len() - ls < 16
        && (ob[ls - 1].is_ascii_alphanumeric() || matches!(ob[ls - 1], b'+' | b'.' | b'-'))
    {
        ls -= 1;
    }
    if ls == ob.len() {
        return false;
    }
    let combined = format!("{}{}", &out[ls..], right).to_ascii_lowercase();
    matches!(
        combined.as_str(),
        "http"
            | "https"
            | "ftp"
            | "sftp"
            | "ws"
            | "wss"
            | "file"
            | "ssh"
            | "ldap"
            | "ldaps"
            | "smtp"
            | "imap"
            | "pop3"
            | "redis"
            | "postgres"
            | "postgresql"
            | "mysql"
            | "mongodb"
            | "amqp"
            | "amqps"
            | "socks5"
            | "socks"
            | "smb"
            | "rdp"
    )
}

fn clean_after_preview(after: &str, esc_re: &Regex) -> String {
    let slice = head_window(after, 128);
    let mut stripped = String::with_capacity(slice.len().min(64));
    let mut last = 0usize;
    for m in esc_re.find_iter(slice) {
        stripped.push_str(&slice[last..m.start()]);
        if m.as_str().contains(['\u{2028}', '\u{2029}']) {
            stripped.push('\n');
        }
        last = m.end();
        if stripped.len() >= 64 {
            return stripped;
        }
    }
    stripped.push_str(&slice[last..]);
    stripped
}

fn trailing_valid_ipv6(s: &str) -> Option<&str> {
    let b = s.as_bytes();
    let mut start = b.len();
    let min_start = b.len().saturating_sub(45);
    while start > min_start
        && (b[start - 1].is_ascii_hexdigit() || matches!(b[start - 1], b':' | b'.'))
    {
        start -= 1;
    }
    let cand = &s[start..];
    if cand.contains(':') && cand.parse::<Ipv6Addr>().is_ok() {
        return Some(cand);
    }
    if let Some(col) = cand.find(':') {
        let sub = &cand[col + 1..];
        if sub.contains(':') && sub.parse::<Ipv6Addr>().is_ok() {
            return Some(sub);
        }
    }
    None
}

fn starts_with_valid_ipv6(s: &str) -> bool {
    let b = s.as_bytes();
    let max_end = b.len().min(45);
    let mut end = 0usize;
    while end < max_end && (b[end].is_ascii_hexdigit() || matches!(b[end], b':' | b'.')) {
        end += 1;
    }
    let cand = &s[..end];
    cand.contains(':') && cand.parse::<Ipv6Addr>().is_ok()
}

fn trailing_hex_len(s: &str) -> usize {
    s.bytes()
        .rev()
        .take(5)
        .take_while(u8::is_ascii_hexdigit)
        .count()
}

fn leading_hex_len(s: &str) -> usize {
    s.bytes().take(5).take_while(u8::is_ascii_hexdigit).count()
}

/// Normalize NBSP (`\u{00A0}`) to ASCII space and standalone CR (`\r` not followed by `\n`) cleanly.
fn normalize_nbsp_and_bare_cr(input: &str) -> String {
    if !input.contains('\u{00A0}') && !input.contains('\r') {
        return input.to_string();
    }
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\r' {
            if b.get(i + 1) == Some(&b'\n') {
                out.push('\r');
                out.push('\n');
                i += 2;
                continue;
            }
            if b.get(i + 1) != Some(&b'@') {
                out.push(' ');
            }
            i += 1;
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            if ch == '\u{00A0}' {
                out.push(' ');
            } else {
                out.push(ch);
            }
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Remove coalesced 7-bit/8-bit ANSI CSI/OSC, C0/C1 controls, ZWSP/BiDi/NUL, NBSP, bare CR, and
/// Unicode line separators in a single boundary-preserving pass so adjacent complete PII/path/secret
/// tokens never glue onto surrounding words while active URLs/paths/secrets stay contiguous.
pub(super) fn strip_ansi_preserving_boundaries(input: &str) -> String {
    if input
        .bytes()
        .all(|b| (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\t'))
    {
        return input.to_string();
    }
    let pre = normalize_nbsp_and_bare_cr(input);
    let Some(re) = ANSI_ESC_RE.as_ref() else {
        return pre;
    };
    let mut out = String::with_capacity(pre.len());
    let mut last = 0usize;
    for m in re.find_iter(&pre) {
        out.push_str(&pre[last..m.start()]);
        let after = &pre[m.end()..];
        // Bound all $-anchored trailing regex checks to a 384-byte char-aligned suffix so dense ANSI
        // streams run in strict linear O(N) time instead of O(N^2) over the full accumulated buffer.
        let out_tail = tail_window(&out, 384);
        let tail_has_colon = out_tail.contains(':');
        let inside_url_or_path = tail_has_colon
            && ACTIVE_URL_OR_PATH_RE
                .as_ref()
                .is_some_and(|r| r.is_match(out_tail));
        if m.as_str().contains(['\u{2028}', '\u{2029}']) {
            // Inside active URL userinfo (`https://u:pw\u2028@host`), omit newline so URL stays intact.
            let url_userinfo_cont = inside_url_or_path
                && head_window(after, 256)
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .is_some_and(|seg| seg.contains('@'));
            if !url_userinfo_cont {
                out.push('\n');
            }
            last = m.end();
            continue;
        }
        let prev = out_tail.chars().next_back();
        let tail_has_active_secret_marker = tail_has_colon
            || out_tail.contains('=')
            || out_tail.contains('#')
            || out_tail
                .as_bytes()
                .windows(5)
                .any(|w| w.eq_ignore_ascii_case(b"earer") || w.eq_ignore_ascii_case(b"basic"));
        let after_head = head_window(after, 96);
        let after_might_be_pii = after_head.as_bytes().iter().any(|&b| {
            matches!(
                b,
                b':' | b'=' | b'#' | b'/' | b'\\' | b'.' | b'~' | b'_' | b'-' | b'"' | b'\''
            )
        }) || after_head
            .as_bytes()
            .first()
            .is_some_and(|&b| matches!(b, b'B' | b'b'));
        if !tail_has_active_secret_marker
            && !out_tail.contains('.')
            && !out_tail.contains('-')
            && !prev.is_some_and(|c| matches!(c, 'r' | 'R' | 'c' | 'C'))
            && !after_might_be_pii
        {
            last = m.end();
            continue;
        }
        let inside_secret_tok = tail_has_active_secret_marker
            && ACTIVE_SECRET_TOKEN_RE
                .as_ref()
                .is_some_and(|r| r.is_match(out_tail));
        let inside_active = inside_url_or_path || inside_secret_tok;
        let clean_after = clean_after_preview(after, re);
        let next = clean_after.chars().next();
        let prev_can_glue =
            prev.is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '~'));
        let next_is_glue_after_ip_or_mac = next.is_some_and(|c| c.is_alphanumeric() || c == '_')
            || (next == Some('.')
                && clean_after
                    .as_bytes()
                    .get(1)
                    .is_some_and(u8::is_ascii_digit));
        let left_complete_ip = !inside_active
            && next_is_glue_after_ip_or_mac
            && prev.is_some_and(|c| c.is_ascii_digit())
            && out_tail.contains('.')
            && TRAILING_IPV4_RE
                .as_ref()
                .is_some_and(|r| r.is_match(out_tail));
        let left_complete_mac = !inside_active
            && next_is_glue_after_ip_or_mac
            && prev.is_some_and(|c| c.is_ascii_hexdigit())
            && (tail_has_colon || out_tail.contains('-') || out_tail.contains('.'))
            && TRAILING_MAC_RE
                .as_ref()
                .is_some_and(|r| r.is_match(out_tail));
        let left_bearer_cut = next.is_some_and(|c| !c.is_whitespace())
            && prev.is_some_and(|c| matches!(c, 'r' | 'R' | 'c' | 'C'))
            && TRAILING_BEARER_RE
                .as_ref()
                .is_some_and(|r| r.is_match(out_tail));
        let is_split_url_scheme = (prev == Some(':')
            && clean_after.starts_with("//")
            && TRAILING_URL_SCHEME_COLON_RE
                .as_ref()
                .is_some_and(|r| r.is_match(out_tail)))
            || is_split_known_url_scheme(out_tail, &clean_after);
        let is_split_ipv4_first_octet = {
            let ob = out_tail.as_bytes();
            let mut d = 0usize;
            while d < ob.len() && d < 3 && ob[ob.len() - 1 - d].is_ascii_digit() {
                d += 1;
            }
            let standalone_digits = d > 0
                && d <= 2
                && (d == ob.len()
                    || !(ob[ob.len() - 1 - d].is_ascii_alphanumeric()
                        || ob[ob.len() - 1 - d] == b'_'));
            if standalone_digits
                && clean_after
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_digit)
            {
                let mut r = 0usize;
                let cb = clean_after.as_bytes();
                while r < cb.len() && r < 3 && cb[r].is_ascii_digit() {
                    r += 1;
                }
                let combined = format!("{}{}", &out_tail[ob.len() - d..], &clean_after[..r]);
                cb.get(r) == Some(&b'.') && combined.parse::<u8>().is_ok()
            } else {
                false
            }
        };
        let right_complete_pii = prev_can_glue
            && !is_split_url_scheme
            && !is_split_ipv4_first_octet
            && ((!inside_active
                && (starts_with_obf_bearer(after, re)
                    || LEADING_PII_TOKEN_RE
                        .as_ref()
                        .is_some_and(|r| r.is_match(&clean_after))))
                || (inside_secret_tok
                    && !inside_url_or_path
                    && STRONG_NEXT_PII_START_RE
                        .as_ref()
                        .is_some_and(|r| r.is_match(&clean_after))));
        let left_hex = trailing_hex_len(out_tail);
        let right_hex = leading_hex_len(&clean_after);
        let left_ipv6 = trailing_valid_ipv6(out_tail);
        let left_is_full_8 = left_ipv6
            .is_some_and(|ip| !ip.contains("::") && ip.bytes().filter(|&b| b == b':').count() == 7);
        let next_colon_breaks_ipv6 = next == Some(':') && !clean_after.starts_with("::") && {
            let after_colon = &clean_after[1..];
            let word_len = after_colon
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                .count();
            let word = &after_colon[..word_len];
            let all_hex = !word.is_empty() && word.bytes().all(|b| b.is_ascii_hexdigit());
            word.is_empty() || !all_hex || word.len() > 4 || left_is_full_8
        };
        let left_complete_ipv6 = !inside_active
            && left_ipv6.is_some()
            && ((next.is_some_and(|c| c.is_alphanumeric() || c == '_')
                && (!next.is_some_and(|c| c.is_ascii_hexdigit()) || left_hex + right_hex > 4))
                || next_colon_breaks_ipv6);
        let right_complete_ipv6 = !inside_active
            && prev_can_glue
            && starts_with_valid_ipv6(&clean_after)
            && (!prev.is_some_and(|c| c.is_ascii_hexdigit()) || left_hex + right_hex > 4);
        if left_complete_ip
            || left_complete_mac
            || left_bearer_cut
            || right_complete_pii
            || left_complete_ipv6
            || right_complete_ipv6
        {
            out.push(' ');
        }
        last = m.end();
    }
    out.push_str(&pre[last..]);
    out
}
