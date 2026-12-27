//! Single-pass 7-bit/8-bit ANSI CSI/OSC/VT100, C0/C1 control, ZWSP/BiDi/NUL, Unicode spaces,
//! bare CR, and Unicode line-separator obfuscation normalizer with context-aware boundary recovery.

use std::borrow::Cow;
use std::net::Ipv6Addr;
use std::sync::LazyLock;

use regex::Regex;

/// Regex fragment matching any JSON `\uXXXX` escape that decodes to a C0/C1 control, ASCII/Unicode
/// whitespace, line separator, BOM, or structural punctuation delimiter (never alphanumeric, `-`, `.`, `+`, `%`, `_`).
pub(super) const JSON_WS_OR_DELIM_U_ESC: &str = r"\\u(?:00(?:0[0-9A-Fa-f]|1[0-9A-Fa-f]|2[0289CcFf]|3[A-Fa-f]|5[B-Db-d]|7[B-Fb-f]|[89][0-9A-Fa-f]|[aA]0)|1680|20(?:0[0-9A-Fa-f]|2[89A-Fa-f]|5[Ff])|3000|[fF][eE][fF][fF])";

/// True when `close_bs` backslashes before a quote close an escaped quote opened with `open_bs`
/// backslashes (JSON nesting depth `d >= 1`, `open_bs = 2^d - 1`). Each literal trailing backslash
/// at depth `d` adds `2 * (open_bs + 1)` backslashes, whereas an inner depth `d + 1` escaped quote
/// sits at offset `open_bs + 1` (`2 * open_bs + 1`) and is rejected (`SEC-007/008/009`).
#[inline]
pub(super) fn is_matching_escaped_close_quote(close_bs: usize, open_bs: usize) -> bool {
    open_bs > 0
        && close_bs >= open_bs
        && (close_bs - open_bs).is_multiple_of(2 * (open_bs + 1))
}

/// Returns `Some(6)` if `b` starts with a JSON `\uXXXX` escape representing whitespace, control, or punctuation delimiter.
pub(super) fn match_json_ws_or_delim_u_escape(b: &[u8]) -> Option<usize> {
    if b.len() < 6 || b[0] != b'\\' || b[1] != b'u' || !b[2..6].iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let hex_s = std::str::from_utf8(&b[2..6]).ok()?;
    let code = u16::from_str_radix(hex_s, 16).ok()?;
    let is_sep = code <= 0x0020
        || matches!(
            code,
            0x0022
                | 0x0028
                | 0x0029
                | 0x002C
                | 0x002F
                | 0x003A..=0x003F
                | 0x005B..=0x005D
                | 0x007B..=0x00A0
                | 0x1680
                | 0x2000..=0x200F
                | 0x2028..=0x202F
                | 0x205F
                | 0x3000
                | 0xFEFF
        );
    is_sep.then_some(6)
}

// Coalesce consecutive 7-bit ANSI CSI/OSC/VT100-nF/ESC, 8-bit C1 CSI/OSC (\u{009B}/\u{009D}),
// C0/C1 controls (including mapped bare CR -> \x1F), NUL, BiDi/format controls, zero-width chars,
// and Unicode line/paragraph separators in ONE pass.
static ANSI_ESC_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?:\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b\r\n]*(?:\x07|\x1b\\)?|[ -/]+[0-~]|[@-Z\\-_])|\u{009B}[0-?]*[ -/]*[@-~]|\u{009D}[^\u{009C}\x07\r\n]*(?:\u{009C}|\x07)?|[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\u{009F}\u{00AD}\u{061C}\u{180E}\u{200B}-\u{200F}\u{2028}-\u{202E}\u{2060}-\u{206F}\u{FEFF}])+",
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
        r"(?i)(?:^|[^A-Za-z0-9+._-])(?:https?|ftp|sftp|ws|wss|file|ssh|ldaps?|smtp|imap|pop3|redis|postgres(?:ql)?|mysql|mongodb|amqps?|socks5?|smb|rdp):$",
    )
    .ok()
});

static TRAILING_URL_AUTH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)([A-Za-z0-9_][A-Za-z0-9+._-]{0,24})://([^\s'\x22/?#]*)$"#).ok()
});

static TRAILING_WIN_DRIVE_PATH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|[\s'\x22(\[=,:])[A-Za-z]:\\[^\s'\x22,;)}\]]*$"#).ok()
});

static ACTIVE_SECRET_TOKEN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:(?:Bearer|Basic)[ \t]+[^\s'\x22,;)}\]]+|(?:^|[\s,;&({\[?<'"\\])(?:"|')?(?:[A-Za-z0-9_./-]{0,32}(?:token|password|passwd|secret|api[ \t._-]?key|apikey|private[ \t._-]?key|privatekey|authorization|cookie|credential|csrf|serial|pwd|s/n|s_n|sn|mac)[A-Za-z0-9_.-]{0,24})(?:"|')?[ \t]*[:=#][ \t]*[^\s'\x22,;)}\]]+)$"#,
    )
    .ok()
});

// Complete secret/PII/path token starts evaluated against the escape-stripped preview of `after`.
static LEADING_PII_TOKEN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)^(?:[A-Za-z]:(?:[\\/]|[^\\/\r\n\s'\x22,;:|<>?*]+[\\/])|\\(?:Device|SystemRoot|Users|Windows|ProgramData|Program Files(?: \(x86\))?|\?\?)\\|/(?:Users|home|Device|mnt/[A-Za-z])/|~[\\/]|\\\\|//[^/\s'\x22]+/|(?:[1-9][0-9]{0,2}\.)(?:[0-9]{1,3}\.){2}[0-9]{1,3}(?:$|[^0-9.])|(?:[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})(?:$|[^0-9A-Fa-f])|(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}|sk-[A-Za-z0-9_-]{6,}|(?:Bearer|Basic)(?:[ \t]+|$)|[A-Za-z0-9_][A-Za-z0-9+._-]{0,24}://|(?:BTH(?:ENUM|HFENUM|LE(?:DEVICE)?|MODEM)?|HID|USB|SWD|HDAUDIO)[\\#]|[bBrRuUfF]{0,2}(?:"[^"\r\n]{1,64}"|'[^'\r\n]{1,64}')[ \t]*[:=]|[A-Za-z0-9_.-]{0,24}(?:token|password|passwd|secret|api[ \t._-]?key|apikey|private[ \t._-]?key|privatekey|authorization|proxy-authorization|set-cookie|cookie|credential|csrf|serial(?:[ \t_-]+(?:no|num|number))?|pwd|sn|s[ \t]*/[ \t]*n|s_n|mac(?:[ \t_-]+addr(?:ess)?|s|addr(?:ess(?:es)?|s)?|id|hex|[0-9]{1,3})?)[A-Za-z0-9_.-]{0,16}[ \t]*(?:[:=#]))"#,
    )
    .ok()
});

// High-confidence leading token that separates even from an active secret/Bearer token.
static STRONG_NEXT_PII_START_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:[A-Za-z]:[\\/]|\\(?:Device|SystemRoot|Users|Windows|ProgramData|\?\?)\\|/(?:Users|home|Device|mnt/[A-Za-z])/|~[\\/]|\\\\|file://|[A-Za-z0-9_.-]{0,24}(?:token|password|passwd|secret|api[ \t._-]?key|apikey|private[ \t._-]?key|authorization|cookie|credential|serial|mac(?:[ \t_-]+addr(?:ess)?)?)[A-Za-z0-9_.-]{0,16}[ \t]*[:=])",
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
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'.' | b'-' | b'_'))
    {
        return false;
    }
    let ob = out.as_bytes();
    let mut ls = ob.len();
    while ls > 0
        && ob.len() - ls < 16
        && (ob[ls - 1].is_ascii_alphanumeric() || matches!(ob[ls - 1], b'+' | b'.' | b'-' | b'_'))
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
            | "1password"
    )
}

/// Detect `Bearer` / `Basic` after `spans[span_idx]` even when split across multiple escapes (`Be\u{200b}arer\x00tok`).
fn starts_with_obf_bearer_spans(pre: &str, spans: &[(usize, usize)], span_idx: usize) -> bool {
    let b = pre.as_bytes();
    for kw in [b"bearer".as_slice(), b"basic".as_slice()] {
        let mut k = span_idx;
        let mut matched = 0usize;
        let mut ok = true;
        while k < spans.len() && matched < kw.len() {
            let chunk_start = spans[k].1;
            let chunk_end = spans.get(k + 1).map_or(b.len(), |&(ns, _)| ns);
            let mut pos = chunk_start;
            while pos < chunk_end && matched < kw.len() {
                if b[pos].to_ascii_lowercase() != kw[matched] {
                    ok = false;
                    break;
                }
                pos += 1;
                matched += 1;
            }
            if !ok {
                break;
            }
            if matched == kw.len() {
                if pos < chunk_end {
                    if matches!(b[pos], b' ' | b'\t') {
                        return true;
                    }
                } else if spans.get(k + 1).is_some() {
                    return true;
                }
                break;
            }
            k += 1;
        }
    }
    false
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

/// Fill `preview` with up to `max_clean_bytes` escape-free bytes starting after `spans[span_idx]`
/// in strict O(1) time with zero per-span heap allocations (`SEC-005`, `PERF-005`).
fn fill_clean_after_preview<'a>(
    preview: &'a mut String,
    pre: &'a str,
    spans: &[(usize, usize)],
    span_idx: usize,
    max_clean_bytes: usize,
) -> &'a str {
    let first_start = spans[span_idx].1;
    let first_end = spans.get(span_idx + 1).map_or(pre.len(), |&(ns, _)| ns);
    let first_chunk = &pre[first_start..first_end];
    if first_chunk.len() >= max_clean_bytes || span_idx + 1 >= spans.len() {
        return head_window(first_chunk, max_clean_bytes);
    }
    preview.clear();
    let mut k = span_idx;
    while k < spans.len() && preview.len() < max_clean_bytes {
        let chunk_start = spans[k].1;
        let chunk_end = spans.get(k + 1).map_or(pre.len(), |&(ns, _)| ns);
        if chunk_end > chunk_start {
            let chunk = &pre[chunk_start..chunk_end];
            let rem = max_clean_bytes - preview.len();
            if chunk.len() <= rem {
                preview.push_str(chunk);
            } else {
                preview.push_str(head_window(chunk, rem));
                break;
            }
        }
        if let Some(&(ns, ne)) = spans.get(k + 1)
            && pre.as_bytes()[ns..ne].contains(&0xE2)
            && pre[ns..ne].contains(['\u{2028}', '\u{2029}'])
        {
            preview.push('\n');
        }
        k += 1;
    }
    preview.as_str()
}

fn is_active_url_or_win_path(out_tail: &str, clean_after: &str) -> bool {
    if !out_tail.contains(':') {
        return false;
    }
    if TRAILING_WIN_DRIVE_PATH_RE
        .as_ref()
        .is_some_and(|r| r.is_match(out_tail))
    {
        return true;
    }
    if let Some(caps) = TRAILING_URL_AUTH_RE
        .as_ref()
        .and_then(|r| r.captures(out_tail))
    {
        let scheme = caps.get(1).map_or("", |m| m.as_str());
        let auth_so_far = caps.get(2).map_or("", |m| m.as_str());
        if scheme.eq_ignore_ascii_case("file") || auth_so_far.is_empty() {
            return true;
        }
        let after_auth_seg = clean_after
            .split(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
            .next()
            .unwrap_or("");
        return after_auth_seg.contains('@');
    }
    false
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

fn is_unicode_horizontal_space(ch: char) -> bool {
    matches!(
        ch,
        '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
    )
}

/// Normalize Unicode horizontal `Zs` spaces to ASCII `' '` and map standalone CR (`\r` not followed
/// by `\n`) to `\x1F` so `ANSI_ESC_RE` coalesces bare CR without splitting tokens (`SEC-005`).
fn normalize_unicode_spaces_and_bare_cr(input: &str) -> Cow<'_, str> {
    if !input.bytes().any(|b| b == b'\r' || b >= 0xC2) {
        return Cow::Borrowed(input);
    }
    let has_special = input
        .chars()
        .any(|c| c == '\r' || is_unicode_horizontal_space(c));
    if !has_special {
        return Cow::Borrowed(input);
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
            } else {
                out.push('\x1f');
                i += 1;
            }
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            if is_unicode_horizontal_space(ch) {
                out.push(' ');
            } else {
                out.push(ch);
            }
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    Cow::Owned(out)
}

/// Remove coalesced 7-bit/8-bit ANSI CSI/OSC/VT100, C0/C1 controls, ZWSP/BiDi/NUL, Unicode spaces,
/// bare CR, and Unicode line separators in a single boundary-preserving pass.
pub(super) fn strip_ansi_preserving_boundaries(input: &str) -> String {
    if input
        .bytes()
        .all(|b| (0x20..=0x7E).contains(&b) || matches!(b, b'\n' | b'\t'))
    {
        return input.to_string();
    }
    let pre = normalize_unicode_spaces_and_bare_cr(input);
    let Some(re) = ANSI_ESC_RE.as_ref() else {
        return pre.into_owned();
    };
    let spans: Vec<(usize, usize)> = re.find_iter(&pre).map(|m| (m.start(), m.end())).collect();
    if spans.is_empty() {
        return pre.into_owned();
    }

    let mut out = String::with_capacity(pre.len());
    let mut preview_buf = String::with_capacity(64);
    let mut last = 0usize;
    for (span_idx, &(m_start, m_end)) in spans.iter().enumerate() {
        out.push_str(&pre[last..m_start]);
        let esc_slice = &pre[m_start..m_end];
        let out_tail = tail_window(&out, 384);
        let tail_has_colon = out_tail.contains(':');
        let has_line_sep = esc_slice.as_bytes().contains(&0xE2)
            && esc_slice.contains(['\u{2028}', '\u{2029}']);
        if has_line_sep {
            let clean_after =
                fill_clean_after_preview(&mut preview_buf, &pre, &spans, span_idx, 64);
            let inside_url_or_path = is_active_url_or_win_path(out_tail, clean_after);
            let url_userinfo_cont = inside_url_or_path
                && clean_after
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .is_some_and(|seg| seg.contains('@'));
            let prev_is_open_q = out_tail
                .trim_end_matches(|c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
                .ends_with(['"', '\'']);
            if !url_userinfo_cont {
                out.push(if prev_is_open_q && clean_after.contains(['"', '\'']) {
                    ' '
                } else {
                    '\n'
                });
            }
            last = m_end;
            continue;
        }

        let clean_after = fill_clean_after_preview(&mut preview_buf, &pre, &spans, span_idx, 64);
        let prev = out_tail.chars().next_back();
        let tail_has_active_secret_marker = tail_has_colon
            || out_tail.contains('=')
            || out_tail.contains('#')
            || out_tail
                .as_bytes()
                .windows(5)
                .any(|w| w.eq_ignore_ascii_case(b"earer") || w.eq_ignore_ascii_case(b"basic"));
        let after_might_be_pii = clean_after.as_bytes().iter().any(|&b| {
            matches!(
                b,
                b':' | b'=' | b'#' | b'/' | b'\\' | b'.' | b'~' | b'_' | b'-' | b'"' | b'\''
            )
        }) || clean_after
            .as_bytes()
            .first()
            .is_some_and(|&b| matches!(b, b'B' | b'b'));
        if !tail_has_active_secret_marker
            && !out_tail.contains('.')
            && !out_tail.contains('-')
            && !prev.is_some_and(|c| matches!(c, 'r' | 'R' | 'c' | 'C'))
            && !after_might_be_pii
        {
            last = m_end;
            continue;
        }

        let inside_url_or_path = is_active_url_or_win_path(out_tail, clean_after);

        let inside_secret_tok = tail_has_active_secret_marker
            && ACTIVE_SECRET_TOKEN_RE
                .as_ref()
                .is_some_and(|r| r.is_match(out_tail));
        let inside_active = inside_url_or_path || inside_secret_tok;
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
            || is_split_known_url_scheme(out_tail, clean_after);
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
                && (starts_with_obf_bearer_spans(&pre, &spans, span_idx)
                    || LEADING_PII_TOKEN_RE
                        .as_ref()
                        .is_some_and(|r| r.is_match(clean_after))))
                || (inside_secret_tok
                    && !inside_url_or_path
                    && STRONG_NEXT_PII_START_RE
                        .as_ref()
                        .is_some_and(|r| r.is_match(clean_after))));
        let left_hex = trailing_hex_len(out_tail);
        let right_hex = leading_hex_len(clean_after);
        let right_hex_glued_to_word = right_hex > 0
            && clean_after
                .get(right_hex..)
                .and_then(|s| s.chars().next())
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let left_hex_glued_to_word = left_hex > 0
            && out_tail
                .get(..out_tail.len().saturating_sub(left_hex))
                .and_then(|s| s.chars().next_back())
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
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
                && (!next.is_some_and(|c| c.is_ascii_hexdigit())
                    || left_hex + right_hex > 4
                    || right_hex_glued_to_word))
                || next_colon_breaks_ipv6);
        let right_complete_ipv6 = !inside_active
            && prev_can_glue
            && starts_with_valid_ipv6(clean_after)
            && (!prev.is_some_and(|c| c.is_ascii_hexdigit())
                || left_hex + right_hex > 4
                || left_hex_glued_to_word);
        let is_mac_word_sep = esc_slice.contains('\x1f')
            && (out_tail
                .get(out_tail.len().saturating_sub(3)..)
                .is_some_and(|t| t.eq_ignore_ascii_case("mac"))
                || (clean_after
                    .get(..3)
                    .is_some_and(|t| t.eq_ignore_ascii_case("mac"))
                    && clean_after
                        .as_bytes()
                        .get(3)
                        .is_none_or(|b| !b.is_ascii_alphabetic())));
        if left_complete_ip
            || left_complete_mac
            || left_bearer_cut
            || right_complete_pii
            || left_complete_ipv6
            || right_complete_ipv6
            || is_mac_word_sep
        {
            out.push(' ');
        }
        last = m_end;
    }
    out.push_str(&pre[last..]);
    out
}
