//! Strict linear O(N) URL userinfo (RFC 3986, JSON-escaped `:\/\/` & `\u002f\u002f`, memoized
//! HTML/XML tag runs, `@:port`, leading-dot/sub-delim hosts), IPv6 (apostrophe/Unicode zones,
//! `::` after word, 8-group `.suffix`, JSON `\uXXXX`), and IPv4 network token scrubbers.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use regex::Regex;

use super::obf::{
    JSON_WS_OR_DELIM_U_ESC, is_matching_escaped_close_quote, match_json_ws_or_delim_u_escape,
};

static IPV4_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"((?:\\\\)+|\\[nrtfb]|{JSON_WS_OR_DELIM_U_ESC}|^|[^0-9A-Za-z_.\\])([0-9]{{1,3}}\.[0-9]{{1,3}}\.[0-9]{{1,3}}\.[0-9]{{1,3}})"
    ))
    .ok()
});

static URL_SCHEME_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)(?:(?:\\\\)+|\\[nrtfb]|{JSON_WS_OR_DELIM_U_ESC}|\b)(?P<sc>[A-Za-z0-9_][A-Za-z0-9+._-]{{0,24}}):(?://|(?:\\/|\\u002[fF]){{2}})"
    ))
    .ok()
});

fn is_ipv6_host_char(b: u8) -> bool {
    b.is_ascii_hexdigit() || matches!(b, b':' | b'.')
}

fn is_nonlocal_ipv6(host_part: &str) -> bool {
    host_part.bytes().filter(|&b| b == b':').count() >= 2
        && host_part
            .parse::<Ipv6Addr>()
            .is_ok_and(|addr| !addr.is_loopback() && !addr.is_unspecified())
}

fn preceding_backslashes_since(bytes: &[u8], floor: usize, pos: usize) -> usize {
    let mut k = pos;
    while k > floor && bytes[k - 1] == b'\\' {
        k -= 1;
    }
    pos - k
}

fn is_json_escaped_url_slash(bytes: &[u8], pos: usize) -> bool {
    bytes.get(pos) == Some(&b'\\')
        && (bytes.get(pos + 1) == Some(&b'/')
            || (pos + 6 <= bytes.len()
                && bytes[pos + 1..pos + 5].eq_ignore_ascii_case(b"u002")
                && matches!(bytes[pos + 5], b'f' | b'F')))
}

fn is_rfc3986_reg_name_start(b: &[u8], pos: usize) -> bool {
    let Some(&c) = b.get(pos) else {
        return false;
    };
    if c == b'%' {
        return pos + 2 < b.len()
            && b[pos + 1].is_ascii_hexdigit()
            && b[pos + 2].is_ascii_hexdigit();
    }
    c.is_ascii_alphanumeric()
        || c >= 0x80
        || matches!(
            c,
            b'.' | b'-' | b'_' | b'~' | b'!' | b'$' | b'&' | b'*' | b'+' | b'=' | b';'
        )
}

fn has_valid_empty_host_port(b: &[u8], pos: usize, cap: usize) -> Option<usize> {
    if b.get(pos) != Some(&b':') {
        return None;
    }
    let p_s = pos + 1;
    let mut p_e = p_s;
    while p_e < cap && p_e - p_s < 6 && b[p_e].is_ascii_digit() {
        p_e += 1;
    }
    if p_e > p_s
        && p_e - p_s <= 5
        && b.get(p_e)
            .is_none_or(|c| !c.is_ascii_alphanumeric() && *c != b'@' && *c != b'.')
    {
        Some(p_e)
    } else {
        None
    }
}

/// Memoizes the latest contiguous HTML/XML tag/comment/CDATA run `[run_start..run_end]`
/// so repeated `@<tag>...` probes never rescan the same tag run (`PERF-010` strict O(1) per byte).
#[derive(Default, Clone, Copy)]
struct HtmlTagMemo {
    run_start: usize,
    run_end: usize,
}

/// Zero-alloc parser for any HTML/XML tag token (`<tag>`, `</tag>`, `<tag/>`, `<!--...-->`, `<![CDATA[...]]>`, `<?...?>`).
fn parse_html_tag_token(b: &[u8], pos: usize) -> Option<(usize, i32)> {
    if b.get(pos) != Some(&b'<') {
        return None;
    }
    if b[pos..].starts_with(b"<!--") {
        let mut k = pos + 4;
        let limit = (pos + 68).min(b.len());
        while k + 2 < limit && !b[k].is_ascii_whitespace() {
            if b[k] == b'-' && b[k + 1] == b'-' && b[k + 2] == b'>' {
                return Some((k + 3, 0));
            }
            k += 1;
        }
        return None;
    }
    if b[pos..].starts_with(b"<![CDATA[") {
        let mut k = pos + 9;
        let limit = (pos + 96).min(b.len());
        while k + 2 < limit && !b[k].is_ascii_whitespace() {
            if b[k] == b']' && b[k + 1] == b']' && b[k + 2] == b'>' {
                return Some((k + 3, 0));
            }
            k += 1;
        }
        return None;
    }
    if b[pos..].starts_with(b"<?") {
        let mut k = pos + 2;
        let limit = (pos + 68).min(b.len());
        while k + 1 < limit && !b[k].is_ascii_whitespace() {
            if b[k] == b'?' && b[k + 1] == b'>' {
                return Some((k + 2, 0));
            }
            k += 1;
        }
        return None;
    }
    let is_close = b.get(pos + 1) == Some(&b'/');
    let name_start = if is_close { pos + 2 } else { pos + 1 };
    if !b.get(name_start).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    let mut k = name_start;
    let limit = (name_start + 64).min(b.len());
    while k < limit && (b[k].is_ascii_alphanumeric() || matches!(b[k], b'-' | b'_')) {
        k += 1;
    }
    let name = &b[name_start..k];
    if !is_close && b.get(k) == Some(&b'/') && b.get(k + 1) == Some(&b'>') {
        return Some((k + 2, 0));
    }
    if b.get(k) == Some(&b'>') {
        let delta = if is_close {
            -1
        } else if name.eq_ignore_ascii_case(b"br") || name.eq_ignore_ascii_case(b"hr") {
            0
        } else {
            1
        };
        return Some((k + 1, delta));
    }
    None
}

fn skip_html_tag_run_memo(
    b: &[u8],
    pos: usize,
    limit: usize,
    memo: &mut HtmlTagMemo,
) -> Option<(usize, bool)> {
    let (mut cur, delta0) = parse_html_tag_token(b, pos)?;
    if cur > limit {
        return None;
    }
    if pos >= memo.run_start && pos < memo.run_end && memo.run_end <= limit {
        return Some((memo.run_end, delta0 < 0));
    }
    while cur < limit {
        if cur >= memo.run_start && cur < memo.run_end && memo.run_end <= limit {
            cur = memo.run_end;
            break;
        }
        if let Some((nxt, _)) = parse_html_tag_token(b, cur)
            && nxt <= limit
        {
            cur = nxt;
        } else {
            break;
        }
    }
    memo.run_start = pos;
    memo.run_end = cur;
    Some((cur, delta0 < 0))
}

fn skip_leading_html_tags_memo(
    b: &[u8],
    pos: usize,
    limit: usize,
    memo: &mut HtmlTagMemo,
) -> usize {
    if b.get(pos) == Some(&b'<')
        && let Some((after_tags, _)) = skip_html_tag_run_memo(b, pos, limit, memo)
    {
        after_tags
    } else {
        pos
    }
}

/// Skip a malformed/non-standard angle-bracket token like `<1bad>` or `<>` right after `@` (bounded O(1)).
fn skip_malformed_angle_after_at(b: &[u8], pos: usize, cap: usize) -> Option<usize> {
    if b.get(pos) != Some(&b'<') {
        return None;
    }
    let lim = (pos + 64).min(cap);
    let mut k = pos + 1;
    while k < lim && !b[k].is_ascii_whitespace() {
        if b[k] == b'>' {
            return Some(k + 1);
        }
        k += 1;
    }
    None
}

fn is_valid_host_after_at_pos(
    b: &[u8],
    host_pos: usize,
    tok_end: usize,
    memo: &mut HtmlTagMemo,
) -> bool {
    if host_pos >= tok_end {
        return true;
    }
    if matches!(
        b[host_pos],
        b'/' | b'?' | b'#' | b'"' | b'\'' | b')' | b']' | b'}'
    ) || is_json_escaped_url_slash(b, host_pos)
    {
        return true;
    }
    if has_valid_empty_host_port(b, host_pos, tok_end).is_some() {
        return true;
    }
    let start = skip_leading_html_tags_memo(b, host_pos, tok_end, memo);
    if start >= tok_end {
        return start > host_pos;
    }
    let first = b[start];
    if first == b'[' || first == b'<' || has_valid_empty_host_port(b, start, tok_end).is_some() {
        return true;
    }
    is_rfc3986_reg_name_start(b, start)
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

struct ParsedUrlHost<'a> {
    host_only: &'a str,
    end: usize,
    has_port: bool,
    is_bracketed: bool,
}

fn scan_url_host_memo<'a>(
    input: &'a str,
    host_start: usize,
    limit: usize,
    memo: &mut HtmlTagMemo,
) -> Option<ParsedUrlHost<'a>> {
    let b = input.as_bytes();
    let cap = limit.min(b.len());
    if host_start >= cap {
        return None;
    }
    let mut actual_start = skip_leading_html_tags_memo(b, host_start, cap, memo);
    while actual_start < cap && b[actual_start] == b'<' {
        if let Some(nxt) = skip_malformed_angle_after_at(b, actual_start, cap) {
            actual_start = skip_leading_html_tags_memo(b, nxt, cap, memo);
        } else {
            break;
        }
    }
    if actual_start >= cap {
        return (actual_start > host_start).then_some(ParsedUrlHost {
            host_only: "",
            end: actual_start,
            has_port: false,
            is_bracketed: false,
        });
    }
    if let Some(port_end) = has_valid_empty_host_port(b, actual_start, cap) {
        return Some(ParsedUrlHost {
            host_only: "",
            end: port_end,
            has_port: true,
            is_bracketed: false,
        });
    }
    if b[actual_start] == b'<' {
        let mut end = cap.min(actual_start + 64);
        while end > actual_start && !input.is_char_boundary(end) {
            end -= 1;
        }
        return Some(ParsedUrlHost {
            host_only: &input[actual_start..end],
            end: cap,
            has_port: false,
            is_bracketed: false,
        });
    }
    let mut k = actual_start;
    let is_bracketed = b[k] == b'[';
    if is_bracketed {
        k += 1;
        let br_lim = (actual_start + 192).min(cap);
        while k < br_lim && b[k] != b']' && !b[k].is_ascii_whitespace() {
            k += 1;
        }
        if k >= br_lim || b[k] != b']' || k <= actual_start + 1 {
            return None;
        }
        k += 1;
    } else {
        let host_lim = (actual_start + 512).min(cap);
        if k < host_lim && matches!(b[k], b';' | b'=') {
            k += 1;
        }
        while k < host_lim {
            if b[k] == b'%'
                && k + 2 < host_lim
                && b[k + 1].is_ascii_hexdigit()
                && b[k + 2].is_ascii_hexdigit()
            {
                k += 3;
                continue;
            }
            if b[k] < 0x80 {
                let c = b[k];
                if c.is_ascii_alphanumeric()
                    || matches!(c, b'.' | b'-' | b'_' | b'~' | b'!' | b'$' | b'&' | b'*' | b'+')
                {
                    k += 1;
                    continue;
                }
                break;
            }
            let ch = input[k..cap].chars().next()?;
            if ch.is_alphanumeric() {
                k += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    if k == actual_start {
        return None;
    }
    let host_only = &input[actual_start..k];
    let mut has_port = false;
    if let Some(p_e) = has_valid_empty_host_port(b, k, cap) {
        has_port = true;
        k = p_e;
    }
    Some(ParsedUrlHost {
        host_only,
        end: k,
        has_port,
        is_bracketed,
    })
}

/// True iff `seg` is a complete strict URL host (localhost, IPv4, bracketed IPv6, or dotted domain + optional `:port`).
fn is_strict_url_host(seg: &str) -> bool {
    if seg.is_empty() || seg.len() > 255 {
        return false;
    }
    let host = if seg.starts_with('[') {
        let Some(rb) = seg.rfind(']') else {
            return false;
        };
        let rest = &seg[rb + 1..];
        if !rest.is_empty() {
            let Some(port) = rest.strip_prefix(':') else {
                return false;
            };
            if port.is_empty() || port.len() > 5 || !port.bytes().all(|c| c.is_ascii_digit()) {
                return false;
            }
        }
        return rb >= 3 && seg[1..rb].contains(':');
    } else if let Some((h, port)) = seg.rsplit_once(':') {
        if port.is_empty() || port.len() > 5 || !port.bytes().all(|c| c.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        seg
    };
    if host.eq_ignore_ascii_case("localhost") || host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let Some((prefix, tld)) = host.rsplit_once('.') else {
        return false;
    };
    if prefix.is_empty() || tld.len() < 2 {
        return false;
    }
    let tld_ok = tld.starts_with("xn--") || tld.chars().all(|c| c.is_alphabetic());
    tld_ok
        && prefix
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '-'))
        && !prefix.starts_with('.')
        && !prefix.ends_with('.')
        && !prefix.contains("..")
}

fn host_has_url_continuation(input: &str, h: &ParsedUrlHost<'_>) -> bool {
    let b = input.as_bytes();
    let after_h = b.get(h.end).copied();
    let after_json_slash = is_json_escaped_url_slash(b, h.end);
    h.is_bracketed
        || h.has_port
        || (!h.host_only.is_empty() && !h.host_only.starts_with('<') && !h.host_only.contains('.'))
        || matches!(after_h, Some(b'/' | b'?' | b'#'))
        || after_json_slash
}

fn has_escaped_json_close_quote_at(b: &[u8], pos: usize) -> bool {
    let mut k = pos;
    while k < b.len() && b[k] == b'\\' {
        k += 1;
    }
    let bs = k - pos;
    if bs == 0 || b.get(k) != Some(&b'"') {
        return false;
    }
    if !bs.is_multiple_of(2) {
        return b
            .get(k + 1)
            .is_none_or(|&c| matches!(c, b',' | b'}' | b']' | b' ' | b'\t' | b'\\' | b'"'));
    }
    false
}

fn host_end_and_stops_url(
    s: &str,
    host_start: usize,
    tok_end: usize,
    opener: Option<char>,
    memo: &mut HtmlTagMemo,
) -> Option<usize> {
    let parsed = scan_url_host_memo(s, host_start, tok_end, memo)?;
    let b = s.as_bytes();
    let k = parsed.end;
    let next_ch = s[k..].chars().next();
    let next_is_json_slash = is_json_escaped_url_slash(b, k);
    let next_is_esc_close = has_escaped_json_close_quote_at(b, k);
    let ends_url = next_is_json_slash
        || next_is_esc_close
        || match next_ch {
            None => true,
            Some(c) if c.is_whitespace() => true,
            Some('/' | '?' | '#' | ',' | ';' | '|' | ')' | ']' | '}' | '<' | '>' | '`') => true,
            Some('\'' | '"') => true,
            Some('»' | '」' | '』' | '】' | '）' | '”' | '“' | '’') => true,
            Some(c) if Some(c) == opener => true,
            _ => false,
        };
    ends_url.then_some(k)
}

fn matching_url_closer(prev_char: Option<char>) -> Option<char> {
    match prev_char {
        Some('(') => Some(')'),
        Some('[') => Some(']'),
        Some('{') => Some('}'),
        Some('\'') => Some('\''),
        Some('"') => Some('"'),
        Some('`') => Some('`'),
        Some('|') => Some('|'),
        Some('«') => Some('»'),
        Some('「') => Some('」'),
        Some('『') => Some('』'),
        Some('【') => Some('】'),
        Some('（') => Some('）'),
        Some('“') => Some('”'),
        Some('„') => Some('“'),
        Some('‘') => Some('’'),
        _ => None,
    }
}

struct AtCursor {
    next_pos: Option<usize>,
    tok_end: usize,
}

impl AtCursor {
    fn new(bytes: &[u8], start: usize, tok_end: usize) -> Self {
        let next_pos = bytes[start..tok_end]
            .iter()
            .position(|&c| c == b'@')
            .map(|rel| start + rel);
        Self { next_pos, tok_end }
    }

    fn next_at_from(&mut self, bytes: &[u8], from: usize) -> Option<usize> {
        if let Some(p) = self.next_pos
            && p >= from
        {
            return Some(p);
        }
        if from >= self.tok_end {
            self.next_pos = None;
            return None;
        }
        self.next_pos = bytes[from..self.tok_end]
            .iter()
            .position(|&c| c == b'@')
            .map(|rel| from + rel);
        self.next_pos
    }
}

struct UrlScanCtx {
    auth_start: usize,
    tok_end: usize,
    seen_colon: bool,
    colon_pos: usize,
    prev_ch: Option<char>,
}

fn delim_continues_url_userinfo(
    input: &str,
    delim_pos: usize,
    ctx: &UrlScanCtx,
    at_cur: &mut AtCursor,
    memo: &mut HtmlTagMemo,
) -> bool {
    let UrlScanCtx {
        auth_start,
        tok_end,
        seen_colon,
        colon_pos,
        prev_ch,
    } = *ctx;
    let bytes = input.as_bytes();
    if delim_pos >= tok_end || delim_pos >= bytes.len() {
        return false;
    }
    let Some(delim_ch) = input[delim_pos..tok_end].chars().next() else {
        return false;
    };
    let after_delim_pos = if delim_ch == '<' {
        match parse_html_tag_token(bytes, delim_pos) {
            Some((tag_end, _)) if tag_end <= tok_end => tag_end,
            _ => return false,
        }
    } else if matches!(
        delim_ch,
        '\'' | ')'
            | ','
            | ';'
            | '|'
            | '`'
            | '>'
            | '»'
            | '」'
            | '』'
            | '】'
            | '）'
            | '”'
            | '“'
            | '’'
    ) {
        delim_pos + delim_ch.len_utf8()
    } else {
        return false;
    };
    if after_delim_pos >= tok_end {
        return false;
    }
    let first = bytes[after_delim_pos];
    if matches!(first, b'\'' | b'"' | b'{' | b'[' | b'(' | b':') {
        return false;
    }
    if first == b','
        && bytes
            .get(after_delim_pos + 1)
            .is_some_and(|&c| matches!(c, b'\'' | b'"' | b'{' | b'[' | b'(' | b'0'..=b'9'))
    {
        return false;
    }
    let Some(at_pos) = at_cur.next_at_from(bytes, after_delim_pos) else {
        return false;
    };
    let mid = &input[after_delim_pos..at_pos];
    let allow_empty_mid = matches!(delim_ch, '<' | '>') && seen_colon;
    if mid.is_empty() && !allow_empty_mid {
        return false;
    }
    if mid.len() <= 256 && (mid.contains('"') || contains_ascii_ci(mid.as_bytes(), b"mailto")) {
        return false;
    }
    let Some(parsed) = scan_url_host_memo(input, at_pos + 1, tok_end, memo) else {
        return false;
    };
    if host_has_url_continuation(input, &parsed) {
        return true;
    }
    if mid.len() <= 256 && (mid.trim_end_matches('=').contains('=') || mid.contains(':')) {
        return false;
    }
    if delim_ch == '>' && seen_colon && prev_ch != Some('<') {
        return true;
    }
    if mid.len() <= 256 {
        let mid_trimmed =
            mid.trim_start_matches([',', ';', ')', ']', '}', '\'', '"', '“', '”', '»', '」']);
        if mid_trimmed
            .bytes()
            .any(|c| matches!(c, b';' | b'!' | b'\'' | b')' | b'(' | b'~'))
        {
            return true;
        }
    }
    if delim_ch == ';' && !bytes[auth_start..delim_pos.min(auth_start + 256)].contains(&b'.') {
        return true;
    }
    if seen_colon
        && colon_pos > auth_start
        && !bytes[auth_start..colon_pos.min(auth_start + 256)].contains(&b'.')
        && let Some(expected_close) = matching_url_closer(prev_ch)
        && input[parsed.end..tok_end]
            .chars()
            .take(16)
            .any(|c| c == expected_close)
    {
        return true;
    }
    false
}

struct UrlTokenSummary {
    tok_end: usize,
    valid_ats: Vec<usize>,
    any_at_pos: Option<usize>,
    url_cont_at_pos: Option<usize>,
}

fn summarize_url_token(
    input: &str,
    auth_start: usize,
    max_end: usize,
    opened_by_dquote: bool,
    open_esc_bs: Option<usize>,
    memo: &mut HtmlTagMemo,
) -> UrlTokenSummary {
    let bytes = input.as_bytes();
    let cap = max_end.min(bytes.len());
    let mut tok_end = auth_start;
    let mut valid_ats = Vec::new();
    let mut any_at_pos: Option<usize> = None;
    let mut url_cont_at_pos: Option<usize> = None;

    while tok_end < cap && !bytes[tok_end].is_ascii_whitespace() {
        if bytes[tok_end] == b'"' {
            let bs = preceding_backslashes_since(bytes, auth_start, tok_end);
            if opened_by_dquote && bs.is_multiple_of(2) {
                break;
            }
            if let Some(obs) = open_esc_bs
                && (bs == 0 || is_matching_escaped_close_quote(bs, obs))
                && bytes
                    .get(tok_end + 1)
                    .is_none_or(|&c| matches!(c, b',' | b'}' | b']' | b' ' | b'\t' | b'\\' | b'"'))
            {
                tok_end -= bs.min(obs);
                break;
            }
        }
        tok_end += 1;
    }
    let mut k = auth_start;
    let mut seen_slash_after_url_cont = false;
    while k < tok_end {
        if bytes[k] == b'<'
            && let Some((after_run, _)) = skip_html_tag_run_memo(bytes, k, tok_end, memo)
        {
            k = after_run;
            continue;
        }
        if bytes[k] == b'/' && url_cont_at_pos.is_some() {
            seen_slash_after_url_cont = true;
        }
        if bytes[k] == b'@' && is_valid_host_after_at_pos(bytes, k + 1, tok_end, memo) {
            valid_ats.push(k);
            any_at_pos = Some(k);
            if !seen_slash_after_url_cont
                && let Some(parsed) = scan_url_host_memo(input, k + 1, tok_end, memo)
                && host_has_url_continuation(input, &parsed)
            {
                url_cont_at_pos = Some(k);
            }
            let after_tags = skip_leading_html_tags_memo(bytes, k + 1, tok_end, memo);
            if after_tags > k + 1 {
                k = after_tags;
                continue;
            }
        }
        k += 1;
    }
    UrlTokenSummary {
        tok_end,
        valid_ats,
        any_at_pos,
        url_cont_at_pos,
    }
}

fn starts_bare_email_after_tag(
    input: &str,
    after_tags: usize,
    tok_end: usize,
    at_cur: &mut AtCursor,
    memo: &mut HtmlTagMemo,
) -> bool {
    let bytes = input.as_bytes();
    if after_tags >= tok_end {
        return false;
    }
    if matches!(bytes[after_tags], b'@' | b':') {
        return false;
    }
    let Some(at_pos) = at_cur.next_at_from(bytes, after_tags) else {
        return false;
    };
    if at_pos <= after_tags || at_pos - after_tags > 128 {
        return false;
    }
    let local = &input[after_tags..at_pos];
    let local_ok = local
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'));
    if !local_ok {
        return false;
    }
    let Some(parsed) = scan_url_host_memo(input, at_pos + 1, tok_end, memo) else {
        return false;
    };
    !host_has_url_continuation(input, &parsed) && parsed.host_only.contains('.')
}

/// True when `auth_start` begins with a complete bracketed IPv6 host (`[2001:db8::1]`) not followed by `@`.
fn starts_bracketed_ipv6_host_without_at(bytes: &[u8], auth_start: usize, tok_end: usize) -> bool {
    if bytes.get(auth_start) != Some(&b'[') {
        return false;
    }
    let lim = (auth_start + 192).min(tok_end);
    let mut k = auth_start + 1;
    while k < lim && bytes[k] != b']' {
        k += 1;
    }
    if k >= lim || bytes[k] != b']' {
        return false;
    }
    let after = bytes.get(k + 1).copied();
    matches!(after, None | Some(b'/' | b'?' | b'#' | b':'))
}

pub(super) fn scrub_url_userinfo(input: &str) -> String {
    let Some(re) = URL_SCHEME_RE.as_ref() else {
        return input.to_string();
    };
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut memo = HtmlTagMemo::default();

    while cursor < bytes.len() {
        let Some(caps) = re.captures_at(input, cursor) else {
            out.push_str(&input[cursor..]);
            break;
        };
        let Some(m) = caps.get(0) else {
            out.push_str(&input[cursor..]);
            break;
        };
        let scheme_start = caps.name("sc").map_or(m.start(), |sc| sc.start());
        let auth_start = m.end();
        let prev_ch = input[..scheme_start].chars().next_back();
        let open_esc_bs = (scheme_start >= 2 && bytes[scheme_start - 1] == b'"')
            .then(|| preceding_backslashes_since(bytes, 0, scheme_start - 1))
            .filter(|bs| !bs.is_multiple_of(2));
        let opened_by_esc_dquote = open_esc_bs.is_some();
        let closer = matching_url_closer(prev_ch);
        let opened_by_dquote = prev_ch == Some('"') && !opened_by_esc_dquote;
        let opened_by_squote = prev_ch == Some('\'');

        let next_scheme_pos = re
            .captures_at(input, auth_start)
            .and_then(|nc| nc.name("sc").map(|sc| sc.start()))
            .unwrap_or(bytes.len());
        let summary = summarize_url_token(
            input,
            auth_start,
            next_scheme_pos,
            opened_by_dquote,
            open_esc_bs,
            &mut memo,
        );
        let tok_end = summary.tok_end;
        if summary.any_at_pos.is_none() {
            out.push_str(&input[cursor..tok_end]);
            cursor = tok_end;
            continue;
        }

        let mut at_cur = AtCursor::new(bytes, auth_start, tok_end);
        let mut i = auth_start;
        let mut host_seg_start = auth_start;
        let mut seen_colon = false;
        let mut colon_pos = 0usize;
        let mut last_valid_at: Option<usize> = None;
        let mut bracket_depth = 0usize;
        let mut brace_depth = 0usize;
        let mut html_depth = 0usize;
        let mut in_squote = false;
        let mut in_dquote_inside_pass = false;
        let is_leading_ipv6_host = starts_bracketed_ipv6_host_without_at(bytes, auth_start, tok_end);

        while i < tok_end {
            let b = bytes[i];
            if b.is_ascii_whitespace() {
                break;
            }
            let is_pure_port = seen_colon
                && i > colon_pos + 1
                && i - (colon_pos + 1) <= 5
                && bytes[colon_pos + 1..i].iter().all(u8::is_ascii_digit);
            let is_empty_port_after_strict_host = seen_colon
                && i == colon_pos + 1
                && colon_pos > host_seg_start
                && colon_pos - host_seg_start <= 255
                && is_strict_url_host(&input[host_seg_start..colon_pos]);
            let scan_ctx = UrlScanCtx {
                auth_start,
                tok_end,
                seen_colon,
                colon_pos,
                prev_ch,
            };
            let cur_host_complete = is_empty_port_after_strict_host
                || (i > host_seg_start
                    && i - host_seg_start <= 255
                    && is_strict_url_host(&input[host_seg_start..i]));

            if !in_squote && !in_dquote_inside_pass && bracket_depth == 0 && brace_depth == 0 {
                if matches!(b, b'?' | b'#') || is_json_escaped_url_slash(bytes, i) {
                    break;
                }
                if b == b'/' {
                    let slash_in_userinfo = (html_depth > 0
                        && summary.any_at_pos.is_some_and(|a| a > i))
                        || (seen_colon
                            && !is_pure_port
                            && !is_empty_port_after_strict_host
                            && last_valid_at.is_none()
                            && summary.any_at_pos.is_some_and(|a| a > i));
                    if !slash_in_userinfo {
                        break;
                    }
                    i += 1;
                    continue;
                }
                if b == b'"' && (opened_by_dquote || !seen_colon) {
                    break;
                }
                if b == b'\''
                    && (opened_by_squote || !seen_colon)
                    && (cur_host_complete || !summary.any_at_pos.is_some_and(|a| a > i))
                    && !delim_continues_url_userinfo(input, i, &scan_ctx, &mut at_cur, &mut memo)
                {
                    break;
                }
                let ch_opt = if b < 0x80 {
                    Some(b as char)
                } else {
                    input[i..tok_end].chars().next()
                };
                if let Some(ch) = ch_opt {
                    if Some(ch) == closer
                        && (cur_host_complete
                            || ch == '"'
                            || !summary.any_at_pos.is_some_and(|a| a > i))
                        && !delim_continues_url_userinfo(
                            input,
                            i,
                            &scan_ctx,
                            &mut at_cur,
                            &mut memo,
                        )
                    {
                        break;
                    }
                    if matches!(ch, '»' | '」' | '』' | '】' | '）' | '”' | '“' | '’' | '`')
                        && !seen_colon
                        && cur_host_complete
                        && !delim_continues_url_userinfo(
                            input,
                            i,
                            &scan_ctx,
                            &mut at_cur,
                            &mut memo,
                        )
                    {
                        break;
                    }
                }
            }

            if b == b'\\' {
                let mut bs_e = i;
                while bs_e < tok_end && bytes[bs_e] == b'\\' {
                    bs_e += 1;
                }
                let bs_run = bs_e - i;
                if bs_e < tok_end && bytes[bs_e] == b'"' {
                    let is_matching_open_esc = open_esc_bs
                        .is_some_and(|obs| is_matching_escaped_close_quote(bs_run, obs));
                    let is_inner_nested_esc =
                        opened_by_esc_dquote && !bs_run.is_multiple_of(2) && !is_matching_open_esc;
                    let is_esc_json_delim = !bs_run.is_multiple_of(2)
                        && open_esc_bs
                            .is_none_or(|obs| is_matching_escaped_close_quote(bs_run, obs))
                        && bytes
                            .get(bs_e + 1)
                            .is_none_or(|&c| matches!(c, b',' | b'}' | b']' | b' ' | b'\t' | b'\\' | b'"'));
                    if bs_run.is_multiple_of(2) {
                        if opened_by_dquote || !seen_colon {
                            i = bs_e;
                            break;
                        }
                    } else if is_inner_nested_esc && summary.any_at_pos.is_some_and(|a| a > bs_e) {
                        i = bs_e + 1;
                        continue;
                    } else if (is_matching_open_esc
                        && (!seen_colon || is_pure_port || is_empty_port_after_strict_host))
                        || (is_esc_json_delim
                            && (cur_host_complete
                                || last_valid_at.is_some()
                                || is_pure_port
                                || is_empty_port_after_strict_host))
                    {
                        break;
                    } else if seen_colon {
                        i = bs_e + 1;
                        continue;
                    } else {
                        break;
                    }
                }
            }

            if b == b'<' {
                if let Some((tag_end, delta)) = parse_html_tag_token(bytes, i)
                    && tag_end <= tok_end
                {
                    let has_at_ahead = summary.any_at_pos.is_some_and(|a| a >= tag_end);
                    if !has_at_ahead {
                        break;
                    }
                    if cur_host_complete && html_depth == 0 {
                        let (after_run, first_is_close) =
                            skip_html_tag_run_memo(bytes, i, tok_end, &mut memo)
                                .unwrap_or((tag_end, delta < 0));
                        let next_after_run = bytes.get(after_run).copied();
                        let continues_cred = matches!(next_after_run, Some(b'@' | b':'))
                            && (summary.url_cont_at_pos.is_some_and(|a| a >= after_run)
                                || (seen_colon && next_after_run == Some(b'@')));
                        let separates_to_path_or_email = (first_is_close
                            && matches!(next_after_run, None | Some(b'/' | b'?' | b'#')))
                            || next_after_run == Some(b'/')
                            || starts_bare_email_after_tag(
                                input,
                                after_run,
                                tok_end,
                                &mut at_cur,
                                &mut memo,
                            );
                        if !continues_cred && separates_to_path_or_email {
                            break;
                        }
                    }
                    if delta == 0 && html_depth == 0 {
                        let (after_run, _) = skip_html_tag_run_memo(bytes, i, tok_end, &mut memo)
                            .unwrap_or((tag_end, false));
                        if after_run == tag_end || bytes[tag_end..after_run].iter().all(|&c| c != b'@') {
                            // Fast-skip pure zero-delta comment/CDATA/PI/br runs when depth stays 0 (`PERF-010`).
                            let mut cur = tag_end;
                            let mut d = 0i32;
                            while cur < after_run {
                                if let Some((nxt, dt)) = parse_html_tag_token(bytes, cur) {
                                    d += dt;
                                    cur = nxt;
                                } else {
                                    break;
                                }
                            }
                            if d > 0 {
                                html_depth += d as usize;
                            }
                            i = cur;
                            continue;
                        }
                    }
                    if delta > 0 {
                        html_depth += 1;
                    } else if delta < 0 {
                        html_depth = html_depth.saturating_sub(1);
                    }
                    i = tag_end;
                    continue;
                }
                if summary.any_at_pos.is_some_and(|a| a > i)
                    && (!cur_host_complete || summary.url_cont_at_pos.is_some_and(|a| a > i))
                {
                    i += 1;
                    continue;
                }
                break;
            }
            if b == b'>' {
                if cur_host_complete
                    && (prev_ch == Some('<')
                        || starts_bare_email_after_tag(
                            input,
                            i + 1,
                            tok_end,
                            &mut at_cur,
                            &mut memo,
                        ))
                {
                    break;
                }
                if summary.any_at_pos.is_some_and(|a| a > i)
                    && (!cur_host_complete
                        || delim_continues_url_userinfo(
                            input,
                            i,
                            &scan_ctx,
                            &mut at_cur,
                            &mut memo,
                        ))
                {
                    i += 1;
                    continue;
                }
                break;
            }

            if b == b'@' && !in_dquote_inside_pass {
                if summary.valid_ats.binary_search(&i).is_ok() {
                    last_valid_at = Some(i);
                    let host_body_start =
                        skip_leading_html_tags_memo(bytes, i + 1, tok_end, &mut memo);
                    host_seg_start = host_body_start;
                    let more_at_inside_html =
                        html_depth > 0 && summary.any_at_pos.is_some_and(|a| a > i);
                    if !more_at_inside_html
                        && let Some(host_end) =
                            host_end_and_stops_url(input, i + 1, tok_end, closer, &mut memo)
                    {
                        let next_after_host = input[host_end..].chars().next();
                        let next_is_json_slash = is_json_escaped_url_slash(bytes, host_end);
                        let next_is_boundary = next_is_json_slash
                            || match next_after_host {
                                None => true,
                                Some(c) if c.is_whitespace() => true,
                                Some(
                                    '/' | '?' | '#' | ',' | ';' | '|' | ')' | ']' | '}' | '<' | '`'
                                    | '\'' | '"',
                                ) => true,
                                Some('»' | '」' | '』' | '】' | '）' | '”' | '“' | '’') => {
                                    true
                                }
                                Some(c) if Some(c) == closer => true,
                                _ => false,
                            };
                        if next_is_boundary {
                            let host_slice = &input[host_body_start.min(host_end)..host_end];
                            let at_complete_host = is_strict_url_host(host_slice);
                            let continues = if next_after_host == Some('<') {
                                if let Some((te, _)) = parse_html_tag_token(bytes, host_end) {
                                    if te > tok_end || !summary.any_at_pos.is_some_and(|a| a >= te)
                                    {
                                        false
                                    } else if !at_complete_host {
                                        true
                                    } else {
                                        let (after_run, first_is_close) =
                                            skip_html_tag_run_memo(bytes, host_end, tok_end, &mut memo)
                                                .unwrap_or((te, false));
                                        if after_run >= tok_end
                                            || !summary.any_at_pos.is_some_and(|a| a >= after_run)
                                        {
                                            false
                                        } else {
                                            let nb = bytes[after_run];
                                            if first_is_close && matches!(nb, b'/' | b'?' | b'#') {
                                                false
                                            } else if matches!(nb, b',' | b';' | b'|' | b')') {
                                                delim_continues_url_userinfo(
                                                    input,
                                                    after_run,
                                                    &scan_ctx,
                                                    &mut at_cur,
                                                    &mut memo,
                                                )
                                            } else {
                                                !starts_bare_email_after_tag(
                                                    input,
                                                    after_run,
                                                    tok_end,
                                                    &mut at_cur,
                                                    &mut memo,
                                                )
                                            }
                                        }
                                    }
                                } else {
                                    let later_at_in_auth = summary
                                        .valid_ats
                                        .iter()
                                        .copied()
                                        .find(|&a| a > host_end)
                                        .is_some_and(|a| {
                                            !bytes[host_end..a]
                                                .iter()
                                                .any(|&c| matches!(c, b'/' | b'?' | b'#'))
                                                && !(host_end..a).any(|idx| {
                                                    is_json_escaped_url_slash(bytes, idx)
                                                })
                                        });
                                    later_at_in_auth
                                        && !(at_complete_host
                                            && bytes[host_end..tok_end].contains(&b'>')
                                            && starts_bare_email_after_tag(
                                                input,
                                                host_end + 1,
                                                tok_end,
                                                &mut at_cur,
                                                &mut memo,
                                            ))
                                }
                            } else {
                                delim_continues_url_userinfo(
                                    input,
                                    host_end,
                                    &scan_ctx,
                                    &mut at_cur,
                                    &mut memo,
                                )
                            };
                            if !continues {
                                break;
                            }
                        }
                    }
                }
                i += 1;
                continue;
            }

            if !seen_colon && b == b':' && bracket_depth == 0 {
                seen_colon = true;
                colon_pos = i;
                i += 1;
                continue;
            }

            if !in_squote
                && !in_dquote_inside_pass
                && bracket_depth == 0
                && brace_depth == 0
                && matches!(b, b',' | b';' | b'|' | b')')
                && (cur_host_complete || !summary.any_at_pos.is_some_and(|a| a > i))
                && !delim_continues_url_userinfo(input, i, &scan_ctx, &mut at_cur, &mut memo)
            {
                break;
            }

            if seen_colon {
                if in_squote {
                    if b == b'\'' {
                        in_squote = false;
                        i += 1;
                    } else if b < 0x80 {
                        i += 1;
                    } else {
                        i += input[i..tok_end].chars().next().map_or(1, char::len_utf8);
                    }
                    continue;
                }
                if in_dquote_inside_pass {
                    if b == b'"' {
                        in_dquote_inside_pass = false;
                        i += 1;
                    } else if b < 0x80 {
                        i += 1;
                    } else {
                        i += input[i..tok_end].chars().next().map_or(1, char::len_utf8);
                    }
                    continue;
                }
                match b {
                    b'[' => bracket_depth += 1,
                    b']' if bracket_depth > 0 => bracket_depth -= 1,
                    b']' if !cur_host_complete && summary.any_at_pos.is_some_and(|a| a > i) => {}
                    b']' => break,
                    b'{' => brace_depth += 1,
                    b'}' if brace_depth > 0 => brace_depth -= 1,
                    b'}' if !cur_host_complete && summary.any_at_pos.is_some_and(|a| a > i) => {}
                    b'}' => break,
                    b'\'' => in_squote = true,
                    b'"' if bracket_depth > 0 || brace_depth > 0 => in_dquote_inside_pass = true,
                    b'"' if !opened_by_dquote
                        && !opened_by_esc_dquote
                        && summary.any_at_pos.is_some_and(|a| a > i)
                        && (!cur_host_complete
                            || summary.url_cont_at_pos.is_some_and(|a| a > i)) => {}
                    b'"' => break,
                    _ => {}
                }
            } else if !is_leading_ipv6_host && summary.any_at_pos.is_some_and(|a| a > i) {
                match b {
                    b'[' => bracket_depth += 1,
                    b']' => bracket_depth = bracket_depth.saturating_sub(1),
                    b'{' => brace_depth += 1,
                    b'}' => brace_depth = brace_depth.saturating_sub(1),
                    _ => {}
                }
            } else if matches!(b, b'[' | b']' | b'{' | b'}') {
                break;
            }

            if b < 0x80 {
                i += 1;
            } else {
                i += input[i..tok_end].chars().next().map_or(1, char::len_utf8);
            }
        }

        if let Some(at_pos) = last_valid_at
            && at_pos > auth_start
        {
            out.push_str(&input[cursor..auth_start]);
            out.push_str("<redacted>@");
            cursor = at_pos + 1;
        } else {
            let next_cur = i.max(auth_start);
            out.push_str(&input[cursor..next_cur]);
            cursor = next_cur;
        }
    }
    out
}

/// Try scrubbing a bracketed IPv6 literal (`[fe80::1%Will's Wi-Fi]:8080`, `[2001:db8::1]:443`).
fn try_match_bracketed_ipv6(input: &str, pos: usize) -> Option<usize> {
    let b = input.as_bytes();
    if b.get(pos) != Some(&b'[') {
        return None;
    }
    let mut k = pos + 1;
    let limit = (pos + 192).min(b.len());
    while k < limit && b[k] != b']' && !matches!(b[k], b'\r' | b'\n' | b'[' | b'"') {
        k += 1;
    }
    if k >= limit || b.get(k) != Some(&b']') {
        return None;
    }
    let inner = &input[pos + 1..k];
    let host = inner.split('%').next().unwrap_or(inner);
    if !is_nonlocal_ipv6(host) {
        return None;
    }
    let mut end = k + 1;
    if b.get(end) == Some(&b':') {
        let p_start = end + 1;
        let mut p_end = p_start;
        while p_end < b.len() && p_end - p_start < 6 && b[p_end].is_ascii_digit() {
            p_end += 1;
        }
        let port_s = &input[p_start..p_end];
        let next_ok = b.get(p_end).is_none_or(|c| !c.is_ascii_alphanumeric());
        if next_ok && !port_s.is_empty() && port_s.parse::<u16>().is_ok_and(|p| p >= 1) {
            end = p_end;
        }
    }
    Some(end)
}

/// Consume optional unbracketed `%zone` (including localized Unicode interface names, Windows
/// `{GUID}` adapter zones, apostrophes inside adapter names like `Alice's_LAN`, RFC 6874 `%XX`, and RFC 3986 `~`).
fn consume_unbracketed_zone(input: &str, pos: usize) -> usize {
    let b = input.as_bytes();
    if b.get(pos) != Some(&b'%') {
        return pos;
    }
    if b.get(pos + 1) == Some(&b'{')
        && pos + 39 <= b.len()
        && b[pos + 38] == b'}'
        && b[pos + 2..pos + 38]
            .iter()
            .all(|&c| c.is_ascii_hexdigit() || c == b'-')
    {
        return pos + 39;
    }
    let mut z = pos + 1;
    let limit = (pos + 96).min(b.len());
    while z < limit {
        if b[z] == b'%'
            && z + 2 < limit
            && b[z + 1].is_ascii_hexdigit()
            && b[z + 2].is_ascii_hexdigit()
        {
            z += 3;
            continue;
        }
        let Some(ch) = input[z..].chars().next() else {
            break;
        };
        if ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.' | '~') {
            z += ch.len_utf8();
        } else if ch == '\''
            && z > pos + 1
            && input[z + 1..]
                .chars()
                .next()
                .is_some_and(|n| n.is_alphanumeric() || n == '_')
        {
            z += 1;
        } else {
            break;
        }
    }
    while z > pos + 1 && b[z - 1] == b'.' {
        z -= 1;
    }
    if z > pos + 1 { z } else { pos }
}

fn match_ipv6_at(input: &str, start: usize) -> Option<usize> {
    let b = input.as_bytes();
    if start >= b.len() {
        return None;
    }
    if b[start] == b':' {
        if b.get(start + 1) != Some(&b':') {
            return None;
        }
        if b.get(start + 2) == Some(&b':') {
            return None;
        }
        if start > 0
            && b[start - 1] == b':'
            && start + 2 < b.len()
            && b[start + 2].is_ascii_hexdigit()
            && match_ipv6_at(input, start + 2).is_some()
        {
            return None;
        }
    } else if !b[start].is_ascii_hexdigit() {
        return None;
    } else {
        let mut h = start;
        while h < b.len() && h - start <= 4 && b[h].is_ascii_hexdigit() {
            h += 1;
        }
        if h - start > 4 {
            return None;
        }
    }

    let win_limit = (start + 46).min(b.len());
    let mut k = start;
    let mut colons = 0usize;
    let mut cand_ends: [usize; 12] = [0; 12];
    let mut n_ends = 0usize;
    let mut push_end = |pos: usize| {
        if pos > start + 2
            && n_ends < cand_ends.len()
            && (n_ends == 0 || cand_ends[n_ends - 1] != pos)
        {
            cand_ends[n_ends] = pos;
            n_ends += 1;
        }
    };

    while k < win_limit && is_ipv6_host_char(b[k]) {
        if b[k] == b':' {
            if k > start {
                push_end(k);
            }
            if k > start && b[k - 1] == b':' {
                push_end(k + 1);
            }
            colons += 1;
            if colons > 8 {
                break;
            }
        }
        k += 1;
    }
    if colons < 2 {
        return None;
    }
    let mut trimmed = k;
    while trimmed > start && b[trimmed - 1] == b'.' {
        trimmed -= 1;
    }
    let end_glued = if trimmed < k {
        b.get(trimmed + 1).is_some_and(u8::is_ascii_digit)
    } else {
        k < b.len() && (b[k].is_ascii_alphanumeric() || b[k] == b'_')
    };
    if !end_glued {
        push_end(trimmed);
    }

    for &e in cand_ends[..n_ends].iter().rev() {
        let slice = &input[start..e];
        if slice.ends_with(':') && !slice.ends_with("::") {
            continue;
        }
        if is_nonlocal_ipv6(slice) {
            let final_end = consume_unbracketed_zone(input, e);
            return Some(final_end);
        }
    }
    None
}

fn is_left_glued_ipv6(input: &str, start: usize) -> bool {
    let bytes = input.as_bytes();
    if start == 0 || bytes.get(start) == Some(&b':') {
        return false;
    }
    if start >= 2
        && bytes[start - 2] == b'\\'
        && matches!(bytes[start - 1], b'f' | b'b' | b'n' | b'r' | b't')
    {
        return false;
    }
    if start >= 6 && match_json_ws_or_delim_u_escape(&bytes[start - 6..start]) == Some(6) {
        return false;
    }
    bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_'
}

pub(super) fn scrub_ipv6_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'['
            && let Some(next_i) = try_match_bracketed_ipv6(input, i)
        {
            out.push_str("<ip>");
            i = next_i;
            continue;
        }

        if bytes[i] == b'\\' {
            if let Some(esc_len) = match_json_ws_or_delim_u_escape(&bytes[i..]) {
                out.push_str(&input[i..i + esc_len]);
                i += esc_len;
                continue;
            }
            if i + 2 < bytes.len()
                && matches!(bytes[i + 1], b'f' | b'b' | b'n' | b'r' | b't')
                && is_ipv6_host_char(bytes[i + 2])
            {
                out.push_str(&input[i..i + 2]);
                i += 2;
                continue;
            }
        }

        if is_ipv6_host_char(bytes[i]) {
            let can_start_here = !is_left_glued_ipv6(input, i) || (i > 0 && bytes[i - 1] == b':');
            if can_start_here && let Some(match_end) = match_ipv6_at(input, i) {
                out.push_str("<ip>");
                i = match_end;
                continue;
            }
            let chunk_start = i;
            if bytes[i] == b':' {
                i += 1;
            } else {
                while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'.') {
                    i += 1;
                }
            }
            out.push_str(&input[chunk_start..i]);
            continue;
        }

        let start = i;
        i += 1;
        while i < bytes.len()
            && bytes[i] != b'['
            && bytes[i] != b'\\'
            && !is_ipv6_host_char(bytes[i])
        {
            i += 1;
        }
        out.push_str(&input[start..i]);
    }
    out
}

pub(super) fn scrub_ipv4_tokens(input: &str) -> String {
    let Some(re) = IPV4_RE.as_ref() else {
        return input.to_string();
    };
    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;
    for caps in re.captures_iter(input) {
        let Some(m) = caps.get(0) else {
            continue;
        };
        let after = &input[m.end()..];
        let bad_ascii_tail = after.starts_with(|c: char| c.is_ascii_alphanumeric())
            || (after.starts_with('.')
                && after.as_bytes().get(1).is_some_and(|b| b.is_ascii_digit()));
        if bad_ascii_tail {
            continue;
        }
        let prefix = caps.get(1).map_or("", |g| g.as_str());
        let ip_s = caps.get(2).map_or("", |g| g.as_str());
        let Ok(addr) = ip_s.parse::<Ipv4Addr>() else {
            continue;
        };
        if addr.is_loopback() || addr.is_unspecified() || addr.octets()[0] == 0 {
            continue;
        }
        out.push_str(&input[last..m.start()]);
        out.push_str(prefix);
        out.push_str("<ip>");
        last = m.end();
    }
    out.push_str(&input[last..]);
    out
}
