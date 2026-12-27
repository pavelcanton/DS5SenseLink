//! Stateful secret/MAC/serial KV, JSON, escaped JSON, Python repr, YAML block/list/map/tag/anchor,
//! parenthesized tuple, Bearer container, and Authorization/Cookie header scrubber (`SEC-009`, `PERF-005`).

use std::sync::LazyLock;

use regex::Regex;

use super::key_policy::{is_oversized_policy_key, is_sensitive_key_name, normalize_policy_key};
use super::obf::{JSON_WS_OR_DELIM_U_ESC, is_matching_escaped_close_quote};
use super::paths::match_local_path_end;
use super::secrets_scan::{
    SecretScanCtx, collect_sensitive_kv_matches, detect_escaped_quote_open, detect_py_str_prefix,
    is_post_quote_delimiter, parse_kv_sep_after_quote, scan_escaped_quote_end,
    scan_quoted_value_end, scan_wrapped_quote_end,
};

static BEARER_START_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)((?:\\\\)+|\\[nrtfb]|{JSON_WS_OR_DELIM_U_ESC}|^|[^A-Za-z0-9_\\])(Bearer|Basic)[ \t]+"
    ))
    .ok()
});

fn push_escaped_redacted(out: &mut String, open_bs: usize, quote: u8) {
    for _ in 0..open_bs {
        out.push('\\');
    }
    out.push(quote as char);
    out.push_str("<redacted>");
    for _ in 0..open_bs {
        out.push('\\');
    }
    out.push(quote as char);
}

fn scan_yaml_multiline_secret_end(
    s: &str,
    pos: usize,
    parent_indent: usize,
    ctx: &mut SecretScanCtx,
) -> Option<usize> {
    let b = s.as_bytes();
    if pos >= b.len() {
        return None;
    }
    let mut i = pos;
    let is_block_scalar = matches!(b[i], b'|' | b'>');
    if is_block_scalar {
        i += 1;
        while i < b.len() && matches!(b[i], b'-' | b'+' | b'1'..=b'9') {
            i += 1;
        }
    }
    while i < b.len() && matches!(b[i], b' ' | b'\t') {
        i += 1;
    }
    if i < b.len() && b[i] == b'#' {
        i = ctx.eol_at(b, i);
    }
    if i < b.len() && b[i] == b'\r' {
        i += 1;
    }
    if i >= b.len() || b[i] != b'\n' {
        return None;
    }
    let body_start = i + 1;
    ctx.scan_yaml_indented_body(s, body_start, parent_indent, is_block_scalar)
}

/// Skip leading YAML tag (`!secret`, `!!str`, `!<uri>`) and anchor (`&anc`) node properties on `:` KVs
/// when followed by whitespace and a non-empty value or YAML block scalar (`SEC-009`).
fn skip_yaml_node_properties(b: &[u8], pos: usize) -> usize {
    let mut cur = pos;
    for _ in 0..4 {
        if cur >= b.len() || !matches!(b[cur], b'!' | b'&') {
            break;
        }
        let kind = b[cur];
        let mut e = cur + 1;
        if kind == b'!' && b.get(e) == Some(&b'!') {
            e += 1;
        }
        while e < b.len()
            && !b[e].is_ascii_whitespace()
            && !matches!(b[e], b',' | b';' | b'}' | b']' | b')')
        {
            e += 1;
        }
        if e <= cur + 1 {
            break;
        }
        let mut sp = e;
        while sp < b.len() && matches!(b[sp], b' ' | b'\t') {
            sp += 1;
        }
        if sp == e || sp >= b.len() || matches!(b[sp], b'\r' | b'\n' | b'#') {
            break;
        }
        cur = sp;
    }
    cur
}

fn looks_like_closed_vocab_error_rhs(input: &str, pos: usize, ctx: &SecretScanCtx) -> bool {
    let b = input.as_bytes();
    let eol = ctx.eol_at(b, pos);
    let mut start = pos;
    while start < eol && matches!(b[start], b' ' | b'\t') {
        start += 1;
    }
    if start >= eol {
        return true;
    }
    if eol - start > 160 {
        return false;
    }
    let line = input[start..eol].trim();
    if line.is_empty() {
        return true;
    }
    let unquoted = if (line.starts_with('"') && line.ends_with('"') && line.len() >= 2)
        || (line.starts_with('\'') && line.ends_with('\'') && line.len() >= 2)
    {
        &line[1..line.len() - 1]
    } else {
        line
    };
    let low = unquoted.to_lowercase();
    if matches!(
        low.as_str(),
        "expired"
            | "revoked"
            | "rejected"
            | "invalid"
            | "invalid format"
            | "failed"
            | "authentication failed"
            | "auth failed"
            | "failed to verify"
            | "disconnected"
            | "mismatched"
            | "bad"
            | "denied"
            | "unauthorized"
            | "forbidden"
            | "missing"
            | "ok"
            | "error"
            | "истёк"
            | "истек"
            | "отклонён"
            | "отклонен"
            | "ошибка"
    ) {
        return true;
    }
    if line.starts_with('{') && line.ends_with('}') && !line.contains(',') {
        let low_obj = line.to_ascii_lowercase();
        if (low_obj.contains("\"reason\"") || low_obj.contains("\"error\""))
            && !low_obj.contains("\"value\"")
            && !low_obj.contains("\"body\"")
            && !low_obj.contains("\"code\"")
            && !low_obj.contains("\"data\"")
        {
            return true;
        }
    }
    false
}

/// If `input[k..]` starts a quoted token `"mid"` immediately followed by `: <non-error-rhs>`,
/// returns `Some((quote_char, q_end, next_val_start))` so BOTH `"mid"` AND the chained RHS are redacted (`SEC-009`).
fn match_chained_quoted_colon_hop(
    input: &str,
    k: usize,
    ctx: &SecretScanCtx,
) -> Option<(u8, usize, usize)> {
    let b = input.as_bytes();
    let pref = detect_py_str_prefix(b, k);
    let q_pos = k + pref;
    if q_pos >= b.len() || !matches!(b[q_pos], b'"' | b'\'') {
        return None;
    }
    let quote = b[q_pos];
    let limit = (q_pos + 64).min(b.len());
    let mut idx = q_pos + 1;
    let mut q_end = None;
    while idx < limit && !matches!(b[idx], b'\r' | b'\n') {
        if b[idx] == b'\\' && idx + 1 < limit {
            idx += 2;
            continue;
        }
        if b[idx] == quote {
            q_end = Some(idx + 1);
            break;
        }
        idx += 1;
    }
    let q_end = q_end?;
    if q_end < q_pos + 2 || b.get(q_end - 1) != Some(&quote) {
        return None;
    }
    let mut after = q_end;
    while after < b.len() && matches!(b[after], b' ' | b'\t') {
        after += 1;
    }
    if after >= b.len() || b[after] != b':' {
        return None;
    }
    if looks_like_closed_vocab_error_rhs(input, after + 1, ctx) {
        return None;
    }
    let inner = &input[q_pos + 1..q_end - 1];
    if !is_sensitive_key_name(inner) {
        return None;
    }
    let mut next_val = after + 1;
    while next_val < b.len() && matches!(b[next_val], b' ' | b'\t') {
        next_val += 1;
    }
    Some((quote, q_end, next_val))
}

fn line_starts_with_any_quoted_kv_key(b: &[u8], k: usize) -> bool {
    let pref = detect_py_str_prefix(b, k);
    let q_pos = k + pref;
    if q_pos >= b.len() || !matches!(b[q_pos], b'"' | b'\'') {
        return false;
    }
    let quote = b[q_pos];
    let lim = (q_pos + 96).min(b.len());
    let mut idx = q_pos + 1;
    while idx < lim && !matches!(b[idx], b'\r' | b'\n') {
        if b[idx] == b'\\' && idx + 1 < lim {
            idx += 2;
            continue;
        }
        if b[idx] == quote {
            return parse_kv_sep_after_quote(b, idx + 1).is_some();
        }
        idx += 1;
    }
    false
}

fn peek_multiline_same_indent_value(
    input: &str,
    pos: usize,
    outer_sep_is_colon: bool,
    ctx: &SecretScanCtx,
) -> Option<usize> {
    // Empty `key=\n` in `.env` / INI / shell never spans onto the next line's `other_key=val` (`SEC-009`).
    if !outer_sep_is_colon {
        return None;
    }
    let b = input.as_bytes();
    if pos >= b.len() || !matches!(b[pos], b'\r' | b'\n') {
        return None;
    }
    let mut k = pos;
    while k < b.len() && matches!(b[k], b'\r' | b'\n' | b' ' | b'\t') {
        k += 1;
    }
    if k >= b.len() || line_starts_with_any_quoted_kv_key(b, k) {
        return None;
    }
    let starts_structured = matches!(b[k], b'"' | b'\'' | b'{' | b'[' | b'(' | b'`')
        || detect_escaped_quote_open(b, k).is_some()
        || detect_py_str_prefix(b, k) > 0
        || matches!(
            input[k..].chars().next(),
            Some('«' | '「' | '『' | '【' | '“' | '„' | '‘')
        );
    if starts_structured {
        return Some(k);
    }
    let line_end = ctx.eol_at(b, k);
    let head_lim = line_end.min(k + 256);
    if line_end > k
        && b[line_end - 1] != b':'
        && !b[k..head_lim].contains(&b'=')
        && !b[k..head_lim].windows(2).any(|w| w == b": ")
    {
        return Some(k);
    }
    None
}

fn scan_unquoted_scalar_word(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && !bytes[end].is_ascii_whitespace() {
        if bytes[end] == b'\\'
            && bytes
                .get(end + 1)
                .is_some_and(|&c| matches!(c, b'"' | b'\''))
            && !is_post_quote_delimiter(bytes, end + 2)
        {
            end += 2;
            continue;
        }
        if bytes[end] == b'\''
            && bytes
                .get(end + 1)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
        {
            end += 1;
            continue;
        }
        if end > start && bytes[end] == b'<' && bytes.get(end + 1) == Some(&b'/') {
            break;
        }
        if matches!(
            bytes[end],
            b'\'' | b'"' | b',' | b';' | b'&' | b'}' | b')' | b']'
        ) {
            break;
        }
        end += 1;
    }
    end
}

/// Scrub `Bearer <val>` and `Basic <val>` including quoted, triple-quoted, Python-prefixed, wrapped,
/// and fail-closed parenthesized/bracketed multiline container tokens (`SEC-009`).
pub(super) fn scrub_bearer_tokens(input: &str) -> String {
    let Some(re) = BEARER_START_RE.as_ref() else {
        return input.to_string();
    };
    if !re.is_match(input) {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut ctx = SecretScanCtx::new(bytes, None);
    while cursor < bytes.len() {
        let Some(caps) = re.captures_at(input, cursor) else {
            out.push_str(&input[cursor..]);
            break;
        };
        let Some(m) = caps.get(0) else {
            out.push_str(&input[cursor..]);
            break;
        };
        let val_start = m.end();
        out.push_str(&input[cursor..val_start]);
        if val_start >= bytes.len() {
            break;
        }
        let py_pref = detect_py_str_prefix(bytes, val_start);
        if py_pref > 0 {
            let q = val_start + py_pref;
            let end = if let Some((obs, eq)) = detect_escaped_quote_open(bytes, q) {
                scan_escaped_quote_end(input, q, obs, eq, &mut ctx).unwrap_or(bytes.len())
            } else {
                scan_quoted_value_end(input, q, bytes[q], &mut ctx).unwrap_or(bytes.len())
            };
            out.push_str("<redacted>");
            cursor = end;
            continue;
        }
        if let Some((obs, eq)) = detect_escaped_quote_open(bytes, val_start) {
            let end =
                scan_escaped_quote_end(input, val_start, obs, eq, &mut ctx).unwrap_or(bytes.len());
            push_escaped_redacted(&mut out, obs, eq);
            cursor = end;
            continue;
        }
        if matches!(bytes[val_start], b'"' | b'\'') {
            let end = scan_quoted_value_end(input, val_start, bytes[val_start], &mut ctx)
                .unwrap_or(bytes.len());
            out.push_str("<redacted>");
            cursor = end;
            continue;
        }
        if let Some((end, open, close)) = scan_wrapped_quote_end(input, val_start, &ctx) {
            out.push_str(open);
            out.push_str("<redacted>");
            out.push_str(close);
            cursor = end;
            continue;
        }
        if matches!(bytes[val_start], b'(' | b'{' | b'[') {
            // Fail CLOSED to EOF if container is unclosed or budget exhausted (`SEC-009`).
            let end = ctx
                .scan_balanced_container_end(input, val_start, None)
                .unwrap_or(bytes.len());
            out.push_str("<redacted>");
            cursor = end;
            continue;
        }
        // Scan full unquoted Bearer token (including compound suffixes after `<redacted>`, SEC-009).
        let end = scan_unquoted_scalar_word(bytes, val_start);
        if end > val_start {
            out.push_str("<redacted>");
            cursor = end;
        } else {
            cursor = val_start;
        }
    }
    out
}

fn is_scheme_or_modifier_word(word: &str) -> bool {
    if word.is_empty() || word.len() > 24 {
        return false;
    }
    let bytes = word.as_bytes();
    bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

fn is_non_secret_followup_word(word: &str) -> bool {
    if word.len() <= 4 && word.bytes().all(|c| c.is_ascii_digit()) {
        return true;
    }
    if word.trim_end_matches('=').contains('=') || word.contains(':') {
        return true;
    }
    matches!(
        word.to_ascii_lowercase().as_str(),
        "ok" | "error"
            | "failed"
            | "fail"
            | "status"
            | "for"
            | "and"
            | "or"
            | "in"
            | "on"
            | "at"
            | "to"
            | "from"
            | "with"
            | "by"
            | "not"
            | "is"
            | "was"
            | "are"
            | "the"
            | "but"
            | "none"
            | "null"
            | "true"
            | "false"
            | "missing"
            | "invalid"
            | "denied"
    )
}

fn scan_space_separated_mac_octets(bytes: &[u8], start: usize) -> Option<usize> {
    let mut k = start;
    let mut count = 0usize;
    let mut end_6 = None;
    let mut end_8 = None;
    while count < 8 {
        if count > 0 {
            let ws_start = k;
            while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
                k += 1;
            }
            if k == ws_start {
                break;
            }
        }
        if k + 2 > bytes.len() || !bytes[k].is_ascii_hexdigit() || !bytes[k + 1].is_ascii_hexdigit()
        {
            break;
        }
        if bytes
            .get(k + 2)
            .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
        {
            break;
        }
        k += 2;
        count += 1;
        if count == 6 {
            end_6 = Some(k);
        } else if count == 8 {
            end_8 = Some(k);
        }
    }
    end_8.or(end_6)
}

fn looks_like_mac_list_item(item: &str) -> bool {
    if let Some(hex_pref) = item.strip_prefix("0x").or_else(|| item.strip_prefix("0X")) {
        let hb = hex_pref.as_bytes();
        if hb.len() >= 6
            && hb.len() <= 24
            && hb[..hb.len().min(8)].iter().all(u8::is_ascii_hexdigit)
        {
            return true;
        }
    }
    let b = item.as_bytes();
    if b.len() >= 12 && b[..12].iter().all(u8::is_ascii_hexdigit) {
        return true;
    }
    if b.len() >= 8 && b.len() <= 16 && b.iter().all(u8::is_ascii_digit) {
        return true;
    }
    if b.len() >= 14
        && b[0..4].iter().all(u8::is_ascii_hexdigit)
        && b[4] == b'.'
        && b[5..9].iter().all(u8::is_ascii_hexdigit)
        && b[9] == b'.'
        && b[10..14].iter().all(u8::is_ascii_hexdigit)
    {
        return true;
    }
    if b.len() >= 17
        && b[0..2].iter().all(u8::is_ascii_hexdigit)
        && matches!(b[2], b':' | b'-' | b'.')
        && b[3..5].iter().all(u8::is_ascii_hexdigit)
    {
        return true;
    }
    scan_space_separated_mac_octets(b, 0) == Some(b.len())
}

fn extend_mac_list_end(input: &str, mut end: usize) -> usize {
    let bytes = input.as_bytes();
    loop {
        let mut k = end;
        while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
            k += 1;
        }
        let saw_ws = k > end;
        let saw_sep = k < bytes.len() && matches!(bytes[k], b',' | b';' | b'/' | b'|');
        if saw_sep {
            k += 1;
            while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
                k += 1;
            }
        } else if !saw_ws {
            break;
        }
        if k >= bytes.len() || matches!(bytes[k], b'\r' | b'\n') {
            break;
        }
        if matches!(bytes[k], b'"' | b'\'') {
            let q = bytes[k];
            let lim = (k + 64).min(bytes.len());
            let mut p = k + 1;
            let mut q_end = None;
            while p < lim && !matches!(bytes[p], b'\r' | b'\n') {
                if bytes[p] == b'\\' && p + 1 < lim {
                    p += 2;
                    continue;
                }
                if bytes[p] == q {
                    q_end = Some(p + 1);
                    break;
                }
                p += 1;
            }
            let Some(q_end) = q_end else {
                break;
            };
            if q_end < k + 2 || bytes.get(q_end - 1) != Some(&q) {
                break;
            }
            let mut after_q = q_end;
            while after_q < bytes.len() && matches!(bytes[after_q], b' ' | b'\t') {
                after_q += 1;
            }
            if after_q < bytes.len() && matches!(bytes[after_q], b':' | b'=') {
                break;
            }
            let inner = &input[k + 1..q_end - 1];
            if looks_like_mac_list_item(inner) {
                end = q_end;
                continue;
            }
            break;
        }
        if let Some(sp_mac_end) = scan_space_separated_mac_octets(bytes, k) {
            end = sp_mac_end;
            continue;
        }
        let w_end = scan_unquoted_scalar_word(bytes, k);
        if w_end > k && looks_like_mac_list_item(&input[k..w_end]) {
            end = w_end;
            continue;
        }
        break;
    }
    end
}

fn scan_header_to_eol_or_json_quote(
    bytes: &[u8],
    start: usize,
    enclosing_bs: Option<usize>,
) -> usize {
    let mut i = start;
    while i < bytes.len() && !matches!(bytes[i], b'\r' | b'\n') {
        if let Some(target_bs) = enclosing_bs {
            if bytes[i] == b'\\' {
                let bs_start = i;
                while i < bytes.len() && bytes[i] == b'\\' {
                    i += 1;
                }
                let bs = i - bs_start;
                if i < bytes.len() && bytes[i] == b'"' {
                    if bs.is_multiple_of(2) {
                        return i;
                    }
                    if target_bs > 0
                        && (bs < target_bs || is_matching_escaped_close_quote(bs, target_bs))
                    {
                        return i - bs.min(target_bs);
                    }
                    i += 1;
                }
                continue;
            }
            if bytes[i] == b'"' {
                return i;
            }
        }
        i += 1;
    }
    i
}

pub(super) fn scrub_secret_kv_and_json(input: &str) -> String {
    let bytes = input.as_bytes();
    let matches = collect_sensitive_kv_matches(input);
    if matches.is_empty() {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut match_idx = 0usize;
    let mut ctx = SecretScanCtx::new(bytes, Some(matches));

    while cursor < bytes.len() {
        let Some(km) = ctx.next_kv_match_at(&mut match_idx, cursor) else {
            out.push_str(&input[cursor..]);
            break;
        };
        let key_start = km.key_start;
        let key_str = &input[km.key_start..km.key_end];
        let is_escaped_json = km.is_escaped_json;
        let is_quoted_json = km.is_quoted_json;
        let open_bs = km.open_bs;
        let open_quote = if km.open_quote != 0 {
            km.open_quote
        } else {
            b'"'
        };
        let escaped_open_bs = is_escaped_json.then_some(open_bs);
        let outer_sep_is_colon = km.sep_char == b':';
        let low_key = if is_oversized_policy_key(key_str) {
            std::borrow::Cow::Borrowed("")
        } else {
            normalize_policy_key(key_str)
        };
        let mut val_start = km.val_start;
        if val_start >= bytes.len() {
            out.push_str(&input[cursor..]);
            break;
        }

        let is_header_like = low_key.contains("authorization") || low_key.contains("cookie");
        let is_mac_key = low_key.contains("mac");

        if is_quoted_json
            && key_str.len() <= 8192
            && key_str.contains(r#"\""#)
            && key_str.contains(':')
        {
            out.push_str(&input[cursor..key_start]);
            out.push_str(&scrub_secret_kv_and_json(key_str));
            out.push_str(&input[key_start + key_str.len()..val_start]);
        } else {
            out.push_str(&input[cursor..val_start]);
        }

        // 0. Optional YAML node properties (`!secret`, `!!str`, `&anchor`) on `:` KVs (`SEC-009`).
        let scan_start = if outer_sep_is_colon {
            skip_yaml_node_properties(bytes, val_start)
        } else {
            val_start
        };
        let had_yaml_props = scan_start > val_start;
        val_start = scan_start;

        // 1. YAML block scalar (`|`, `|-`, `> # comment`) OR indented YAML list/map
        let p_indent = ctx.indent_at(bytes, key_start);
        if (!is_escaped_json || matches!(bytes[val_start], b'\r' | b'\n'))
            && let Some(end) = scan_yaml_multiline_secret_end(input, val_start, p_indent, &mut ctx)
        {
            if matches!(bytes[val_start], b'\r' | b'\n') && !had_yaml_props {
                out.push(' ');
            }
            out.push_str("<redacted>");
            cursor = end;
            continue;
        }

        // 2. Valid RFC 8259 multiline JSON / YAML where value starts on next line at same indent
        if let Some(next_val) =
            peek_multiline_same_indent_value(input, val_start, outer_sep_is_colon, &ctx)
        {
            out.push_str(&input[val_start..next_val]);
            val_start = next_val;
        }

        // 2b. Chained sensitive quoted keys (`"password": "mid": "val"`): redact EVERY middle hop
        // AND continue to redact the final RHS value so secrets inside `"mid"` never leak (`SEC-009`).
        if is_quoted_json && outer_sep_is_colon {
            while let Some((q_ch, q_end, next_val)) =
                match_chained_quoted_colon_hop(input, val_start, &ctx)
            {
                out.push(q_ch as char);
                out.push_str("<redacted>");
                out.push(q_ch as char);
                out.push_str(&input[q_end..next_val]);
                val_start = next_val;
            }
            if val_start >= bytes.len() {
                cursor = val_start;
                continue;
            }
        }

        let maybe_extend_header = |end_pos: usize, scan_ctx: &SecretScanCtx| -> usize {
            if !is_header_like {
                return end_pos;
            }
            if !is_quoted_json && !is_escaped_json {
                return scan_ctx.eol_at(bytes, end_pos);
            }
            let mut k = end_pos;
            while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
                k += 1;
            }
            if k >= bytes.len()
                || matches!(bytes[k], b'\r' | b'\n' | b'}' | b']' | b'"')
                || detect_escaped_quote_open(bytes, k).is_some()
            {
                return end_pos;
            }
            if bytes[k] == b',' {
                let mut a = k + 1;
                while a < bytes.len() && matches!(bytes[a], b' ' | b'\t') {
                    a += 1;
                }
                if a < bytes.len()
                    && (matches!(bytes[a], b'"' | b'\'')
                        || detect_escaped_quote_open(bytes, a).is_some())
                {
                    return end_pos;
                }
            }
            scan_ctx.eol_at(bytes, end_pos)
        };

        // 3. Python string prefix (`b'...'`, `r"..."`, `rb'...'`, `fr"..."`, `b\"...\"`, `b'''...'''`)
        let py_pref_len = detect_py_str_prefix(bytes, val_start);
        if py_pref_len > 0 {
            let q_pos = val_start + py_pref_len;
            let end = if let Some((obs, eq)) = detect_escaped_quote_open(bytes, q_pos) {
                scan_escaped_quote_end(input, q_pos, obs, eq, &mut ctx).unwrap_or(bytes.len())
            } else {
                scan_quoted_value_end(input, q_pos, bytes[q_pos], &mut ctx).unwrap_or(bytes.len())
            };
            let end = maybe_extend_header(end, &ctx);
            if is_escaped_json {
                push_escaped_redacted(&mut out, open_bs, open_quote);
            } else {
                out.push_str("<redacted>");
            }
            cursor = end;
            continue;
        }

        // 4. Escaped JSON/Python string (`\"...\"`, `\'...\'`, `\\\"...\\\"`) — unclosed scrubs to EOF
        if let Some((obs, eq)) = detect_escaped_quote_open(bytes, val_start) {
            let base =
                scan_escaped_quote_end(input, val_start, obs, eq, &mut ctx).unwrap_or(bytes.len());
            let end = maybe_extend_header(base, &ctx);
            push_escaped_redacted(&mut out, obs, eq);
            cursor = end;
            continue;
        }

        // 5. Standard or triple-quoted string (`"..."`, `'...'`, `"""..."""`, `'''...'''`)
        if matches!(bytes[val_start], b'"' | b'\'') {
            let base_end = scan_quoted_value_end(input, val_start, bytes[val_start], &mut ctx)
                .unwrap_or(bytes.len());
            let mut end = maybe_extend_header(base_end, &ctx);
            if is_mac_key && !is_quoted_json && !is_escaped_json {
                end = extend_mac_list_end(input, end);
            }
            if is_quoted_json && end == base_end && !had_yaml_props {
                let q = bytes[val_start] as char;
                out.push(q);
                out.push_str("<redacted>");
                out.push(q);
            } else {
                out.push_str("<redacted>");
            }
            cursor = end;
            continue;
        }

        // 6. Wrapped Unicode/backtick multi-word quotes (`...`, «...», 「...」, “...”, etc.)
        if let Some((base_end, open, close)) = scan_wrapped_quote_end(input, val_start, &ctx) {
            let end = maybe_extend_header(base_end, &ctx);
            if end == base_end && !had_yaml_props {
                out.push_str(open);
                out.push_str("<redacted>");
                out.push_str(close);
            } else {
                out.push_str("<redacted>");
            }
            cursor = end;
            continue;
        }

        // 7. JSON / Python container (`{...}`, `[...]`, `(...)`) — fail CLOSED to EOF if unclosed/exhausted!
        if matches!(bytes[val_start], b'{' | b'[' | b'(') {
            let base_end = ctx
                .scan_balanced_container_end(input, val_start, escaped_open_bs)
                .unwrap_or(bytes.len());
            let end = maybe_extend_header(base_end, &ctx);
            if is_quoted_json && end == base_end && !had_yaml_props {
                out.push_str(r#""<redacted>""#);
            } else if is_escaped_json {
                push_escaped_redacted(&mut out, open_bs, open_quote);
            } else {
                out.push_str("<redacted>");
            }
            cursor = end;
            continue;
        }

        // 8. Unquoted Authorization/Cookie header values (supports outer and nested escaped JSON strings, SEC-009)
        if is_header_like {
            let enclosing_bs = (!is_quoted_json && !is_escaped_json)
                .then(|| ctx.enclosing_json_quote_bs(bytes, key_start))
                .flatten();
            let end = scan_header_to_eol_or_json_quote(bytes, val_start, enclosing_bs);
            out.push_str("<redacted>");
            cursor = end;
            continue;
        }

        // 8b. Space-bearing local path secret value (`secret: C:\Users\Иван Петров\пароли.txt`)
        if let Some(path_end) = match_local_path_end(input, val_start) {
            out.push_str("<redacted>");
            cursor = path_end;
            continue;
        }

        // 9. Unquoted scalar word (including compound suffixes after `<redacted>`, SEC-009)
        let mut end = scan_unquoted_scalar_word(bytes, val_start);
        if end > val_start {
            let first_word = &input[val_start..end];
            let is_auth_scheme = first_word.eq_ignore_ascii_case("bearer")
                || first_word.eq_ignore_ascii_case("basic");
            if !is_mac_key && is_scheme_or_modifier_word(first_word) {
                let mut sp = end;
                while sp < bytes.len() && matches!(bytes[sp], b' ' | b'\t') {
                    sp += 1;
                }
                if sp > end && sp < bytes.len() && !matches!(bytes[sp], b'\r' | b'\n') {
                    if input[sp..].starts_with("<redacted>")
                        || input[sp..].starts_with("[REDACTED]")
                    {
                        end = scan_unquoted_scalar_word(bytes, sp).max(sp + 10);
                    } else if is_auth_scheme && matches!(bytes[sp], b'(' | b'{' | b'[') {
                        end = ctx
                            .scan_balanced_container_end(input, sp, None)
                            .unwrap_or(bytes.len());
                    } else if matches!(bytes[sp], b'"' | b'\'') {
                        if let Some(q_end) = ctx.scan_quoted_value_budgeted(input, sp, bytes[sp]) {
                            let mut after_q = q_end;
                            while after_q < bytes.len() && matches!(bytes[after_q], b' ' | b'\t') {
                                after_q += 1;
                            }
                            if after_q >= bytes.len() || !matches!(bytes[after_q], b':' | b'=') {
                                end = q_end;
                            }
                        } else {
                            end = bytes.len();
                        }
                    } else {
                        let w2_end = scan_unquoted_scalar_word(bytes, sp);
                        let w2 = &input[sp..w2_end];
                        let next_is_kv_eq_quote = w2.ends_with('=')
                            && (matches!(bytes.get(w2_end), Some(b'"' | b'\''))
                                || is_sensitive_key_name(w2.trim_end_matches('=')));
                        if (is_auth_scheme && !w2.is_empty() && !next_is_kv_eq_quote)
                            || (w2.len() >= 4
                                && !next_is_kv_eq_quote
                                && !is_non_secret_followup_word(w2)
                                && match_local_path_end(input, sp).is_none())
                        {
                            end = w2_end;
                        }
                    }
                }
            }
            if is_mac_key {
                if let Some(sp_mac_end) = scan_space_separated_mac_octets(bytes, val_start) {
                    end = end.max(sp_mac_end);
                }
                end = extend_mac_list_end(input, end);
            }
            out.push_str("<redacted>");
            cursor = end;
        } else {
            cursor = val_start;
        }
    }
    out
}
