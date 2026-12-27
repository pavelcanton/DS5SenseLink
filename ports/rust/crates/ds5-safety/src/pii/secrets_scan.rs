//! Precomputed O(N) line-index context, unified sensitive KV collector, and quote/container/YAML
//! boundary scanners for `pii::secrets` (`PERF-005`, `SEC-009`).

use super::key_policy::is_sensitive_key_name;
use super::obf::is_matching_escaped_close_quote;
use super::paths::match_local_path_end;

#[derive(Clone, Copy)]
pub(super) struct KvMatch {
    pub(super) match_begin: usize,
    pub(super) key_start: usize,
    pub(super) key_end: usize,
    pub(super) val_start: usize,
    pub(super) sep_char: u8,
    pub(super) open_bs: usize,
    pub(super) open_quote: u8,
    pub(super) is_escaped_json: bool,
    pub(super) is_quoted_json: bool,
}

fn rewind_leading_stars(b: &[u8], pos: usize) -> usize {
    let mut s = pos;
    let mut stars = 0usize;
    while s > 0 && b[s - 1] == b'*' && stars < 3 {
        s -= 1;
        stars += 1;
    }
    s
}

fn is_py_prefix_byte(c: u8) -> bool {
    matches!(c, b'b' | b'B' | b'r' | b'R' | b'u' | b'U' | b'f' | b'F')
}

fn is_bad_quote_open(bytes: &[u8], key_start: usize) -> bool {
    if key_start < 2 {
        return false;
    }
    let open_q = key_start - 1;
    let prev_b = bytes[open_q - 1];
    if !prev_b.is_ascii_alphanumeric() {
        return false;
    }
    // Allow 1-char (`b`, `r`, `u`, `f`) and 2-char (`rb`, `br`, `rf`, `fr`) Python string prefixes (`SEC-009`).
    if is_py_prefix_byte(prev_b) {
        if open_q == 1 || !bytes[open_q - 2].is_ascii_alphanumeric() {
            return false;
        }
        if is_py_prefix_byte(bytes[open_q - 2])
            && (open_q == 2 || !bytes[open_q - 3].is_ascii_alphanumeric())
        {
            return false;
        }
    }
    true
}

/// Match `(?:\*{1,3})?[ \t\r\n]*(?:#[ \t]*)?(?:[:=]{1,2}|#)(?:\*{1,3})?[ \t]*` right after a closing quote.
pub(super) fn parse_kv_sep_after_quote(b: &[u8], pos: usize) -> Option<(usize, u8)> {
    let mut k = pos;
    let mut stars = 0usize;
    while k < b.len() && b[k] == b'*' && stars < 3 {
        k += 1;
        stars += 1;
    }
    while k < b.len() && matches!(b[k], b' ' | b'\t' | b'\r' | b'\n') {
        k += 1;
    }
    if k < b.len() && b[k] == b'#' {
        let mut after_hash = k + 1;
        while after_hash < b.len() && matches!(b[after_hash], b' ' | b'\t') {
            after_hash += 1;
        }
        if after_hash < b.len() && matches!(b[after_hash], b':' | b'=') {
            k = after_hash;
        }
    }
    if k >= b.len() {
        return None;
    }
    let sep_char = b[k];
    if matches!(sep_char, b':' | b'=') {
        k += 1;
        if k < b.len() && matches!(b[k], b':' | b'=') {
            k += 1;
        }
    } else if sep_char == b'#' {
        k += 1;
    } else {
        return None;
    }
    let mut post_stars = 0usize;
    while k < b.len() && b[k] == b'*' && post_stars < 3 {
        k += 1;
        post_stars += 1;
    }
    while k < b.len() && matches!(b[k], b' ' | b'\t') {
        k += 1;
    }
    Some((k, sep_char))
}

fn is_unquoted_key_ascii(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'/' | b'-')
}

fn scan_unquoted_key_left(input: &str, key_end: usize) -> usize {
    let b = input.as_bytes();
    let mut p = key_end;
    while p > 0 {
        if is_unquoted_key_ascii(b[p - 1]) {
            if p >= 6
                && b[p - 6] == b'\\'
                && b[p - 5] == b'u'
                && b[p - 4..p].iter().all(u8::is_ascii_hexdigit)
            {
                let hex_s = std::str::from_utf8(&b[p - 4..p]).unwrap_or("");
                if let Ok(code) = u16::from_str_radix(hex_s, 16)
                    && (code <= 0x0020
                        || matches!(
                            code,
                            0x0022
                                | 0x0028
                                | 0x0029
                                | 0x002C
                                | 0x003A..=0x003F
                                | 0x005B
                                | 0x005D
                                | 0x007B..=0x00A0
                                | 0x2028
                                | 0x2029
                        ))
                {
                    break;
                }
                p -= 6;
                continue;
            }
            p -= 1;
            continue;
        }
        if b[p - 1] >= 0x80
            && let Some(ch) = input[..p].chars().next_back()
            && ch.is_alphanumeric()
        {
            p -= ch.len_utf8();
            continue;
        }
        break;
    }
    // Strip leading single-letter JSON escape (`\ns/n:`, `\rtoken=`) when preceded by an odd `\` run.
    if p > 0 && p < key_end && b[p - 1] == b'\\' && matches!(b[p], b'n' | b'r' | b't' | b'f' | b'b')
    {
        let mut bs = 0usize;
        while p > bs && b[p - 1 - bs] == b'\\' {
            bs += 1;
        }
        if !bs.is_multiple_of(2) {
            p += 1;
        }
    }
    p
}

fn extend_multiword_unquoted_key_left(input: &str, w_start: usize, key_end: usize) -> usize {
    let b = input.as_bytes();
    let last_w = &input[w_start..key_end];
    if last_w.eq_ignore_ascii_case("n") {
        let mut k = w_start;
        while k > 0 && matches!(b[k - 1], b' ' | b'\t') {
            k -= 1;
        }
        if k > 0 && b[k - 1] == b'/' {
            k -= 1;
            while k > 0 && matches!(b[k - 1], b' ' | b'\t') {
                k -= 1;
            }
            if k > 0
                && matches!(b[k - 1], b's' | b'S')
                && (k == 1 || !b[k - 2].is_ascii_alphanumeric())
            {
                return k - 1;
            }
        }
        return w_start;
    }
    let want_prev_suffix: &[&str] = if last_w.eq_ignore_ascii_case("key") {
        &["api", "private"]
    } else if matches!(
        last_w.to_ascii_lowercase().as_str(),
        "no" | "num" | "number"
    ) {
        &["serial"]
    } else if matches!(
        last_w.to_ascii_lowercase().as_str(),
        "addr" | "address" | "addrs" | "addresses"
    ) {
        &["mac"]
    } else {
        return w_start;
    };
    let mut sp = w_start;
    while sp > 0 && matches!(b[sp - 1], b' ' | b'\t') {
        sp -= 1;
    }
    if sp == w_start || sp == 0 {
        return w_start;
    }
    let pw_start = scan_unquoted_key_left(input, sp);
    if pw_start >= sp {
        return w_start;
    }
    let pw_low = input[pw_start..sp].to_ascii_lowercase();
    if want_prev_suffix.iter().any(|sfx| pw_low.ends_with(sfx)) {
        pw_start
    } else {
        w_start
    }
}

/// Collect all sensitive quoted, multi-backslash escaped-quoted, and unquoted KV prefixes in O(N).
pub(super) fn collect_sensitive_kv_matches(input: &str) -> Vec<KvMatch> {
    let b = input.as_bytes();
    let mut matches = Vec::new();

    // Pass 1: single-pass byte scan for quoted (`"..."`, `'...'`) and escaped-quoted (`\"...\"`, `\\\"...\\\"`) keys.
    let mut last_unesc_dq: Option<usize> = None;
    let mut last_unesc_sq: Option<usize> = None;
    let mut last_esc_dq: Option<(usize, usize)> = None;
    let mut last_esc_sq: Option<(usize, usize)> = None;
    let mut bs_run = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'\r' | b'\n' => {
                last_unesc_dq = None;
                last_unesc_sq = None;
                last_esc_dq = None;
                last_esc_sq = None;
                bs_run = 0;
            }
            b'\\' => {
                bs_run += 1;
            }
            b'"' => {
                if bs_run.is_multiple_of(2) {
                    if let Some(open_q) = last_unesc_dq
                        && i > open_q + 1
                        && !is_bad_quote_open(b, open_q + 1)
                        && let Some((val_start, sep_char)) = parse_kv_sep_after_quote(b, i + 1)
                    {
                        let key_str = &input[open_q + 1..i];
                        if is_sensitive_key_name(key_str) {
                            matches.push(KvMatch {
                                match_begin: rewind_leading_stars(b, open_q),
                                key_start: open_q + 1,
                                key_end: i,
                                val_start,
                                sep_char,
                                open_bs: 0,
                                open_quote: b'"',
                                is_escaped_json: false,
                                is_quoted_json: true,
                            });
                        }
                    }
                    last_unesc_dq = Some(i);
                    last_esc_dq = None;
                } else {
                    let esc_start = i - bs_run;
                    if let Some((open_esc, open_bs)) = last_esc_dq
                        && open_bs == bs_run
                        && esc_start > open_esc + open_bs + 1
                        && let Some((val_start, sep_char)) = parse_kv_sep_after_quote(b, i + 1)
                    {
                        let ks = open_esc + open_bs + 1;
                        let key_str = &input[ks..esc_start];
                        if is_sensitive_key_name(key_str) {
                            matches.push(KvMatch {
                                match_begin: rewind_leading_stars(b, open_esc),
                                key_start: ks,
                                key_end: esc_start,
                                val_start,
                                sep_char,
                                open_bs,
                                open_quote: b'"',
                                is_escaped_json: true,
                                is_quoted_json: false,
                            });
                        }
                    }
                    last_esc_dq = Some((esc_start, bs_run));
                }
                bs_run = 0;
            }
            b'\'' => {
                if bs_run.is_multiple_of(2) {
                    if last_unesc_sq.is_some_and(|open_q| i > open_q + 1)
                        && i + 1 < b.len()
                        && b[i + 1] == b'\''
                        && parse_kv_sep_after_quote(b, i + 2).is_none()
                    {
                        i += 2;
                        bs_run = 0;
                        continue;
                    }
                    if let Some(open_q) = last_unesc_sq
                        && i > open_q + 1
                        && !is_bad_quote_open(b, open_q + 1)
                        && let Some((val_start, sep_char)) = parse_kv_sep_after_quote(b, i + 1)
                    {
                        let key_str = &input[open_q + 1..i];
                        if is_sensitive_key_name(key_str) {
                            matches.push(KvMatch {
                                match_begin: rewind_leading_stars(b, open_q),
                                key_start: open_q + 1,
                                key_end: i,
                                val_start,
                                sep_char,
                                open_bs: 0,
                                open_quote: b'\'',
                                is_escaped_json: false,
                                is_quoted_json: true,
                            });
                        }
                    }
                    last_unesc_sq = Some(i);
                    last_esc_sq = None;
                } else {
                    let esc_start = i - bs_run;
                    if let Some((open_esc, open_bs)) = last_esc_sq
                        && open_bs == bs_run
                        && esc_start > open_esc + open_bs + 1
                        && let Some((val_start, sep_char)) = parse_kv_sep_after_quote(b, i + 1)
                    {
                        let ks = open_esc + open_bs + 1;
                        let key_str = &input[ks..esc_start];
                        if is_sensitive_key_name(key_str) {
                            matches.push(KvMatch {
                                match_begin: rewind_leading_stars(b, open_esc),
                                key_start: ks,
                                key_end: esc_start,
                                val_start,
                                sep_char,
                                open_bs,
                                open_quote: b'\'',
                                is_escaped_json: true,
                                is_quoted_json: false,
                            });
                        }
                    }
                    last_esc_sq = Some((esc_start, bs_run));
                }
                bs_run = 0;
            }
            _ => {
                bs_run = 0;
            }
        }
        i += 1;
    }

    // Pass 2: single-pass O(N) unquoted sensitive KV scan unified with `key_policy::is_sensitive_key_name`.
    let mut sep_idx = 0usize;
    while sep_idx < b.len() {
        let sc = b[sep_idx];
        if !matches!(sc, b':' | b'=' | b'#') {
            sep_idx += 1;
            continue;
        }
        if sc == b':'
            && (b.get(sep_idx + 1..sep_idx + 3) == Some(b"//")
                || b.get(sep_idx + 1..sep_idx + 5) == Some(b"\\/\\/")
                || (sep_idx + 7 <= b.len()
                    && b[sep_idx + 1..sep_idx + 6].eq_ignore_ascii_case(b"\\u002")))
        {
            sep_idx += 1;
            continue;
        }

        let (pre_sep_pos, primary_sep, mut after_sep) = if sc == b'#' {
            let mut ah = sep_idx + 1;
            while ah < b.len() && matches!(b[ah], b' ' | b'\t') {
                ah += 1;
            }
            if ah < b.len() && matches!(b[ah], b':' | b'=') {
                let ps = b[ah];
                let mut e = ah + 1;
                if e < b.len() && matches!(b[e], b':' | b'=') {
                    e += 1;
                }
                (sep_idx, ps, e)
            } else {
                // Bare `key#val` requires zero whitespace before `#` (avoids `# comment` lines).
                if sep_idx == 0 || b[sep_idx - 1].is_ascii_whitespace() {
                    sep_idx += 1;
                    continue;
                }
                (sep_idx, b'#', sep_idx + 1)
            }
        } else {
            let mut e = sep_idx + 1;
            if e < b.len() && matches!(b[e], b':' | b'=') {
                e += 1;
            }
            (sep_idx, sc, e)
        };

        let mut post_stars = 0usize;
        while after_sep < b.len() && b[after_sep] == b'*' && post_stars < 3 {
            after_sep += 1;
            post_stars += 1;
        }
        while after_sep < b.len() && matches!(b[after_sep], b' ' | b'\t') {
            after_sep += 1;
        }
        let val_start = after_sep;

        let mut key_end = pre_sep_pos;
        if primary_sep != b'#' {
            while key_end > 0 && matches!(b[key_end - 1], b' ' | b'\t') {
                key_end -= 1;
            }
        }
        let mut pre_stars = 0usize;
        while key_end > 0 && b[key_end - 1] == b'*' && pre_stars < 3 {
            key_end -= 1;
            pre_stars += 1;
        }
        if key_end == 0 || matches!(b[key_end - 1], b'"' | b'\'') {
            sep_idx += 1;
            continue;
        }

        let w_start = scan_unquoted_key_left(input, key_end);
        if w_start >= key_end {
            sep_idx += 1;
            continue;
        }
        let key_start = extend_multiword_unquoted_key_left(input, w_start, key_end);
        if primary_sep == b':' && key_start >= 3 && &b[key_start - 3..key_start] == b"://" {
            sep_idx += 1;
            continue;
        }
        // Reject filename tails of Windows/POSIX local paths (`<drive>:\dir\secret.txt: error`).
        if (key_start > 0 && b[key_start - 1] == b'\\')
            || match_local_path_end(input, key_start).is_some()
        {
            sep_idx += 1;
            continue;
        }
        let key_raw = &input[key_start..key_end];
        if is_sensitive_key_name(key_raw) {
            matches.push(KvMatch {
                match_begin: rewind_leading_stars(b, key_start),
                key_start,
                key_end,
                val_start,
                sep_char: primary_sep,
                open_bs: 0,
                open_quote: 0,
                is_escaped_json: false,
                is_quoted_json: false,
            });
            sep_idx = val_start.max(sep_idx + 1);
            continue;
        }
        sep_idx += 1;
    }

    matches.sort_by_key(|m| (m.match_begin, !m.is_escaped_json && !m.is_quoted_json));
    matches
}

pub(super) fn is_post_quote_delimiter(b: &[u8], after_idx: usize) -> bool {
    match b.get(after_idx) {
        None => true,
        Some(&c) => matches!(
            c,
            b',' | b';' | b')' | b']' | b'}' | b'&' | b' ' | b'\t' | b'\r' | b'\n'
        ),
    }
}

/// Precomputed O(N) line table (`(line_start, line_eol, line_indent)`) eliminating all backward
/// `indent_at` rescans (`PERF-005`) plus shared quote/container/YAML memoization.
pub(super) struct SecretScanCtx {
    lines: Vec<(usize, usize, u32)>,
    dquote_pos: Option<(usize, Vec<usize>)>,
    squote_pos: Option<(usize, Vec<usize>)>,
    kv_matches: Option<Vec<KvMatch>>,
    last_close_cache: [Option<Option<usize>>; 3],
    yaml_next_code_line: Option<(usize, usize)>,
    yaml_next_nonblank_line: Option<(usize, usize)>,
    container_fail_budget: usize,
}

impl SecretScanCtx {
    pub(super) fn new(b: &[u8], kv_matches: Option<Vec<KvMatch>>) -> Self {
        let mut lines = Vec::new();
        let mut ls = 0usize;
        while ls <= b.len() {
            let mut ind = 0usize;
            while ls + ind < b.len() && matches!(b[ls + ind], b' ' | b'\t') {
                ind += 1;
            }
            if let Some(rel) = b[ls..].iter().position(|&c| matches!(c, b'\n' | b'\r')) {
                let eol = ls + rel;
                lines.push((ls, eol, ind as u32));
                let mut next_ls = eol + 1;
                if b[eol] == b'\r' && b.get(next_ls) == Some(&b'\n') {
                    next_ls += 1;
                }
                ls = next_ls;
                if ls == b.len() {
                    lines.push((ls, ls, 0));
                    break;
                }
            } else {
                lines.push((ls, b.len(), ind as u32));
                break;
            }
        }
        Self {
            lines,
            dquote_pos: None,
            squote_pos: None,
            kv_matches,
            last_close_cache: [None; 3],
            yaml_next_code_line: None,
            yaml_next_nonblank_line: None,
            container_fail_budget: b.len().saturating_mul(2).max(65_536),
        }
    }

    fn line_entry_at(&self, b_len: usize, pos: usize) -> (usize, usize, usize) {
        if self.lines.len() <= 1 {
            return self
                .lines
                .first()
                .map_or((0, b_len, 0), |&(ls, eol, ind)| (ls, eol, ind as usize));
        }
        let p = pos.min(b_len);
        let idx = self
            .lines
            .partition_point(|&(ls, _, _)| ls <= p)
            .saturating_sub(1);
        let (ls, eol, ind) = self.lines[idx];
        (ls, eol, ind as usize)
    }

    pub(super) fn indent_at(&self, b: &[u8], pos: usize) -> usize {
        self.line_entry_at(b.len(), pos).2
    }

    pub(super) fn line_bounds(&self, b: &[u8], pos: usize) -> (usize, usize) {
        let (ls, eol, _) = self.line_entry_at(b.len(), pos);
        (ls, eol)
    }

    pub(super) fn eol_at(&self, b: &[u8], pos: usize) -> usize {
        self.line_entry_at(b.len(), pos).1
    }

    fn ensure_unescaped_quotes<'a>(&'a mut self, b: &[u8], pos: usize, quote: u8) -> &'a [usize] {
        let (ls, eol) = self.line_bounds(b, pos);
        let slot = if quote == b'"' {
            &mut self.dquote_pos
        } else {
            &mut self.squote_pos
        };
        let needs_build = !matches!(slot, Some((cls, _)) if *cls == ls);
        if needs_build {
            let mut positions = Vec::new();
            let mut k = ls;
            let mut bs_run = 0usize;
            while k < eol {
                if b[k] == b'\\' {
                    bs_run += 1;
                } else {
                    if b[k] == quote && bs_run.is_multiple_of(2) {
                        positions.push(k);
                    }
                    bs_run = 0;
                }
                k += 1;
            }
            *slot = Some((ls, positions));
        }
        match slot {
            Some((_, positions)) => positions.as_slice(),
            None => &[],
        }
    }

    pub(super) fn count_unescaped_quotes_to_eol(
        &mut self,
        b: &[u8],
        pos: usize,
        quote: u8,
    ) -> usize {
        let (_, eol) = self.line_bounds(b, pos);
        if pos >= eol {
            return 0;
        }
        let positions = self.ensure_unescaped_quotes(b, pos, quote);
        positions.len() - positions.partition_point(|&p| p < pos)
    }

    /// Detect the innermost enclosing JSON/KV string's delimiter backslash count (`0` for `"..."`,
    /// `1` for `\"...\"`, `3` for `\\\"...\\\"`, etc.) around `key_start` (`SEC-009`).
    pub(super) fn enclosing_json_quote_bs(&self, b: &[u8], key_start: usize) -> Option<usize> {
        let (ls, _) = self.line_bounds(b, key_start);
        let lim = key_start.min(b.len());
        let mut stack: Vec<(usize, usize)> = Vec::new();
        let mut bs_run = 0usize;
        let mut k = ls;
        while k < lim {
            if b[k] == b'\\' {
                bs_run += 1;
            } else {
                if b[k] == b'"' {
                    if bs_run.is_multiple_of(2) {
                        if !stack.is_empty() {
                            stack.clear();
                        } else {
                            stack.push((0, k));
                        }
                    } else if let Some(idx) = stack
                        .iter()
                        .rposition(|&(t_bs, _)| is_matching_escaped_close_quote(bs_run, t_bs))
                    {
                        stack.truncate(idx);
                    } else {
                        stack.push((bs_run, k - bs_run));
                    }
                }
                bs_run = 0;
            }
            k += 1;
        }
        let &(target_bs, open_pos) = stack.last()?;
        let mut p = open_pos;
        while p > ls && matches!(b[p - 1], b' ' | b'\t') {
            p -= 1;
        }
        (p > ls && matches!(b[p - 1], b':' | b'[' | b',')).then_some(target_bs)
    }

    pub(super) fn rest_of_line_has_sensitive_kv(&mut self, s: &str, pos: usize) -> bool {
        let b = s.as_bytes();
        if pos >= b.len() {
            return false;
        }
        let eol = self.eol_at(b, pos);
        if pos >= eol {
            return false;
        }
        let matches = self
            .kv_matches
            .get_or_insert_with(|| collect_sensitive_kv_matches(s));
        let idx = matches.partition_point(|m| m.match_begin < pos);
        matches.get(idx).is_some_and(|m| m.match_begin < eol)
    }

    pub(super) fn next_kv_match_at(&self, match_idx: &mut usize, cursor: usize) -> Option<KvMatch> {
        let list = self.kv_matches.as_deref()?;
        while *match_idx < list.len() && list[*match_idx].match_begin < cursor {
            *match_idx += 1;
        }
        let km = list.get(*match_idx).copied()?;
        *match_idx += 1;
        Some(km)
    }

    pub(super) fn scan_quoted_value_budgeted(
        &mut self,
        s: &str,
        pos: usize,
        quote: u8,
    ) -> Option<usize> {
        if self.container_fail_budget == 0 {
            return None;
        }
        let res = scan_quoted_value_end(s, pos, quote, self);
        if res.is_none() {
            self.container_fail_budget = self.container_fail_budget.saturating_sub(s.len() - pos);
        }
        res
    }

    /// Scan end of a balanced `{...}`, `[...]`, or `(...)` container value with distinct single/double
    /// quote tracking (`SEC-009`). Returns `None` if unclosed or budget exhausted so callers fail CLOSED.
    pub(super) fn scan_balanced_container_end(
        &mut self,
        s: &str,
        pos: usize,
        escaped_open_bs: Option<usize>,
    ) -> Option<usize> {
        let b = s.as_bytes();
        if pos >= b.len()
            || !matches!(b[pos], b'{' | b'[' | b'(')
            || self.container_fail_budget == 0
        {
            return None;
        }
        let open_b = b[pos];
        let (close_b, close_slot) = match open_b {
            b'{' => (b'}', 0usize),
            b'[' => (b']', 1usize),
            _ => (b')', 2usize),
        };
        let last_close = *self.last_close_cache[close_slot]
            .get_or_insert_with(|| b.iter().rposition(|&c| c == close_b));
        if !last_close.is_some_and(|p| p > pos) {
            return None;
        }
        let mut depth = 0usize;
        let mut inner_paren_depth = 0usize;
        let mut in_quote: Option<u8> = None;
        let mut in_esc_quote: Option<u8> = None;
        let mut i = pos;
        while i < b.len() {
            let ch = b[i];
            if let Some(eq) = in_esc_quote {
                if ch == b'\\' {
                    let mut bs = 0usize;
                    while i < b.len() && b[i] == b'\\' {
                        bs += 1;
                        i += 1;
                    }
                    if i < b.len() && matches!(b[i], b'"' | b'\'') {
                        if b[i] == eq
                            && escaped_open_bs
                                .is_some_and(|esc_bs| is_matching_escaped_close_quote(bs, esc_bs))
                        {
                            in_esc_quote = None;
                        }
                        i += 1;
                    }
                    continue;
                }
                i += 1;
                continue;
            }
            if let Some(q) = in_quote {
                if ch == b'\n' {
                    in_quote = None;
                    i += 1;
                    continue;
                }
                if ch == b'\\' && i + 1 < b.len() {
                    i += 2;
                    continue;
                }
                if ch == q {
                    in_quote = None;
                }
                i += 1;
                continue;
            }
            if ch == b'#'
                && i > pos
                && matches!(b[i - 1], b' ' | b'\t' | b'\n' | b'{' | b'[' | b'(')
            {
                i = self.eol_at(b, i);
                continue;
            }
            if let Some(esc_bs) = escaped_open_bs
                && ch == b'\\'
            {
                let mut k = i;
                while k < b.len() && b[k] == b'\\' {
                    k += 1;
                }
                if k < b.len()
                    && matches!(b[k], b'"' | b'\'')
                    && is_matching_escaped_close_quote(k - i, esc_bs)
                {
                    in_esc_quote = Some(b[k]);
                    i = k + 1;
                    continue;
                }
                i = k;
                continue;
            }
            if matches!(ch, b'"' | b'\'') {
                in_quote = Some(ch);
            } else if open_b != b'(' && ch == b'(' {
                inner_paren_depth += 1;
            } else if open_b != b'(' && ch == b')' && inner_paren_depth > 0 {
                inner_paren_depth -= 1;
            } else if ch == open_b {
                depth += 1;
            } else if ch == close_b {
                if depth == 1 && inner_paren_depth > 0 && last_close.is_some_and(|p| p > i) {
                    inner_paren_depth = 0;
                    i += 1;
                    continue;
                }
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            i += 1;
        }
        self.container_fail_budget = self.container_fail_budget.saturating_sub(b.len() - pos);
        None
    }

    fn skip_yaml_blank_or_comment_lines(
        &mut self,
        b: &[u8],
        start: usize,
        is_block_scalar: bool,
    ) -> usize {
        let cached = if is_block_scalar {
            self.yaml_next_nonblank_line
        } else {
            self.yaml_next_code_line
        };
        if let Some((from, target)) = cached
            && start >= from
            && start <= target
        {
            return target;
        }
        let mut i = start;
        let mut resolved = b.len();
        while i < b.len() {
            let line_start = i;
            while i < b.len() && matches!(b[i], b' ' | b'\t') {
                i += 1;
            }
            let line_end = self.eol_at(b, i);
            let is_blank_or_comment = line_end == i || (!is_block_scalar && b[i] == b'#');
            if !is_blank_or_comment {
                resolved = line_start;
                break;
            }
            i = line_end;
            if i < b.len() && b[i] == b'\r' {
                i += 1;
            }
            if i < b.len() && b[i] == b'\n' {
                i += 1;
            }
            if line_start == i {
                break;
            }
        }
        if is_block_scalar {
            self.yaml_next_nonblank_line = Some((start, resolved));
        } else {
            self.yaml_next_code_line = Some((start, resolved));
        }
        resolved
    }

    pub(super) fn scan_yaml_indented_body(
        &mut self,
        s: &str,
        body_start: usize,
        parent_indent: usize,
        is_block_scalar: bool,
    ) -> Option<usize> {
        let b = s.as_bytes();
        let mut i = self.skip_yaml_blank_or_comment_lines(b, body_start, is_block_scalar);
        let mut last_content_end: Option<usize> = None;
        let mut seen_same_indent_dash = false;
        let mut first_non_blank = true;
        while i < b.len() {
            let line_start = i;
            let mut indent = 0usize;
            while i < b.len() && matches!(b[i], b' ' | b'\t') {
                indent += 1;
                i += 1;
            }
            let line_end = self.eol_at(b, i);
            let is_blank_or_comment = line_end == i || (!is_block_scalar && b[i] == b'#');
            let is_dash = !is_block_scalar
                && i < line_end
                && b[i] == b'-'
                && (i + 1 >= line_end || matches!(b[i + 1], b' ' | b'\t'));
            if !is_blank_or_comment {
                if first_non_blank {
                    first_non_blank = false;
                    if indent == parent_indent && is_dash {
                        seen_same_indent_dash = true;
                    }
                }
                if indent < parent_indent {
                    return last_content_end;
                }
                if indent == parent_indent && !(seen_same_indent_dash && is_dash) {
                    return last_content_end;
                }
            }
            i = line_end;
            if !is_blank_or_comment {
                last_content_end = Some(line_end);
            }
            if i < b.len() && b[i] == b'\r' {
                i += 1;
            }
            if i < b.len() && b[i] == b'\n' {
                i += 1;
            }
            if line_start == i {
                break;
            }
        }
        last_content_end
    }
}

/// Detect an odd-backslash escaped quote opening at `pos` (`\"`, `\'`, `\\\"`, `\\\'`) and return `(open_bs, quote)`.
pub(super) fn detect_escaped_quote_open(b: &[u8], pos: usize) -> Option<(usize, u8)> {
    if b.get(pos) != Some(&b'\\') {
        return None;
    }
    let mut k = pos;
    while k < b.len() && b[k] == b'\\' {
        k += 1;
    }
    let bs_len = k - pos;
    let q = *b.get(k)?;
    (!bs_len.is_multiple_of(2) && matches!(q, b'"' | b'\'')).then_some((bs_len, q))
}

pub(super) fn scan_escaped_quote_end(
    s: &str,
    pos: usize,
    open_bs: usize,
    quote: u8,
    ctx: &mut SecretScanCtx,
) -> Option<usize> {
    let b = s.as_bytes();
    if pos + open_bs + 1 > b.len() {
        return None;
    }
    if open_bs == 1 {
        let tri = [b'\\', quote, b'\\', quote, b'\\', quote];
        if b[pos..].starts_with(&tri) {
            let mut k = pos + 6;
            while k + 6 <= b.len() {
                if b[k..].starts_with(&tri) {
                    return Some(k + 6);
                }
                k += 1;
            }
            return None;
        }
    }
    let mut i = pos + open_bs + 1;
    let mut inner_brace_depth = 0usize;
    while i < b.len() {
        if b[i] == b'{' {
            inner_brace_depth += 1;
            i += 1;
            continue;
        }
        if b[i] == b'}' && inner_brace_depth > 0 {
            inner_brace_depth -= 1;
            i += 1;
            continue;
        }
        if b[i] == b'\\' {
            let mut bs = 0usize;
            let start_bs = i;
            while i < b.len() && b[i] == b'\\' {
                bs += 1;
                i += 1;
            }
            if i < b.len() && b[i] == quote {
                let next_ok = is_post_quote_delimiter(b, i + 1) || b.get(i + 1) == Some(&b'"');
                if next_ok
                    && inner_brace_depth == 0
                    && (is_matching_escaped_close_quote(bs, open_bs)
                        || (open_bs == 1
                            && bs >= 2
                            && bs.is_multiple_of(2)
                            && is_post_quote_delimiter(b, i + 1)
                            && ctx.rest_of_line_has_sensitive_kv(s, i + 1)))
                {
                    return Some(i + 1);
                }
                i += 1;
                continue;
            }
            if i == start_bs {
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    None
}

fn scan_triple_quote_end(s: &str, pos: usize, quote: u8) -> Option<usize> {
    let b = s.as_bytes();
    if pos + 3 > b.len() || b[pos] != quote || b[pos + 1] != quote || b[pos + 2] != quote {
        return None;
    }
    let mut i = pos + 3;
    while i + 2 < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            i += 2;
            continue;
        }
        if b[i] == quote && b[i + 1] == quote && b[i + 2] == quote {
            return Some(i + 3);
        }
        i += 1;
    }
    None
}

pub(super) fn scan_quoted_value_end(
    s: &str,
    pos: usize,
    quote: u8,
    ctx: &mut SecretScanCtx,
) -> Option<usize> {
    let b = s.as_bytes();
    if pos >= b.len() || b[pos] != quote {
        return None;
    }
    if pos + 2 < b.len() && b[pos + 1] == quote && b[pos + 2] == quote {
        return scan_triple_quote_end(s, pos, quote);
    }
    let mut i = pos + 1;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            if b[i + 1] == quote && is_post_quote_delimiter(b, i + 2) {
                let rem_q = ctx.count_unescaped_quotes_to_eol(b, i + 2, quote);
                if rem_q.is_multiple_of(2)
                    && (rem_q >= 2 || ctx.rest_of_line_has_sensitive_kv(s, i + 2))
                {
                    return Some(i + 2);
                }
            }
            i += 2;
            continue;
        }
        if quote == b'\'' && b[i] == b'\'' && b.get(i + 1) == Some(&b'\'') {
            i += 2;
            continue;
        }
        if b[i] == quote {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

pub(super) fn scan_wrapped_quote_end(
    s: &str,
    pos: usize,
    ctx: &SecretScanCtx,
) -> Option<(usize, &'static str, &'static str)> {
    let b = s.as_bytes();
    if pos >= b.len() || !s.is_char_boundary(pos) {
        return None;
    }
    if b[pos..].starts_with(b"```") {
        let mut k = pos + 3;
        while k < b.len() {
            if b[k..].starts_with(b"```") {
                return Some((k + 3, "```", "```"));
            }
            if b[k] == b'\n' && k + 11 < b.len() {
                let nl = &b[k + 1..];
                if nl.len() >= 11
                    && nl[0..4].iter().all(u8::is_ascii_digit)
                    && nl[4] == b'-'
                    && nl[5..7].iter().all(u8::is_ascii_digit)
                    && nl[7] == b'-'
                {
                    return Some((if b[k - 1] == b'\r' { k - 1 } else { k }, "```", ""));
                }
            }
            k += 1;
        }
        return Some((b.len(), "```", ""));
    }
    if b[pos..].starts_with(b"``") {
        let mut k = pos + 2;
        while k < b.len() && !matches!(b[k], b'\r' | b'\n') {
            if b[k..].starts_with(b"``") {
                return Some((k + 2, "``", "``"));
            }
            k += 1;
        }
        return Some((ctx.eol_at(b, pos), "``", ""));
    }
    let open = s[pos..].chars().next()?;
    let (open_s, close_s, close_ch) = match open {
        '`' => ("`", "`", '`'),
        '«' => ("«", "»", '»'),
        '「' => ("「", "」", '」'),
        '『' => ("『", "』", '』'),
        '【' => ("【", "】", '】'),
        '“' => ("“", "”", '”'),
        '„' => ("„", "“", '“'),
        '‘' => ("‘", "’", '’'),
        _ => return None,
    };
    let rest_start = pos + open.len_utf8();
    let mut rel = 0usize;
    for ch in s[rest_start..].chars() {
        if ch == close_ch {
            return Some((rest_start + rel + ch.len_utf8(), open_s, close_s));
        }
        if ch == '\r' || ch == '\n' {
            break;
        }
        rel += ch.len_utf8();
    }
    Some((ctx.eol_at(b, pos), open_s, close_s))
}

pub(super) fn detect_py_str_prefix(b: &[u8], pos: usize) -> usize {
    let is_q = |idx: usize| {
        idx < b.len()
            && (matches!(b[idx], b'"' | b'\'') || detect_escaped_quote_open(b, idx).is_some())
    };
    if pos + 1 < b.len() && is_py_prefix_byte(b[pos]) && is_q(pos + 1) {
        1
    } else if pos + 2 < b.len()
        && is_py_prefix_byte(b[pos])
        && is_py_prefix_byte(b[pos + 1])
        && is_q(pos + 2)
    {
        2
    } else {
        0
    }
}
