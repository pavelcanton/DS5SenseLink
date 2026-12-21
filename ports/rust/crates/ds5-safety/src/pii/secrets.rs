//! Stateful secret/MAC/serial KV, JSON, escaped JSON, Python repr, YAML block/list/map,
//! parenthesized tuple, Bearer container, and Authorization/Cookie header scrubber.

use std::sync::LazyLock;

use regex::Regex;

use super::key_policy::{
    is_sensitive_key_name, is_sensitive_norm_key, normalize_policy_key, unescape_key_escapes,
};
use super::paths::match_local_path_end;

// Unquoted sensitive KV prefix finder (strictly quote-free so `captures_iter` is guaranteed O(N);
// quoted/escaped-quoted JSON/Python/YAML keys are indexed in one linear byte pass by `collect_sensitive_kv_matches`).
static UNQUOTED_KV_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\\[nrtfb]|\\u(?:000[0-9a-f]|001[0-9a-f]|0020|0085|00a0|202[89])|^|[^A-Za-z0-9_./-])(?P<uk>(?:[\w./-]|\\u[0-9a-f]{4})*(?:token|password|passwd|secret|api[ \t_-]?key|apikey|private[ \t_-]?key|privatekey|authori(?:\\u[0-9a-f]{4})*zation|cookie|credential|csrf|serial(?:[ \t_-]+(?:no|num|number))?|mac(?:[ \t_-]+addr(?:ess)?)?|pwd|sn|s/n|s_n)(?:[\w./-]|\\u[0-9a-f]{4})*)(?:\*{1,3})?[ \t]*(?:#[ \t]*)?(?:[:=]{1,2}|#)(?:\*{1,3})?[ \t]*",
    )
    .ok()
});

static BEARER_START_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)(\\[nrtfb]|\\u0020|^|[^A-Za-z0-9_])(Bearer|Basic)[ \t]+").ok()
});

#[derive(Clone, Copy)]
struct KvMatch {
    match_begin: usize,
    key_start: usize,
    key_end: usize,
    val_start: usize,
    is_escaped_json: bool,
    is_quoted_json: bool,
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

fn is_bad_quote_open(bytes: &[u8], key_start: usize) -> bool {
    if key_start < 2 {
        return false;
    }
    let open_q = key_start - 1;
    let prev_b = bytes[open_q - 1];
    let is_py_key_pref = matches!(
        prev_b,
        b'b' | b'B' | b'r' | b'R' | b'u' | b'U' | b'f' | b'F'
    ) && (open_q == 1 || !bytes[open_q - 2].is_ascii_alphanumeric());
    prev_b.is_ascii_alphanumeric() && !is_py_key_pref
}

/// Match `(?:\*{1,3})?[ \t\r\n]*(?:#[ \t]*)?(?:[:=]{1,2}|#)(?:\*{1,3})?[ \t]*` right after a closing quote.
fn parse_kv_sep_after_quote(b: &[u8], pos: usize) -> Option<usize> {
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
    if matches!(b[k], b':' | b'=') {
        k += 1;
        if k < b.len() && matches!(b[k], b':' | b'=') {
            k += 1;
        }
    } else if b[k] == b'#' {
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
    Some(k)
}

/// Collect all sensitive quoted, escaped-quoted, and unquoted KV prefixes across `input` in strict O(N) time.
fn collect_sensitive_kv_matches(input: &str) -> Vec<KvMatch> {
    let b = input.as_bytes();
    let mut matches = Vec::new();

    // Pass 1: single-pass byte scan for quoted (`"..."`, `'...'`) and escaped-quoted (`\"...\"`, `\'...\'`) keys.
    let mut last_unesc_dq: Option<usize> = None;
    let mut last_unesc_sq: Option<usize> = None;
    let mut last_esc_dq: Option<usize> = None;
    let mut last_esc_sq: Option<usize> = None;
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
                        && let Some(val_start) = parse_kv_sep_after_quote(b, i + 1)
                    {
                        let key_str = &input[open_q + 1..i];
                        if is_sensitive_key_name(&unescape_key_escapes(key_str)) {
                            matches.push(KvMatch {
                                match_begin: rewind_leading_stars(b, open_q),
                                key_start: open_q + 1,
                                key_end: i,
                                val_start,
                                is_escaped_json: false,
                                is_quoted_json: true,
                            });
                        }
                    }
                    last_unesc_dq = Some(i);
                    last_esc_dq = None;
                } else {
                    let esc_start = i - 1;
                    if let Some(open_esc) = last_esc_dq
                        && esc_start > open_esc + 2
                        && let Some(val_start) = parse_kv_sep_after_quote(b, i + 1)
                    {
                        let key_str = &input[open_esc + 2..esc_start];
                        if is_sensitive_key_name(&unescape_key_escapes(key_str)) {
                            matches.push(KvMatch {
                                match_begin: rewind_leading_stars(b, open_esc),
                                key_start: open_esc + 2,
                                key_end: esc_start,
                                val_start,
                                is_escaped_json: true,
                                is_quoted_json: false,
                            });
                        }
                    }
                    last_esc_dq = Some(esc_start);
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
                        && let Some(val_start) = parse_kv_sep_after_quote(b, i + 1)
                    {
                        let key_str = &input[open_q + 1..i];
                        if is_sensitive_key_name(&unescape_key_escapes(key_str)) {
                            matches.push(KvMatch {
                                match_begin: rewind_leading_stars(b, open_q),
                                key_start: open_q + 1,
                                key_end: i,
                                val_start,
                                is_escaped_json: false,
                                is_quoted_json: true,
                            });
                        }
                    }
                    last_unesc_sq = Some(i);
                    last_esc_sq = None;
                } else {
                    let esc_start = i - 1;
                    if let Some(open_esc) = last_esc_sq
                        && esc_start > open_esc + 2
                        && let Some(val_start) = parse_kv_sep_after_quote(b, i + 1)
                    {
                        let key_str = &input[open_esc + 2..esc_start];
                        if is_sensitive_key_name(&unescape_key_escapes(key_str)) {
                            matches.push(KvMatch {
                                match_begin: rewind_leading_stars(b, open_esc),
                                key_start: open_esc + 2,
                                key_end: esc_start,
                                val_start,
                                is_escaped_json: true,
                                is_quoted_json: false,
                            });
                        }
                    }
                    last_esc_sq = Some(esc_start);
                }
                bs_run = 0;
            }
            _ => {
                bs_run = 0;
            }
        }
        i += 1;
    }

    // Pass 2: single-pass quote-free unquoted sensitive KV scan.
    if let Some(re) = UNQUOTED_KV_RE.as_ref() {
        let mut cur = 0usize;
        while cur < b.len() {
            let Some(caps) = re.captures_at(input, cur) else {
                break;
            };
            let Some(m) = caps.get(0) else {
                break;
            };
            if let Some(uk) = caps.name("uk") {
                if is_sensitive_key_name(&unescape_key_escapes(uk.as_str())) {
                    matches.push(KvMatch {
                        match_begin: uk.start(),
                        key_start: uk.start(),
                        key_end: uk.end(),
                        val_start: m.end(),
                        is_escaped_json: false,
                        is_quoted_json: false,
                    });
                    cur = m.end();
                } else {
                    cur = m.end().saturating_sub(1).max(uk.end()).max(cur + 1);
                }
            } else {
                cur = m.end().max(cur + 1);
            }
        }
    }

    matches.sort_by_key(|m| (m.match_begin, !m.is_escaped_json && !m.is_quoted_json));
    matches
}

fn is_post_quote_delimiter(b: &[u8], after_idx: usize) -> bool {
    match b.get(after_idx) {
        None => true,
        Some(&c) => matches!(
            c,
            b',' | b';' | b')' | b']' | b'}' | b'&' | b' ' | b'\t' | b'\r' | b'\n'
        ),
    }
}

/// Hoisted per-input amortized-O(1) line index & cache shared across `scrub_secret_kv_and_json`
/// and `scrub_bearer_tokens` so all quote/container/EOL/sensitive-KV lookaheads run in strict O(N)
/// total time across arbitrary 384KB+ single-line and multiline floods (PERF-005).
struct SecretScanCtx {
    scanned_up_to: usize,
    line_start: usize,
    line_indent: usize,
    cached_line: Option<(usize, usize)>,
    dquote_pos: Option<(usize, Vec<usize>)>,
    squote_pos: Option<(usize, Vec<usize>)>,
    kv_matches: Option<Vec<KvMatch>>,
    last_close_cache: [Option<Option<usize>>; 3],
    yaml_next_code_line: Option<(usize, usize)>,
    yaml_next_nonblank_line: Option<(usize, usize)>,
    container_fail_budget: usize,
}

impl SecretScanCtx {
    fn new(b: &[u8], kv_matches: Option<Vec<KvMatch>>) -> Self {
        let mut ind = 0usize;
        while ind < b.len() && matches!(b[ind], b' ' | b'\t') {
            ind += 1;
        }
        Self {
            scanned_up_to: 0,
            line_start: 0,
            line_indent: ind,
            cached_line: None,
            dquote_pos: None,
            squote_pos: None,
            kv_matches,
            last_close_cache: [None; 3],
            yaml_next_code_line: None,
            yaml_next_nonblank_line: None,
            container_fail_budget: b.len().saturating_mul(2).max(65_536),
        }
    }

    fn indent_at(&mut self, b: &[u8], pos: usize) -> usize {
        let end = pos.min(b.len());
        if end < self.scanned_up_to {
            let mut ls = end;
            while ls > 0 && b[ls - 1] != b'\n' {
                ls -= 1;
            }
            let mut ind = 0usize;
            while ls + ind < b.len() && matches!(b[ls + ind], b' ' | b'\t') {
                ind += 1;
            }
            return ind;
        }
        if let Some(rel_nl) = b[self.scanned_up_to..end].iter().rposition(|&c| c == b'\n') {
            self.line_start = self.scanned_up_to + rel_nl + 1;
            let mut ind = 0usize;
            while self.line_start + ind < b.len()
                && matches!(b[self.line_start + ind], b' ' | b'\t')
            {
                ind += 1;
            }
            self.line_indent = ind;
        }
        self.scanned_up_to = end;
        self.line_indent
    }

    fn line_bounds(&mut self, b: &[u8], pos: usize) -> (usize, usize) {
        let p = pos.min(b.len());
        if let Some((ls, eol)) = self.cached_line
            && p >= ls
            && p <= eol
        {
            return (ls, eol);
        }
        let ls = if p >= self.scanned_up_to {
            let _ = self.indent_at(b, p);
            self.line_start
        } else {
            let mut s = p;
            while s > 0 && b[s - 1] != b'\n' {
                s -= 1;
            }
            s
        };
        if let Some((cls, eol)) = self.cached_line
            && cls == ls
        {
            return (cls, eol);
        }
        let eol = scan_to_eol(b, p);
        self.cached_line = Some((ls, eol));
        (ls, eol)
    }

    fn eol_at(&mut self, b: &[u8], pos: usize) -> usize {
        self.line_bounds(b, pos).1
    }

    fn count_unescaped_quotes_to_eol(&mut self, b: &[u8], pos: usize, quote: u8) -> usize {
        let (ls, eol) = self.line_bounds(b, pos);
        if pos >= eol {
            return 0;
        }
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
        if let Some((_, positions)) = slot {
            positions.len() - positions.partition_point(|&p| p < pos)
        } else {
            0
        }
    }

    fn rest_of_line_has_sensitive_kv(&mut self, s: &str, pos: usize) -> bool {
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

    fn next_kv_match_at(&self, match_idx: &mut usize, cursor: usize) -> Option<KvMatch> {
        let list = self.kv_matches.as_deref()?;
        while *match_idx < list.len() && list[*match_idx].match_begin < cursor {
            *match_idx += 1;
        }
        let km = list.get(*match_idx).copied()?;
        *match_idx += 1;
        Some(km)
    }

    fn scan_quoted_value_budgeted(&mut self, s: &str, pos: usize, quote: u8) -> Option<usize> {
        if self.container_fail_budget == 0 {
            return None;
        }
        let res = scan_quoted_value_end(s, pos, quote, self);
        if res.is_none() {
            self.container_fail_budget = self.container_fail_budget.saturating_sub(s.len() - pos);
        }
        res
    }

    /// Scan end of a balanced `{...}`, `[...]`, or `(...)` container value using hoisted cache & budget.
    fn scan_balanced_container_end(
        &mut self,
        s: &str,
        pos: usize,
        escaped_json: bool,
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
        let mut in_esc_dquote = false;
        let mut i = pos;
        while i < b.len() {
            let ch = b[i];
            if in_esc_dquote {
                if ch == b'\\' {
                    let mut bs = 0usize;
                    while i < b.len() && b[i] == b'\\' {
                        bs += 1;
                        i += 1;
                    }
                    if i < b.len() && matches!(b[i], b'"' | b'\'') {
                        if bs % 4 == 1 {
                            in_esc_dquote = false;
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
            if escaped_json && ch == b'\\' && i + 1 < b.len() && matches!(b[i + 1], b'"' | b'\'') {
                in_esc_dquote = true;
                i += 2;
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

    /// Amortized-O(1) skip over contiguous blank (and `#`-comment when `!is_block_scalar`) lines.
    fn skip_yaml_blank_or_comment_lines(
        &mut self,
        b: &[u8],
        start: usize,
        is_block_scalar: bool,
    ) -> usize {
        let slot = if is_block_scalar {
            &mut self.yaml_next_nonblank_line
        } else {
            &mut self.yaml_next_code_line
        };
        if let Some((from, target)) = *slot
            && start >= from
            && start <= target
        {
            return target;
        }
        let mut i = start;
        while i < b.len() {
            let line_start = i;
            while i < b.len() && matches!(b[i], b' ' | b'\t') {
                i += 1;
            }
            let mut line_end = i;
            while line_end < b.len() && !matches!(b[line_end], b'\r' | b'\n') {
                line_end += 1;
            }
            let is_blank_or_comment = line_end == i || (!is_block_scalar && b[i] == b'#');
            if !is_blank_or_comment {
                *slot = Some((start, line_start));
                return line_start;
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
        *slot = Some((start, b.len()));
        b.len()
    }

    fn scan_yaml_indented_body(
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
            let mut line_end = i;
            while line_end < b.len() && !matches!(b[line_end], b'\r' | b'\n') {
                line_end += 1;
            }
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

fn scan_escaped_quote_end(
    s: &str,
    pos: usize,
    quote: u8,
    ctx: &mut SecretScanCtx,
) -> Option<usize> {
    let b = s.as_bytes();
    if pos + 2 > b.len() || b[pos] != b'\\' || b[pos + 1] != quote {
        return None;
    }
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
    let mut i = pos + 2;
    let mut inner_brace_depth = 0usize;
    while i < b.len() {
        if b[i] == b'\n' {
            if inner_brace_depth == 0 && ctx.rest_of_line_has_sensitive_kv(s, i + 1) {
                return Some(if i > pos + 2 && b[i - 1] == b'\r' {
                    i - 1
                } else {
                    i
                });
            }
            i += 1;
            continue;
        }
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
                let bs2_break = bs >= 2
                    && inner_brace_depth == 0
                    && is_post_quote_delimiter(b, i + 1)
                    && ctx.rest_of_line_has_sensitive_kv(s, i + 1);
                if (bs % 4 == 1 && inner_brace_depth == 0 && next_ok) || bs2_break {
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

fn scan_quoted_value_end(s: &str, pos: usize, quote: u8, ctx: &mut SecretScanCtx) -> Option<usize> {
    let b = s.as_bytes();
    if pos >= b.len() || b[pos] != quote {
        return None;
    }
    if pos + 2 < b.len() && b[pos + 1] == quote && b[pos + 2] == quote {
        return scan_triple_quote_end(s, pos, quote);
    }
    let mut i = pos + 1;
    while i < b.len() {
        if b[i] == b'\n' {
            if ctx.rest_of_line_has_sensitive_kv(s, i + 1) {
                return Some(if i > pos && b[i - 1] == b'\r' {
                    i - 1
                } else {
                    i
                });
            }
            i += 1;
            continue;
        }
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

fn scan_wrapped_quote_end(s: &str, pos: usize) -> Option<(usize, &'static str, &'static str)> {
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
        return Some((scan_to_eol(b, pos), "``", ""));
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
    Some((scan_to_eol(s.as_bytes(), pos), open_s, close_s))
}

fn scan_to_eol(b: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < b.len() && !matches!(b[end], b'\r' | b'\n') {
        end += 1;
    }
    end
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

fn detect_py_str_prefix(b: &[u8], pos: usize) -> usize {
    let is_py_p = |c: u8| matches!(c, b'b' | b'B' | b'r' | b'R' | b'u' | b'U' | b'f' | b'F');
    let is_q = |idx: usize| {
        idx < b.len()
            && (matches!(b[idx], b'"' | b'\'')
                || (b[idx] == b'\\' && matches!(b.get(idx + 1), Some(b'"' | b'\''))))
    };
    if pos + 1 < b.len() && is_py_p(b[pos]) && is_q(pos + 1) {
        1
    } else if pos + 2 < b.len() && is_py_p(b[pos]) && is_py_p(b[pos + 1]) && is_q(pos + 2) {
        2
    } else {
        0
    }
}

fn looks_like_closed_vocab_error_rhs(input: &str, pos: usize, ctx: &mut SecretScanCtx) -> bool {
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

fn inner_key_looks_like_secret_value(inner: &str) -> bool {
    let b = inner.as_bytes();
    let mut digits = 0usize;
    while digits < b.len() && b[b.len() - 1 - digits].is_ascii_digit() {
        digits += 1;
    }
    if digits >= 3 {
        return true;
    }
    let low = inner.to_ascii_lowercase();
    low.starts_with("live_")
        || low.contains("_val")
        || low.contains("_live")
        || low.contains("synth_")
}

fn starts_with_next_sensitive_quoted_kv_key(
    input: &str,
    k: usize,
    ctx: &mut SecretScanCtx,
) -> bool {
    let b = input.as_bytes();
    let pref = detect_py_str_prefix(b, k);
    let q_pos = k + pref;
    if q_pos >= b.len() || !matches!(b[q_pos], b'"' | b'\'') {
        return false;
    }
    let quote = b[q_pos];
    let limit = (q_pos + 52).min(b.len());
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
    let Some(q_end) = q_end else {
        return false;
    };
    if q_end < q_pos + 2 || b.get(q_end - 1) != Some(&quote) {
        return false;
    }
    let mut after = q_end;
    while after < b.len() && matches!(b[after], b' ' | b'\t') {
        after += 1;
    }
    if after >= b.len() || b[after] != b':' {
        return false;
    }
    let inner = &input[q_pos + 1..q_end - 1];
    if inner_key_looks_like_secret_value(inner) {
        return false;
    }
    if looks_like_closed_vocab_error_rhs(input, after + 1, ctx) {
        return false;
    }
    inner.len() <= 48
        && inner
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b' ' | b'/'))
        && is_sensitive_key_name(&unescape_key_escapes(inner))
}

fn peek_multiline_same_indent_value(
    input: &str,
    pos: usize,
    ctx: &mut SecretScanCtx,
) -> Option<usize> {
    let b = input.as_bytes();
    if pos >= b.len() || !matches!(b[pos], b'\r' | b'\n') {
        return None;
    }
    let mut k = pos;
    while k < b.len() && matches!(b[k], b'\r' | b'\n' | b' ' | b'\t') {
        k += 1;
    }
    if k >= b.len() || starts_with_next_sensitive_quoted_kv_key(input, k, ctx) {
        return None;
    }
    let starts_structured = matches!(b[k], b'"' | b'\'' | b'{' | b'[' | b'(' | b'`')
        || (b[k] == b'\\' && b.get(k + 1) == Some(&b'"'))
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
    if line_end > k && b[line_end - 1] != b':' && !b[k..head_lim].windows(2).any(|w| w == b": ") {
        return Some(k);
    }
    None
}

/// Scrub `Bearer <val>` and `Basic <val>` including quoted, triple-quoted, Python-prefixed, wrapped,
/// and parenthesized/bracketed multiline container tokens (`Bearer (\n "secret"\n)`).
pub(super) fn scrub_bearer_tokens(input: &str) -> String {
    let Some(re) = BEARER_START_RE.as_ref() else {
        return input.to_string();
    };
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
        if input[val_start..].starts_with("<redacted>") {
            out.push_str("<redacted>");
            cursor = val_start + "<redacted>".len();
            continue;
        }
        if input[val_start..].starts_with("[REDACTED]") {
            out.push_str("[REDACTED]");
            cursor = val_start + "[REDACTED]".len();
            continue;
        }
        let py_pref = detect_py_str_prefix(bytes, val_start);
        if py_pref > 0 {
            let q = val_start + py_pref;
            let end = if bytes[q] == b'\\' && matches!(bytes.get(q + 1), Some(b'"' | b'\'')) {
                scan_escaped_quote_end(input, q, bytes[q + 1], &mut ctx).unwrap_or(bytes.len())
            } else {
                scan_quoted_value_end(input, q, bytes[q], &mut ctx).unwrap_or(bytes.len())
            };
            out.push_str("<redacted>");
            cursor = end;
            continue;
        }
        if val_start + 1 < bytes.len()
            && bytes[val_start] == b'\\'
            && matches!(bytes[val_start + 1], b'"' | b'\'')
        {
            let q = bytes[val_start + 1];
            let end = scan_escaped_quote_end(input, val_start, q, &mut ctx).unwrap_or(bytes.len());
            if q == b'"' {
                out.push_str(r#"\"<redacted>\""#);
            } else {
                out.push_str(r"\'<redacted>\'");
            }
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
        if let Some((end, open, close)) = scan_wrapped_quote_end(input, val_start) {
            out.push_str(open);
            out.push_str("<redacted>");
            out.push_str(close);
            cursor = end;
            continue;
        }
        if matches!(bytes[val_start], b'(' | b'{' | b'[') {
            let end = ctx
                .scan_balanced_container_end(input, val_start, false)
                .unwrap_or_else(|| ctx.eol_at(bytes, val_start));
            out.push_str("<redacted>");
            cursor = end;
            continue;
        }
        let mut end = val_start;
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
            if matches!(bytes[end], b'\'' | b'"' | b',' | b';' | b')' | b'}' | b']') {
                break;
            }
            end += 1;
        }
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
    // Allow Base64 trailing `=`/`==` padding while rejecting `key=val` / `key:val` sibling pairs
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

/// Match 6 (or 8 for EUI-64) space/tab-separated 2-hex-digit MAC octets (`AA BB CC DD EE FF`).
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
    if scan_space_separated_mac_octets(b, 0) == Some(b.len()) {
        return true;
    }
    false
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

fn scan_header_to_eol_or_json_quote(bytes: &[u8], start: usize, inside_json_str: bool) -> usize {
    let mut i = start;
    while i < bytes.len() && !matches!(bytes[i], b'\r' | b'\n') {
        if inside_json_str && bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if inside_json_str && bytes[i] == b'"' {
            break;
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
        let decoded_key = unescape_key_escapes(key_str);
        let trimmed_key = decoded_key.trim();
        let low_key = normalize_policy_key(trimmed_key);
        if !is_sensitive_norm_key(&low_key) {
            continue;
        }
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

        // 1. YAML block scalar (`|`, `|-`, `> # comment`) OR indented YAML list/map (including escaped-quote keys)
        let p_indent = ctx.indent_at(bytes, key_start);
        if (!is_escaped_json || matches!(bytes[val_start], b'\r' | b'\n'))
            && let Some(end) = scan_yaml_multiline_secret_end(input, val_start, p_indent, &mut ctx)
        {
            if matches!(bytes[val_start], b'\r' | b'\n') {
                out.push(' ');
            }
            out.push_str("<redacted>");
            cursor = end;
            continue;
        }

        // 2. Valid RFC 8259 multiline JSON / YAML where value starts on next line at same indent
        if let Some(next_val) = peek_multiline_same_indent_value(input, val_start, &mut ctx) {
            out.push_str(&input[val_start..next_val]);
            val_start = next_val;
        }

        // 2b. Chained sensitive key (`"password": "secret": "val"`): only defer on quoted JSON `:` keys,
        // never on `token="val": expired` or diagnostic value+error pairs.
        let outer_sep_is_colon = input[key_start + key_str.len()..val_start].contains(':');
        if is_quoted_json
            && outer_sep_is_colon
            && starts_with_next_sensitive_quoted_kv_key(input, val_start, &mut ctx)
        {
            cursor = val_start;
            continue;
        }

        let maybe_extend_header = |end_pos: usize, scan_ctx: &mut SecretScanCtx| -> usize {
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
            if k >= bytes.len() || matches!(bytes[k], b'\r' | b'\n' | b'}' | b']') {
                return end_pos;
            }
            if bytes[k] == b',' {
                let mut a = k + 1;
                while a < bytes.len() && matches!(bytes[a], b' ' | b'\t') {
                    a += 1;
                }
                if a < bytes.len()
                    && (matches!(bytes[a], b'"' | b'\'')
                        || (bytes[a] == b'\\' && matches!(bytes.get(a + 1), Some(b'"' | b'\''))))
                {
                    return end_pos;
                }
            }
            scan_ctx.eol_at(bytes, end_pos)
        };

        // 3. Python string prefix (`b'...'`, `r"..."`, `b\"...\"`, `b\'...\'`, `b'''...'''`) on ALL key styles
        let py_pref_len = detect_py_str_prefix(bytes, val_start);
        if py_pref_len > 0 {
            let q_pos = val_start + py_pref_len;
            let end = if bytes[q_pos] == b'\\' && matches!(bytes.get(q_pos + 1), Some(b'"' | b'\''))
            {
                scan_escaped_quote_end(input, q_pos, bytes[q_pos + 1], &mut ctx)
                    .unwrap_or(bytes.len())
            } else {
                scan_quoted_value_end(input, q_pos, bytes[q_pos], &mut ctx).unwrap_or(bytes.len())
            };
            let end = maybe_extend_header(end, &mut ctx);
            if is_escaped_json {
                out.push_str(r#"\"<redacted>\""#);
            } else {
                out.push_str("<redacted>");
            }
            cursor = end;
            continue;
        }

        // 4. Escaped JSON/Python string (`\"...\"` or `\'...\'`) — unclosed scrubs to EOF
        if val_start + 1 < bytes.len()
            && bytes[val_start] == b'\\'
            && matches!(bytes[val_start + 1], b'"' | b'\'')
        {
            let q = bytes[val_start + 1];
            let base = scan_escaped_quote_end(input, val_start, q, &mut ctx).unwrap_or(bytes.len());
            let end = maybe_extend_header(base, &mut ctx);
            if q == b'"' {
                out.push_str(r#"\"<redacted>\""#);
            } else {
                out.push_str(r"\'<redacted>\'");
            }
            cursor = end;
            continue;
        }

        // 5. Standard or triple-quoted string (`"..."`, `'...'`, `"""..."""`, `'''...'''`)
        if matches!(bytes[val_start], b'"' | b'\'') {
            let base_end = scan_quoted_value_end(input, val_start, bytes[val_start], &mut ctx)
                .unwrap_or(bytes.len());
            let mut end = maybe_extend_header(base_end, &mut ctx);
            if is_mac_key && !is_quoted_json && !is_escaped_json {
                end = extend_mac_list_end(input, end);
            }
            if is_quoted_json && end == base_end {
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
        if let Some((base_end, open, close)) = scan_wrapped_quote_end(input, val_start) {
            let end = maybe_extend_header(base_end, &mut ctx);
            if end == base_end {
                out.push_str(open);
                out.push_str("<redacted>");
                out.push_str(close);
            } else {
                out.push_str("<redacted>");
            }
            cursor = end;
            continue;
        }

        // 7. JSON / Python container (`{...}`, `[...]`, `(...)`)
        if matches!(bytes[val_start], b'{' | b'[' | b'(') {
            let balanced_end = ctx.scan_balanced_container_end(input, val_start, is_escaped_json);
            let base_end = balanced_end.unwrap_or_else(|| {
                let eol = ctx.eol_at(bytes, val_start);
                let next_line = if eol < bytes.len() && bytes[eol] == b'\r' {
                    if eol + 1 < bytes.len() && bytes[eol + 1] == b'\n' {
                        eol + 2
                    } else {
                        eol + 1
                    }
                } else if eol < bytes.len() && bytes[eol] == b'\n' {
                    eol + 1
                } else {
                    eol
                };
                if next_line > eol {
                    ctx.scan_yaml_indented_body(input, next_line, p_indent, false)
                        .unwrap_or(eol)
                } else {
                    eol
                }
            });
            let end = maybe_extend_header(base_end, &mut ctx);
            if is_quoted_json && end == base_end {
                out.push_str(r#""<redacted>""#);
            } else if is_escaped_json {
                out.push_str(r#"\"<redacted>\""#);
            } else {
                out.push_str("<redacted>");
            }
            cursor = end;
            continue;
        }

        // 8. Unquoted Authorization/Cookie header values (even when key was quoted like `"Cookie": a=1; b=2`)
        if is_header_like {
            let inside_json_str = !is_quoted_json && !is_escaped_json && {
                let min_p = key_start.saturating_sub(128);
                let mut q = key_start;
                let mut found_json_open = false;
                while q > min_p {
                    q -= 1;
                    if matches!(bytes[q], b'\r' | b'\n') {
                        break;
                    }
                    if bytes[q] == b'"' && !(q > 0 && bytes[q - 1] == b'\\') {
                        let mut p = q;
                        while p > 0 && matches!(bytes[p - 1], b' ' | b'\t') {
                            p -= 1;
                        }
                        if p > 0 && bytes[p - 1] == b':' {
                            found_json_open = true;
                        }
                        break;
                    }
                }
                found_json_open
            };
            let end = scan_header_to_eol_or_json_quote(bytes, val_start, inside_json_str);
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

        if input[val_start..].starts_with("<redacted>") {
            out.push_str("<redacted>");
            cursor = val_start + "<redacted>".len();
            continue;
        }
        let mut end = scan_unquoted_scalar_word(bytes, val_start);
        if end > val_start {
            // Consume two-word scheme/modifier + credential (`Token: Bearer <redacted>`, `Token: Bearer jwt`,
            // `token=AWS4-HMAC-SHA256 cred`, `api_key=prod live_key`) while never swallowing status codes/prose/k=v.
            let first_word = &input[val_start..end];
            let is_auth_scheme = first_word.eq_ignore_ascii_case("bearer")
                || first_word.eq_ignore_ascii_case("basic");
            if !is_mac_key && is_scheme_or_modifier_word(first_word) {
                let mut sp = end;
                while sp < bytes.len() && matches!(bytes[sp], b' ' | b'\t') {
                    sp += 1;
                }
                if sp > end && sp < bytes.len() && !matches!(bytes[sp], b'\r' | b'\n') {
                    if input[sp..].starts_with("<redacted>") {
                        end = sp + "<redacted>".len();
                    } else if input[sp..].starts_with("[REDACTED]") {
                        end = sp + "[REDACTED]".len();
                    } else if is_auth_scheme && matches!(bytes[sp], b'(' | b'{' | b'[') {
                        end = ctx
                            .scan_balanced_container_end(input, sp, false)
                            .unwrap_or_else(|| ctx.eol_at(bytes, sp));
                    } else if matches!(bytes[sp], b'"' | b'\'') {
                        if let Some(q_end) = ctx.scan_quoted_value_budgeted(input, sp, bytes[sp]) {
                            let mut after_q = q_end;
                            while after_q < bytes.len() && matches!(bytes[after_q], b' ' | b'\t') {
                                after_q += 1;
                            }
                            if after_q >= bytes.len() || !matches!(bytes[after_q], b':' | b'=') {
                                end = q_end;
                            }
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
