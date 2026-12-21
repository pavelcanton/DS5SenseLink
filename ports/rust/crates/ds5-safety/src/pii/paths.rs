//! Space-aware Windows/UNC/NT/Volume-GUID/drive-relative/file-URI/env/tilde/POSIX local path scrubber.

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn preceded_by_json_esc(s: &str, pos: usize) -> bool {
    let b = s.as_bytes();
    if pos >= 2 && b[pos - 2] == b'\\' && matches!(b[pos - 1], b'n' | b'r' | b't' | b'f' | b'b') {
        return true;
    }
    pos >= 6
        && b[pos - 6] == b'\\'
        && b[pos - 5] == b'u'
        && b[pos - 4..pos].iter().all(u8::is_ascii_hexdigit)
}

fn consume_optional_volume_guid(s: &str, pos: usize, double_bs: bool) -> usize {
    let tail = &s[pos..];
    if !starts_with_ci(tail, "Volume{") {
        return pos;
    }
    let b = tail.as_bytes();
    let mut k = 7usize;
    while k < b.len() && (b[k].is_ascii_hexdigit() || b[k] == b'-') {
        k += 1;
    }
    if k > 7 && k < b.len() && b[k] == b'}' {
        let after_brace = k + 1;
        if double_bs
            && after_brace + 1 < b.len()
            && b[after_brace] == b'\\'
            && b[after_brace + 1] == b'\\'
        {
            return pos + after_brace + 2;
        }
        if after_brace < b.len() && matches!(b[after_brace], b'\\' | b'/') {
            return pos + after_brace + 1;
        }
        return pos + after_brace;
    }
    pos
}

/// Returns `Some((body_start, double_backslash_mode))` when `s[pos..]` starts a local/UNC/NT/env/tilde/POSIX path.
fn match_path_prefix(s: &str, pos: usize) -> Option<(usize, bool)> {
    if pos >= s.len() || !s.is_char_boundary(pos) {
        return None;
    }
    let tail = &s[pos..];
    let bytes = tail.as_bytes();
    let prev = if pos > 0 {
        Some(s.as_bytes()[pos - 1])
    } else {
        None
    };
    let json_esc = preceded_by_json_esc(s, pos);

    // 1. file:// URI pointing to Windows drive, root path, or RFC 8089 UNC host (`file://host/share/...`)
    if starts_with_ci(tail, "file://") {
        let after = &tail[7..];
        let after_b = after.as_bytes();
        if after_b.len() >= 4
            && after_b[0] == b'/'
            && after_b[1].is_ascii_alphabetic()
            && after_b[2] == b':'
            && matches!(after_b[3], b'/' | b'\\')
        {
            return Some((pos + 11, false));
        }
        if after_b.len() >= 3
            && after_b[0].is_ascii_alphabetic()
            && after_b[1] == b':'
            && matches!(after_b[2], b'/' | b'\\')
        {
            return Some((pos + 10, false));
        }
        if after_b.first() == Some(&b'/') {
            return Some((pos + 8, false));
        }
        let mut k = 0usize;
        let host_lim = after_b.len().min(256);
        while k < host_lim
            && !after_b[k].is_ascii_whitespace()
            && !matches!(
                after_b[k],
                b'\\' | b'/' | b'"' | b'\'' | b',' | b';' | b'<' | b'>' | b'|' | b'?' | b'*'
            )
        {
            k += 1;
        }
        if k > 0 && k < after_b.len() && after_b[k] == b'/' {
            return Some((pos + 7 + k + 1, false));
        }
    }

    // 2. JSON-escaped / double-encoded extended/UNC prefixes (`\\\\?\\`, `\\\\.\\`, `\\\\host\\`, `\\\\\\\\host\\\\`)
    if bytes.len() >= 6
        && bytes[0] == b'\\'
        && bytes[1] == b'\\'
        && bytes[2] == b'\\'
        && bytes[3] == b'\\'
        && !prev.is_some_and(|b| b == b'\\')
    {
        let mut bs_end = 4usize;
        while bs_end < bytes.len() && bs_end < 16 && bytes[bs_end] == b'\\' {
            bs_end += 1;
        }
        if bs_end + 3 <= bytes.len()
            && matches!(bytes[bs_end], b'?' | b'.')
            && bytes[bs_end + 1] == b'\\'
            && bytes[bs_end + 2] == b'\\'
        {
            let mut sep_e = bs_end + 3;
            while sep_e < bytes.len() && bytes[sep_e] == b'\\' {
                sep_e += 1;
            }
            return Some((consume_optional_volume_guid(s, pos + sep_e, true), true));
        }
        let mut k = bs_end;
        while k < bytes.len()
            && !bytes[k].is_ascii_whitespace()
            && !matches!(
                bytes[k],
                b'\\' | b'/' | b'"' | b'\'' | b',' | b';' | b'<' | b'>' | b'|' | b'?' | b'*'
            )
        {
            k += 1;
        }
        if k > bs_end && k + 1 < bytes.len() && bytes[k] == b'\\' && bytes[k + 1] == b'\\' {
            let mut sep_e = k + 2;
            while sep_e < bytes.len() && bytes[sep_e] == b'\\' {
                sep_e += 1;
            }
            return Some((pos + sep_e, true));
        }
    }

    // 2b. JSON-escaped double-backslash NT / root-relative Windows system paths (`\\Device\\`, `\\Users\\`, etc.)
    if bytes.len() >= 6
        && bytes[0] == b'\\'
        && bytes[1] == b'\\'
        && !prev.is_some_and(|b| b == b'\\')
    {
        for root in [
            "\\\\Device\\\\",
            "\\\\SystemRoot\\\\",
            "\\\\Users\\\\",
            "\\\\Windows\\\\",
            "\\\\ProgramData\\\\",
            "\\\\Program Files\\\\",
            "\\\\Program Files (x86)\\\\",
            "\\\\??\\\\",
        ] {
            if starts_with_ci(tail, root) {
                return Some((
                    consume_optional_volume_guid(s, pos + root.len(), true),
                    true,
                ));
            }
        }
    }

    // 3. Win32 extended/device/NT object manager prefix (`\\?\`, `\\.\`, `\??\`, `//?/`, `//./`, `/??/`)
    if bytes.len() >= 4
        && ((bytes[0] == b'\\'
            && ((bytes[1] == b'\\' && matches!(bytes[2], b'?' | b'.') && bytes[3] == b'\\')
                || (bytes[1] == b'?' && bytes[2] == b'?' && bytes[3] == b'\\')))
            || (bytes[0] == b'/'
                && !prev.is_some_and(|b| b == b':')
                && ((bytes[1] == b'/' && matches!(bytes[2], b'?' | b'.') && bytes[3] == b'/')
                    || (bytes[1] == b'?' && bytes[2] == b'?' && bytes[3] == b'/'))))
    {
        return Some((consume_optional_volume_guid(s, pos + 4, false), false));
    }

    // 4-5. Standard, forward-slash, or mixed-slash UNC path (`\\host\`, `//host/`, `\/host\`, `/\host\`),
    // guarding against JSON-escaped URLs (`https:\/\/example.com\/api`) and JSON `\uXXXX` escapes (`\\u0073ecret\\`)!
    let json_escaped_url_slash = bytes.len() >= 4
        && bytes[0] == b'\\'
        && bytes[1] == b'/'
        && bytes[2] == b'\\'
        && bytes[3] == b'/';
    let json_escaped_unicode_bs = bytes.len() >= 7
        && bytes[0] == b'\\'
        && bytes[1] == b'\\'
        && bytes[2] == b'u'
        && bytes[3..7].iter().all(u8::is_ascii_hexdigit);
    let mixed_bs_slash_after_word = bytes.len() >= 2
        && bytes[0] == b'\\'
        && bytes[1] == b'/'
        && prev
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'));
    if bytes.len() >= 4
        && !json_escaped_url_slash
        && !json_escaped_unicode_bs
        && !mixed_bs_slash_after_word
        && matches!(bytes[0], b'\\' | b'/')
        && matches!(bytes[1], b'\\' | b'/')
        && !prev.is_some_and(|b| {
            b == b':'
                || (bytes[0] == b'\\' && (b == b'\\' || b == b'/'))
                || (bytes[0] == b'/' && (b == b'/' || b == b'\\'))
        })
    {
        let mut k = 2usize;
        while k < bytes.len()
            && !bytes[k].is_ascii_whitespace()
            && !matches!(
                bytes[k],
                b'\\' | b'/' | b'"' | b'\'' | b',' | b';' | b'<' | b'>' | b'|' | b'?' | b'*'
            )
        {
            k += 1;
        }
        if k > 2 && k < bytes.len() && matches!(bytes[k], b'\\' | b'/') {
            return Some((pos + k + 1, false));
        }
    }

    // 6. NT kernel / root-relative Windows system paths (`\Device\`, `\SystemRoot\`, `\Users\`, ...)
    if bytes.first() == Some(&b'\\')
        && (json_esc || !prev.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'\\'))
    {
        for root in [
            "\\Device\\",
            "\\SystemRoot\\",
            "\\Users\\",
            "\\Windows\\",
            "\\ProgramData\\",
            "\\Program Files\\",
            "\\Program Files (x86)\\",
        ] {
            if starts_with_ci(tail, root) {
                return Some((pos + root.len(), false));
            }
        }
    }

    // 7. Windows drive path `[A-Za-z]:\\` (JSON-escaped), `[A-Za-z]:\` / `[A-Za-z]:/`, or drive-relative `[A-Za-z]:dir\...`
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (json_esc || !prev.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_'))
    {
        if matches!(bytes[2], b'\\' | b'/') {
            if bytes.len() >= 4 && bytes[2] == b'\\' && bytes[3] == b'\\' {
                return Some((pos + 4, true));
            }
            return Some((pos + 3, false));
        }
        let mut k = 2usize;
        while k < bytes.len()
            && !bytes[k].is_ascii_whitespace()
            && !matches!(
                bytes[k],
                b'\\' | b'/' | b'"' | b'\'' | b',' | b';' | b':' | b'<' | b'>' | b'|' | b'?' | b'*'
            )
        {
            k += 1;
        }
        if k > 2 && k < bytes.len() && matches!(bytes[k], b'\\' | b'/') {
            if bytes[k] == b'\\' && bytes.get(k + 1) == Some(&b'\\') {
                return Some((pos + k + 2, true));
            }
            return Some((pos + k + 1, false));
        }
    }

    // 8. %ENV_VAR%\ or %ENV_VAR%/ (including JSON-escaped %ENV%\\)
    if bytes.first() == Some(&b'%') {
        let mut k = 1usize;
        if k < bytes.len() && (bytes[k].is_ascii_alphabetic() || bytes[k] == b'_') {
            k += 1;
            while k < bytes.len()
                && k <= 33
                && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'(' | b')'))
            {
                k += 1;
            }
            if k + 1 < bytes.len() && bytes[k] == b'%' && matches!(bytes[k + 1], b'\\' | b'/') {
                if k + 2 < bytes.len() && bytes[k + 1] == b'\\' && bytes[k + 2] == b'\\' {
                    return Some((pos + k + 3, true));
                }
                return Some((pos + k + 2, false));
            }
        }
    }

    // 9. Home tilde path ~/ or ~\ (allowed inside quotes & after JSON escapes)
    if bytes.len() >= 2
        && bytes[0] == b'~'
        && matches!(bytes[1], b'/' | b'\\')
        && (json_esc
            || prev.is_none_or(|b| {
                b.is_ascii_whitespace()
                    || matches!(b, b'(' | b'[' | b'=' | b',' | b':' | b'"' | b'\'')
            }))
    {
        if bytes.len() >= 3 && bytes[1] == b'\\' && bytes[2] == b'\\' {
            return Some((pos + 3, true));
        }
        return Some((pos + 2, false));
    }

    // 10. POSIX user/device paths /Users/, /home/, /Device/, /mnt/<drive>/
    if bytes.first() == Some(&b'/')
        && (json_esc
            || prev.is_none_or(|b| {
                b.is_ascii_whitespace()
                    || matches!(b, b'(' | b'[' | b'=' | b',' | b':' | b'"' | b'\'')
            }))
    {
        for root in ["/Users/", "/home/", "/Device/"] {
            if starts_with_ci(tail, root) {
                return Some((pos + root.len(), false));
            }
        }
        if bytes.len() >= 7
            && starts_with_ci(tail, "/mnt/")
            && bytes[5].is_ascii_alphabetic()
            && bytes[6] == b'/'
        {
            return Some((pos + 7, false));
        }
    }

    None
}

fn is_prose_stopword(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "and"
            | "or"
            | "is"
            | "was"
            | "are"
            | "were"
            | "has"
            | "have"
            | "in"
            | "on"
            | "at"
            | "to"
            | "for"
            | "from"
            | "with"
            | "by"
            | "not"
            | "of"
            | "the"
            | "as"
            | "if"
            | "when"
            | "now"
            | "end"
            | "done"
            | "ok"
            | "failed"
            | "missing"
            | "denied"
            | "locked"
            | "corrupt"
            | "invalid"
            | "empty"
            | "exists"
            | "moved"
            | "deleted"
            | "opened"
            | "closed"
            | "connected"
            | "disconnected"
            | "quoted"
            | "unc"
            | "env"
            | "tilde"
            | "path"
            | "и"
            | "или"
            | "не"
            | "в"
            | "на"
            | "с"
            | "по"
            | "из"
            | "к"
            | "от"
            | "для"
            | "был"
            | "была"
            | "было"
    )
}

fn is_title_connector(word: &str) -> bool {
    matches!(
        word.to_ascii_lowercase().as_str(),
        "of" | "the"
            | "and"
            | "for"
            | "in"
            | "on"
            | "at"
            | "to"
            | "from"
            | "with"
            | "by"
            | "и"
            | "в"
            | "на"
            | "с"
            | "по"
            | "из"
            | "к"
            | "от"
            | "для"
    )
}

fn looks_like_file_with_ext(token: &str) -> bool {
    let Some(dot) = token.rfind('.') else {
        return false;
    };
    let stem = &token[..dot];
    let ext = &token[dot + 1..];
    if stem.is_empty() || ext.is_empty() || ext.len() > 8 {
        return false;
    }
    ext.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && ext.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn has_upcoming_dir_sep(s: &str, start: usize, double_bs: bool, json_esc_ctx: bool) -> bool {
    let bytes = s.as_bytes();
    let mut k = start;
    let limit = (start + 256).min(bytes.len());
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut commas_seen = 0usize;
    while k < limit {
        let b = bytes[k];
        if b == b'\\' {
            if k + 1 < bytes.len() && bytes[k + 1] == b'"' {
                return false;
            }
            if k + 1 < bytes.len() && bytes[k + 1] == b'\\' {
                return double_bs;
            }
            if (double_bs || json_esc_ctx)
                && k + 1 < bytes.len()
                && matches!(bytes[k + 1], b'n' | b'r' | b't')
            {
                return false;
            }
            return true;
        }
        if b == b'/' {
            if k + 1 < bytes.len() && bytes[k + 1] == b'/' {
                return false;
            }
            return true;
        }
        if b == b'(' {
            paren_depth += 1;
            k += 1;
            continue;
        }
        if b == b')' {
            if paren_depth == 0 {
                return false;
            }
            paren_depth -= 1;
            k += 1;
            continue;
        }
        if b == b'[' {
            bracket_depth += 1;
            k += 1;
            continue;
        }
        if b == b']' {
            if bracket_depth == 0 {
                return false;
            }
            bracket_depth -= 1;
            k += 1;
            continue;
        }
        if b == b',' {
            if paren_depth == 0 && bracket_depth == 0 {
                commas_seen += 1;
                if commas_seen > 1 {
                    return false;
                }
                let mut after_c = k + 1;
                while after_c < bytes.len() && matches!(bytes[after_c], b' ' | b'\t') {
                    after_c += 1;
                }
                if after_c < bytes.len() && match_path_prefix(s, after_c).is_some() {
                    return false;
                }
            }
            k += 1;
            continue;
        }
        if matches!(
            b,
            b'\r'
                | b'\n'
                | b'"'
                | b';'
                | b':'
                | b'<'
                | b'>'
                | b'|'
                | b'?'
                | b'*'
                | b'{'
                | b'}'
                | b'='
        ) {
            return false;
        }
        if k > start && matches!(bytes[k - 1], b' ' | b'\t') && match_path_prefix(s, k).is_some() {
            return false;
        }
        let ch_len = s[k..].chars().next().map_or(1, char::len_utf8);
        k += ch_len;
    }
    false
}

fn has_upcoming_file_ext(s: &str, start: usize) -> bool {
    let bytes = s.as_bytes();
    let mut k = start;
    let mut words = 0usize;
    while k < bytes.len() && words < 6 {
        while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
            k += 1;
        }
        if k >= bytes.len() || match_path_prefix(s, k).is_some() {
            return false;
        }
        let w_start = k;
        while k < bytes.len()
            && !bytes[k].is_ascii_whitespace()
            && !matches!(
                bytes[k],
                b'\\'
                    | b'/'
                    | b'"'
                    | b'\''
                    | b','
                    | b';'
                    | b'<'
                    | b'>'
                    | b'|'
                    | b'?'
                    | b'*'
                    | b'{'
                    | b'}'
                    | b'='
            )
        {
            k += 1;
        }
        if k == w_start {
            return false;
        }
        let word = &s[w_start..k];
        if looks_like_file_with_ext(word) {
            return true;
        }
        if k < bytes.len() && !matches!(bytes[k], b' ' | b'\t') {
            return false;
        }
        words += 1;
    }
    false
}

fn next_word_starts_uppercase(s: &str, after_pos: usize) -> bool {
    let bytes = s.as_bytes();
    let mut k = after_pos;
    while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
        k += 1;
    }
    if k >= bytes.len() || match_path_prefix(s, k).is_some() {
        return false;
    }
    s[k..].chars().next().is_some_and(char::is_uppercase)
}

fn starts_space_separated_secret_key(s: &str, pos: usize) -> bool {
    let tail = &s[pos..];
    for prefix in [
        "mac address:",
        "mac address=",
        "mac addr:",
        "mac addr=",
        "api key:",
        "api key=",
        "private key:",
        "private key=",
        "serial number:",
        "serial number=",
        "serial num:",
        "serial no:",
    ] {
        if starts_with_ci(tail, prefix) {
            return true;
        }
    }
    false
}

fn scan_path_body_end(s: &str, body_start: usize, double_bs: bool, json_esc_ctx: bool) -> usize {
    let bytes = s.as_bytes();
    let mut i = body_start;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut spaces_in_seg = 0usize;
    let mut seg_start = body_start;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                break;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                if double_bs {
                    let mut bs_e = i + 2;
                    while bs_e < bytes.len() && bytes[bs_e] == b'\\' {
                        bs_e += 1;
                    }
                    i = bs_e;
                    spaces_in_seg = 0;
                    seg_start = i;
                    continue;
                }
                break;
            }
            if i + 1 < bytes.len()
                && matches!(bytes[i + 1], b'n' | b'r' | b't' | b'u')
                && (bytes[i + 1] != b'u'
                    || (i + 6 <= bytes.len()
                        && bytes[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit)))
                && (double_bs || json_esc_ctx || match_path_prefix(s, i + 2).is_some())
            {
                break;
            }
            i += 1;
            spaces_in_seg = 0;
            seg_start = i;
            continue;
        }
        if b == b'/' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            i += 1;
            spaces_in_seg = 0;
            seg_start = i;
            continue;
        }
        if b == b',' {
            if paren_depth > 0 || bracket_depth > 0 {
                i += 1;
                continue;
            }
            let mut after_c = i + 1;
            while after_c < bytes.len() && matches!(bytes[after_c], b' ' | b'\t') {
                after_c += 1;
            }
            if after_c < bytes.len()
                && match_path_prefix(s, after_c).is_none()
                && !starts_space_separated_secret_key(s, after_c)
                && has_upcoming_dir_sep(s, after_c, double_bs, json_esc_ctx)
            {
                i += 1;
                continue;
            }
            break;
        }
        if matches!(
            b,
            b'\r' | b'\n' | b'"' | b';' | b'<' | b'>' | b'|' | b'?' | b'*' | b'{' | b'}'
        ) {
            break;
        }
        if b == b'\'' {
            let prev_ok = s[..i]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric);
            let next_ok = s[i + 1..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == ' ' || c == '\\' || c == '/');
            if prev_ok && next_ok {
                i += 1;
                continue;
            }
            break;
        }
        if b == b'(' {
            paren_depth += 1;
            i += 1;
            continue;
        }
        if b == b')' {
            if paren_depth == 0 {
                break;
            }
            paren_depth -= 1;
            i += 1;
            continue;
        }
        if b == b'[' {
            bracket_depth += 1;
            i += 1;
            continue;
        }
        if b == b']' {
            if bracket_depth == 0 {
                break;
            }
            bracket_depth -= 1;
            i += 1;
            continue;
        }
        if b == b' ' || b == b'\t' {
            let mut next = i;
            while next < bytes.len() && matches!(bytes[next], b' ' | b'\t') {
                next += 1;
            }
            if next >= bytes.len() {
                break;
            }
            if match_path_prefix(s, next).is_some() || starts_space_separated_secret_key(s, next) {
                break;
            }
            if has_upcoming_dir_sep(s, next, double_bs, json_esc_ctx) {
                if spaces_in_seg >= 16 {
                    break;
                }
                spaces_in_seg += 1;
                i = next;
                continue;
            }
            let cur_seg = &s[seg_start..i];
            if looks_like_file_with_ext(cur_seg) {
                break;
            }
            if spaces_in_seg >= 8 {
                break;
            }
            let mut w_end = next;
            while w_end < bytes.len()
                && !bytes[w_end].is_ascii_whitespace()
                && !matches!(
                    bytes[w_end],
                    b'\\'
                        | b'/'
                        | b'"'
                        | b'\''
                        | b','
                        | b';'
                        | b'<'
                        | b'>'
                        | b'|'
                        | b'?'
                        | b'*'
                        | b'{'
                        | b'}'
                )
            {
                w_end += 1;
            }
            let next_word = &s[next..w_end];
            if next_word.is_empty()
                || next_word.contains('=')
                || (next_word.contains(':') && !next_word.starts_with('('))
            {
                break;
            }
            if !has_upcoming_file_ext(s, next) && is_prose_stopword(next_word) {
                let title_cont =
                    is_title_connector(next_word) && next_word_starts_uppercase(s, w_end);
                if !title_cont {
                    break;
                }
            }
            spaces_in_seg += 1;
            i = next;
            continue;
        }
        let ch_len = s[i..].chars().next().map_or(1, char::len_utf8);
        i += ch_len;
    }

    while i > body_start && matches!(bytes[i - 1], b'.' | b':') {
        i -= 1;
    }
    i
}

/// Match a local path starting right at `input[pos..]` and return its scanned end byte offset.
pub(super) fn match_local_path_end(input: &str, pos: usize) -> Option<usize> {
    let (body_start, double_bs) = match_path_prefix(input, pos)?;
    let json_esc_ctx = preceded_by_json_esc(input, pos)
        && (double_bs || input.as_bytes().get(body_start.saturating_sub(1)) == Some(&b'/'));
    Some(scan_path_body_end(
        input,
        body_start,
        double_bs,
        json_esc_ctx,
    ))
}

pub(super) fn scrub_local_paths(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut no_close_dquote_until = 0usize;
    let mut no_close_squote_until = 0usize;

    while i < bytes.len() {
        if matches!(bytes[i], b'"' | b'\'') {
            let quote = bytes[i];
            let no_close_until = if quote == b'"' {
                no_close_dquote_until
            } else {
                no_close_squote_until
            };
            if i >= no_close_until
                && i + 1 < bytes.len()
                && match_path_prefix(input, i + 1).is_some()
            {
                let mut end_q = i + 1;
                while end_q < bytes.len() && !matches!(bytes[end_q], b'\r' | b'\n') {
                    if bytes[end_q] == quote {
                        if quote == b'\'' {
                            let prev_al = input[..end_q]
                                .chars()
                                .next_back()
                                .is_some_and(char::is_alphanumeric);
                            let next_al = input[end_q + 1..]
                                .chars()
                                .next()
                                .is_some_and(char::is_alphanumeric);
                            if prev_al && next_al {
                                end_q += 1;
                                continue;
                            }
                        }
                        break;
                    }
                    end_q += 1;
                }
                if end_q < bytes.len() && bytes[end_q] == quote {
                    out.push(quote as char);
                    out.push_str("<path>");
                    out.push(quote as char);
                    i = end_q + 1;
                    continue;
                }
                if quote == b'"' {
                    no_close_dquote_until = end_q;
                } else {
                    no_close_squote_until = end_q;
                }
            }
        }
        if let Some((body_start, double_bs)) = match_path_prefix(input, i) {
            let json_esc_ctx = preceded_by_json_esc(input, i)
                && (double_bs || bytes.get(body_start.saturating_sub(1)) == Some(&b'/'));
            let end = scan_path_body_end(input, body_start, double_bs, json_esc_ctx);
            out.push_str("<path>");
            i = end;
            continue;
        }
        let ch_len = input[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&input[i..i + ch_len]);
        i += ch_len;
    }

    out
}
