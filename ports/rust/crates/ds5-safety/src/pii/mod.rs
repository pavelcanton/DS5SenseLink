//! Zero-PII text and JSON scrubber stripping paths, usernames, MACs, serials, IPs, and tokens.

mod key_policy;
mod net_tokens;
mod obf;
mod paths;
mod secrets;
mod secrets_scan;

use std::sync::{Arc, LazyLock, RwLock};

use regex::Regex;
use serde_json::{Map, Value};

use self::key_policy::is_sensitive_json_key;
use self::net_tokens::{scrub_ipv4_tokens, scrub_ipv6_tokens, scrub_url_userinfo};
use self::obf::{JSON_WS_OR_DELIM_U_ESC, strip_ansi_preserving_boundaries};
use self::paths::scrub_local_paths;
use self::secrets::{scrub_bearer_tokens, scrub_secret_kv_and_json};

const MAX_SCRUB_DEPTH: usize = 32;
const MAX_SCRUB_NODES: usize = 4096;

// Complete or truncated RFC 7468 PEM key/certificate blocks (supports hyphens/dots in labels, SEC-005).
static PEM_BLOCK_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?s)-----BEGIN [A-Z0-9 .#/-]{2,64}-----(?:.*?-----END [A-Z0-9 .#/-]{2,64}-----|.*)",
    )
    .ok()
});

static EMAIL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"((?:\\\\)+|\\[nrtfb]|{JSON_WS_OR_DELIM_U_ESC}|^|[^\p{{L}}\p{{N}}._%+\\-])[\p{{L}}\p{{N}}._%+-]+@[\p{{L}}\p{{N}}.-]+\.(?:xn--[A-Za-z0-9-]{{2,}}|[\p{{L}}]{{2,}})"
    ))
    .ok()
});

static KNOWN_TOKEN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"((?:\\\\)+|\\[nrtfb]|{JSON_WS_OR_DELIM_U_ESC}|^|[^A-Za-z0-9_\\-])(?:(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{{4,}}|sk-[A-Za-z0-9_-]{{6,}})\b"
    ))
    .ok()
});

static HEADER_SECRET_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)(((?:\\\\)+|\\[nrtfb]|{JSON_WS_OR_DELIM_U_ESC}|^|[\r\n \t;,])(?:proxy-authorization|authorization|set-cookie|cookie)[ \t]*[:=][ \t]*)([^\r\n]+)"
    ))
    .ok()
});

static MAC_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"((?:\\\\)+|\\[nrtfb]|{JSON_WS_OR_DELIM_U_ESC}|^|[^0-9A-Fa-f_\\])(?:[0-9A-Fa-f]{{2}}(?:[:-][0-9A-Fa-f]{{2}}){{5}}|(?:[0-9A-Fa-f]{{4}}\.){{2}}[0-9A-Fa-f]{{4}})\b"
    ))
    .ok()
});

static HWID_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)((?:\\\\)+|\\[nrtfb]|{JSON_WS_OR_DELIM_U_ESC}|^|[^A-Za-z0-9_\\])(?:BTH(?:ENUM|HFENUM|LE(?:DEVICE)?|MODEM)?|HID|USB|SWD|HDAUDIO)[\\#][^\s,;)'\x22]+"
    ))
    .ok()
});

static WASAPI_ID_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\{[0-9.]+\}\.\{[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}\}").ok()
});

fn replace_opt(re: &LazyLock<Option<Regex>>, text: String, rep: &str) -> String {
    match re.as_ref() {
        Some(r) => r.replace_all(&text, rep).into_owned(),
        None => text,
    }
}

#[derive(Clone, PartialEq, Eq)]
struct EnvIdentitySnapshot {
    userprofile: Option<String>,
    home: Option<String>,
    username: Option<String>,
    computername: Option<String>,
    userdomain: Option<String>,
}

impl EnvIdentitySnapshot {
    fn read_current() -> Self {
        Self {
            userprofile: std::env::var("USERPROFILE").ok(),
            home: std::env::var("HOME").ok(),
            username: std::env::var("USERNAME").ok(),
            computername: std::env::var("COMPUTERNAME").ok(),
            userdomain: std::env::var("USERDOMAIN").ok(),
        }
    }
}

struct CompiledEnvRule {
    re: Regex,
    placeholder: &'static str,
    require_non_alnum_boundary: bool,
}

/// Cached local OS-environment identity regex set keyed by live environment values (`PERF-002`)
/// with non-alphanumeric boundary matching so underscore-adjacent `USERNAME` tokens redact (`SEC-005`).
struct EnvIdentityRules {
    rules: Vec<CompiledEnvRule>,
}

type CachedEnvRulesEntry = (EnvIdentitySnapshot, Arc<EnvIdentityRules>);

static ENV_RULES_CACHE: LazyLock<RwLock<Option<CachedEnvRulesEntry>>> =
    LazyLock::new(|| RwLock::new(None));

impl EnvIdentityRules {
    fn build(snap: &EnvIdentitySnapshot) -> Self {
        let mut rules = Vec::new();
        let mut seen_paths: Vec<String> = Vec::new();
        for opt_val in [&snap.userprofile, &snap.home] {
            if let Some(val) = opt_val
                && val.len() >= 3
            {
                for variant in [val.clone(), val.replace('\\', "/")] {
                    if !seen_paths
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(&variant))
                        && let Ok(re) = Regex::new(&format!(r"(?i){}", regex::escape(&variant)))
                    {
                        seen_paths.push(variant);
                        rules.push(CompiledEnvRule {
                            re,
                            placeholder: "<path>",
                            require_non_alnum_boundary: false,
                        });
                    }
                }
            }
        }
        let mut seen_names: Vec<(String, &'static str)> = Vec::new();
        for (opt_val, placeholder) in [
            (&snap.username, "<user>"),
            (&snap.computername, "<host>"),
            (&snap.userdomain, "<host>"),
        ] {
            if let Some(val) = opt_val
                && val.len() >= 3
                && !seen_names
                    .iter()
                    .any(|(s, _)| s.eq_ignore_ascii_case(val))
                && let Ok(re) = Regex::new(&format!(r"(?i){}", regex::escape(val)))
            {
                seen_names.push((val.clone(), placeholder));
                rules.push(CompiledEnvRule {
                    re,
                    placeholder,
                    require_non_alnum_boundary: true,
                });
            }
        }
        Self { rules }
    }

    fn cached() -> Arc<Self> {
        let snap = EnvIdentitySnapshot::read_current();
        {
            let guard = ENV_RULES_CACHE
                .read()
                .unwrap_or_else(|poison| poison.into_inner());
            if let Some((cached_snap, rules)) = guard.as_ref()
                && *cached_snap == snap
            {
                return Arc::clone(rules);
            }
        }
        let built = Arc::new(Self::build(&snap));
        let mut wguard = ENV_RULES_CACHE
            .write()
            .unwrap_or_else(|poison| poison.into_inner());
        *wguard = Some((snap, Arc::clone(&built)));
        built
    }

    fn apply(&self, mut text: String) -> String {
        for rule in &self.rules {
            if !rule.require_non_alnum_boundary {
                text = rule.re.replace_all(&text, rule.placeholder).into_owned();
                continue;
            }
            if !rule.re.is_match(&text) {
                continue;
            }
            let mut out = String::with_capacity(text.len());
            let mut last = 0usize;
            for m in rule.re.find_iter(&text) {
                let prev_alnum = text[..m.start()]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_alphanumeric);
                let next_alnum = text[m.end()..]
                    .chars()
                    .next()
                    .is_some_and(char::is_alphanumeric);
                if !prev_alnum && !next_alnum {
                    out.push_str(&text[last..m.start()]);
                    out.push_str(rule.placeholder);
                    last = m.end();
                }
            }
            if last > 0 {
                out.push_str(&text[last..]);
                text = out;
            }
        }
        text
    }
}

fn starts_with_json_close_quote_delim(tail: &str) -> bool {
    let tb = tail.as_bytes();
    let mut bs = 0usize;
    while bs < tb.len() && tb[bs] == b'\\' {
        bs += 1;
    }
    if tb.get(bs) != Some(&b'"') || (bs > 0 && bs.is_multiple_of(2)) {
        return false;
    }
    tb.get(bs + 1)
        .is_none_or(|&b| matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\\' | b'"'))
}

fn scrub_unredacted_headers(text: String) -> String {
    let Some(re) = HEADER_SECRET_RE.as_ref() else {
        return text;
    };
    re.replace_all(&text, |caps: &regex::Captures<'_>| {
        let prefix = caps.get(1).map_or("", |m| m.as_str());
        let val = caps.get(3).map_or("", |m| m.as_str());
        let rest = val
            .strip_prefix("<redacted>")
            .or_else(|| val.strip_prefix("[REDACTED]"));
        if let Some(tail) = rest
            && (tail
                .bytes()
                .all(|b| matches!(b, b'"' | b'\'' | b'}' | b']' | b')' | b',' | b' ' | b'\t'))
                || starts_with_json_close_quote_delim(tail))
        {
            return format!("{prefix}{val}");
        }
        format!("{prefix}<redacted>")
    })
    .into_owned()
}

fn scrub_pii_with_rules(input: &str, env_rules: &EnvIdentityRules) -> String {
    let mut s = strip_ansi_preserving_boundaries(input);
    if s.contains("-----") {
        s = replace_opt(&PEM_BLOCK_RE, s, "<redacted>");
    }
    if s.contains(':') {
        s = scrub_url_userinfo(&s);
    }
    if s.contains(['_', '-']) {
        s = replace_opt(&KNOWN_TOKEN_RE, s, "$1<redacted>");
    }
    if s.contains('{') {
        s = replace_opt(&WASAPI_ID_RE, s, "<audio-endpoint>");
    }
    if s.contains(['\\', '#']) {
        s = replace_opt(&HWID_RE, s, "$1<hwid>");
    }
    if s.contains([' ', '\t']) {
        s = scrub_bearer_tokens(&s);
    }
    if s.contains([':', '=', '#']) {
        s = scrub_secret_kv_and_json(&s);
        s = scrub_unredacted_headers(s);
    }
    if s.contains(['\\', '/']) {
        s = scrub_local_paths(&s);
    }
    if s.contains('@') {
        s = replace_opt(&EMAIL_RE, s, "$1<email>");
    }
    if s.contains([':', '-', '.']) {
        s = replace_opt(&MAC_RE, s, "$1<mac>");
    }
    s = env_rules.apply(s);
    if s.contains(':') {
        s = scrub_ipv6_tokens(&s);
    }
    if s.contains('.') {
        s = scrub_ipv4_tokens(&s);
    }
    s
}

const MAX_NESTED_JSON_STRING_UNWIND_DEPTH: usize = 6;
const MAX_NESTED_JSON_STRING_PARSE_BYTES: usize = 262_144;

/// When a JSON string value itself embeds a valid serialized JSON object or array
/// (e.g. `{"outer": "{\"a_url\":\"https://alice:pw@example.com\",\"sib\":\"keep\"}"}`),
/// decode -> structurally scrub via `scrub_json_rec` -> re-serialize so arbitrary multi-level
/// JSON-in-JSON payloads preserve 100% RFC 8259 syntax and sibling fields (`SEC-007/008/009`).
fn try_scrub_embedded_json_text(
    s: &str,
    unwind_depth: usize,
    budget: &mut usize,
    env_rules: &EnvIdentityRules,
) -> Option<String> {
    if unwind_depth >= MAX_NESTED_JSON_STRING_UNWIND_DEPTH
        || *budget == 0
        || s.len() < 2
        || s.len() > MAX_NESTED_JSON_STRING_PARSE_BYTES
    {
        return None;
    }
    let trimmed = s.trim_ascii();
    let looks_json_container = (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'));
    if !looks_json_container {
        return None;
    }
    let parsed: Value = serde_json::from_str(trimmed).ok()?;
    let scrubbed = scrub_json_rec_inner(&parsed, 0, unwind_depth + 1, budget, env_rules);
    serde_json::to_string(&scrubbed).ok()
}

fn scrub_string_leaf(
    s: &str,
    unwind_depth: usize,
    budget: &mut usize,
    env_rules: &EnvIdentityRules,
) -> String {
    if let Some(unwound) = try_scrub_embedded_json_text(s, unwind_depth, budget, env_rules) {
        return unwound;
    }
    scrub_pii_with_rules(s, env_rules)
}

fn contains_embedded_json_container(s: &str) -> bool {
    s.contains(r#"{\""#) || s.contains(r#"[\""#)
}

/// Scrub all local paths, usernames, hostnames, emails, MACs, hardware IDs, IPs, and secrets.
pub fn scrub_pii(input: &str) -> String {
    let env_rules = EnvIdentityRules::cached();
    // If `input` is a valid JSON container containing an embedded serialized JSON object/array
    // (`{\"...` or `[\"...`), structurally unwind those nested JSON string blobs before running
    // flat-text scrubbing so multi-level quote parity and sibling non-PII JSON fields stay 100%
    // intact while preserving raw single-level JSON escape representation (`SEC-007/008/009`).
    if input.len() <= MAX_NESTED_JSON_STRING_PARSE_BYTES && contains_embedded_json_container(input) {
        let trimmed = input.trim_ascii();
        if ((trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']')))
            && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
        {
            let mut budget = MAX_SCRUB_NODES;
            let scrubbed = scrub_json_rec_inner(&parsed, 0, 1, &mut budget, &env_rules);
            if budget > 0
                && let Ok(serialized) = serde_json::to_string(&scrubbed)
            {
                return serialized;
            }
        }
    }
    scrub_pii_with_rules(input, &env_rules)
}

/// Sanitize audio/WASAPI error text (MMDevice GUIDs & PnP IDs redacted before Windows paths, BUG-024).
pub fn sanitize_audio_error(input: &str) -> String {
    scrub_pii(input)
}

fn scrub_json_rec_inner(
    val: &Value,
    depth: usize,
    unwind_depth: usize,
    budget: &mut usize,
    env_rules: &EnvIdentityRules,
) -> Value {
    if depth > MAX_SCRUB_DEPTH || *budget == 0 {
        return Value::String("<truncated>".to_string());
    }
    *budget = budget.saturating_sub(1);
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) => val.clone(),
        Value::String(s) => Value::String(scrub_string_leaf(s, unwind_depth, budget, env_rules)),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len().min((*budget).min(256) + 1));
            for item in items {
                if *budget == 0 {
                    out.push(Value::String("<truncated>".to_string()));
                    break;
                }
                out.push(scrub_json_rec_inner(
                    item,
                    depth + 1,
                    unwind_depth,
                    budget,
                    env_rules,
                ));
            }
            Value::Array(out)
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len().min((*budget).min(256) + 1));
            for (k, v) in map {
                if *budget == 0 {
                    out.insert(
                        "<truncated>".to_string(),
                        Value::String("<truncated>".to_string()),
                    );
                    break;
                }
                let clean_k = scrub_string_leaf(k, unwind_depth, budget, env_rules);
                let clean_v = if is_sensitive_json_key(k) || is_sensitive_json_key(&clean_k) {
                    *budget = budget.saturating_sub(1);
                    Value::String("<redacted>".to_string())
                } else {
                    scrub_json_rec_inner(v, depth + 1, unwind_depth, budget, env_rules)
                };
                out.insert(clean_k, clean_v);
            }
            Value::Object(out)
        }
    }
}

pub fn scrub_json_value(value: &Value) -> Value {
    let env_rules = EnvIdentityRules::cached();
    let mut budget = MAX_SCRUB_NODES;
    scrub_json_rec_inner(value, 0, 0, &mut budget, &env_rules)
}
