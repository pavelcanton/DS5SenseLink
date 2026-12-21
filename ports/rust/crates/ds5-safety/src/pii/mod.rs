//! Zero-PII text and JSON scrubber stripping paths, usernames, MACs, serials, IPs, and tokens.

mod key_policy;
mod net_tokens;
mod obf;
mod paths;
mod secrets;

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

use self::key_policy::is_sensitive_json_key;
use self::net_tokens::{scrub_ipv4_tokens, scrub_ipv6_tokens, scrub_url_userinfo};
use self::obf::strip_ansi_preserving_boundaries;
use self::paths::scrub_local_paths;
use self::secrets::{scrub_bearer_tokens, scrub_secret_kv_and_json};

const MAX_SCRUB_DEPTH: usize = 32;
const MAX_SCRUB_NODES: usize = 4096;

// Complete or truncated PEM key/certificate blocks (preserves trailing lines after END; scrubs truncated PEM to EOF).
static PEM_BLOCK_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]{2,48}-----(?:.*?-----END [A-Z0-9 ]{2,48}-----|.*)").ok()
});

static EMAIL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(\\[nrtfb]|^|[^\p{L}\p{N}._%+-])[\p{L}\p{N}._%+-]+@[\p{L}\p{N}.-]+\.(?:xn--[A-Za-z0-9-]{2,}|[\p{L}]{2,})",
    )
    .ok()
});

static KNOWN_TOKEN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(\\[nrtfb]|\\u00(?:0[0-9A-Fa-f]|1[0-9A-Fa-f]|20)|^|[^A-Za-z0-9_-])(?:(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{4,}|sk-[A-Za-z0-9_-]{6,})\b",
    )
    .ok()
});

static HEADER_SECRET_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)((?:\\[nrtfb]|\\u(?:000[0-9a-f]|001[0-9a-f]|0020|0085|00a0|202[89])|^|[\r\n \t;,])(?:proxy-authorization|authorization|set-cookie|cookie)[ \t]*[:=][ \t]*)([^\r\n]+)",
    )
    .ok()
});

static MAC_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(\\[nrtfb]|\\u0020|^|[^0-9A-Fa-f_])(?:[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})\b",
    )
    .ok()
});

static HWID_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(\\[nrtfb]|^|[^A-Za-z0-9_])(?:BTH(?:ENUM|HFENUM|LE(?:DEVICE)?|MODEM)?|HID|USB|SWD|HDAUDIO)[\\#][^\s,;)'\x22]+",
    )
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

/// Captured per-call local identity regex set (eliminates repeated env reads & regex compiles in scrub_json_value, PERF-005).
struct EnvIdentityRules {
    rules: Vec<(Regex, &'static str)>,
}

impl EnvIdentityRules {
    fn capture() -> Self {
        let mut rules = Vec::new();
        for var in ["USERPROFILE", "HOME"] {
            if let Ok(val) = std::env::var(var)
                && val.len() >= 3
            {
                for variant in [val.clone(), val.replace('\\', "/")] {
                    if let Ok(re) = Regex::new(&format!(r"(?i){}", regex::escape(&variant))) {
                        rules.push((re, "<path>"));
                    }
                }
            }
        }
        for (var, placeholder) in [
            ("USERNAME", "<user>"),
            ("COMPUTERNAME", "<host>"),
            ("USERDOMAIN", "<host>"),
        ] {
            if let Ok(val) = std::env::var(var)
                && val.len() >= 3
                && let Ok(re) = Regex::new(&format!(r"(?i)\b{}\b", regex::escape(&val)))
            {
                rules.push((re, placeholder));
            }
        }
        Self { rules }
    }

    fn apply(&self, mut text: String) -> String {
        for (re, placeholder) in &self.rules {
            text = re.replace_all(&text, *placeholder).into_owned();
        }
        text
    }
}

fn scrub_unredacted_headers(text: String) -> String {
    let Some(re) = HEADER_SECRET_RE.as_ref() else {
        return text;
    };
    re.replace_all(&text, |caps: &regex::Captures<'_>| {
        let prefix = caps.get(1).map_or("", |m| m.as_str());
        let val = caps.get(2).map_or("", |m| m.as_str());
        let rest = val
            .strip_prefix("<redacted>")
            .or_else(|| val.strip_prefix("[REDACTED]"));
        if let Some(tail) = rest
            && (tail
                .bytes()
                .all(|b| matches!(b, b'"' | b'\'' | b'}' | b']' | b')' | b',' | b' ' | b'\t'))
                || (tail.starts_with('"')
                    && tail
                        .as_bytes()
                        .get(1)
                        .is_none_or(|&b| matches!(b, b',' | b'}' | b']' | b' ' | b'\t'))))
        {
            return format!("{prefix}{val}");
        }
        format!("{prefix}<redacted>")
    })
    .into_owned()
}

fn scrub_pii_with_rules(input: &str, env_rules: &EnvIdentityRules) -> String {
    let mut s = strip_ansi_preserving_boundaries(input);
    s = replace_opt(&PEM_BLOCK_RE, s, "<redacted>");
    s = scrub_url_userinfo(&s);
    s = replace_opt(&KNOWN_TOKEN_RE, s, "$1<redacted>");
    s = replace_opt(&WASAPI_ID_RE, s, "<audio-endpoint>");
    s = replace_opt(&HWID_RE, s, "$1<hwid>");
    s = scrub_bearer_tokens(&s);
    s = scrub_secret_kv_and_json(&s);
    s = scrub_unredacted_headers(s);
    s = scrub_local_paths(&s);
    s = replace_opt(&EMAIL_RE, s, "$1<email>");
    s = replace_opt(&MAC_RE, s, "$1<mac>");
    s = env_rules.apply(s);
    s = scrub_ipv6_tokens(&s);
    scrub_ipv4_tokens(&s)
}

/// Scrub all local paths, usernames, hostnames, emails, MACs, hardware IDs, IPs, and secrets.
pub fn scrub_pii(input: &str) -> String {
    let env_rules = EnvIdentityRules::capture();
    scrub_pii_with_rules(input, &env_rules)
}

/// Sanitize audio/WASAPI error text (MMDevice GUIDs & PnP IDs redacted before Windows paths, BUG-024).
pub fn sanitize_audio_error(input: &str) -> String {
    scrub_pii(input)
}

fn scrub_json_rec(
    val: &Value,
    depth: usize,
    budget: &mut usize,
    env_rules: &EnvIdentityRules,
) -> Value {
    if depth > MAX_SCRUB_DEPTH || *budget == 0 {
        return Value::String("<truncated>".to_string());
    }
    *budget = budget.saturating_sub(1);
    match val {
        Value::Null | Value::Bool(_) | Value::Number(_) => val.clone(),
        Value::String(s) => Value::String(scrub_pii_with_rules(s, env_rules)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| scrub_json_rec(item, depth + 1, budget, env_rules))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let clean_k = scrub_pii_with_rules(k, env_rules);
                let clean_v = if is_sensitive_json_key(k) || is_sensitive_json_key(&clean_k) {
                    Value::String("<redacted>".to_string())
                } else {
                    scrub_json_rec(v, depth + 1, budget, env_rules)
                };
                out.insert(clean_k, clean_v);
            }
            Value::Object(out)
        }
    }
}

pub fn scrub_json_value(value: &Value) -> Value {
    let env_rules = EnvIdentityRules::capture();
    let mut budget = MAX_SCRUB_NODES;
    scrub_json_rec(value, 0, &mut budget, &env_rules)
}
