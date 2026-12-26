use std::error::Error;

use ds5_safety::pii::{scrub_json_value, scrub_pii};
use serde_json::{Map, Value, json};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn tdd_sec_006_r4_oversized_key_scrub_pii_and_cr_mac_key_separators() -> TestResult {
    // 1. >512 KiB keys MUST fail CLOSED in scrub_pii across BOTH raw JSON strings and unquoted KV lines!
    let huge_key = format!("{}_custom", "k".repeat(525_000));
    let huge_json = format!(r#"{{"{huge_key}":"OversizedRawJsonSecret99","sib":"KEEP_OK"}}"#);
    let out_huge_json = scrub_pii(&huge_json);
    assert!(
        !out_huge_json.contains("OversizedRawJsonSecret99"),
        "SEC-006: >512 KiB JSON key failed open in scrub_pii"
    );
    assert!(out_huge_json.contains("KEEP_OK"));

    let huge_kv = format!("{huge_key}=OversizedUnquotedKvSecret99");
    let out_huge_kv = scrub_pii(&huge_kv);
    assert!(
        !out_huge_kv.contains("OversizedUnquotedKvSecret99"),
        "SEC-006: >512 KiB unquoted KV key failed open in scrub_pii"
    );

    // 2. CR / LF / NEL / LS / PS separators in MAC keys MUST tokenize as word boundaries (never merge into `macprops`)!
    for raw_key in [
        r"mac\rprops",
        r"bt\rmac\rprofile",
        r"mac\u000dprovider",
        r"mac\u000dosint",
        r"mac\u000dminimal",
        "mac\rprops",
        "bt\rmac\rprofile",
        "mac\u{2028}provider",
    ] {
        let json_line = format!(r#"{{"{raw_key}": "CrMacSecret99"}}"#);
        let scrubbed_str = scrub_pii(&json_line);
        assert!(
            !scrubbed_str.contains("CrMacSecret99"),
            "SEC-006: CR-separated MAC key '{raw_key}' leaked in scrub_pii: {scrubbed_str}"
        );
        let mut m = Map::new();
        m.insert(raw_key.to_string(), Value::String("CrMacJsonVal99".into()));
        let sj = scrub_json_value(&Value::Object(m));
        let all_redacted = sj
            .as_object()
            .is_some_and(|obj| obj.values().all(|v| v == "<redacted>"));
        assert!(
            all_redacted,
            "SEC-006: CR-separated MAC key '{raw_key}' leaked in scrub_json_value: {sj}"
        );
    }
    Ok(())
}

#[test]
fn tdd_sec_007_r4_arbitrary_nested_json_paths_cli_quotes_and_backslash_urls() -> TestResult {
    // 1. 1-level nested JSON path with quoted CLI argument (`C:\Users\Alice\a.exe "arg"`) MUST redact path & keep valid JSON!
    let inner_1a = json!({
        "cmd": r#"C:\Users\Alice\a.exe "arg""#,
        "sib": "KEEP_A"
    })
    .to_string();
    let outer_1a = json!({ "outer": inner_1a }).to_string();
    let out_1a = scrub_pii(&outer_1a);
    assert!(!out_1a.contains("Alice"));
    let p_1a: Value = serde_json::from_str(&out_1a)?;
    let p_1a_in: Value = serde_json::from_str(p_1a["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(p_1a_in["sib"], "KEEP_A");

    // 2. 1-level nested JSON POSIX path containing inner escaped quotes MUST NOT leak path tail or break JSON!
    let inner_1b = json!({
        "p": "/home/alice/my \"secret_vault\" dir/id_rsa",
        "sibling": "KEEP_B1"
    })
    .to_string();
    let outer_1b = json!({ "outer": inner_1b }).to_string();
    let out_1b = scrub_pii(&outer_1b);
    assert!(
        !out_1b.contains("secret_vault") && !out_1b.contains("id_rsa"),
        "SEC-007: inner-quoted POSIX path leaked tail: {out_1b}"
    );
    let p_1b: Value = serde_json::from_str(&out_1b)?;
    let p_1b_in: Value = serde_json::from_str(p_1b["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(p_1b_in["sibling"], "KEEP_B1");

    // 3. 1-level and 2-level nested JSON benign backslash-bearing HTTPS URL MUST NOT false-positive as UNC!
    let inner_url = json!({
        "sib": "KEEP_B",
        "url": r"https://cdn.example.com\assets\v1\"
    })
    .to_string();
    let outer_url = json!({ "outer": inner_url }).to_string();
    let out_url = scrub_pii(&outer_url);
    let p_url: Value = serde_json::from_str(&out_url)?;
    let p_url_in: Value = serde_json::from_str(p_url["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(p_url_in["sib"], "KEEP_B");
    assert_eq!(p_url_in["url"], r"https://cdn.example.com\assets\v1\");

    // 4. 2-level & 3-level nested JSON prose paths ending in trailing backslash MUST redact & preserve every JSON layer!
    let l2_raw = json!({
        "msg": r"failed at C:\Users\AliceL2Trail\",
        "unc": r"target:\\corp-srv.internal\share\key.pem\",
        "sib2": "OK2"
    })
    .to_string();
    let l1_raw = json!({ "l2": l2_raw, "sib1": "OK1" }).to_string();
    let l0_raw = json!({ "l1": l1_raw, "top": "OK0" }).to_string();
    let out_l0 = scrub_pii(&l0_raw);
    assert!(!out_l0.contains("AliceL2Trail") && !out_l0.contains("corp-srv.internal"));
    let v0: Value = serde_json::from_str(&out_l0)?;
    assert_eq!(v0["top"], "OK0");
    let v1: Value = serde_json::from_str(v0["l1"].as_str().ok_or("l1 str")?)?;
    assert_eq!(v1["sib1"], "OK1");
    let v2: Value = serde_json::from_str(v1["l2"].as_str().ok_or("l2 str")?)?;
    assert_eq!(v2["sib2"], "OK2");
    Ok(())
}

#[test]
fn tdd_sec_008_r4_url_scheme_json_u_escape_and_nested_json_url_boundaries() -> TestResult {
    // 1. JSON \u0020 escape before a 21..25-char custom URL scheme MUST redact URL credentials!
    let long_scheme_json = r#"{"u":"msg\u0020custom_enterprise_rpc://admin:LongSchemeIpUrlSecret99@10.20.30.40:8443/v1","sib":"ok"}"#;
    let out_ls = scrub_pii(long_scheme_json);
    assert!(
        !out_ls.contains("LongSchemeIpUrlSecret99") && !out_ls.contains("admin:"),
        "SEC-008: leaked URL userinfo after \\u0020 + 21-char scheme: {out_ls}"
    );
    let parsed_ls: Value = serde_json::from_str(&out_ls)?;
    assert_eq!(parsed_ls["sib"], "ok");

    // 2. Nested JSON containing credentialed URL + sibling email field MUST NOT cross field boundaries!
    let inner_cred = json!({
        "a_url": "https://alice:SecretPass99@example.com",
        "keep": "SAFE_SIBLING",
        "nested": { "email": "bob@corp.org" }
    })
    .to_string();
    let outer_cred = json!({ "outer": inner_cred, "top": "OK" }).to_string();
    let out_cred = scrub_pii(&outer_cred);
    assert!(!out_cred.contains("SecretPass99") && !out_cred.contains("bob@corp.org"));
    let vc_top: Value = serde_json::from_str(&out_cred)?;
    let vc_in: Value = serde_json::from_str(vc_top["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(vc_in["keep"], "SAFE_SIBLING");
    assert_eq!(vc_in["a_url"], "https://<redacted>@example.com");
    assert_eq!(vc_in["nested"]["email"], "<email>");

    // 3. Nested JSON containing credential-less prose URL with `:port` + sibling email MUST NOT corrupt the URL!
    let inner_port = json!({
        "a_log": "connecting to https://example.com:8443",
        "keep": "SAFE_SIBLING",
        "nested": { "email": "bob@corp.org" }
    })
    .to_string();
    let outer_port = json!({ "outer": inner_port, "top": "OK" }).to_string();
    let out_port = scrub_pii(&outer_port);
    assert!(!out_port.contains("bob@corp.org"));
    let vp_top: Value = serde_json::from_str(&out_port)?;
    let vp_in: Value = serde_json::from_str(vp_top["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(vp_in["keep"], "SAFE_SIBLING");
    assert_eq!(vp_in["a_log"], "connecting to https://example.com:8443");
    assert_eq!(vp_in["nested"]["email"], "<email>");
    Ok(())
}

#[test]
fn tdd_sec_009_r4_json_header_arrays_and_multilevel_trailing_backslash_secrets() -> TestResult {
    // 1. Top-level & nested JSON string arrays containing Cookie / Authorization headers MUST preserve array & siblings!
    let arr_json = r#"{"headers":["Accept: application/json","Cookie: sid=TopArrayCookieSecret999; HttpOnly"],"sibling":"PRESERVE_ME"}"#;
    let out_arr = scrub_pii(arr_json);
    assert!(
        !out_arr.contains("TopArrayCookieSecret999"),
        "SEC-009: leaked Cookie secret in JSON array: {out_arr}"
    );
    let parsed_arr: Value = serde_json::from_str(&out_arr).map_err(|e| {
        format!("SEC-009: JSON array header redaction corrupted valid JSON '{out_arr}': {e}")
    })?;
    assert_eq!(parsed_arr["sibling"], "PRESERVE_ME");
    assert_eq!(parsed_arr["headers"][0], "Accept: application/json");

    // 2. 2-level nested JSON secret value ending in a literal trailing backslash MUST NOT swallow sibling fields!
    let l2_sec = json!({
        "a_token": r"MySecretTrailingBs99\",
        "z_sib": "KEEP_E"
    })
    .to_string();
    let l1_sec = json!({ "l2": l2_sec, "l1_sib": "KEEP_L1" }).to_string();
    let l0_sec = json!({ "l1": l1_sec, "l0_sib": "KEEP_L0" }).to_string();
    let out_sec = scrub_pii(&l0_sec);
    assert!(!out_sec.contains("MySecretTrailingBs99"));
    let s0: Value = serde_json::from_str(&out_sec)?;
    assert_eq!(s0["l0_sib"], "KEEP_L0");
    let s1: Value = serde_json::from_str(s0["l1"].as_str().ok_or("l1 str")?)?;
    assert_eq!(s1["l1_sib"], "KEEP_L1");
    let s2: Value = serde_json::from_str(s1["l2"].as_str().ok_or("l2 str")?)?;
    assert_eq!(s2["z_sib"], "KEEP_E");
    assert_eq!(s2["a_token"], "<redacted>");
    Ok(())
}
