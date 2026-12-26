use std::error::Error;

use ds5_safety::pii::{scrub_json_value, scrub_pii};
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn tdd_sec_007_r3_json_backslash_url_and_quote_parity_integrity() -> TestResult {
    // 1. Backslash-bearing URL inside valid JSON string MUST NOT false-positive as UNC or eat one backslash of `\\"`!
    let url_json = r#"{"sibling":"keep","trail_bs_url":"https://cdn.example.com\\trail\\"}"#;
    let scrubbed_url = scrub_pii(url_json);
    let parsed_url: Value = serde_json::from_str(&scrubbed_url).map_err(|e| {
        format!("SEC-007: scrub_pii corrupted valid JSON with backslash URL '{scrubbed_url}': {e}")
    })?;
    assert_eq!(parsed_url["sibling"], "keep");
    assert_eq!(parsed_url["trail_bs_url"], r"https://cdn.example.com\trail\");

    // 2. Real paths ending in JSON-escaped trailing backslash `\\"` (quoted, inline prose, drive-forward-slash, and colon-UNC)
    //    MUST redact the path AND preserve valid JSON closing-quote backslash parity!
    for (raw_json, forbidden) in [
        (
            r#"{"dir":"C:\\Users\\AliceTrail\\","sibling":"keep"}"#,
            "AliceTrail",
        ),
        (
            r#"{"msg":"failed at C:/Users/AliceFwdTrail\\","sibling":"keep"}"#,
            "AliceFwdTrail",
        ),
        (
            r#"{"msg":"target:\\filesrv-r3.internal\\","sibling":"keep"}"#,
            "filesrv-r3.internal",
        ),
        (
            r#"{"uri":"file:\/\/\/C:\/Users\/AliceJsonUri\/secret.txt","sibling":"keep"}"#,
            "AliceJsonUri",
        ),
    ] {
        let out = scrub_pii(raw_json);
        assert!(
            !out.contains(forbidden),
            "SEC-007: leaked '{forbidden}' in '{out}'"
        );
        let v: Value = serde_json::from_str(&out).map_err(|e| {
            format!("SEC-007: scrub_pii turned valid JSON '{raw_json}' into invalid JSON '{out}': {e}")
        })?;
        assert_eq!(v["sibling"], "keep");
    }

    // 3. Nested JSON string with escaped quotes around Windows path ending in trailing backslash.
    let nested = r#"{"outer":"{\"p\":\"C:\\\\Users\\\\AliceNestedTrail\\\\\",\"sib\":\"ok\"}"}"#;
    let scrubbed_nested = scrub_pii(nested);
    assert!(!scrubbed_nested.contains("AliceNestedTrail"));
    let outer_v: Value = serde_json::from_str(&scrubbed_nested)?;
    let inner_s = outer_v["outer"]
        .as_str()
        .ok_or("outer field must remain a string")?;
    let inner_v: Value = serde_json::from_str(inner_s).map_err(|e| {
        format!("SEC-007: corrupted inner escaped JSON '{inner_s}': {e}")
    })?;
    assert_eq!(inner_v["sib"], "ok");
    Ok(())
}

#[test]
fn tdd_sec_008_r3_url_userinfo_multi_at_with_non_html_angle_brackets() -> TestResult {
    // 1. URL credentials containing `@` followed by non-HTML `<...>` before the real `@host` MUST be completely redacted!
    let custom_in = "custom_2://admin;tier=root:P@ss<1>SecretTail99@10.20.30.40:8443/v1";
    let custom_out = scrub_pii(custom_in);
    assert_eq!(
        custom_out, "custom_2://<redacted>@<ip>:8443/v1",
        "SEC-008: password tail leaked across '@' + '<1>': {custom_out}"
    );

    let http_in = "https://alice:MyP@ss<3Secret99@example.com/api";
    let http_out = scrub_pii(http_in);
    assert_eq!(
        http_out, "https://<redacted>@example.com/api",
        "SEC-008: password tail leaked across '@' + '<3': {http_out}"
    );

    for (raw, forbidden) in [
        (
            "https://alice:MyP@ab.com<3SecretDotHost99@example.com/api",
            "SecretDotHost99",
        ),
        (
            "https://u@1:p@2<3>q@4<5MultiAtAngle99@example.com:9443/v2",
            "MultiAtAngle99",
        ),
        (
            "https://alice:MyP@ss<3NoPathSecret99@example.com",
            "NoPathSecret99",
        ),
    ] {
        let out = scrub_pii(raw);
        assert!(
            !out.contains(forbidden) && !out.contains("MyP") && !out.contains("p@2"),
            "SEC-008: leaked credential in '{raw}' -> '{out}'"
        );
    }

    // 2. Complete URL immediately followed by a separate `<email@corp.org>` MUST NOT merge the email host into the URL!
    let url_then_email = "https://alice:UrlPass99@example.com<bob@corp.example>";
    let scrubbed_pair = scrub_pii(url_then_email);
    assert!(
        !scrubbed_pair.contains("UrlPass99") && !scrubbed_pair.contains("bob@"),
        "SEC-008: failed to redact URL password or trailing email: {scrubbed_pair}"
    );
    assert!(
        scrubbed_pair.contains("@example.com<"),
        "SEC-008: separate <email> after complete URL host was swallowed: {scrubbed_pair}"
    );
    Ok(())
}

#[test]
fn tdd_sec_009_r3_nested_escaped_json_header_redaction_preserves_siblings() -> TestResult {
    // 1. 1-level nested JSON string containing unquoted Cookie / Authorization headers + sibling non-PII fields.
    let nested_1 = r#"{"nested_blob":"{\"auth_hdr\":\"req Cookie: sid=NestedCookieSecret777\",\"sibling_safe\":\"PRESERVE_ME_EXACTLY\"}"}"#;
    let out_1 = scrub_pii(nested_1);
    assert!(
        !out_1.contains("NestedCookieSecret777"),
        "SEC-009: leaked NestedCookieSecret777 in '{out_1}'"
    );
    let outer_1: Value = serde_json::from_str(&out_1).map_err(|e| {
        format!("SEC-009: outer JSON corrupted '{out_1}': {e}")
    })?;
    let inner_1_str = outer_1["nested_blob"]
        .as_str()
        .ok_or("nested_blob must remain a JSON string")?;
    let inner_1: Value = serde_json::from_str(inner_1_str).map_err(|e| {
        format!("SEC-009: inner JSON corrupted '{inner_1_str}': {e}")
    })?;
    assert_eq!(inner_1["sibling_safe"], "PRESERVE_ME_EXACTLY");
    assert_eq!(inner_1["auth_hdr"], "req Cookie: <redacted>");

    // 2. 2-level doubly-nested JSON string containing Authorization / Set-Cookie header + sibling field.
    let inner_raw = json!({
        "hdr": "upstream Set-Cookie: token=DoubleNestedCookie999; HttpOnly",
        "keep_field": "STILL_INTACT_L2"
    })
    .to_string();
    let mid_raw = json!({ "l2": inner_raw, "mid_keep": "MID_OK" }).to_string();
    let outer_2_in = json!({ "l1": mid_raw, "top_keep": "TOP_OK" }).to_string();
    let out_2 = scrub_pii(&outer_2_in);
    assert!(!out_2.contains("DoubleNestedCookie999"));
    let p_top: Value = serde_json::from_str(&out_2)?;
    assert_eq!(p_top["top_keep"], "TOP_OK");
    let p_mid: Value = serde_json::from_str(p_top["l1"].as_str().ok_or("l1 str")?)?;
    assert_eq!(p_mid["mid_keep"], "MID_OK");
    let p_in: Value = serde_json::from_str(p_mid["l2"].as_str().ok_or("l2 str")?)?;
    assert_eq!(p_in["keep_field"], "STILL_INTACT_L2");

    // 3. 1-level JSON string whose Cookie header value ITSELF contains escaped quotes (`theme=\"dark\"; sid=Secret`)
    //    MUST NOT stop early at `\"dark\"` and leak `sid=Secret`!
    let quoted_param_hdr = r#"{"hdr":"req Cookie: theme=\"dark\"; sid=AfterEscQuoteSecret888","sibling":"KEEP_SIB"}"#;
    let out_3 = scrub_pii(quoted_param_hdr);
    assert!(
        !out_3.contains("AfterEscQuoteSecret888"),
        "SEC-009: stopped early at inner escaped quote inside level-0 JSON string: {out_3}"
    );
    let p_3: Value = serde_json::from_str(&out_3)?;
    assert_eq!(p_3["sibling"], "KEEP_SIB");

    // 4. Escaped header KV at the end of an outer JSON string (`{"blob":"\"Cookie\": \"sid=EndBlobSecret555\""}`)
    //    MUST NOT eat the outer closing `"` via maybe_extend_header!
    let end_blob = r#"{"blob":"\"Cookie\": \"sid=EndBlobSecret555\"","sibling":"END_OK"}"#;
    let out_4 = scrub_pii(end_blob);
    assert!(!out_4.contains("EndBlobSecret555"));
    let p_4: Value = serde_json::from_str(&out_4)?;
    assert_eq!(p_4["sibling"], "END_OK");

    // 5. scrub_json_value parity check on nested JSON structure.
    let jv = scrub_json_value(&json!({"cookie": "sid=JsonValSecret", "safe": "ok"}));
    assert_eq!(jv["cookie"], "<redacted>");
    assert_eq!(jv["safe"], "ok");
    Ok(())
}
