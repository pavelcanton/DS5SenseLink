use std::error::Error;

use ds5_safety::pii::scrub_pii;
use serde_json::{Value, json};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn tdd_sec_007_r5_escaped_quote_stride_and_prose_inner_quotes() -> TestResult {
    // 1. Pretty-printed nested JSON (1A) with inner-quoted POSIX path, CLI-quoted Windows path, and backslash URL.
    let inner_pretty = "{\n  \"a_url\": \"https://alice:pw99@example.com:8443/v1\",\n  \"b_log\": \"connecting to https://example.com:8443\",\n  \"c_trail_url\": \"https://cdn.example.com\\\\assets\\\\v1\\\\\",\n  \"cmd\": \"C:\\\\Users\\\\Alice\\\\a.exe \\\"--arg\\\"\",\n  \"d_secret\": \"PrettySecret99\",\n  \"e_email\": \"bob@corp.org\",\n  \"hdr\": \"Cookie: sid=PrettyCookie99\",\n  \"p\": \"/home/alice/my \\\"secret_vault\\\" dir/id_rsa\",\n  \"sib\": \"KEEP_PRETTY\"\n}";
    let outer_pretty = json!({ "outer": inner_pretty, "top": "KEEP_TOP" }).to_string();
    let out_pretty = scrub_pii(&outer_pretty);
    assert!(
        !out_pretty.contains("secret_vault")
            && !out_pretty.contains("id_rsa")
            && !out_pretty.contains("Alice")
            && !out_pretty.contains("PrettySecret99"),
        "SEC-007 (1A pretty): leaked path/secret: {out_pretty}"
    );
    let vp_top: Value = serde_json::from_str(&out_pretty)?;
    assert_eq!(vp_top["top"], "KEEP_TOP");
    let vp_in: Value = serde_json::from_str(vp_top["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(vp_in["sib"], "KEEP_PRETTY");
    assert_eq!(vp_in["c_trail_url"], r"https://cdn.example.com\assets\v1\");

    // 2. Space-after-brace nested JSON (1B / CASE_1C).
    let inner_spaced = r#"{ "p": "/home/alice/my \"secret_vault\" dir/id_rsa", "sib": "KEEP_P" }"#;
    let outer_spaced = json!({ "outer": inner_spaced, "top": "OK_TOP" }).to_string();
    let out_spaced = scrub_pii(&outer_spaced);
    assert!(
        !out_spaced.contains("secret_vault") && !out_spaced.contains("id_rsa"),
        "SEC-007 (1B spaced): leaked path tail: {out_spaced}"
    );
    let vs_top: Value = serde_json::from_str(&out_spaced)?;
    let vs_in: Value = serde_json::from_str(vs_top["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(vs_in["sib"], "KEEP_P");

    // 3. Compact non-string-first JSON array with CLI-quoted Windows path.
    let inner_arr = r#"[1,"C:\\Users\\Alice\\a.exe \"--arg\"","KEEP_ARR"]"#;
    let outer_arr = json!({ "outer": inner_arr, "top": "OK" }).to_string();
    let out_arr = scrub_pii(&outer_arr);
    assert!(!out_arr.contains("Alice"), "SEC-007 (array): {out_arr}");
    let va_top: Value = serde_json::from_str(&out_arr)?;
    let va_in: Value = serde_json::from_str(va_top["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(va_in[0], 1);
    assert_eq!(va_in[2], "KEEP_ARR");

    // 4. Log-prefixed 2-level nested JSON (1C) with CLI-quoted path at L2.
    let l2_json = json!({
        "a_token": "LogL2Secret99",
        "a_url": "https://alice:pw99@example.com",
        "b_log": "connecting to https://example.com:8443",
        "e": "bob@corp.org",
        "hdr": "Cookie: sid=LogL2Cookie99",
        "p": r#"C:\Users\Alice\a.exe "--arg""#,
        "z_sib": "KEEP_LOG_L2"
    })
    .to_string();
    let l1_json = json!({ "l1_sib": "KEEP_LOG_L1", "l2": l2_json }).to_string();
    let l0_json = json!({ "l0_sib": "KEEP_LOG_L0", "l1": l1_json }).to_string();
    let log_line = format!("2026-12-27T03:00:00Z WARN payload={l0_json}");
    let out_log = scrub_pii(&log_line);
    assert!(
        !out_log.contains("Alice") && !out_log.contains("LogL2Secret99"),
        "SEC-007 (1C log-prefixed): {out_log}"
    );
    let payload_str = out_log
        .split_once("payload=")
        .map(|(_, r)| r)
        .ok_or("missing payload=")?;
    let vl0: Value = serde_json::from_str(payload_str)?;
    assert_eq!(vl0["l0_sib"], "KEEP_LOG_L0");
    let vl1: Value = serde_json::from_str(vl0["l1"].as_str().ok_or("l1 str")?)?;
    assert_eq!(vl1["l1_sib"], "KEEP_LOG_L1");
    let vl2: Value = serde_json::from_str(vl1["l2"].as_str().ok_or("l2 str")?)?;
    assert_eq!(vl2["z_sib"], "KEEP_LOG_L2");

    // 5. Single-level JSON prose paths with inner escaped quotes (1D POSIX & Windows).
    let posix_prose = r#"{"msg":"failed opening /home/alice/my \"secret_vault\" dir/id_rsa","sibling":"KEEP_B1"}"#;
    let out_pp = scrub_pii(posix_prose);
    assert!(
        !out_pp.contains("secret_vault") && !out_pp.contains("id_rsa") && !out_pp.contains("alice"),
        "SEC-007 (1D posix prose): leaked inner-quoted path: {out_pp}"
    );
    let vpp: Value = serde_json::from_str(&out_pp)?;
    assert_eq!(vpp["sibling"], "KEEP_B1");

    let win_prose = r#"{"msg":"failed opening C:\\Users\\alice\\my \"secret_vault\" dir\\id_rsa","sibling":"KEEP_B2"}"#;
    let out_wp = scrub_pii(win_prose);
    assert!(
        !out_wp.contains("secret_vault") && !out_wp.contains("id_rsa") && !out_wp.contains("alice"),
        "SEC-007 (1D win prose): leaked inner-quoted path: {out_wp}"
    );
    let vwp: Value = serde_json::from_str(&out_wp)?;
    assert_eq!(vwp["sibling"], "KEEP_B2");

    // 6. >262 KiB nested JSON (1E — bypasses 262 KiB structural unwind cap, exercises flat-text parity).
    let pad = "x".repeat(270_000);
    let inner_big = json!({
        "a_token": "BigSecret99",
        "b_log": "connecting to https://example.com:8443",
        "cmd": r#"C:\Users\Alice\a.exe "--arg""#,
        "p": "/home/alice/my \"secret_vault\" dir/id_rsa",
        "sib": "KEEP_270K"
    })
    .to_string();
    let outer_big = json!({ "pad": pad, "outer": inner_big }).to_string();
    let out_big = scrub_pii(&outer_big);
    assert!(
        !out_big.contains("secret_vault")
            && !out_big.contains("id_rsa")
            && !out_big.contains("Alice")
            && !out_big.contains("BigSecret99"),
        "SEC-007 (1E >262KB): leaked path/secret"
    );
    let vbig_top: Value = serde_json::from_str(&out_big)?;
    let vbig_in: Value = serde_json::from_str(vbig_top["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(vbig_in["sib"], "KEEP_270K");
    Ok(())
}

#[test]
fn tdd_sec_008_r5_nested_json_url_inner_escaped_quotes() -> TestResult {
    // 1. Space-after-brace nested JSON URL with inner escaped quote in password (CASE_1D).
    let inner_spaced = r#"{ "u": "https://alice_admin:pa\",UrlTailSecret99@evil.com/v1", "sib": "KEEP_U" }"#;
    let outer_spaced = json!({ "outer": inner_spaced }).to_string();
    let out_spaced = scrub_pii(&outer_spaced);
    assert!(
        !out_spaced.contains("alice_admin") && !out_spaced.contains("UrlTailSecret99"),
        "SEC-008 (CASE_1D): leaked URL userinfo: {out_spaced}"
    );
    let vs_top: Value = serde_json::from_str(&out_spaced)?;
    let vs_in: Value = serde_json::from_str(vs_top["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(vs_in["sib"], "KEEP_U");
    assert_eq!(vs_in["u"], "https://<redacted>@evil.com/v1");

    // 2. Compact array nested JSON URL with IPv4 host & inner escaped quote (SEC-008_URL_IP).
    let inner_arr = r#"[1,"https://alice:pa\",UrlIpSecret99@10.20.30.40:8443/v1"]"#;
    let outer_arr = json!({ "outer": inner_arr }).to_string();
    let out_arr = scrub_pii(&outer_arr);
    assert!(
        !out_arr.contains("alice") && !out_arr.contains("UrlIpSecret99"),
        "SEC-008 (array URL IP): leaked URL userinfo: {out_arr}"
    );
    let va_top: Value = serde_json::from_str(&out_arr)?;
    let va_in: Value = serde_json::from_str(va_top["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(va_in[0], 1);
    assert_eq!(va_in[1], "https://<redacted>@<ip>:8443/v1");

    // 3. >262 KiB nested JSON URL (bypasses unwind cap, tests flat-text net_tokens.rs stride including digit-prefix password).
    let pad = "y".repeat(270_000);
    let inner_big = r#"{ "u1": "https://alice_admin:pa\",UrlBigSecret99@evil.com/v1", "u2": "https://alice:1234\",UrlDigitSecret99@evil.com/v2", "sib": "KEEP_BIG_U" }"#;
    let outer_big = json!({ "pad": pad, "outer": inner_big }).to_string();
    let out_big = scrub_pii(&outer_big);
    assert!(
        !out_big.contains("alice_admin")
            && !out_big.contains("UrlBigSecret99")
            && !out_big.contains("UrlDigitSecret99"),
        "SEC-008 (>262KB flat-text): leaked URL userinfo"
    );
    let vb_top: Value = serde_json::from_str(&out_big)?;
    let vb_in: Value = serde_json::from_str(vb_top["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(vb_in["sib"], "KEEP_BIG_U");
    assert_eq!(vb_in["u1"], "https://<redacted>@evil.com/v1");
    assert_eq!(vb_in["u2"], "https://<redacted>@evil.com/v2");
    Ok(())
}

#[test]
fn tdd_sec_009_r5_nested_json_secret_quote_stride_and_depth2_containers() -> TestResult {
    // 1. Spaced embedded JSON secret with inner escaped quote (CASE_1A).
    let inner_ws = r#"{ "password": "foo \"x\",bar_secret_456", "sib": "KEEP_WS" }"#;
    let outer_ws = json!({ "outer": inner_ws }).to_string();
    let out_ws = scrub_pii(&outer_ws);
    assert!(
        !out_ws.contains("bar_secret_456"),
        "SEC-009 (CASE_1A): leaked secret tail: {out_ws}"
    );
    let vws_top: Value = serde_json::from_str(&out_ws)?;
    let vws_in: Value = serde_json::from_str(vws_top["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(vws_in["password"], "<redacted>");
    assert_eq!(vws_in["sib"], "KEEP_WS");

    // 2. Log-prefixed nested JSON secret with inner escaped quote + second sensitive key on same line (CASE_1B+).
    let inner_log = json!({
        "password": r#"foo "x",bar_secret_123"#,
        "api_key": "SecondSecretKey777",
        "sib": "KEEP_ME"
    })
    .to_string();
    let outer_log = format!("WARN payload={}", json!({ "outer": inner_log }));
    let out_log = scrub_pii(&outer_log);
    assert!(
        !out_log.contains("bar_secret_123") && !out_log.contains("SecondSecretKey777"),
        "SEC-009 (CASE_1B+): leaked secret tail: {out_log}"
    );
    let log_json_s = out_log
        .split_once("payload=")
        .map(|(_, r)| r)
        .ok_or("missing payload=")?;
    let vl_top: Value = serde_json::from_str(log_json_s)?;
    let vl_in: Value = serde_json::from_str(vl_top["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(vl_in["password"], "<redacted>");
    assert_eq!(vl_in["api_key"], "<redacted>");
    assert_eq!(vl_in["sib"], "KEEP_ME");

    // 3. Single-level JSON array containing prose + inline JSON object with inner escaped quotes (SEC-009_SINGLE_LVL).
    let single_lvl = r#"[1,"payload: { \"secret\": \"sec \\\"q\\\" CompactSpSecret99\" }"]"#;
    let out_sl = scrub_pii(single_lvl);
    assert!(
        !out_sl.contains("CompactSpSecret99"),
        "SEC-009 (single-lvl prose JSON): leaked secret tail: {out_sl}"
    );
    let vsl: Value = serde_json::from_str(&out_sl)?;
    assert_eq!(vsl[0], 1);
    assert_eq!(vsl[1], r#"payload: { "secret": "<redacted>" }"#);

    // 4. RotatingDiagLog timestamp-prefixed line with nested JSON cmd + secret.
    let diag_inner = json!({
        "cmd": r#"C:\Users\Alice\a.exe "--arg""#,
        "secret": r#"sec "q" DiagSecretTail99"#,
        "sib": "OK"
    })
    .to_string();
    let diag_line = format!("2026-12-27T03:15:00Z INFO {}", json!({ "outer": diag_inner }));
    let out_diag = scrub_pii(&diag_line);
    assert!(
        !out_diag.contains("DiagSecretTail99") && !out_diag.contains("Alice"),
        "SEC-009 (diag line): leaked secret/path: {out_diag}"
    );
    let diag_json_s = out_diag
        .split_once("INFO ")
        .map(|(_, r)| r)
        .ok_or("missing INFO ")?;
    let vd_top: Value = serde_json::from_str(diag_json_s)?;
    let vd_in: Value = serde_json::from_str(vd_top["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(vd_in["secret"], "<redacted>");
    assert_eq!(vd_in["sib"], "OK");

    // 5. Depth-2 escaped JSON container value (CASE_1E), BOTH small (log-prefixed) AND >262 KiB (flat-text).
    let l2_cont = json!({
        "keep_l2": "SAFE_L2",
        "secret": { "a": "ContainerVal99", "b": "with}brace\"quote" }
    })
    .to_string();
    let l1_cont = json!({ "keep_l1": "SAFE_L1", "l2": l2_cont }).to_string();
    let l0_cont = format!(
        "WARN payload={}",
        json!({ "keep_l0": "SAFE_L0", "l1": l1_cont })
    );
    let out_cont = scrub_pii(&l0_cont);
    assert!(
        !out_cont.contains("ContainerVal99"),
        "SEC-009 (CASE_1E small): leaked container value: {out_cont}"
    );
    let c_str = out_cont
        .split_once("payload=")
        .map(|(_, r)| r)
        .ok_or("missing payload=")?;
    let vc0: Value = serde_json::from_str(c_str)?;
    assert_eq!(vc0["keep_l0"], "SAFE_L0");
    let vc1: Value = serde_json::from_str(vc0["l1"].as_str().ok_or("l1 str")?)?;
    assert_eq!(vc1["keep_l1"], "SAFE_L1");
    let vc2: Value = serde_json::from_str(vc1["l2"].as_str().ok_or("l2 str")?)?;
    assert_eq!(vc2["keep_l2"], "SAFE_L2");
    assert_eq!(vc2["secret"], "<redacted>");

    // Same depth-2 container & second sensitive key in >262 KiB payload (forces flat-text scanner!).
    let pad = "z".repeat(270_000);
    let l0_big = json!({ "pad": pad, "keep_l0": "SAFE_L0", "l1": l1_cont }).to_string();
    let out_big = scrub_pii(&l0_big);
    assert!(
        !out_big.contains("ContainerVal99"),
        "SEC-009 (CASE_1E >262KB flat-text): leaked container value"
    );
    let vb0: Value = serde_json::from_str(&out_big)?;
    assert_eq!(vb0["keep_l0"], "SAFE_L0");
    let vb1: Value = serde_json::from_str(vb0["l1"].as_str().ok_or("l1 str")?)?;
    assert_eq!(vb1["keep_l1"], "SAFE_L1");
    let vb2: Value = serde_json::from_str(vb1["l2"].as_str().ok_or("l2 str")?)?;
    assert_eq!(vb2["keep_l2"], "SAFE_L2");
    assert_eq!(vb2["secret"], "<redacted>");

    // 6. Extra adversarial checks:
    // (a) Sensitive KV before nested JSON (`secret={...}` and `WARN "token": {...}`) redacts whole container!
    let sens_kv_json = r#"secret={"outer":"{\"a\":\"WholeContainerSec99\"}"}"#;
    let out_skv = scrub_pii(sens_kv_json);
    assert!(
        !out_skv.contains("WholeContainerSec99"),
        "SEC-009 (secret={{...}}): leaked container secret: {out_skv}"
    );
    let sens_q_json = r#"WARN "token": {"outer":"{\"a\":\"QuotedKeyContainerSec99\"}"}"#;
    let out_sq = scrub_pii(sens_q_json);
    assert!(
        !out_sq.contains("QuotedKeyContainerSec99"),
        "SEC-009 (\"token\": {{...}}): leaked container secret: {out_sq}"
    );

    // (b) Log prefix AND suffix PII around nested JSON are both scrubbed cleanly.
    let wrap_line = format!(
        r#"WARN user=alice@corp.org payload={} tail=C:\Users\BobWrap\f.txt"#,
        json!({ "outer": json!({ "secret": "WrapSec99", "sib": "KEEP_WRAP" }).to_string() })
    );
    let out_wrap = scrub_pii(&wrap_line);
    assert!(
        !out_wrap.contains("alice@corp.org")
            && !out_wrap.contains("WrapSec99")
            && !out_wrap.contains("BobWrap")
            && out_wrap.contains("KEEP_WRAP"),
        "SEC-007/009 (prefix+suffix): {out_wrap}"
    );

    // (c) >262 KiB flat-text depth-2 py-prefix string & multi-level prose inner-quoted path & bare-host digit-prefix URL.
    let big_pad = "q".repeat(270_000);
    let depth2_py_big = format!(
        r#"{{"pad":"{big_pad}","l1":"{{\"keep_l1\":\"SAFE_PY\",\"l2\":\"{{\\\"keep_l2\\\":\\\"OK2\\\",\\\"secret\\\":b\\\"PyDepth2Sec99\\\"}}\"}}"}}"#
    );
    let out_py_big = scrub_pii(&depth2_py_big);
    assert!(
        !out_py_big.contains("PyDepth2Sec99") && out_py_big.contains("SAFE_PY"),
        "SEC-009 (depth-2 py-prefix >262KB)"
    );
    let vpy0: Value = serde_json::from_str(&out_py_big)?;
    let vpy1: Value = serde_json::from_str(vpy0["l1"].as_str().ok_or("l1 str")?)?;
    assert_eq!(vpy1["keep_l1"], "SAFE_PY");
    let vpy2: Value = serde_json::from_str(vpy1["l2"].as_str().ok_or("l2 str")?)?;
    assert_eq!(vpy2["keep_l2"], "OK2");
    assert_eq!(vpy2["secret"], "<redacted>");

    let prose_l1_big = json!({
        "pad": big_pad,
        "outer": json!({
            "msg": "failed opening /home/alice/my \"secret_vault\" dir/id_rsa",
            "sib": "KEEP_PROSE_L1"
        }).to_string()
    })
    .to_string();
    let out_pl1 = scrub_pii(&prose_l1_big);
    assert!(
        !out_pl1.contains("secret_vault") && !out_pl1.contains("id_rsa"),
        "SEC-007 (L1 prose inner-quoted path >262KB)"
    );
    let vpl0: Value = serde_json::from_str(&out_pl1)?;
    let vpl1: Value = serde_json::from_str(vpl0["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(vpl1["sib"], "KEEP_PROSE_L1");

    let bare_digit_url = json!({
        "outer": r#"{ "u": "https://alice:1234\",BareDigitSecret99@evil.com", "sib": "OK_BD" }"#
    })
    .to_string();
    let out_bd = scrub_pii(&bare_digit_url);
    assert!(
        !out_bd.contains("alice") && !out_bd.contains("BareDigitSecret99"),
        "SEC-008 (bare-host digit-prefix password quote): {out_bd}"
    );
    let vbd0: Value = serde_json::from_str(&out_bd)?;
    let vbd1: Value = serde_json::from_str(vbd0["outer"].as_str().ok_or("outer str")?)?;
    assert_eq!(vbd1["sib"], "OK_BD");
    assert_eq!(vbd1["u"], "https://<redacted>@evil.com");
    Ok(())
}
