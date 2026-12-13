"""Stage 2A Phase 4.1B Round 20 regression tests for P41B_DOCTOR_PII."""

from __future__ import annotations

import json
import time

from dualsense_bridge.doctor._fs_primitives import scrub_url_secrets
from dualsense_bridge.doctor._scrub import _is_mac_key, _scrub_pii_text
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport
from dualsense_bridge.doctor.report_export import build_doctor_export_bundle, build_support_bundle


def test_p41b_r20_perf_002_linear_kv_slash_and_unclosed_container_redos() -> None:
    """PERF-002: O(N) scaling on long slash paths and repeated unclosed container KVs."""
    long_slash = "https://example.test/" + ("seg/" * 1600) + "end"
    t0 = time.perf_counter()
    _ = _scrub_pii_text(long_slash)
    dt_slash = time.perf_counter() - t0
    assert dt_slash < 0.35, f"O(N^2) slash KV scan regression: {dt_slash:.3f}s"

    for opener in ("{", "[", "("):
        burst = f"GET https://example.com/p?a=1&\x0bapi_key={opener}" * 1000
        t1 = time.perf_counter()
        _ = scrub_url_secrets(burst, max_len=2000)
        dt_burst = time.perf_counter() - t1
        assert dt_burst < 0.35, f"O(N^2) unclosed {opener} burst: {dt_burst:.3f}s"

    # Zero-whitespace unclosed container line must also remain strictly O(N)
    burst_nows = "?a=1&\x0bapi_key={" * 1500
    t2 = time.perf_counter()
    _ = scrub_url_secrets(burst_nows, max_len=2000)
    assert (time.perf_counter() - t2) < 0.35


def test_p41b_r20_sec_003_double_json_arrays_pretty_embedded_sq_and_idempotency() -> None:
    """SEC-003: Primitive-first 2xJSON arrays, pretty 2xJSON, embedded JSON, lone '\"' in sq."""
    # 1. Primitive-first double-encoded JSON arrays
    arr_2x = json.dumps(
        {
            "raw": json.dumps(
                [
                    1,
                    "https://ex.test/p?sig=synth_arr1",
                    "Authorization: Basic synth_arr_auth_999",
                    "keep_me",
                ],
                separators=(",", ":"),
            )
        }
    )
    out_arr = scrub_url_secrets(arr_2x, max_len=2000)
    assert "synth_arr1" not in out_arr
    assert "synth_arr_auth_999" not in out_arr
    inner_arr = json.loads(json.loads(out_arr)["raw"])
    assert inner_arr[0] == 1
    assert inner_arr[1] == "https://ex.test/p"
    assert inner_arr[3] == "keep_me"

    # 2. Pretty-printed indent=2 double-encoded JSON
    pretty_2x = json.dumps(
        {
            "raw": json.dumps(
                {
                    "url": "https://api.example.test/v1?sig=synth_g1",
                    "log": "GET https://ex.test/p?a=1\nAuthorization: Basic synth_pretty_auth",
                    "ok": True,
                },
                indent=2,
            )
        }
    )
    out_p2x = scrub_url_secrets(pretty_2x, max_len=2000)
    assert "synth_g1" not in out_p2x
    assert "synth_pretty_auth" not in out_p2x
    inner_p2x = json.loads(json.loads(out_p2x)["raw"])
    assert inner_p2x["url"] == "https://api.example.test/v1"
    assert inner_p2x["ok"] is True

    # 3. Embedded JSON inside a JSON log string
    emb = json.dumps(
        {"log": 'payload={"u":"https://ex.test/p?sig=synth_emb1","ok":true}', "ok": True}
    )
    out_emb = scrub_url_secrets(emb, max_len=2000)
    assert "synth_emb1" not in out_emb
    parsed_emb = json.loads(out_emb)
    assert parsed_emb["ok"] is True
    assert json.loads(parsed_emb["log"].split("=", 1)[1]) == {
        "u": "https://ex.test/p",
        "ok": True,
    }

    # 4. Plain single-quoted string containing a lone double quote before bare/relative URL
    sq_lone = 'msg=\'bad " char\' https://ex.test/p?a="1"&sig=synth_sq_leak1#frag_sq1'
    out_sql = scrub_url_secrets(sq_lone, max_len=2000)
    assert "synth_sq_leak1" not in out_sql
    assert "frag_sq1" not in out_sql

    sq_lone_rel = 'err=\'missing " quote\' /dl?a="1"&sig=synth_sq_leak2'
    out_sqlr = scrub_url_secrets(sq_lone_rel, max_len=2000)
    assert "synth_sq_leak2" not in out_sqlr

    # 5. Partially-redacted URL idempotency (<redacted> inside query must not stop scrubber)
    pre_red = "https://ex.com/p?a=<redacted>&sig=synth_pre_red_999"
    out_pr = scrub_url_secrets(pre_red, max_len=2000)
    assert "synth_pre_red_999" not in out_pr
    assert out_pr == "https://ex.com/p"

    # 6. Relative URL / query after JSON-escaped \u000b, \u0085, \u00a0, \u2028
    for sep, sec in [
        ("\x0b", "synth_x0b_rel_999"),
        ("\x85", "synth_x85_rel_999"),
        ("\u00a0", "synth_nbsp_rel_999"),
        ("\u2028", "synth_2028_rel_999"),
    ]:
        raw = json.dumps({"log": f"ok{sep}/dl?sig={sec}", "ok": True})
        out = scrub_url_secrets(raw, max_len=2000)
        assert sec not in out, f"leaked {sec!r} in {out!r}"
        assert json.loads(out)["ok"] is True


def test_p41b_r20_sec_004_cookie_auth_containers_amp_and_angle_bracket_breaks() -> None:
    """SEC-004: Cookie=/Set-Cookie=/Authorization= containers, quotes, '&', and '<' breaks."""
    cases = [
        (
            'GET https://example.com/p?a=1&\x0bCookie={"a": "synth_cook_obj_999"}',
            "synth_cook_obj_999",
        ),
        (
            'GET https://example.com/p?a=1&\x0bCookie=["a", "synth_cook_arr_999"]',
            "synth_cook_arr_999",
        ),
        (
            'GET https://example.com/p?a=1&\x0bCookie="a synth_cook_dq_999"',
            "synth_cook_dq_999",
        ),
        (
            'GET https://example.com/p?a=1&\x0bSet-Cookie={"a": "synth_sc_obj_999"}',
            "synth_sc_obj_999",
        ),
        (
            'GET https://example.com/p?a=1&\x0bAuthorization={"a&b": "synth_auth_dict_999"}',
            "synth_auth_dict_999",
        ),
        (
            "GET https://example.com/p?a=1&\x0bCookie=prefs=a&b; session_id=synth_amp_cook",
            "synth_amp_cook",
        ),
        (
            "GET https://example.com/p?a=1&\x0bAuthorization=Custom&v=1 synth_auth_amp",
            "synth_auth_amp",
        ),
        (
            'GET https://example.com/p?a=1&\x0bapi_key=["<tag>","synth_e_leak"]',
            "synth_e_leak",
        ),
        (
            'GET https://example.com/p?a=1&\x0bapi_key="<tag>synth_q_lt"',
            "synth_q_lt",
        ),
    ]
    for raw, secret in cases:
        out = scrub_url_secrets(raw, max_len=2000)
        assert secret not in out, f"leaked {secret!r} from {raw!r} -> {out!r}"


def test_p41b_r20_sec_005_json_multiline_pii_validity_digest_camel_and_apple_keys() -> None:
    """SEC-005/006: Valid JSON after multiline PII, Digest quotes, 2xJSON CRLF, camel sn/pwd."""
    # 1. Single-encoded JSON with Digest/Cookie escaped quotes must NOT stop early
    for log_line, secret in [
        ('Authorization: Digest realm="x", "response"="synth_digest_edq_999"', "synth_digest_edq"),
        ('Cookie: a="1", "session_id"=synth_cookie_comma_edq_999', "synth_cookie_comma_edq"),
    ]:
        out = _scrub_pii_text(json.dumps({"log": log_line, "ok": True}))
        assert secret not in out, out
        assert json.loads(out)["ok"] is True

    # 2. Multiline json.dumps with every PII class + \u2028/\u2029/\u0085/\x0b/\x0c/\x08 -> JSON
    multiline = (
        "failed\nalice.secret@corp.example.com"
        "\nD:/AlicePrivate/wallet/keys.txt"
        "\nD:\\AlicePrivate\\secret.txt"
        "\n~/AlicePrivate/id_rsa"
        "\n192.168.1.50"
        "\nghp_SecretToken99999"
        "\nUSB\\VID_054C&PID_0CE6\\SERIAL999"
        "\x0cfe80::1234:5678"
        "\x08aa:bb:cc:dd:ee:ff"
        "\u2028Authorization: Basic synth_u2028_auth"
        "\u2029Bearer synth_u2029_tok"
        "\x85/Users/AliceX85/file.txt"
        "\x0bmac: aabbccddeeff"
        "\nStatus: 200 OK"
    )
    out_ml = _scrub_pii_text(json.dumps({"log": multiline, "ok": True}))
    parsed_ml = json.loads(out_ml)
    assert parsed_ml["ok"] is True
    for leaked in (
        "alice.secret",
        "AlicePrivate",
        "secret.txt",
        "192.168.1.50",
        "ghp_SecretToken99999",
        "SERIAL999",
        "1234:5678",
        "aa:bb:cc:dd:ee:ff",
        "synth_u2028_auth",
        "synth_u2029_tok",
        "AliceX85",
        "aabbccddeeff",
    ):
        assert leaked not in out_ml, f"leaked {leaked!r} in {out_ml!r}"
    assert "Status: 200 OK" in parsed_ml["log"]

    # 3. Unquoted container KV inside 1x JSON & 2x JSON CRLF + non-string array + Bearer/sn tail
    for obj, secret in [
        ({"log": 'api_key={"k": "synth_1x_kv"}', "ok": True}, "synth_1x_kv"),
        ({"raw": json.dumps(["Authorization: Basic synth_2x_anum", 42])}, "synth_2x_anum"),
        (
            {"raw": json.dumps({"msg": "ok\tBearer synth_2xt1", "s": "ok\ns/n: synth_2xsn1"})},
            "synth_2xt1",
        ),
        ({"raw": json.dumps({"log": "line1\r\nline2", "ok": True})}, ""),
    ]:
        out = _scrub_pii_text(json.dumps(obj))
        if secret:
            assert secret not in out, out
        parsed = json.loads(out)
        if "raw" in parsed:
            inner = json.loads(parsed["raw"])
            assert inner is not None

    # 4. CamelCase deviceSn / deviceSN / userPwd / userPWD in plain text
    for raw, sec in [
        ("deviceSn=synth_camel_sn_1", "synth_camel_sn_1"),
        ("deviceSN: synth_camel_sn_2", "synth_camel_sn_2"),
        ("userPwd=synth_camel_pwd_1", "synth_camel_pwd_1"),
        ("userPWD: synth_camel_pwd_2", "synth_camel_pwd_2"),
    ]:
        out_c = _scrub_pii_text(raw)
        assert sec not in out_c, f"leaked {sec!r} in {out_c!r}"

    # 5. Slash-scoped Apple/OS non-MAC keys & placeholder consistency in support bundle
    for safe_k in (
        "host/macOS14",
        "apple/iMac",
        "apple/MacBook",
        "sys/macOS",
        "MacMini",
        "MacStudio",
        "MacPro",
    ):
        assert not _is_mac_key(safe_k), f"over-redacted {safe_k!r}"

    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(DiagnosticItem(code="OK", title="OK", level="ok", summary="ok"),),
    )
    meta: dict[str, object] = {"api_key": "synth_meta_key", "MacMini": "M4"}
    exp = build_doctor_export_bundle(rep, app_version="0.6.4", os_build=22631, device_meta=meta)
    sup = build_support_bundle(rep, app_version="0.6.4", os_build=22631, device_meta=meta)
    exp_json = exp["json"]
    sup_doc = sup["doctor"]
    assert isinstance(exp_json, dict) and isinstance(sup_doc, dict)
    sup_json = sup_doc["json"]
    assert isinstance(sup_json, dict)
    exp_meta = exp_json["device_meta"]
    sup_meta = sup_json["device_meta"]
    assert isinstance(exp_meta, dict) and isinstance(sup_meta, dict)
    assert exp_meta["api_key"] == sup_meta["api_key"]
    assert exp_meta["MacMini"] == "M4"
