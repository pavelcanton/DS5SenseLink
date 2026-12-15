"""Stage 2A Phase 4.1B Round 18 regression tests for P41B_DOCTOR_PII."""

from __future__ import annotations

import json
import time

from dualsense_bridge.doctor._fs_primitives import scrub_url_secrets
from dualsense_bridge.doctor._scrub import _is_mac_key, _scrub_diag_value, _scrub_pii_text
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport
from dualsense_bridge.doctor.report_export import build_doctor_export_bundle, build_support_bundle


def test_p41b_r18_sec_003_json_trailing_bs_single_quotes_cyrillic_and_double_json() -> None:
    """SEC-003: bs%2==0 quote close, single-quote isolation, Cyrillic/bracket rel URLs & 2xJSON."""
    # 1. Single-encoded JSON with Windows trailing backslash dir must stay valid JSON & scrub URL
    payload_bs = json.dumps(
        {
            "dir": "C:\\Users\\Alice\\",
            "url": "https://cdn.example.test/dl?sig=synth_s1_999",
            "ok": True,
        }
    )
    out_bs = scrub_url_secrets(payload_bs, max_len=2000)
    parsed_bs = json.loads(out_bs)
    assert parsed_bs["ok"] is True
    assert parsed_bs["url"] == "https://cdn.example.test/dl"
    assert "synth_s1_999" not in out_bs
    assert "Alice" not in out_bs

    # 2. Trailing escaped backslash before bare URL with quoted query must not invert q_ctx
    raw_bs2 = (
        '{"dir": "C:\\\\Users\\\\Alice\\\\"} '
        'GET https://cdn.example.test/p?j={"k":"v"}&sig=synth_leak_json_bs2_999#frag_j2'
    )
    out_bs2 = scrub_url_secrets(raw_bs2, max_len=2000)
    assert "synth_leak_json_bs2_999" not in out_bs2
    assert "frag_j2" not in out_bs2
    assert '"k":"v"' not in out_bs2

    raw_rel_bs2 = (
        'dir="C:\\\\Users\\\\Alice\\\\" '
        'GET /dl?a="1"&sig=synth_leak_rel_bs2_999#frag_rel2'
    )
    out_rel_bs2 = scrub_url_secrets(raw_rel_bs2, max_len=2000)
    assert "synth_leak_rel_bs2_999" not in out_rel_bs2
    assert "frag_rel2" not in out_rel_bs2

    # 3. Single-quoted log fragment with inner double quotes must not leak subsequent bare URL
    raw_sqdq = (
        'msg=\'failed "GET" request\' '
        'https://cdn.example.test/p?a="1"&sig=synth_leak_sqdq_999#frag_sqdq'
    )
    out_sqdq = scrub_url_secrets(raw_sqdq, max_len=2000)
    assert "synth_leak_sqdq_999" not in out_sqdq
    assert "frag_sqdq" not in out_sqdq

    raw_rel_sqdq = (
        'msg=\'failed "GET" request\' '
        '/dl?a="1"&sig=synth_leak_rel_sqdq_999#frag_rel'
    )
    out_rel_sqdq = scrub_url_secrets(raw_rel_sqdq, max_len=2000)
    assert "synth_leak_rel_sqdq_999" not in out_rel_sqdq
    assert "frag_rel" not in out_rel_sqdq

    # 4. Single-quoted curl JSON payload must preserve inner JSON structure
    curl_sq = 'curl -d \'{"url":"https://cdn.example.test/p?sig=synth_s4","ok":true}\''
    out_curl = scrub_url_secrets(curl_sq, max_len=2000)
    assert "synth_s4" not in out_curl
    assert '"ok":true' in out_curl
    inner_curl = out_curl.split("'", 1)[1].rsplit("'", 1)[0]
    assert json.loads(inner_curl) == {"url": "https://cdn.example.test/p", "ok": True}

    # 5. Cyrillic & bracketed relative URLs and bare queries must scrub cleanly
    for sample, secret in [
        ("GET /мод.zip?synth_cyr_bare_999 HTTP/1.1", "synth_cyr_bare_999"),
        ("GET /dl?секрет=999 HTTP/1.1", "секрет=999"),
        ('"?секрет_токен_999"', "секрет_токен_999"),
        ("GET [/dl?synth_brack_999] HTTP/1.1", "synth_brack_999"),
        ("GET [?synth_brack_q_999] HTTP/1.1", "synth_brack_q_999"),
    ]:
        cleaned = scrub_url_secrets(sample, max_len=2000)
        assert secret not in cleaned, f"leaked {secret!r} in {cleaned!r}"

    # 6. Double-encoded JSON: prose-prefixed URL, trailing backslash query, ANSI-prefixed URL
    dj_prose = json.dumps(
        {
            "raw": json.dumps(
                {
                    "msg": "Failed: https://cdn.example.test/mod.zip?sig=synth_s2",
                    "ok": True,
                }
            )
        }
    )
    out_djp = scrub_url_secrets(dj_prose, max_len=2000)
    assert "synth_s2" not in out_djp
    inner_djp = json.loads(json.loads(out_djp)["raw"])
    assert inner_djp == {"msg": "Failed: https://cdn.example.test/mod.zip", "ok": True}

    dj_bs5 = json.dumps(
        {"raw": json.dumps({"url": "https://cdn.example.test/p?sig=synth_bs5\\", "ok": True})}
    )
    out_bs5 = scrub_url_secrets(dj_bs5, max_len=2000)
    assert "synth_bs5" not in out_bs5
    inner_bs5 = json.loads(json.loads(out_bs5)["raw"])
    assert inner_bs5 == {"url": "https://cdn.example.test/p", "ok": True}

    dj_ansi = json.dumps(
        {
            "raw": json.dumps(
                {"url": "\x1b[31mhttps://cdn.example.test/p?sig=synth_ansi2", "ok": True}
            )
        }
    )
    out_dja = scrub_url_secrets(dj_ansi, max_len=2000)
    assert "synth_ansi2" not in out_dja
    inner_dja = json.loads(json.loads(out_dja)["raw"])
    assert inner_dja["ok"] is True
    assert inner_dja["url"].endswith("https://cdn.example.test/p")

    # 7. Prose closers inside double-quoted JSON strings (single-quoted URL & parenthesized rel URL)
    sq_in_dq = '{"msg": "Ошибка \'https://cdn.example.test/p?sig=секрет_7\'!", "ok": true}'
    out_sq_dq = scrub_url_secrets(sq_in_dq, max_len=2000)
    assert "секрет_7" not in out_sq_dq
    assert json.loads(out_sq_dq) == {
        "msg": "Ошибка 'https://cdn.example.test/p'!",
        "ok": True,
    }

    paren_rel_dq = '{"msg": "Failed (/dl?sig=synth_p9). Retry", "ok": true}'
    out_pr_dq = scrub_url_secrets(paren_rel_dq, max_len=2000)
    assert "synth_p9" not in out_pr_dq
    assert json.loads(out_pr_dq) == {"msg": "Failed (/dl). Retry", "ok": True}


def test_p41b_r18_sec_004_zero_ows_http_headers_and_compact_json_after_url_delims() -> None:
    """SEC-004: Zero-OWS RFC 9110 headers and compact JSON after ?/&/= + vbreak or ANSI escape."""
    cases = [
        (
            "GET https://example.com/p?a=1&\x0bAuthorization:Basic synth_hdr_101",
            "synth_hdr_101",
        ),
        (
            "GET https://example.com/p?a=1&\x0bAuthorization:Bearer synth_hdr_102",
            "synth_hdr_102",
        ),
        (
            "GET https://example.com/p?a=1&\x0bCookie:theme=dark; session_id=synth_hdr_104",
            "synth_hdr_104",
        ),
        (
            "GET https://example.com/p?a=1&\x0bSet-Cookie:a=1; sid=synth_hdr_105; HttpOnly",
            "synth_hdr_105",
        ),
        (
            'GET https://example.com/p?a=1&\x0b"Authorization":"Basic synth_hdr_106"',
            "synth_hdr_106",
        ),
        (
            'GET https://example.com/p?a=1&\x0b"api_key":"val synth_hdr_114"',
            "synth_hdr_114",
        ),
        (
            '{"url":"https://ex.test/p?a=1&\x0bAuthorization:Basic synth_h5"}',
            "synth_h5",
        ),
        (
            "GET https://example.com/p?a=1&\x1b[0mSet-Cookie:a=1; sid=synth_ansi_sc_999",
            "synth_ansi_sc_999",
        ),
        (
            'GET https://example.com/p?a=1&\x0bapi_key="val synth_qsp_115"',
            "synth_qsp_115",
        ),
    ]
    for raw, secret in cases:
        out = scrub_url_secrets(raw, max_len=2000)
        assert secret not in out, f"leaked {secret!r} from {raw!r} -> {out!r}"
        if raw.startswith("{"):
            parsed = json.loads(out)
            assert secret not in parsed["url"]

    # Normal query param with quoted single-token value + trailing secret param still scrubs both
    q_tail = 'GET https://example.com/p?a=1&\x1b[0mtoken="foo"&sig=synth_qtail_999'
    out_qt = scrub_url_secrets(q_tail, max_len=2000)
    assert "synth_qtail_999" not in out_qt
    assert "foo" not in out_qt


def test_p41b_r18_sec_005_multiword_quoted_kv_double_json_creds_and_unc8() -> None:
    """SEC-005: Multi-word quoted secret keys, compact 2xJSON url+email, and 8-bs UNC paths."""
    multiword_cases = [
        ('{"user password": "synth_pw_999", "ok": true}', "synth_pw_999"),
        ('{"auth token": "synth_tok_999", "ok": true}', "synth_tok_999"),
        ('{"client secret": "synth_sec_999", "ok": true}', "synth_sec_999"),
        ('{"device serial": "synth_ser_999", "ok": true}', "synth_ser_999"),
        ('{"primary api key": "synth_ak_999", "ok": true}', "synth_ak_999"),
        ('{"device s/n": "synth_sn_999", "ok": true}', "synth_sn_999"),
        ('{"ssh private key": "synth_pk_999", "ok": true}', "synth_pk_999"),
        ('{"bt mac primary": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
        ('{"bt_macs": "aabbccddeeff, 112233445566", "ok": true}', "aabbccddeeff"),
        ('{"bluetooth_macs": ["aabbccddeeff", "112233445566"], "ok": true}', "112233445566"),
    ]
    for raw, secret in multiword_cases:
        out = _scrub_pii_text(raw)
        assert secret not in out, f"leaked {secret!r} from {raw!r} -> {out!r}"
        parsed = json.loads(out)
        assert parsed["ok"] is True

    # Compact double-encoded JSON with URL + email must preserve both fields cleanly
    compact_2x = json.dumps(
        {
            "raw": json.dumps(
                {"url": "https://example.com", "email": "alice@example.com"},
                separators=(",", ":"),
            )
        }
    )
    out_c2x = _scrub_pii_text(compact_2x)
    inner_c2x = json.loads(json.loads(out_c2x)["raw"])
    assert inner_c2x == {"url": "https://example.com", "email": "<email>"}

    # Compact double-encoded JSON with URL userinfo AND email must scrub BOTH cleanly
    compact_2x_creds = json.dumps(
        {
            "raw": json.dumps(
                {"url": "https://user:pass@example.com", "email": "alice@example.com"},
                separators=(",", ":"),
            )
        }
    )
    out_c2xc = _scrub_pii_text(compact_2x_creds)
    assert "user:pass" not in out_c2xc
    assert "alice" not in out_c2xc
    inner_c2xc = json.loads(json.loads(out_c2xc)["raw"])
    assert inner_c2xc == {"url": "https://<redacted>@example.com", "email": "<email>"}

    # Double-encoded UNC path with 8 leading backslashes must remain valid outer & inner JSON
    unc_2x = json.dumps(
        {"inner": json.dumps({"dir": "\\\\fileserver\\share\\alice\\doc.txt", "ok": True})}
    )
    out_unc = _scrub_pii_text(unc_2x)
    assert "fileserver" not in out_unc
    assert "alice" not in out_unc
    inner_unc = json.loads(json.loads(out_unc)["inner"])
    assert inner_unc == {"dir": "<path>", "ok": True}

    # ReDoS regression budget on long backslash/quote runs
    t0 = time.perf_counter()
    _ = scrub_url_secrets('{"raw": "\\"' + ("\\\\" * 4000) + 'https://ex.test/p?a=1\\""}')
    assert (time.perf_counter() - t0) < 0.5


def test_p41b_r18_sec_006_mac_key_plural_compound_parity_and_macos_safe() -> None:
    """SEC-006: Plural *macs & compound *mac_* keys redacted across diag/export; macOS preserved."""
    mac_keys = (
        "bt_macs",
        "paired_macs",
        "device_macs",
        "bluetooth_macs",
        "btMacs",
        "bluetoothmac_1",
        "bluetoothmac_primary",
        "meshmac_backup",
        "switchmac_alt",
        "bt mac primary",
    )
    for k in mac_keys:
        assert _is_mac_key(k), f"_is_mac_key({k!r}) should be True"

    for safe_k in ("macOS", "mac_os", "mac_os_version", "hmac_mode", "hmac_sha256", "tarmac"):
        assert not _is_mac_key(safe_k), f"_is_mac_key({safe_k!r}) should be False"

    raw_details: dict[str, object] = dict.fromkeys(mac_keys, "aabbccddeeff")
    raw_details["macOS"] = "14.5"
    raw_details["hmac_mode"] = "sha256"

    scrubbed_diag = _scrub_diag_value(raw_details)
    for k in mac_keys:
        assert "aabbccddeeff" not in str(scrubbed_diag[k]), f"diag leaked {k}"
    assert scrubbed_diag["macOS"] == "14.5"
    assert scrubbed_diag["hmac_mode"] == "sha256"

    report = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem(
                code="BT_INFO",
                title="Bluetooth",
                level="info",
                summary="ok",
                details=raw_details,
            ),
        ),
    )
    bundle = build_doctor_export_bundle(
        report, app_version="0.6.4", os_build=22631, device_meta=raw_details
    )
    bundle_json = bundle["json"]
    assert isinstance(bundle_json, dict)
    assert "aabbccddeeff" not in json.dumps(bundle_json)
    assert "aabbccddeeff" not in str(bundle["markdown"])
    dev_meta = bundle_json["device_meta"]
    assert isinstance(dev_meta, dict)
    assert dev_meta["macOS"] == "14.5"
    assert dev_meta["hmac_mode"] == "sha256"

    support = build_support_bundle(
        report, app_version="0.6.4", os_build=22631, device_meta=raw_details
    )
    assert "aabbccddeeff" not in json.dumps(support)
    doc_section = support["doctor"]
    assert isinstance(doc_section, dict)
    doc_json = doc_section["json"]
    assert isinstance(doc_json, dict)
    sup_meta = doc_json["device_meta"]
    assert isinstance(sup_meta, dict)
    assert sup_meta["macOS"] == "14.5"
