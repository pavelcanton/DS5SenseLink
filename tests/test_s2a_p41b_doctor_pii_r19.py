"""Stage 2A Phase 4.1B Round 19 regression tests for P41B_DOCTOR_PII."""

from __future__ import annotations

import json

from dualsense_bridge.doctor._fs_primitives import scrub_url_secrets
from dualsense_bridge.doctor._scrub import (
    _is_mac_key,
    _is_sensitive_key,
    _scrub_diag_value,
    _scrub_pii_text,
)
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport
from dualsense_bridge.doctor.report_export import build_doctor_export_bundle, build_support_bundle


def test_p41b_r19_sec_003_single_vs_double_json_bare_edq_apostrophe_and_json_ws() -> None:
    """SEC-003: Single-JSON escaped quotes, top-level edq, apostrophe in sq-JSON, JSON escapes."""
    # 1. Single-encoded JSON prose with escaped quotes around/inside URLs must never leak
    single_cases = [
        (
            json.dumps(
                {
                    "msg": (
                        'GET "https://api.example.test/v1?filter="all"&sig=synth_b13_999" failed'
                    ),
                    "ok": True,
                }
            ),
            "synth_b13_999",
        ),
        (
            json.dumps(
                {
                    "msg": 'Client sent "GET https://ex.test/p?j={"k":"v"}&sig=synth_520 HTTP/1.1"',
                    "ok": True,
                }
            ),
            "synth_520",
        ),
        (
            json.dumps(
                {
                    "msg": 'Failed ("/dl?q="1"&sig=synth_b14_999")',
                    "ok": True,
                }
            ),
            "synth_b14_999",
        ),
        (
            json.dumps(
                {
                    "msg": 'bad " char in https://ex.test/p?a="1"&sig=synth_leak_111',
                    "ok": True,
                }
            ),
            "synth_leak_111",
        ),
        (
            json.dumps(
                {
                    "msg": '{note} GET https://ex.test/p?a="1"&sig=synth_brace_999',
                    "ok": True,
                }
            ),
            "synth_brace_999",
        ),
    ]
    for raw, secret in single_cases:
        out = scrub_url_secrets(raw, max_len=2000)
        assert secret not in out, f"leaked {secret!r} in {out!r}"
        parsed = json.loads(out)
        assert parsed["ok"] is True

    # 2. Top-level bare escaped quotes must return to None (not phantom '"')
    bare_edq = 'cmd=\\"foo\\" https://cdn.example.test/p?a="1"&sig=synth_j1_1#frag_j1'
    out_be = scrub_url_secrets(bare_edq, max_len=2000)
    assert "synth_j1_1" not in out_be
    assert "frag_j1" not in out_be

    bare_edq_json = 'cmd=\\"foo\\" {"url": "https://cdn.example.test/p?sig=synth_k1", "ok": true}'
    out_bej = scrub_url_secrets(bare_edq_json, max_len=2000)
    assert "synth_k1" not in out_bej
    assert json.loads(out_bej.split(" ", 1)[1]) == {
        "url": "https://cdn.example.test/p",
        "ok": True,
    }

    # 3. Single-quoted JSON containing possessive apostrophe before trailing bare URL
    sq_apos = (
        'curl -d \'{"msg": "drivers\' log", "ok": true}\' '
        'https://cdn.example.test/p?a="1"&sig=synth_b15_999'
    )
    out_sqa = scrub_url_secrets(sq_apos, max_len=2000)
    assert "synth_b15_999" not in out_sqa

    # 4. JSON-escaped line/tab/control breaks inside json.dumps strings must NOT swallow headers
    esc_ws_cases = [
        (
            json.dumps(
                {"log": "GET https://ex.test/p?a=1\nAuthorization: Basic dXNlcjpzZWNyZXQ=", "ok": 1}
            ),
            "dXNlcjpzZWNyZXQ=",
        ),
        (
            json.dumps(
                {"log": "GET /dl?a=1\r\nCookie: sid=s1; session_id=synth_crlf_cook", "ok": 1}
            ),
            "synth_crlf_cook",
        ),
        (
            json.dumps(
                {"log": "GET https://ex.test/p?a=1\tCookie: sid=s1; auth=synth_tab_cook", "ok": 1}
            ),
            "synth_tab_cook",
        ),
        (
            json.dumps(
                {
                    "raw": json.dumps(
                        {
                            "log": (
                                "GET https://ex.test/p?a=1\x0bAuthorization: Basic synth_2x_vbrk"
                            ),
                            "ok": True,
                        }
                    )
                }
            ),
            "synth_2x_vbrk",
        ),
    ]
    for raw, secret in esc_ws_cases:
        out = scrub_url_secrets(raw, max_len=2000)
        assert secret not in out, f"leaked {secret!r} in {out!r}"
        parsed = json.loads(out)
        if "raw" in parsed:
            inner = json.loads(parsed["raw"])
            assert inner["ok"] is True

    # 5. Localization guillemets and trailing '?' after single-quoted URL
    guil = '{"msg": "Ошибка «https://cdn.example.test/p?sig=секрет_7»?", "ok": true}'
    out_g = scrub_url_secrets(guil, max_len=2000)
    assert "секрет_7" not in out_g
    assert json.loads(out_g) == {"msg": "Ошибка «https://cdn.example.test/p»?", "ok": True}

    sq_q = '{"msg": "Retry \'https://cdn.example.test/p?sig=synth_q\'?", "ok": true}'
    out_sqq = scrub_url_secrets(sq_q, max_len=2000)
    assert "synth_q" not in out_sqq
    assert json.loads(out_sqq) == {"msg": "Retry 'https://cdn.example.test/p'?", "ok": True}


def test_p41b_r19_sec_004_container_auth_eq_cookie_nbsp_and_long_hdr_breakouts() -> None:
    """SEC-004: Container KV, Authorization=, Cookie= space/NBSP/>64ch, escaped-quote KV breaks."""
    pad = "x" * 72
    cases = [
        (
            'GET https://example.com/p?a=1&\x0bapi_key=["a", "synth_a3_999"]',
            "synth_a3_999",
        ),
        (
            'GET https://example.com/p?a=1&\x0btoken={"k": "synth_a4_999"}',
            "synth_a4_999",
        ),
        (
            "GET https://example.com/p?a=1&\x0bpassword=(a, synth_a5_999)",
            "synth_a5_999",
        ),
        (
            'GET https://example.com/p?a=1&\x0bbt_mac=["00:11", "aabbccddeeff"]',
            "aabbccddeeff",
        ),
        (
            'GET https://example.com/p?a=1&\x1b[0ms/n#["a", "synth_a20_999"]',
            "synth_a20_999",
        ),
        (
            "GET https://example.com/p?a=1&\x0bAuthorization=Basic synth_a1_999",
            "synth_a1_999",
        ),
        (
            "GET https://example.com/p?a=1&\rAuthorization=Bearer synth_a2_999",
            "synth_a2_999",
        ),
        (
            "GET https://example.com/p?a=1&\x1b[0mProxy-Authorization=Basic synth_pa_999",
            "synth_pa_999",
        ),
        (
            'GET https://example.com/p?a=1&\x0bAuthorization=Digest username="a", '
            'response="synth_a22_999"',
            "synth_a22_999",
        ),
        (
            "GET https://example.com/p?a=1&\x0bCookie=a=1 ; session_id=synth_a6_999",
            "synth_a6_999",
        ),
        (
            "GET https://example.com/p?a=1&\x0bCookie=a=1;\u00a0sid=synth_nbsp_104",
            "synth_nbsp_104",
        ),
        (
            f"GET https://example.com/p?a=1&\x0bCookie=a={pad}; sid=synth_long_cookie_107",
            "synth_long_cookie_107",
        ),
        (
            f'GET https://example.com/p?a=1&\x1b[0mapi_key="{pad} synth_long_qsp_106"',
            "synth_long_qsp_106",
        ),
        (
            'GET https://example.com/p?a=1&\x0bapi_key="a\\" synth_a7_999"',
            "synth_a7_999",
        ),
    ]
    for raw, secret in cases:
        out = scrub_url_secrets(raw, max_len=2000)
        assert secret not in out, f"leaked {secret!r} from {raw!r} -> {out!r}"


def test_p41b_r19_sec_005_json_esc_boundaries_sn_pwd_plural_mac_and_intranet() -> None:
    """SEC-005: JSON-escaped \\n bounds, plural macaddrs/addresses, sn/pwd, single-label host."""
    text_cases = [
        (
            json.dumps({"log": "req failed\nAuthorization: Basic dXNlcjpzZWNyZXQ="}),
            "dXNlcjpzZWNyZXQ=",
        ),
        (
            json.dumps({"log": "req failed\nBearer synth_json_bearer_999"}),
            "synth_json_bearer_999",
        ),
        (
            json.dumps({"log": "req failed\ns/n: synth_json_sn_999"}),
            "synth_json_sn_999",
        ),
        (
            json.dumps({"log": "req failed\n/Users/AliceSecret/file.txt"}),
            "AliceSecret",
        ),
        ('{"controller/sn": "synth_c9_999", "ok": true}', "synth_c9_999"),
        ('{"device sn": "synth_c8_999", "ok": true}', "synth_c8_999"),
        ('{"user_pwd": "synth_pwd_999", "ok": true}', "synth_pwd_999"),
        ("device_s/n: synth_uq_sn_999", "synth_uq_sn_999"),
        ("controller_s/n=synth_uq_csn_999", "synth_uq_csn_999"),
        ('{"bt_mac_addresses": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
        ('{"btMacAddresses": ["aabbccddeeff", "112233445566"], "ok": true}', "aabbccddeeff"),
        ('{"device_mac_addrs": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
        ('{"macaddresses": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
        ('{"macaddrs": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
        ('{"btmacs1": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
    ]
    for raw, secret in text_cases:
        out = _scrub_pii_text(raw)
        assert secret not in out, f"leaked {secret!r} from {raw!r} -> {out!r}"

    # Non-MAC keys must NOT be over-redacted in text scrubbing
    for safe_raw, expected_val in [
        ('{"emacs": "1234567890", "ok": true}', "1234567890"),
        ('{"iMac": ["M3", "2024"], "ok": true}', "M3"),
        ('{"MacBook": {"chip": "M3"}, "ok": true}', "M3"),
        ('{"macOS14": "14.5", "ok": true}', "14.5"),
    ]:
        out_safe = _scrub_pii_text(safe_raw)
        assert expected_val in out_safe, f"over-redacted {safe_raw!r} -> {out_safe!r}"

    # Single-label host:port in compact double-encoded JSON preserves email field
    intra = json.dumps(
        {
            "raw": json.dumps(
                {"url": "http://intranet:8080", "email": "alice@example.com"},
                separators=(",", ":"),
            )
        }
    )
    out_intra = _scrub_pii_text(intra)
    assert json.loads(json.loads(out_intra)["raw"]) == {
        "url": "http://intranet:8080",
        "email": "<email>",
    }


def test_p41b_r19_sec_006_cross_surface_mac_and_sn_pwd_parity_no_overredact() -> None:
    """SEC-006: Full dict/export/support parity for plural/numbered MACs and s/n, sn, pwd keys."""
    mac_keys = (
        "macaddr1",
        "macaddress1",
        "bt_macaddr1",
        "bt_macaddress1",
        "bluetoothmacaddr1",
        "macaddresses",
        "macaddrs",
        "bt_macaddresses",
        "btmacaddresses",
        "paired_macaddrs",
        "btmacs1",
        "bt_mac_addresses",
        "device_mac_addrs",
    )
    for k in mac_keys:
        assert _is_mac_key(k), f"_is_mac_key({k!r}) should be True"

    safe_mac_keys = ("iMac", "iMacs", "MacBook", "macOS", "macOS14", "mac_os_14", "emacs", "tarmac")
    for k in safe_mac_keys:
        assert not _is_mac_key(k), f"_is_mac_key({k!r}) should be False"

    sn_keys = (
        "device s/n",
        "device_s/n",
        "device-s/n",
        "controller s/n",
        "s/n_1",
        "s/n primary",
        "device_sn",
        "device sn",
        "controller/sn",
        "controller sn",
        "user_pwd",
    )
    for k in sn_keys:
        assert _is_sensitive_key(k), f"_is_sensitive_key({k!r}) should be True"

    for safe_k in ("snapshot", "dsn", "os_name", "is_new", "app_version"):
        assert not _is_sensitive_key(safe_k), f"_is_sensitive_key({safe_k!r}) should be False"

    payload: dict[str, object] = dict.fromkeys(mac_keys, "aabbccddeeff")
    for k in sn_keys:
        payload[k] = "synth_sn_export_999"
    payload["iMac"] = "24-inch"
    payload["MacBook"] = "Pro"
    payload["macOS14"] = "14.5"

    scrubbed = _scrub_diag_value(payload)
    assert "aabbccddeeff" not in json.dumps(scrubbed)
    assert "synth_sn_export_999" not in json.dumps(scrubbed)
    assert scrubbed["iMac"] == "24-inch"
    assert scrubbed["MacBook"] == "Pro"
    assert scrubbed["macOS14"] == "14.5"

    report = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem(
                code="BT_INFO",
                title="Bluetooth",
                level="info",
                summary="mac_addresses=aabbccddeeff",
                details=payload,
            ),
        ),
    )
    bundle = build_doctor_export_bundle(
        report, app_version="0.6.4", os_build=22631, device_meta=payload
    )
    assert "aabbccddeeff" not in json.dumps(bundle["json"])
    assert "aabbccddeeff" not in str(bundle["markdown"])
    assert "synth_sn_export_999" not in json.dumps(bundle["json"])
    assert "synth_sn_export_999" not in str(bundle["markdown"])

    support = build_support_bundle(
        report, app_version="0.6.4", os_build=22631, device_meta=payload, runtime_summary=payload
    )
    sup_json = json.dumps(support)
    assert "aabbccddeeff" not in sup_json
    assert "synth_sn_export_999" not in sup_json
