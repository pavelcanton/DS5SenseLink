"""Round 35 regression proofs for P41B_DOCTOR_PII (wiretap MAC, O(N) qhdr, post-JSON, MD/YAML)."""

from __future__ import annotations

import json
import time

from dualsense_bridge.doctor import (
    DiagnosticItem,
    DiagnosticReport,
    _fs_primitives,
    _scrub,
    report_export,
)


def test_p41b_r35_sec_003_perf_002_post_json_extra_secrets_and_strict_md_tables() -> None:
    """SEC-003 + PERF-002: post-obf JSON extra_secrets, MAC OUI extra_secrets, strict MD tables."""
    # 1. Post-normalization embedded JSON MUST still scrub extra_secrets without <redacted> blowup
    for raw in (
        'prefix {\u200b"msg": "my_\\u0073ecret_999"}',
        'prefix {\x1b[31m"msg": "my_\\u0073ecret_999"}',
        'err {"note": "\\u0073ecret_val_42"\x1b[31m}',
    ):
        out = _fs_primitives.scrub_url_secrets(
            raw, extra_secrets=["my_secret_999", "secret_val_42", "ed", "e"], max_len=1000
        )
        assert "my_secret_999" not in out and "secret_val_42" not in out, repr(out)
        assert "<r<redacted>" not in out, repr(out)

    # Numeric JSON extra_secrets with whitespace padding & MAC OUI extra_secrets
    out_pin = _fs_primitives.scrub_url_secrets(
        '{"pin": 987654, "ok": true}', extra_secrets=[" 987654 ", "ed"], max_len=1000
    )
    assert "987654" not in out_pin and "<r<redacted>" not in out_pin, repr(out_pin)
    assert json.loads(out_pin)["ok"] is True

    out_oui = _fs_primitives.scrub_url_secrets(
        '{"bt_mac": "AA:BB:CC:DD:EE:FF"}', extra_secrets=["AA:BB:CC", "ed"], max_len=1000
    )
    assert "AA:BB:CC" not in out_oui and "<r<redacted>" not in out_oui, repr(out_oui)

    # 2. Strict pipe-table vs pipe-query URL disambiguation (zero secret leaks + localized UX)
    pipe_leaks: list[tuple[str, tuple[str, ...]]] = [
        (
            "|https://api.example.com/v1?tok=a|`synth_secret_token_999`|",
            ("synth_secret_token_999",),
        ),
        ("|https://api.example.com/v1?state=ok|code=oauth_secret_99|", ("oauth_secret_99",)),
        ("|https://api.example.com/v1?otp=123456|9876543210|", ("9876543210",)),
        ("|https://api.example.com/v1?pin=123456|789012|", ("789012",)),
        (
            "|https://api.example.com/v1?scope=read|SuperSecret|AdminToken|",
            ("SuperSecret", "AdminToken"),
        ),
        ("|https://api.example.com/v1?otp=abc|MySecretPass|", ("MySecretPass",)),
        ("|https://api.example.com/v1?q=1|topsecretpw|", ("topsecretpw",)),
        (
            "|https://api.example.com/v1?scope=read|MyPassToken|OK|200ms|",
            ("MyPassToken",),
        ),
        (
            "|https://api.example.com/v1?scope=read|`synth_bt_999`|OK|",
            ("synth_bt_999",),
        ),
    ]
    for raw, bads in pipe_leaks:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for bad in bads:
            assert bad not in out, f"leaked {bad!r} in {out!r}"

    md_tables: list[tuple[str, str, str]] = [
        ("|https://api.example.com/v1?sig=synth_4|Работает|200ms|", "synth_4", "|Работает|200ms|"),
        ("|https://api.example.com/v1?sig=synth_4|All Good|200ms|", "synth_4", "|All Good|200ms|"),
        ("|https://api.example.com/v1?tok=synth_s_1|200 OK|", "synth_s_1", "|200 OK|"),
        ("|https://api.example.com/v1?tok=synth_s_1|not-found|", "synth_s_1", "|not-found|"),
    ]
    for raw, bad, keep in md_tables:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        assert bad not in out and keep in out, f"raw={raw!r} -> {out!r}"

    # 3. O(N) scaling of scan_balanced_qhdr_end on escaped single quotes (\')
    t0 = time.perf_counter()
    _scrub.scrub_pii_text('"Cookie": ' + "\\'" * 6000)
    assert time.perf_counter() - t0 < 0.25


def test_p41b_r35_sec_004_005_wiretap_mac_qhdr_comma_esc_sq_chained_and_bearer() -> None:
    """SEC-004 + SEC-005: wiretap quoted MAC, qhdr escaped-sq/comma/paren, chained keys, Bearer."""
    # 1. Backward-compat quoted compact MAC normalization + balanced Markdown bold MAC
    assert "<mac>" in _scrub.scrub_pii_text("prefix mac='AABBCCDDEEFF' suffix")
    assert "<mac>" in _scrub.scrub_pii_text('prefix mac="AABBCCDDEEFF" suffix')
    bold_mac = _scrub.scrub_pii_text("- **bt_mac:** aabbccddeeff")
    assert "aabbccddeeff" not in bold_mac and bold_mac == "- **bt_mac:** <mac>", repr(bold_mac)
    bold_before = _scrub.scrub_pii_text("**bt_mac**:\n  aabbccddeeff")
    assert "aabbccddeeff" not in bold_before, repr(bold_before)

    # 2. Quote-state sync on escaped single quotes, paren tails, and comma-separated qhdr params
    qhdr_cases: list[tuple[str, str]] = [
        ("\"Cookie\": a=\\'; b='}'; session_id=synth_esc_sq_leak_999", "synth_esc_sq_leak_999"),
        (
            "\"Authorization\": Digest user=\\', nonce='}', response=synth_esc_digest_999",
            "synth_esc_digest_999",
        ),
        ('"\\u0043ookie": (1, 2); session_id=synth_uc_paren_999', "synth_uc_paren_999"),
        ('"Cookie": (1, 2), session_id=synth_paren_comma_999', "synth_paren_comma_999"),
        ('"Set-Cookie": true, session_id=synth_setcookie_999; HttpOnly', "synth_setcookie_999"),
        ('"Cookie": null, session_id=synth_comma_null_999', "synth_comma_null_999"),
        (
            '"Cookie": [REDACTED], session_id=synth_spoofed_redacted_999',
            "synth_spoofed_redacted_999",
        ),
        (
            '"Authorization": [REDACTED], realm="x", response="synth_resp_999"',
            "synth_resp_999",
        ),
    ]
    for raw, bad in qhdr_cases:
        p1 = _scrub.scrub_pii_text(raw)
        assert bad not in p1, f"leaked {bad!r}: {p1!r}"
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    # Preserve valid JSON next member after [REDACTED]
    valid_j = '{"Cookie": [REDACTED], "status": "ok"}'
    assert '"status": "ok"' in _scrub.scrub_pii_text(valid_j)

    # 3. Realistic chained quoted secret keys (db_password, github_token, s/n, private_key_1, etc.)
    chain_cases: list[tuple[str, str]] = [
        ('"token":\n"db_password": "synth_db_secret_999"', "synth_db_secret_999"),
        ('"token": "github_token": "synth_gh_secret_999"', "synth_gh_secret_999"),
        ('"token": "service_api_key": "synth_svc_key_999"', "synth_svc_key_999"),
        ('"token": "user_password": "synth_user_pwd_999"', "synth_user_pwd_999"),
        ('"token": "admin_token": "synth_admin_tok_999"', "synth_admin_tok_999"),
        ('"token": "stripe_secret": "synth_stripe_999"', "synth_stripe_999"),
        ('"token": "nexus_api_key": "synth_nexus_val_999"', "synth_nexus_val_999"),
        ('"token": "serial_number": "synth_sn_val_999"', "synth_sn_val_999"),
        ('"token": "s/n": "synth_chain_sn_999"', "synth_chain_sn_999"),
        ('"token": "private_key_1": "synth_chain_pk1_999"', "synth_chain_pk1_999"),
    ]
    for raw, bad in chain_cases:
        assert bad not in _scrub.scrub_pii_text(raw), repr(_scrub.scrub_pii_text(raw))
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    # 4. Escaped-quote Python-prefixed Bearer token
    edq_b = 'Bearer b\\"synth_edq_bearer_999\\"'
    edq_out = _scrub.scrub_pii_text(edq_b)
    assert "synth_edq_bearer_999" not in edq_out and edq_out == 'Bearer b\\"[REDACTED]\\"', repr(
        edq_out
    )


def test_p41b_r35_sec_005_006_bug_055_md_headers_yaml_scalars_and_fenced_space() -> None:
    """SEC-005 + SEC-006 + BUG-055: MD multiline headers/KVs, YAML scalars/lists, fenced spaces."""
    # 1. Markdown bold/italic multiline Cookie, Authorization & api_key + benign bold preservation
    benign_md = "- **Cookie:**\n- **Status:** `ok`"
    assert _scrub.scrub_pii_text(benign_md) == benign_md, repr(_scrub.scrub_pii_text(benign_md))
    benign_auth = "- **Authorization:**\n- **Status:** `ok`"
    assert _scrub.scrub_pii_text(benign_auth) == benign_auth
    benign_yaml_cmt = "api_key:\n  # not configured yet"
    assert _scrub.scrub_pii_text(benign_yaml_cmt) == benign_yaml_cmt

    ml_cases: list[tuple[str, tuple[str, ...]]] = [
        ("- **Cookie:**\n  `synth_md_nl_cookie_bt_999`", ("synth_md_nl_cookie_bt_999",)),
        (
            "- **Cookie:**\n  session_id=synth_md_nl_cookie_999; csrf=synth_csrf_888",
            ("synth_md_nl_cookie_999", "synth_csrf_888"),
        ),
        ("- **Authorization:**\n  `synth_md_nl_auth_bt_999`", ("synth_md_nl_auth_bt_999",)),
        ("- **api_key:**\n  synth_md_nl_unquoted_999", ("synth_md_nl_unquoted_999",)),
        ("***api_key:***\n  synth_md_nl_bi_999", ("synth_md_nl_bi_999",)),
        ("api_key:\n  c3ludGhfc2VjcmV0Xzk5OQ==", ("c3ludGhfc2VjcmV0Xzk5OQ==",)),
        ("secret:\n  urn:live:synth_secret_999", ("synth_secret_999",)),
        ("password:\n  p@ss:word=123", ("p@ss:word=123",)),
        ("api_key:\n  b'synth_yaml_bytes_999'", ("synth_yaml_bytes_999",)),
        ('api_key:\n  b"synth_yaml_bytes_dq_999"', ("synth_yaml_bytes_dq_999",)),
        ('api_key:\n  \\"synth_yaml_edq_999\\"', ("synth_yaml_edq_999",)),
        ("api_key:\n  - synth_yaml_list_999", ("synth_yaml_list_999",)),
        (
            "secret=``` \nsynth_fenced_space_secret_999\nline2_888",
            ("synth_fenced_space_secret_999", "line2_888"),
        ),
        ("secret=``` json\nsynth_fenced_json_1", ("synth_fenced_json_1",)),
        (
            "secret=```\t\n-----BEGIN PRIVATE KEY-----\nmiie_fenced_tab_secret_999",
            ("miie_fenced_tab_secret_999", "BEGIN PRIVATE KEY"),
        ),
        ("secret=`` synth_dbl_bt_1", ("synth_dbl_bt_1",)),
    ]
    for raw, bads in ml_cases:
        pii = _scrub.scrub_pii_text(raw)
        url = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for bad in bads:
            assert bad not in pii, f"pii leaked {bad!r}: {pii!r}"
            assert bad not in url, f"url leaked {bad!r}: {url!r}"

    # 2. End-to-end Doctor report export bundle check
    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem(
                code="D1",
                title="T1",
                level="error",
                summary="**Cookie:**\n  sid=leak_in_md_999",
                recommendation="api_key:\n  YWJjZGVmZ2hpamtsbW5vcA==",
                details={"note": "secret: ``` \nsynth_fenced_export_1"},
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep, app_version="1.0.0", os_build=22631, device_meta={}
    )
    for out_txt in (json.dumps(bundle["json"], allow_nan=False), str(bundle["markdown"])):
        for bad in ("leak_in_md_999", "YWJjZGVmZ2hpamtsbW5vcA==", "synth_fenced_export_1"):
            assert bad not in out_txt, f"export leaked {bad!r}"
