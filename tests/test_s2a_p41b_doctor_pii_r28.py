"""Stage 2A P41B_DOCTOR_PII Round 28 adversarial regression, O(N) & UX tests (zero mocks)."""

from __future__ import annotations

import json
import logging
import os
import pathlib
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r28_sec_005_006_raw_lf_embedded_json_and_truncated_multiline_secrets(
    tmp_path: pathlib.Path,
) -> None:
    # 1. Embedded JSON with raw LF/CRLF PEM private key across all surfaces
    pem_lf = (
        'INFO: {"private_key": "-----BEGIN PRIVATE KEY-----\n'
        'miie_synth_pem_secret_body_999\n-----END PRIVATE KEY-----"}'
    )
    pem_crlf = pem_lf.replace("\n", "\r\n")
    for raw in (pem_lf, pem_crlf):
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        assert "miie_synth_pem_secret_body_999" not in out_p, out_p
        assert "END PRIVATE KEY" not in out_p, out_p
        assert "miie_synth_pem_secret_body_999" not in out_u, out_u
        assert "END PRIVATE KEY" not in out_u, out_u

    # 2. Pre-LF and post-LF tokens must vanish across pii, url, json, markdown, & support bundle
    nested_lf = json.dumps(
        {"msg": 'INFO: {"\\u0073ecret": "synth_inner_lf\nmore_secret_body_999"}'}
    )
    assert "synth_inner_lf" not in _scrub.scrub_pii_text(nested_lf)
    assert "more_secret_body_999" not in _scrub.scrub_pii_text(nested_lf)
    assert "more_secret_body_999" not in _fs_primitives.scrub_url_secrets(nested_lf, max_len=1000)

    md_raw = 'INFO: {"\\u0073ecret": "prefix\nsynth_md_after_lf_999"}'
    lead_lf = 'INFO: {"\\u0073ecret": "\n\tsynth_leading_lf_222"}'
    prev_ml = 'INFO: {"note": "line1\nline2", "s\\/n": "SN_AFTER_NL_LEAK"}'
    broken_l1 = 'INFO: {"broken": "no close\nINFO: {"\\u0073ecret": "LINE2_SECRET_777"}'
    for raw, forbidden in (
        (md_raw, ("prefix", "synth_md_after_lf_999")),
        (lead_lf, ("synth_leading_lf_222",)),
        (prev_ml, ("SN_AFTER_NL_LEAK",)),
        (broken_l1, ("LINE2_SECRET_777",)),
    ):
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for bad in forbidden:
            assert bad not in out_p, f"pii leaked {bad!r} in {out_p!r}"
            assert bad not in out_u, f"url leaked {bad!r} in {out_u!r}"

    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="ML_JSON",
                title="MultilineJson",
                level="warn",
                summary=md_raw,
                recommendation="Inspect logs",
                details={"pem": pem_lf, "lead": lead_lf, "prev": prev_ml},
            ),
        ),
    )
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / "bridge.log").write_text(pem_lf + "\nINFO tail_ok\n", encoding="utf-8")
    bundle = report_export.build_support_bundle(
        rep, app_version="0.8.2", os_build=22631, data_dir=tmp_path
    )
    dumped = json.dumps(bundle)
    for bad in (
        "miie_synth_pem_secret_body_999",
        "synth_md_after_lf_999",
        "synth_leading_lf_222",
        "SN_AFTER_NL_LEAK",
    ):
        assert bad not in dumped, f"support bundle leaked {bad!r}"

    # 3. Truncated multiline JSON (no closing '}') still redacts body without swallowing next log
    trunc_pem = (
        'INFO: {"private_key": "-----BEGIN PRIVATE KEY-----\n'
        'miie_trunc_pem_999\n-----END PRIVATE KEY-----"'
    )
    trunc_lead = 'INFO: {"\\u0073ecret": "\nREAL_TRUNC_LINE2_888'
    assert "miie_trunc_pem_999" not in _scrub.scrub_pii_text(trunc_pem)
    assert "REAL_TRUNC_LINE2_888" not in _scrub.scrub_pii_text(trunc_lead)
    unclosed_next_log = 'secret="unclosed_tok_1\nINFO: safe_next_line'
    out_nl = _scrub.scrub_pii_text(unclosed_next_log)
    assert "unclosed_tok_1" not in out_nl and "safe_next_line" in out_nl
    unclosed_next_kv = 'secret="unclosed_tok_2\nstatus="healthy_keep"'
    out_kv = _scrub.scrub_pii_text(unclosed_next_kv)
    assert "unclosed_tok_2" not in out_kv and "healthy_keep" in out_kv


def test_p41b_r28_sec_004_005_rewind_floor_and_general_rfc8259_escaped_keys() -> None:
    # 1. Earlier string with '{x' must not prevent finding later embedded JSON span
    cases: list[tuple[str, str]] = [
        ('INFO: ["{x", {"a": "x{"s\\/n": "synth_slash_sn_leak"}', "synth_slash_sn_leak"),
        ('INFO: ["{x", {"a": "x{"\\u0073ecret\\"1": "synth_escq_leak"}', "synth_escq_leak"),
        ('INFO: ["{x", {"a": "x{"api\\tkey": "synth_tab_key_leak"}', "synth_tab_key_leak"),
        ('INFO: ["{x", {"a": "x{"sec\\u200bret": "synth_pwn_bingo"}', "synth_pwn_bingo"),
        # 2. Truncated / depth>=36 JSON with arbitrary RFC-8259 key escapes & newline before ':'
        ('INFO: {"s\\/n": "synth_slash_trunc_1"', "synth_slash_trunc_1"),
        ('INFO: {"my\\/\\u0073ecret": "TRUNC_SLASH_U_LEAK"', "TRUNC_SLASH_U_LEAK"),
        (
            'INFO: {"a": ' + "[" * 36 + "1" + "]" * 36 + ', "a\\/\\u0073ecret": "DEPTH36_SLASH_U"}',
            "DEPTH36_SLASH_U",
        ),
        (
            'INFO: {"a": ' + "[" * 36 + "1" + "]" * 36 + ', "a\\/\\u006dac": "aabbccddeeff"}',
            "aabbccddeeff",
        ),
        (
            'INFO: {"a": ' + "[" * 36 + "1" + "]" * 36 + ', "\\u0073ecret\\u00e9": "ACCENT_LEAK"}',
            "ACCENT_LEAK",
        ),
        (
            'INFO: {"a": ' + "[" * 36 + "1" + "]" * 36 + ', "\\u0073ecret"\n: "NL_COLON_LEAK"}',
            "NL_COLON_LEAK",
        ),
        (r'INFO: "{\"s\\/n\": \"DBL_SLASH_SN_LEAK\"', "DBL_SLASH_SN_LEAK"),
        (r'INFO: "{\"\\u0073ecret\\\"1\": \"DBL_ESCQ_LEAK\"', "DBL_ESCQ_LEAK"),
    ]
    for raw, bad in cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        assert bad not in out_p, f"pii leaked {bad!r} in {out_p!r}"
        assert bad not in out_u, f"url leaked {bad!r} in {out_u!r}"

    # Benign escaped JSON key remains valid JSON & untouched
    benign = '{"a\\u0022b": "safe_val"}'
    out_b = _scrub.scrub_pii_text(benign)
    assert json.loads(out_b) == {'a"b': "safe_val"}

    # O(N) rewind budget stress must stay strictly linear and still scrub trailing secret
    stress_ok = "[" + ",".join(['"[1,"'] * 1500) + ', {"a": "x{"s\\/n": "END_STRESS_LEAK"}'
    t0 = time.perf_counter()
    out_s = _scrub.scrub_pii_text(stress_ok)
    assert time.perf_counter() - t0 < 0.65
    assert "END_STRESS_LEAK" not in out_s

    stress_bad = "[" + ",".join(['"[1,"'] * 1500) + ",BAD"
    t1 = time.perf_counter()
    _ = _scrub.scrub_pii_text(stress_bad)
    assert time.perf_counter() - t1 < 0.65


def test_p41b_r28_sec_003_005_all_wrapped_nested_unicode_colon_and_bare_csv_urls() -> None:
    email_cases: list[tuple[str, str]] = [
        ("['https://example.com'],alice@private-corp.internal", "['https://example.com'],<email>"),
        ("('https://example.com'),alice@private-corp.internal", "('https://example.com'),<email>"),
        ("{'https://example.com'},alice@private-corp.internal", "{'https://example.com'},<email>"),
        ('{"https://example.com"},alice@private-corp.internal', '{"https://example.com"},<email>'),
        ('("https://example.com"),alice@private-corp.internal', '("https://example.com"),<email>'),
        ('"(https://example.com)",alice@private-corp.internal', '"(https://example.com)",<email>'),
        ('"[https://example.com]",alice@private-corp.internal', '"[https://example.com]",<email>'),
        ("'(https://example.com)',alice@private-corp.internal", "'(https://example.com)',<email>"),
        (
            '"\'https://example.com\',alice@private-corp.internal"',
            '"\'https://example.com\',<email>"',
        ),
        (
            r'msg="\"https://example.com\",alice@private-corp.internal"',
            r'msg="\"https://example.com\",<email>"',
        ),
        (
            r'INFO: {"msg": "\"https://example.com\",alice@private-corp.internal"',
            r'INFO: {"msg": "\"https://example.com\",<email>"',
        ),
        (
            'INFO: {"https://example.com":"alice@private-corp.internal", BAD',
            'INFO: {"https://example.com":"<email>", BAD',
        ),
        ('"https://example.com":alice@private-corp.internal', '"https://example.com":<email>'),
        (
            '"https://example.com"="alice@private-corp.internal"',
            '"https://example.com"="<email>"',
        ),
        ("'https://example.com':alice@private-corp.internal", "'https://example.com':<email>"),
        ("[https://example.com]:alice@private-corp.internal", "[https://example.com]:<email>"),
        ("(https://example.com):alice@private-corp.internal", "(https://example.com):<email>"),
        ("{https://example.com}:alice@private-corp.internal", "{https://example.com}:<email>"),
        ("«https://example.com»,alice@private-corp.internal", "«https://example.com»,<email>"),
        ("「https://example.com」,alice@private-corp.internal", "「https://example.com」,<email>"),
        ("（https://example.com）,alice@private-corp.internal", "（https://example.com）,<email>"),
        ("“https://example.com”,alice@private-corp.internal", "“https://example.com”,<email>"),
        ("https://example.com,alice@private-corp.internal", "https://example.com,<email>"),
        ("https://example.com;alice@private-corp.internal", "https://example.com;<email>"),
        (
            "https://example.com:8443,alice@private-corp.internal",
            "https://example.com:8443,<email>",
        ),
        (
            "(" + "a" * 140 + " (https://example.com),alice@private-corp.internal)",
            "(" + "a" * 140 + " (https://example.com),<email>)",
        ),
        (
            "call(" + "x" * 135 + ", (https://example.com:8443),alice@private-corp.internal)",
            "call(" + "x" * 135 + ", (https://example.com:8443),<email>)",
        ),
        (
            "(https://example.com:8443),alice@private-corp.internal)",
            "(https://example.com:8443),<email>)",
        ),
    ]
    for raw, expect in email_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        assert out_p == expect and "private-corp.internal" not in out_p, f"pii {raw!r} -> {out_p!r}"
        assert out_u == expect and "private-corp.internal" not in out_u, f"url {raw!r} -> {out_u!r}"

    # UX preservation on quoted URL + colon status
    assert (
        _fs_primitives.scrub_url_secrets('INFO: "https://example.com/a?k=1":status=ok', max_len=500)
        == 'INFO: "https://example.com/a":status=ok'
    )

    # Genuine RFC-3986 userinfo with '),'/',' MUST still redact full userinfo & keep host
    for raw, bads in (
        ("https://alice:12345),pw2@example.com/api?rawsecret999#frag", ("alice", "12345", "pw2")),
        ("(https://alice:12345),pw2@example.com/api#frag)", ("alice", "12345", "pw2", "frag")),
        ("https://alice.smith),pw@example.com/api?rawsecret999", ("alice.smith", "rawsecret999")),
    ):
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        assert "example.com" in out_u
        for b in bads:
            assert b not in out_u, f"rfc3986 leaked {b!r} in {out_u!r}"


def test_p41b_r28_nits_path_punct_log_levels_and_linear_perf() -> None:
    # 1. Path punctuation ergonomics: '!', trailing '.' before ')', and ' - ' prose dash
    assert (
        _scrub.scrub_pii_text(r"Путь C:\Users\Иван\Папка! Повторите попытку.")
        == "Путь <path>! Повторите попытку."
    )
    assert (
        _scrub.scrub_pii_text(r"Check (C:\Users\Alice\folder.) now")
        == "Check (<path>.) now"
    )
    assert (
        _scrub.scrub_pii_text(r"Error at C:\Users\Alice\dir - check permissions")
        == "Error at <path> - check permissions"
    )

    # 2. USERNAME collision with Warning/Debug/Critical preserves log ring levels
    prev_user = os.environ.get("USERNAME")
    rep = DiagnosticReport(os_build=22631, recommended_usbip_port=3240, items=())
    try:
        for lvl_name, lvl_no in (
            ("Warning", logging.WARNING),
            ("Debug", logging.DEBUG),
            ("Critical", logging.CRITICAL),
        ):
            os.environ["USERNAME"] = lvl_name
            _scrub._IDENTITY_CACHE = None
            ring = _diag_log._ScrubbedMemoryRingHandler(maxlen=4)
            ring.emit(logging.LogRecord("t", lvl_no, "f.py", 1, "ok msg", (), None))
            scrubbed = _scrub.scrub_diag_value(ring.snapshot())
            assert scrubbed[0]["level"] == lvl_name.upper(), f"clobbered {lvl_name}: {scrubbed}"
            _ = report_export.build_doctor_export_bundle(rep, app_version="0.8.2", os_build=22631)
    finally:
        if prev_user is None:
            os.environ.pop("USERNAME", None)
        else:
            os.environ["USERNAME"] = prev_user
        _scrub._IDENTITY_CACHE = None

    # 3. O(N) scaling across nested/bare CSV URLs
    for pat in ("['https://a.test']", '"(https://a.test)"', "https://a.test"):
        big = ",".join(pat for _ in range(3000)) + ",alice@private-corp.internal"
        t0 = time.perf_counter()
        out = _fs_primitives.scrub_url_secrets(big, max_len=100_000)
        assert time.perf_counter() - t0 < 0.85
        assert "private-corp.internal" not in out
