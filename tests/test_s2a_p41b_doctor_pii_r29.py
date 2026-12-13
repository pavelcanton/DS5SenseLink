"""Stage 2A P41B_DOCTOR_PII Round 29 adversarial regression, O(N) & E2E tests (zero mocks)."""

from __future__ import annotations

import json
import pathlib
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticReport


def test_p41b_r29_sec_004_005_search_prefix_over512_escaped_quotes_and_rewind_budget() -> None:
    # 1. Inputs >512 bytes must NOT bypass escaped-quote or long >160-char RFC-8259 JSON keys
    pad = "INFO healthy_padding_entry " * 25  # > 650 bytes
    over512_cases: list[tuple[str, str]] = [
        (pad + ' {"\\u0073ecret\\"1": "synth_leak_over512_a"', "synth_leak_over512_a"),
        (pad + ' {"my_secret\\"1": "synth_leak_kv512"', "synth_leak_kv512"),
        (pad + ' {"s\\/n\\"1": "synth_leak_over512_d"', "synth_leak_over512_d"),
        (pad + ' {"bt_\\u006dac\\"1": "aabbccddeeff"', "aabbccddeeff"),
        (
            pad + r' "{\"\\u0073ecret\\\"1\": \"synth_dbl_q_512\"}"',
            "synth_dbl_q_512",
        ),
        (
            pad + ' {"' + ("\\u200b" * 30) + 'secret": "synth_long_zw_key_512"',
            "synth_long_zw_key_512",
        ),
        (
            'INFO: {"a": '
            + ("[" * 36)
            + "1"
            + ("]" * 36)
            + ', "\\u0073ecret\\"1": "synth_d36_pad_after_1"} '
            + pad,
            "synth_d36_pad_after_1",
        ),
    ]
    for raw, bad in over512_cases:
        assert len(raw) > 512
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=2000)
        assert bad not in out_p, f"pii >512 leaked {bad!r}"
        assert bad not in out_u, f"url >512 leaked {bad!r}"

    # 2. Long string with early '[' (>256 chars before trailing embedded JSON) must NOT drain budget
    long_prefix_str = '["' + "[" + ("a" * 320) + '{"\\u0073ecret\\"1":"leak_budget_drain"}'
    multi_prefix = ("[" + '"' + "[" + ("x" * 320) + '", ') * 6 + long_prefix_str
    t0 = time.perf_counter()
    out_m = _scrub.scrub_pii_text(multi_prefix)
    assert time.perf_counter() - t0 < 0.5
    assert "leak_budget_drain" not in out_m
    assert "leak_budget_drain" not in _fs_primitives.scrub_url_secrets(multi_prefix, max_len=4000)


def test_p41b_r29_sec_005_006_bug_055_multiline_stop_line_trunc_pem_edq_and_bearer(
    tmp_path: pathlib.Path,
) -> None:
    # 1. _ML_STOP_LINE_RE must actually fire for j > 0: NEVER swallow next KV or log lines
    unclosed_kv = 'secret="unclosed_tok_2\nstatus="healthy_keep"'
    out_kv = _scrub.scrub_pii_text(unclosed_kv)
    assert "unclosed_tok_2" not in out_kv and '\nstatus="healthy_keep"' in out_kv, repr(out_kv)

    unclosed_next_sec = 'token="unclosed_1\npassword="synth_leaked_pwd_888"'
    out_ns = _scrub.scrub_pii_text(unclosed_next_sec)
    assert "unclosed_1" not in out_ns and "synth_leaked_pwd_888" not in out_ns, repr(out_ns)
    assert "\npassword=" in out_ns, repr(out_ns)

    unclosed_log_and_api = (
        'secret="unclosed_tok_1\nINFO: safe_next_line\napi_key="synth_leaked_api_key_999"'
    )
    out_la = _scrub.scrub_pii_text(unclosed_log_and_api)
    assert "unclosed_tok_1" not in out_la and "synth_leaked_api_key_999" not in out_la
    assert "\nINFO: safe_next_line\n" in out_la, repr(out_la)

    blank_then_logs = (
        'secret="\nINFO: safe_line_1\n2026-12-13 safe_line_2\nERROR: critical_crash_info'
    )
    out_bl = _scrub.scrub_pii_text(blank_then_logs)
    assert "INFO: safe_line_1" in out_bl and "ERROR: critical_crash_info" in out_bl, repr(out_bl)

    # 2. Truncated multiline PEM (including Proc-Type/DEK-Info & Base64 ==) + truncated token + edq
    trunc_pem = (
        'INFO: {"private_key": "-----BEGIN RSA PRIVATE KEY-----\n'
        "Proc-Type: 4,ENCRYPTED\n"
        "DEK-Info: AES-128-CBC,0123456789ABCDEF\n\n"
        "miie_trunc_body_1==\n"
        "miie_trunc_body_2="
    )
    trunc_tok = 'token="line1_synth_tok\nline2_synth_secret_body\nline3_synth_secret_tail'
    edq_pem = (
        r'INFO: {\"private_key\": \"-----BEGIN PRIVATE KEY-----'
        + "\nmiie_edq_body_999\n"
        + r'-----END PRIVATE KEY-----\"'
    )
    for raw, bads in (
        (trunc_pem, ("miie_trunc_body_1", "miie_trunc_body_2", "0123456789ABCDEF")),
        (trunc_tok, ("line1_synth_tok", "line2_synth_secret_body", "line3_synth_secret_tail")),
        (edq_pem, ("miie_edq_body_999",)),
    ):
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=2000)
        for bad in bads:
            assert bad not in out_p, f"pii leaked {bad!r} in {out_p!r}"
            assert bad not in out_u, f"url leaked {bad!r} in {out_u!r}"

    # 3. E2E bridge.log + build_support_bundle preserves healthy lines & redacts later api_key
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / "bridge.log").write_text(unclosed_log_and_api + "\n", encoding="utf-8")
    tail = _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=50)
    joined_tail = "\n".join(tail)
    assert "safe_next_line" in joined_tail and "synth_leaked_api_key_999" not in joined_tail
    rep = DiagnosticReport(os_build=22631, recommended_usbip_port=3240, items=())
    bundle = report_export.build_support_bundle(
        rep, app_version="0.8.2", os_build=22631, data_dir=tmp_path
    )
    assert "synth_leaked_api_key_999" not in json.dumps(bundle)

    # 4. Bearer container regression fix: NO spurious quotes around [REDACTED]
    assert _scrub.scrub_pii_text('Bearer {"tok":"synth_b_1"}') == "Bearer [REDACTED]"
    out_bj = _scrub.scrub_pii_text('{"auth": "Bearer {\\"tok\\":\\"synth_b_2\\"}"}')
    assert "synth_b_2" not in out_bj and json.loads(out_bj) == {"auth": "Bearer [REDACTED]"}


def test_p41b_r29_sec_003_004_005_obf_csv_backtick_pipe_unicode_and_python_repr_urls() -> None:
    # 1. ANSI/ZWSP/NUL inside or right after bare/quoted CSV URLs
    obf_cases: list[str] = [
        "https://example.com\x1b[0m,alice@private-corp.internal",
        '"https://example.com"\x1b[0m,alice@private-corp.internal',
        "https://exa\u200bmple.com,alice@private-corp.internal",
        "https://example.com\x00,alice@private-corp.internal",
        "https://example.com,\x1b[31malice@private-corp.internal",
    ]
    for raw in obf_cases:
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        out_p = _scrub.scrub_pii_text(raw)
        assert "private-corp.internal" not in out_u and "example.com" in out_u, repr(out_u)
        assert "private-corp.internal" not in out_p and "example.com" in out_p, repr(out_p)

    # 2. Backtick, pipe, double-wrapped Unicode, userinfo-comma CSV, and compact Python reprs
    exact_cases: list[tuple[str, str, str]] = [
        (
            "`https://example.com`,alice@private-corp.internal",
            "`https://example.com`,<email>",
            "`https://example.com`,<email>",
        ),
        (
            "`https://example.com`:alice@private-corp.internal",
            "`https://example.com`:<email>",
            "`https://example.com`:<email>",
        ),
        (
            "|https://example.com|alice@private-corp.internal|",
            "|https://example.com|<email>|",
            "|https://example.com|<email>|",
        ),
        (
            '"«https://example.com»",alice@private-corp.internal',
            '"«https://example.com»",<email>',
            '"«https://example.com»",<email>',
        ),
        (
            r'\"«https://example.com»\",alice@private-corp.internal',
            r'\"«https://example.com»\",<email>',
            r'\"«https://example.com»\",<email>',
        ),
        (
            '"「https://example.com」",alice@private-corp.internal',
            '"「https://example.com」",<email>',
            '"「https://example.com」",<email>',
        ),
        (
            '"（https://example.com）",alice@private-corp.internal',
            '"（https://example.com）",<email>',
            '"（https://example.com）",<email>',
        ),
        (
            "https://user:pa,ss@example.com,alice@private-corp.internal",
            "https://<redacted>@example.com,<email>",
            "https://example.com,<email>",
        ),
        (
            "https://user:pa;ss@example.com;bob@private-corp.internal",
            "https://<redacted>@example.com;<email>",
            "https://example.com;<email>",
        ),
        (
            "https://user:pa,ss@example.com:8443,alice@private-corp.internal",
            "https://<redacted>@example.com:8443,<email>",
            "https://example.com:8443,<email>",
        ),
        (
            "{'url':'https://example.com','email':'alice@private-corp.internal'}",
            "{'url':'https://example.com','email':'<email>'}",
            "{'url':'https://example.com','email':'<email>'}",
        ),
        (
            "['https://example.com','alice@private-corp.internal']",
            "['https://example.com','<email>']",
            "['https://example.com','<email>']",
        ),
        (
            "('https://example.com','alice@private-corp.internal')",
            "('https://example.com','<email>')",
            "('https://example.com','<email>')",
        ),
        (
            "{'https://example.com':'alice@private-corp.internal'}",
            "{'https://example.com':'<email>'}",
            "{'https://example.com':'<email>'}",
        ),
        (
            "url='https://example.com',email='alice@private-corp.internal'",
            "url='https://example.com',email='<email>'",
            "url='https://example.com',email='<email>'",
        ),
        (
            "['https://user:pass@example.com','alice@private-corp.internal']",
            "['https://<redacted>@example.com','<email>']",
            "['https://example.com','<email>']",
        ),
    ]
    for raw, exp_p, exp_u in exact_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        assert out_p == exp_p and "private-corp.internal" not in out_p, f"pii {raw!r} -> {out_p!r}"
        assert out_u == exp_u and "private-corp.internal" not in out_u, f"url {raw!r} -> {out_u!r}"
