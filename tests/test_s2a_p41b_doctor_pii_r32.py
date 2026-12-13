"""Stage 2A P41B_DOCTOR_PII Round 32 adversarial regression, O(N) & UX tests (zero mocks)."""

from __future__ import annotations

import json
import time

from dualsense_bridge.doctor import _fs_primitives, _scrub, diag_logging, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r32_sec_003_perf_002_linear_wrap_url_and_path_frag_rawq_no_leak() -> None:
    # 1. O(N) wrapped URL scanning on 64 KB closer floods (zero O(N^2) blowup)
    for label, payload in (
        ("pipe_64k", "|https://a" + ("|" * 64_000) + "@ex.com/p"),
        ("guil_64k", "«https://a" + ("»" * 64_000) + "@ex.com/p"),
        ("sq_comma_32k", "'https://a" + ("'," * 32_000) + "@ex.com'"),
        ("pipe_q_64k", "|https://ex.com/?a=" + ("|" * 64_000)),
    ):
        t0 = time.perf_counter()
        _ = _scrub.scrub_pii_text(payload)
        dt_p = time.perf_counter() - t0
        t1 = time.perf_counter()
        _ = _fs_primitives.scrub_url_secrets(payload, max_len=70_000)
        dt_u = time.perf_counter() - t1
        assert dt_p < 0.45, f"{label} pii O(N^2) stall: {dt_p:.3f}s"
        assert dt_u < 0.45, f"{label} url O(N^2) stall: {dt_u:.3f}s"

    # 2. Multi-delimiter, >256-char, Unicode & fragment-tail wrapped URLs must NOT leak
    leak_cases: list[tuple[str, str]] = [
        (
            "2026-12-13|INFO|https://api.example.com/v1/a|b|c#synth_frag_pipe2_999",
            "synth_frag_pipe2_999",
        ),
        (
            "2026-12-13|INFO|https://api.example.com/v1/a|b|c?synth_rawq_pipe2_999",
            "synth_rawq_pipe2_999",
        ),
        (
            "2026-12-13|INFO|https://api.example.com/v1/a|" + ("x" * 260) + "#synth_longpipe_999",
            "synth_longpipe_999",
        ),
        ("`https://api.example.com/v1/a`b`c#synth_frag_bt2_999`", "synth_frag_bt2_999"),
        ("«https://api.example.com/v1/a»b#synth_frag_guil_999»", "synth_frag_guil_999"),
        ("«https://api.example.com/v1/a»b?synth_rawq_guil_999»", "synth_rawq_guil_999"),
        (
            "\u201ehttps://api.example.com/v1/a\u201cb#synth_frag_low9_999\u201c",
            "synth_frag_low9_999",
        ),
        (
            "«https://api.example.com/v1/doc#sec»synth_guil_frag_tail_999",
            "synth_guil_frag_tail_999",
        ),
        (
            "«https://api.example.com/v1/mod?x=1»" + ("a" * 70) + "&sig=synth_guil_65_leak_999",
            "synth_guil_65_leak_999",
        ),
    ]
    for raw, bad in leak_cases:
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        assert bad not in out_u, f"url leaked {bad!r} in {out_u!r}"

    # 3. Adjacent queried URLs in Markdown table split cleanly without eating the 2nd column
    tbl = "|https://api.example.com/a?tok=synth_1|https://api.example.com/b?tok=synth_2|"
    out_tbl = _fs_primitives.scrub_url_secrets(tbl, max_len=500)
    assert out_tbl == "|https://api.example.com/a|https://api.example.com/b|", repr(out_tbl)


def test_p41b_r32_sec_004_005_006_cross_prose_chained_keys_headers_wrap_vals_and_paths() -> None:
    # 1. Cross-prose & contraction apostrophe MUST NOT corrupt UI text or eat real secret keys
    ui_preserve: list[str] = [
        'Service "DualSense" (no auth token) listening on ":8765"',
        'Step "1": no serial found in "#0"',
        'Button "Сохранить" (без token) ":включено"',
    ]
    for raw in ui_preserve:
        assert _scrub.scrub_pii_text(raw) == raw, repr(_scrub.scrub_pii_text(raw))

    eaten_key_cases: list[tuple[str, str]] = [
        ('msg="a" no token ":" "secret": "synth_eaten_secret_999"', "synth_eaten_secret_999"),
        (
            "User doesn't have token ':' 'api_key': 'synth_contraction_leak_999'",
            "synth_contraction_leak_999",
        ),
        (
            "don't check token ':secret': 'synth_apostrophe_eat_999'",
            "synth_apostrophe_eat_999",
        ),
        ('{"token":\n"api_key": "synth_eaten_dq_999"', "synth_eaten_dq_999"),
        ('{"secret":\n"password": "synth_empty_nl_pwd_999"}', "synth_empty_nl_pwd_999"),
        ('"Authorization":\n"Cookie": "session_id=synth_hdr_eat_999"', "synth_hdr_eat_999"),
        ('"password": "secret": "synth_chain_999"', "synth_chain_999"),
    ]
    for raw, bad in eaten_key_cases:
        assert bad not in _scrub.scrub_pii_text(raw), f"pii leaked {bad!r}"
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000), f"url leaked {bad!r}"

    # 2. Compound, underscore & space-padded Authorization / Cookie raw multi-token headers
    hdr_cases: list[tuple[str, tuple[str, ...]]] = [
        (
            "client_authorization: Basic dXNlcjpzeW50aF9wYXNzXzk5OQ==",
            ("dXNlcjpzeW50aF9wYXNzXzk5OQ==",),
        ),
        (
            '"client_authorization": Basic dXNlcjpzeW50aF9xYXV0aF85OTk=',
            ("dXNlcjpzeW50aF9xYXV0aF85OTk=",),
        ),
        (
            "'client_authorization': Basic c3ludGhfYmFzaWNfOTk5",
            ("c3ludGhfYmFzaWNfOTk5",),
        ),
        (
            'client_authorization: Digest username="alice", nonce="synth_nonce_999", '
            'response="synth_resp_888"',
            ("synth_nonce_999", "synth_resp_888"),
        ),
        ("auth_cookie: a=1; session_id=synth_us_ck_999", ("synth_us_ck_999",)),
        ("auth_cookie=theme=dark; session_id=synth_acookie_999", ("synth_acookie_999",)),
        (
            "Set_Cookie: theme=dark; session_id=synth_set_cookie_us_999",
            ("synth_set_cookie_us_999",),
        ),
        ("Proxy_Authorization: Basic synth_proxy_auth_us_999", ("synth_proxy_auth_us_999",)),
        ('" Cookie ": theme=dark; session_id=synth_cookie_space_999', ("synth_cookie_space_999",)),
        ('"Authorization ": Basic c3ludGhfYmFzaWNfOTk5', ("c3ludGhfYmFzaWNfOTk5",)),
        (
            '{"client_\\u0061uthorization": Basic dXNlcjpzeW50aF9lc2NfOTk5',
            ("dXNlcjpzeW50aF9lc2NfOTk5",),
        ),
        ('{"auth_\\u0063ookie": a=1; session_id=synth_escck_999', ("synth_escck_999",)),
    ]
    for raw, bads in hdr_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for bad in bads:
            assert bad not in out_p, f"pii hdr leaked {bad!r} in {out_p!r}"
            assert bad not in out_u, f"url hdr leaked {bad!r} in {out_u!r}"

    # 3. Backtick & Unicode-wrapped KV values + mid-backtick KV values
    wrap_kv_cases: list[tuple[str, str]] = [
        ("token=`synth_bt_secret_999`", "synth_bt_secret_999"),
        ("password=abc`synth_mid_bt_999", "synth_mid_bt_999"),
        ("secret=\u201csynth_curly_999\u201d", "synth_curly_999"),
        ("api_key=«synth_guil_999»", "synth_guil_999"),
        ("serial=\u201esynth_low9_999\u201c", "synth_low9_999"),
        ("token=「synth_cjk_999」", "synth_cjk_999"),
    ]
    for raw, bad in wrap_kv_cases:
        assert bad not in _scrub.scrub_pii_text(raw), f"pii wrap kv leaked {bad!r}"
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=500), f"url wrap kv {bad!r}"

    # 4. Windows/UNC paths with typographic apostrophe, em-dash, en-dash & backtick
    path_cases: list[tuple[str, str]] = [
        ("C:\\Users\\Alice\\Alice\u2019s Private\\keys.txt", "keys.txt"),
        ("C:\\Users\\Alice\\My Game \u2014 Private\\save.dat", "save.dat"),
        ("C:\\Users\\Alice\\my`private\\keys.txt", "keys.txt"),
        ("\\\\corp-nas\\share\\Alice \u2014 HR\\salaries.xlsx", "salaries.xlsx"),
    ]
    for raw, bad in path_cases:
        assert bad not in _scrub.scrub_pii_text(raw), f"pii path leaked {bad!r}"
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=500), f"url path {bad!r}"
        assert bad not in _fs_primitives.scrub_windows_paths(raw, max_len=500), f"win path {bad!r}"


def test_p41b_r32_sec_005_006_bug_055_multiline_md_bold_and_export_dag_cache() -> None:
    # 1. Two-phase multiline scanner: inner quoted keys, blank lines, log close, apostrophe, edq
    ml_cases: list[tuple[str, tuple[str, ...]]] = [
        (
            'secret="{\n  \\"payload\\": \\"synth_ml_pretty_dq_999\\"\n}"',
            ("synth_ml_pretty_dq_999",),
        ),
        (
            "Cookie: 'a=1;\n  \"k\": \"synth_cookie_ml_999\"\n"
            "  session_id=synth_cookie_tail_888'",
            ("synth_cookie_ml_999", "synth_cookie_tail_888"),
        ),
        (
            "credentials='line1\n  \"client_data\": \"synth_cred_leak_999\"\nline3'",
            ("synth_cred_leak_999",),
        ),
        (
            "secret=\"line1\n  'note': 'synth_sq_in_dq_ml_leak_999'\nline3\"",
            ("synth_sq_in_dq_ml_leak_999",),
        ),
        ('secret="hdr_part_111\n\nbody_synth_blank_999"', ("body_synth_blank_999",)),
        ('password="line1\nINFO: closing_secret_999"', ("closing_secret_999",)),
        ('password="line1\n2026-12-13 10:00:00 closing_ts_666"', ("closing_ts_666",)),
        ('Authorization: "Bearer part1\nINFO: raw_hdr_close_999"', ("raw_hdr_close_999",)),
        (
            "private_key='-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
            "Comment: Alice's key\n\n"
            "lQOY_apos_pgp_999\n-----END PGP PRIVATE KEY BLOCK-----'",
            ("lQOY_apos_pgp_999",),
        ),
        (
            r'{"msg": "\"secret\": \"line1'
            + "\n"
            + r'  {\"key\": \"val\"}'
            + "\n"
            + r'line3_edq_leak_999\""}',
            ("line3_edq_leak_999",),
        ),
        (
            r'{"msg": "\"secret\": \"line1' + "\n" + r'line2 edq bs trail_999\\"',
            ("trail_999",),
        ),
    ]
    for raw, bads in ml_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=2000)
        for bad in bads:
            assert bad not in out_p, f"pii ml leaked {bad!r} in {out_p!r}"
            assert bad not in out_u, f"url ml leaked {bad!r} in {out_u!r}"

    # 2. Markdown bold metadata bullets stay intact & bold inline secrets redact cleanly
    bold_leak = "- **api_key:** `synth_bold_md_999`"
    out_bold = _scrub.scrub_pii_text(bold_leak)
    assert "synth_bold_md_999" not in out_bold and "- **api_key:**" in out_bold, repr(out_bold)

    report = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="DOC_OK",
                title="Check",
                level="ok",
                summary='Service "DualSense" (no auth token) listening on ":8765"',
            ),
        ),
    )
    bundle = report_export.build_support_bundle(
        report,
        app_version="1.0.0",
        os_build=22631,
        device_meta={"serial_number": "SN999", "ssh_private_key": "KEY999"},
    )
    rescrubbed = _scrub.scrub_diag_value(bundle)
    md = rescrubbed["doctor"]["markdown"]
    assert "- **serial_number:** `<redacted>`" in md, repr(md)
    assert "- **ssh_private_key:** `<redacted>`" in md, repr(md)
    assert 'listening on ":8765"' in md, repr(md)

    # 3. Diamond DAG metadata scrubbing shares str_cache (linear speed, zero hang)
    node: object = {"note": "C:\\Users\\Alice\\file.txt " + ("ok " * 20)}
    for _ in range(18):
        node = {"l": node, "r": node}
    t0 = time.perf_counter()
    exp = report_export.build_doctor_export_bundle(
        report, app_version="1.0.0", os_build=22631, device_meta={"dag": node}
    )
    dt_dag = time.perf_counter() - t0
    assert dt_dag < 0.6, f"export DAG scrub too slow: {dt_dag:.3f}s"
    assert "Alice" not in json.dumps(exp["json"])
    assert diag_logging.read_bounded_log_tail is not None
