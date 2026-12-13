"""Stage 2A P41B_DOCTOR_PII Round 33 adversarial regression, O(N) & UX tests (zero mocks)."""

from __future__ import annotations

import json
import pathlib
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r33_sec_003_perf_002_extra_secrets_single_pass_url_wrap_and_speed() -> None:
    # 1. Single-pass extra_secrets: zero <redacted> corruption & zero O(2^k) exponential blowup
    corrupt_check = _fs_primitives.scrub_url_secrets(
        "https://ex.com/v1/my_secret_token_999",
        extra_secrets=["my_secret_token_999", "ed"],
        max_len=200,
    )
    assert corrupt_check == "https://ex.com/v1/<redacted>", repr(corrupt_check)
    exp_secrets = [f"s{i}" for i in range(20)] + ["e", "d", "re", "ed", "act", "redacted"]
    t0 = time.perf_counter()
    exp_out = _fs_primitives.scrub_url_secrets(
        "https://ex.com/v1/s0_s1_s2", extra_secrets=exp_secrets, max_len=200
    )
    assert (time.perf_counter() - t0) < 0.05
    assert "<redacted>" in exp_out and "<r<redacted>" not in exp_out

    # 2. Unicode closer followed by ',&sig=' / ':&sig=' MUST NOT split prematurely
    for raw, bad in (
        (
            "«https://api.example.com/v1/doc?a=1»,&sig=synth_guil_comma_sig_999",
            "synth_guil_comma_sig_999",
        ),
        (
            "«https://api.example.com/v1/doc#sec»,&frag=synth_guil_frag_comma_999",
            "synth_guil_frag_comma_999",
        ),
    ):
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        assert bad not in out_u, f"leaked {bad!r} in {out_u!r}"

    # 3. Backtick/pipe wrapped queried URLs preserve closing punct & Markdown table columns
    for raw, exp in (
        ("Check `https://api.example.com/v1?tok=synth_1`.", "Check `https://api.example.com/v1`."),
        (
            "See (`https://api.example.com/v1?tok=synth_1`), ok",
            "See (`https://api.example.com/v1`), ok",
        ),
        (
            "Failed on `https://api.example.com/v1?sig=synth_1`: timeout",
            "Failed on `https://api.example.com/v1`: timeout",
        ),
        (
            "|https://api.example.com/v1?sig=synth_4|OK|200ms|",
            "|https://api.example.com/v1|OK|200ms|",
        ),
        (
            "|`https://a.example.com/p?k=synth_mb1`|`https://b.example.com/q?k=synth_mb2`|",
            "|`https://a.example.com/p`|`https://b.example.com/q`|",
        ),
    ):
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        assert out_u == exp, f"{raw!r} -> {out_u!r} != {exp!r}"

    # 4. Pre-path str.find() jump keeps sq_comma_32k & sq_strict_host_32k ultra-fast even under cov
    for label, payload in (
        ("sq_comma_32k", "'https://a" + ("'," * 32_000) + "@ex.com'"),
        ("sq_strict_host_32k", "'https://a.b" + ("'," * 32_000) + "@ex.com'"),
    ):
        t1 = time.perf_counter()
        _ = _scrub.scrub_pii_text(payload)
        _ = _fs_primitives.scrub_url_secrets(payload, max_len=70_000)
        dt = time.perf_counter() - t1
        assert dt < 0.25, f"{label} slow: {dt:.3f}s"


def test_p41b_r33_sec_004_005_006_quoted_colon_py_prefix_headers_and_paths() -> None:
    # 1. Single-line quoted secret values followed by ':' / '=' MUST redact & preserve prose
    colon_cases: list[tuple[str, str, str]] = [
        (
            'Error: password="synth_pwd_colon_999": invalid format',
            "synth_pwd_colon_999",
            "invalid format",
        ),
        ("Error: token='synth_tok_colon_999': expired", "synth_tok_colon_999", "expired"),
        ('"api_key": "synth_apikey_colon_999": rejected', "synth_apikey_colon_999", "rejected"),
        ('{"msg": "token=\\"synth_edq_colon_999\\": bad"}', "synth_edq_colon_999", "bad"),
        ('secret="synth_port_999":8080', "synth_port_999", ":8080"),
        (
            'token="synth_real_secret_999": failed to verify',
            "synth_real_secret_999",
            "failed to verify",
        ),
        ('secret="synth_val_123" = mismatched', "synth_val_123", "mismatched"),
        (
            'Ошибка: token="синтетический_секрет_999": отклонён',
            "синтетический_секрет_999",
            "отклонён",
        ),
    ]
    for raw, bad, keep in colon_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        assert bad not in out_p and keep in out_p, f"pii {raw!r} -> {out_p!r}"
        assert bad not in out_u and keep in out_u, f"url {raw!r} -> {out_u!r}"

    # 2. Punctuation-preceded quoted keys & Python b/r/u/f prefixed keys/values/Bearer/MAC
    prefix_cases: list[tuple[str, str]] = [
        ('}"secret": "synth_bare_rbrace_999"', "synth_bare_rbrace_999"),
        (']"token": "synth_rbracket_999"', "synth_rbracket_999"),
        (')"password": "synth_rparen_999"', "synth_rparen_999"),
        ('/"secret": "synth_slash_999"', "synth_slash_999"),
        ('**"api_key"**: "synth_md_qkey_999"', "synth_md_qkey_999"),
        ('-"secret": "synth_dash_q_999"', "synth_dash_q_999"),
        ('cfg."secret": "synth_dotq_888"', "synth_dotq_888"),
        ('："secret": "synth_cjk_colon_q_999"', "synth_cjk_colon_q_999"),
        ("{b'api_key': b'synth_bytes_sq_999'}", "synth_bytes_sq_999"),
        ('{b"password": b"synth_bytes_dq_999"}', "synth_bytes_dq_999"),
        ('{"secret": b"synth_bytes_val_999"}', "synth_bytes_val_999"),
        ("secret=r'synth_raw_val_999'", "synth_raw_val_999"),
        ("{'bt_mac': b'aabbccddeeff'}", "aabbccddeeff"),
        ("Bearer b'synth_bearer_bytes_999'", "synth_bearer_bytes_999"),
    ]
    for raw, bad in prefix_cases:
        assert bad not in _scrub.scrub_pii_text(raw), f"pii leaked {bad!r}"
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=600), f"url leaked {bad!r}"

    # 3. Quoted raw headers: backtick/quoted tails, balanced braces/brackets, outer quote safety
    hdr_cases: list[tuple[str, tuple[str, ...]]] = [
        ('"Authorization": `Bearer` synth_bt_tail_999', ("synth_bt_tail_999", "[REDACTED]]")),
        (
            '"Cookie": `a=1`; session_id=synth_ck_bt_tail_999',
            ("synth_ck_bt_tail_999", "[REDACTED]]"),
        ),
        ('"Cookie": prefs={"t":1}; session_id=synth_ck_brace_999', ("synth_ck_brace_999",)),
        ('"Cookie": arr=[1,2]; session_id=synth_ck_brack_999', ("synth_ck_brack_999",)),
        ('"Authorization": Basic [grp] synth_auth_brack_999', ("synth_auth_brack_999",)),
        ('"Cookie": "a=1"; session_id=synth_ck_dq_tail_999', ("synth_ck_dq_tail_999",)),
        (
            '"client_authorization": "Basic" dXNlcjpzeW50aF90cmFpbF84ODg=',
            ("dXNlcjpzeW50aF90cmFpbF84ODg=",),
        ),
    ]
    for raw, bads in hdr_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        for bad in bads:
            assert bad not in out_p, f"pii hdr {bad!r} in {out_p!r}"
            assert bad not in out_u, f"url hdr {bad!r} in {out_u!r}"

    nested_hdr = 'msg="\'Cookie\': a=1; session_id=synth_in_dq_999" status=healthy_ok'
    out_nh = _scrub.scrub_pii_text(nested_hdr)
    assert "synth_in_dq_999" not in out_nh and "status=healthy_ok" in out_nh, repr(out_nh)

    # 4. Plural possessive apostrophe in Windows path
    poss_path = "C:\\Users\\Alice\\Users\u2019 Private\\keys.txt"
    assert "keys.txt" not in _scrub.scrub_pii_text(poss_path)
    assert "keys.txt" not in _fs_primitives.scrub_windows_paths(poss_path, max_len=400)


def test_p41b_r33_sec_005_006_bug_055_multi_bt_triple_q_md_bold_long_and_ml_logs(
    tmp_path: pathlib.Path,
) -> None:
    # 1. Multi-backtick, triple-quote, multiline backtick PEM, wrapped MACs, 2+ log ml & plural PEM
    cases: list[tuple[str, str]] = [
        ("token=``synth_dbl_bt_999``", "synth_dbl_bt_999"),
        ("api_key=```synth_tri_bt_999```", "synth_tri_bt_999"),
        ("secret=```\nsynth_tbt_ml_999\n```", "synth_tbt_ml_999"),
        ('secret="""\nsynth_triple_dq_999\n"""', "synth_triple_dq_999"),
        ("password='''\nsynth_triple_sq_999\n'''", "synth_triple_sq_999"),
        (
            "private_key=`-----BEGIN PRIVATE KEY-----\nMIIE_bt_ml_c5\n-----END PRIVATE KEY-----`",
            "MIIE_bt_ml_c5",
        ),
        ("bt_mac=`aabbccddeeff`", "aabbccddeeff"),
        ("bt_mac=«aabbccddeeff»", "aabbccddeeff"),
        ("- **device_mac:** `aabbccddeeff`", "aabbccddeeff"),
        ("- **bt_mac:** aabbccddeeff", "aabbccddeeff"),
        ('secret="line1\nINFO: sub1\nINFO: sub2\nclosing_ml2log_999"', "closing_ml2log_999"),
        (
            "private_key='-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
            "Comment: users' key\nERROR: embedded_note\n\n"
            "lQOY_plural_pem_999\n-----END PGP PRIVATE KEY BLOCK-----'",
            "lQOY_plural_pem_999",
        ),
    ]
    for raw, bad in cases:
        assert bad not in _scrub.scrub_pii_text(raw), f"pii leaked {bad!r}"
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1500), f"url leaked {bad!r}"

    # 2. Single-line edq ending with literal \\ before outer closing " preserves sibling JSON
    edq_bs = r'{"msg": "\"secret\": \"val_bs_999\\"", "keep": "healthy_ok"}'
    out_eb = _scrub.scrub_pii_text(edq_bs)
    assert "val_bs_999" not in out_eb and '"keep": "healthy_ok"' in out_eb, repr(out_eb)

    # 3. Markdown bold KV & compact MAC at >512 bytes (real log tail & Doctor Report)
    pad = "INFO healthy_padding_line_entry_0123456789 " * 20
    long_md = (
        pad
        + "\n- **api_key:** `synth_tail_md_111`"
        + "\n- **token**: `synth_tail_md_222`"
        + "\n- *secret:* `synth_tail_md_333`"
        + "\n- **device_mac:** `AABBCC112233`"
    )
    out_lmd = _scrub.scrub_pii_text(long_md)
    for bad in ("synth_tail_md_111", "synth_tail_md_222", "synth_tail_md_333", "AABBCC112233"):
        assert bad not in out_lmd, f"long md leaked {bad!r}"

    # End-to-end build_doctor_export_bundle + read_bounded_log_tail with >512B summary/log
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir()
    (logs_dir / "bridge.log").write_text(long_md + "\n", encoding="utf-8")
    tail = _diag_log.read_bounded_log_tail(data_dir=tmp_path)
    for bad in ("synth_tail_md_111", "synth_tail_md_222", "AABBCC112233"):
        assert bad not in tail, f"log tail leaked {bad!r}"

    report = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="DOC_BOLD",
                title="Long",
                level="warn",
                summary=(
                    pad
                    + " - **api_key:** `synth_report_bold_999` **password**: synth_report_pwd_888"
                ),
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(
        report, app_version="1.0.0", os_build=22631
    )
    dump = json.dumps(bundle["json"]) + "\n" + str(bundle["markdown"])
    assert "synth_report_bold_999" not in dump and "synth_report_pwd_888" not in dump
