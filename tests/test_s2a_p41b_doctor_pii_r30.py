"""Stage 2A P41B_DOCTOR_PII Round 30 adversarial regression, O(N) & E2E tests (zero mocks)."""

from __future__ import annotations

import json
import pathlib
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticReport


def test_p41b_r30_sec_003_004_005_contextual_pipe_backtick_obf_csv_and_py_repr() -> None:
    # 1. Pipe / backtick / Unicode closers INSIDE URL queries, fragments, or userinfo MUST NOT leak
    pipe_url_cases: list[tuple[str, tuple[str, ...]]] = [
        (
            "https://api.example.com/v1/mod?fields=id|name&sig=synth_leaked_sig_999#frag_777",
            ("synth_leaked_sig_999", "frag_777"),
        ),
        (
            '{"url": "https://api.example.com/v1/mod?filter=a|b&sig=synth_dq_pipe_999#frag_777"}',
            ("synth_dq_pipe_999", "frag_777"),
        ),
        (
            "'https://api.example.com/v1/mod?filter=a|b&sig=synth_sq_pipe_999#frag_777'",
            ("synth_sq_pipe_999", "frag_777"),
        ),
        (
            r'\"https://api.example.com/v1/mod?filter=a|b&sig=synth_edq_pipe_999#frag_777\"',
            ("synth_edq_pipe_999", "frag_777"),
        ),
        ("/api/v1/items?fields=a|b&sig=synth_rel_pipe_999", ("synth_rel_pipe_999",)),
        ("GET ?fields=a|b&sig=synth_bq_pipe_999 HTTP/1.1", ("synth_bq_pipe_999",)),
        (
            "https://api.example.com/v1/doc#section|synth_pipe_frag_903",
            ("synth_pipe_frag_903",),
        ),
        (
            '{"url": "https://api.example.com/v1?x=1`2&sig=synth_bt_q_999"}',
            ("synth_bt_q_999",),
        ),
        (
            '{"url": "https://api.example.com/v1?x=1»2&sig=synth_guil_q_999"}',
            ("synth_guil_q_999",),
        ),
    ]
    for raw, bads in pipe_url_cases:
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        for bad in bads:
            assert bad not in out_u, f"url leaked {bad!r} in {out_u!r}"

    for raw, bads in (
        (
            "https://alice:pa|ss99@example.com/api?sig=synth_leaked_sig_999",
            ("alice", "pa|ss99", "synth_leaked_sig_999"),
        ),
        (
            "https://alice:pa`synth_bt_lh_932@localhost:8080/api?k=synth_k1",
            ("alice", "synth_bt_lh_932", "synth_k1"),
        ),
    ):
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        out_p = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out_u, f"url creds leaked {bad!r} in {out_u!r}"
        for bad in bads[:-1]:
            assert bad not in out_p, f"pii creds leaked {bad!r} in {out_p!r}"

    # 2. Contextual wrapped pipe / backtick / Unicode + obfuscated bare CSV emails/mailto
    for raw in (
        "https://example.com,ali\u200bce@private-corp.internal",
        "https://example.com,alice@priv\x1b[31mate-corp.internal",
        "https://example.com,alice\x1b[31m@private-corp.internal",
        "https://example.com;ali\u200bce@private-corp.internal",
        "https://example.com,mail\u200bto:alice@private-corp.internal",
        "|https://example.com|alice@private-corp.internal|",
        "https://example.com|alice@private-corp.internal",
        "`https://example.com`,alice@private-corp.internal",
        '"«https://example.com»",alice@private-corp.internal',
        r'\"«https://example.com»\",alice@private-corp.internal',
    ):
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        out_p = _scrub.scrub_pii_text(raw)
        assert "private-corp.internal" not in out_u and "example.com" in out_u, repr(out_u)
        assert "private-corp.internal" not in out_p and "example.com" in out_p, repr(out_p)

    # 3. Compact Python repr containers after single-quoted URLs
    for raw in (
        "['https://example.com',{'email':'alice@private-corp.internal'}]",
        "('https://example.com',['alice@private-corp.internal'])",
        "['https://example.com',1,'alice@private-corp.internal']",
        "{'https://example.com':{'email':'alice@private-corp.internal'}}",
    ):
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        assert "private-corp.internal" not in out_p and "example.com" in out_p, repr(out_p)
        assert "private-corp.internal" not in out_u and "example.com" in out_u, repr(out_u)


def test_p41b_r30_sec_005_006_bug_055_multiline_pgp_pem_closed_kv_and_stop_lines(
    tmp_path: pathlib.Path,
) -> None:
    # 1. Armored PGP/RSA blocks (line 1 & line 2, any armor header), base64url INFO-, closed KV
    ml_secret_cases: list[tuple[str, tuple[str, ...]]] = [
        (
            'private_key="-----BEGIN PGP PRIVATE KEY BLOCK-----\n'
            "Version: GnuPG v2\nComment: test\nHash: SHA256\n\n"
            'lQOY_synth_pgp_body_123\n-----END PGP PRIVATE KEY BLOCK-----"',
            ("lQOY_synth_pgp_body_123", "END PGP"),
        ),
        (
            'private_key="-----BEGIN RSA PRIVATE KEY-----\n'
            'Cipher: AES-256-CBC\nMIIE_synth_rsa_leak\n-----END RSA PRIVATE KEY-----"',
            ("MIIE_synth_rsa_leak",),
        ),
        (
            'private_key="\n-----BEGIN RSA PRIVATE KEY-----\n'
            "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,DEAD1234\n\n"
            'MIIE_line2_pem_body==\n-----END RSA PRIVATE KEY-----"',
            ("MIIE_line2_pem_body", "DEAD1234"),
        ),
        (
            'private_key="\r\n-----BEGIN RSA PRIVATE KEY-----\r\n'
            "Proc-Type: 4,ENCRYPTED\r\n\r\nMIIE_crlf_line2_trunc",
            ("MIIE_crlf_line2_trunc",),
        ),
        (
            'token="chunk1_synth\nINFO-chunk2_synth_secret_body\nchunk3_synth"',
            ("chunk1_synth", "INFO-chunk2_synth_secret_body", "chunk3_synth"),
        ),
        (
            'secret="part1_synth_s1\npart2: synth_s2_leaked_after_colon"',
            ("part1_synth_s1", "synth_s2_leaked_after_colon"),
        ),
        (
            'secret="part1\nfoo=synth_ml_eq_leak"',
            ("part1", "synth_ml_eq_leak"),
        ),
        (
            r'\"cookie\": \"theme=dark;' + "\n" + r'session_id=synth_edq_ml_cookie\"',
            ("theme=dark", "synth_edq_ml_cookie"),
        ),
    ]
    for raw, bads in ml_secret_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=2000)
        for bad in bads:
            assert bad not in out_p, f"pii ml leaked {bad!r} in {out_p!r}"
            assert bad not in out_u, f"url ml leaked {bad!r} in {out_u!r}"

    # 2. Unclosed multiline quotes MUST stop before sq/edq/spaced/slash keys & JSON object lines
    stop_cases: list[tuple[str, str, str]] = [
        (
            "secret='unclosed_1\n'password': 'synth_leaked_sq_pwd_999'",
            "synth_leaked_sq_pwd_999",
            "\n'password':",
        ),
        (
            r'{\"secret\": \"unclosed_edq_2' + "\n" + r'\"api_key\": \"synth_edq_next_secret\"}',
            "synth_edq_next_secret",
            '\n\\"api_key\\":',
        ),
        (
            'secret="unclosed_dq_sp\n"api key": "synth_dq_space_next_secret"',
            "synth_dq_space_next_secret",
            '\n"api key":',
        ),
        (
            'secret="unclosed_sn\n"s/n": "synth_log_sn_950"',
            "synth_log_sn_950",
            '\n"s/n":',
        ),
    ]
    for raw, bad, must_keep in stop_cases:
        out_p = _scrub.scrub_pii_text(raw)
        assert bad not in out_p and must_keep in out_p, f"stop fail: {out_p!r}"

    # Healthy JSON line after unclosed quote must NOT be swallowed in bridge.log / support bundle
    log_buf = 'secret="unclosed_1\n{"status": "ok", "fps": 60}\n'
    out_j = _scrub.scrub_pii_text(log_buf)
    assert "unclosed_1" not in out_j and '"fps": 60' in out_j, repr(out_j)
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / "bridge.log").write_text(
        log_buf + '"s/n": "synth_log_sn_950"\n', encoding="utf-8"
    )
    tail = "\n".join(_diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=50))
    assert '"fps": 60' in tail and "synth_log_sn_950" not in tail
    rep = DiagnosticReport(os_build=22631, recommended_usbip_port=3240, items=())
    bundle = report_export.build_support_bundle(
        rep, app_version="0.8.2", os_build=22631, data_dir=tmp_path
    )
    dumped = json.dumps(bundle)
    assert "synth_log_sn_950" not in dumped and "60" in dumped


def test_p41b_r30_sec_004_005_perf_002_py_repr_keys_eq_unicode_and_linear_rfind() -> None:
    # 1. Python repr() ctrl/ANSI keys, '=' separator, mixed \'/\", opposite quotes, Cyrillic keys
    key_cases: list[tuple[str, str]] = [
        (repr({"\x00api_key": "synth_ctrl_key_leak"}), "synth_ctrl_key_leak"),
        (repr({"\x1b[31mpassword\x1b[0m": "synth_ansi_key_leak"}), "synth_ansi_key_leak"),
        (repr({"\x00bt_mac": "aabbccddeeff"}), "aabbccddeeff"),
        ('"\\u0073ecret"="synth_leak_eq_dq"', "synth_leak_eq_dq"),
        ("'my_secret\\'1'='synth_leak_eq_sq'", "synth_leak_eq_sq"),
        ("{'\\u0073ecret\\'\\\"1': 'synth_sq_both_915'}", "synth_sq_both_915"),
        ("{'my_secret\"1': 'synth_leak_dq_in_sq'}", "synth_leak_dq_in_sq"),
        ('{"my_secret\'1": "synth_leak_sq_in_dq"', "synth_leak_sq_in_dq"),
        ("{'secret_ключ': 'synth_ru_sq_key_1'}", "synth_ru_sq_key_1"),
        ('api_key_пользователя="synth_ru_kv_2"', "synth_ru_kv_2"),
    ]
    for raw, bad in key_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        assert bad not in out_p, f"pii key leaked {bad!r} in {out_p!r}"
        assert bad not in out_u, f"url key leaked {bad!r} in {out_u!r}"

    # 2. Strict O(N) performance on adversarial escaped-quote colon floods (no 2048-char rescan)
    for label, payload in (
        ("sq_colon_6k", "secret " + (r"\':" * 6000)),
        ("bs3_dq_colon_2k", "secret " + (r'\\\":' * 2000)),
    ):
        t0 = time.perf_counter()
        _ = _scrub.scrub_pii_text(payload)
        dt_p = time.perf_counter() - t0
        t1 = time.perf_counter()
        _ = _fs_primitives.scrub_url_secrets(payload, max_len=50_000)
        dt_u = time.perf_counter() - t1
        assert dt_p < 0.35, f"{label} pii O(N^2) stall: {dt_p:.3f}s"
        assert dt_u < 0.35, f"{label} url O(N^2) stall: {dt_u:.3f}s"
