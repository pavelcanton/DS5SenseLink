"""Stage 2A P41B_DOCTOR_PII Round 31 adversarial regression, O(N) & SEC-028 tests (zero mocks)."""

from __future__ import annotations

import logging
import pathlib
import time
import warnings

import pytest

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub


def test_p41b_r31_sec_003_005_pipe_bt_unicode_wrapped_queries_userinfo_and_low9_quotes() -> None:
    # 1. Pipe / backtick / Unicode preceded URLs with inner delimiters in query/fragment/userinfo
    url_only_cases: list[tuple[str, tuple[str, ...]]] = [
        (
            "2026-12-13|INFO|https://api.example.com/v1/mod?fields=id|name&sig=synth_pipe_leak_999#frag_777",
            ("synth_pipe_leak_999", "frag_777"),
        ),
        (
            "|https://api.example.com/v1/mod?fields=id|name&sig=synth_leak_pipe_tbl_999#frag_777|",
            ("synth_leak_pipe_tbl_999", "frag_777"),
        ),
        (
            "|https://api.example.com/v1/doc#section|synth_frag_pipe_999|",
            ("synth_frag_pipe_999",),
        ),
        (
            "`https://api.example.com/v1?x=1`2&sig=synth_bt_wrap_999`",
            ("synth_bt_wrap_999",),
        ),
        (
            "prefix`https://api.example.com/v1/mod?x=1`2&sig=synth_bt_leak_999",
            ("synth_bt_leak_999",),
        ),
        (
            "«https://api.example.com/v1?x=1»2&sig=synth_guil_wrap_999»",
            ("synth_guil_wrap_999",),
        ),
        (
            "2026-12-13|ERROR|https://alice:pa|ss99@example.com/api#frag_only_777",
            ("alice", "pa|ss99", "frag_only_777"),
        ),
    ]
    for raw, bads in url_only_cases:
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        for bad in bads:
            assert bad not in out_u, f"url leaked {bad!r} in {out_u!r}"

    # Userinfo credentials with inner pipe/backtick/guillemet must redact in BOTH scrubbers
    cred_cases: list[tuple[str, tuple[str, ...]]] = [
        ("2026-12-13|ERROR|https://alice:1234|secretpass@example.com/api", ("alice", "secretpass")),
        ("|https://alice.smith|synth_pwd_999@localhost/api|", ("alice.smith", "synth_pwd_999")),
        (
            "`https://alice.smith`synth_pwd_999@localhost:8080/api`",
            ("alice.smith", "synth_pwd_999"),
        ),
        (
            "«https://alice.smith»synth_pwd_999@localhost:8080/api»",
            ("alice.smith", "synth_pwd_999"),
        ),
    ]
    for raw, bads in cred_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        for bad in bads:
            assert bad not in out_p, f"pii creds leaked {bad!r} in {out_p!r}"
            assert bad not in out_u, f"url creds leaked {bad!r} in {out_u!r}"

    # 2. German/Russian low-9 opening quotes (\u201e...\u201c) with CSV/semi/pipe emails
    for sep in (",", ";", "|"):
        raw = f"\u201ehttps://example.com\u201c{sep}alice@private-corp.internal"
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        assert "private-corp.internal" not in out_p and "example.com" in out_p, repr(out_p)
        assert "private-corp.internal" not in out_u and "example.com" in out_u, repr(out_u)


def test_p41b_r31_sec_004_005_perf_002_forward_quoted_keys_colon_prefix_dos_and_warnings() -> None:
    pad = "INFO healthy_padding_entry " * 25  # > 650 bytes
    # 1. Leading colon/equals/hash inside quoted keys (both <=512B and >512B) + malformed JSON
    key_cases: list[tuple[str, str]] = [
        (pad + ' {":\\u0073ecret": "synth_ff_v1"', "synth_ff_v1"),
        (pad + " " + repr({":secret\x00": "synth_ff_v12"}), "synth_ff_v12"),
        (pad + " {':secret\"1': 'synth_ff_v3'", "synth_ff_v3"),
        (pad + r' {\":\u0073ecret\": \"synth_failfloor_leak_5\"', "synth_failfloor_leak_5"),
        (
            '{"msg": "ok", ":\\u0070assword": "synth_short_mjson_leak", trailing',
            "synth_short_mjson_leak",
        ),
        # 2. Punctuated quoted keys, escaped serial '#', Cyrillic MACs, client_authorization
        ("{'[secret]': 'synth_punct_1'}", "synth_punct_1"),
        ("{'api_key(prod)': 'synth_punct_2'}", "synth_punct_2"),
        ("{'auth:token': 'synth_punct_3'}", "synth_punct_3"),
        ("{'$secret': 'synth_punct_4'}", "synth_punct_4"),
        ('{"api_key(prod)": "synth_punct_5"', "synth_punct_5"),
        ('"\\u0073erial"# "synth_hash_serial_6"', "synth_hash_serial_6"),
        ("device_mac_адрес='aabbccddeeff'", "aabbccddeeff"),
        ("{'секрет_bt_mac': 'aabbccddeeff'}", "aabbccddeeff"),
        ("bt_mac_устройства=aabbccddeeff", "aabbccddeeff"),
        ("client_authorization='synth_client_auth_leak_999'", "synth_client_auth_leak_999"),
        ("{'client_authorization': 'synth_client_auth_dict_999'}", "synth_client_auth_dict_999"),
    ]
    for raw, bad in key_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=2000)
        assert bad not in out_p, f"pii key leaked {bad!r}"
        assert bad not in out_u, f"url key leaked {bad!r}"

    # 3. Zero SyntaxWarning under -W error on raw backslash keys
    with warnings.catch_warnings():
        warnings.simplefilter("error", SyntaxWarning)
        raw_d = "{'\\dsecret': 'synth_w_error_leak_999'}"
        assert "synth_w_error_leak_999" not in _scrub.scrub_pii_text(raw_d)
        assert "synth_w_error_leak_999" not in _fs_primitives.scrub_url_secrets(raw_d, max_len=500)

    # 4. O(N) immunity against opening quote + escaped-quote-colon floods (no O(k^2)/O(k^3) stall)
    for label, payload in (
        ("contraction_sq_600", "don't " + (r"\':" * 600)),
        ("contraction_sq_6000", "don't " + (r"\':" * 6000)),
        ("open_edq_500", r'\"' + (r'\\\":' * 500)),
    ):
        t0 = time.perf_counter()
        _ = _scrub.scrub_pii_text(payload)
        dt_p = time.perf_counter() - t0
        t1 = time.perf_counter()
        _ = _fs_primitives.scrub_url_secrets(payload, max_len=30_000)
        dt_u = time.perf_counter() - t1
        assert dt_p < 0.35, f"{label} pii stall: {dt_p:.3f}s"
        assert dt_u < 0.35, f"{label} url stall: {dt_u:.3f}s"


def test_p41b_r31_sec_005_006_bug_055_sec_028_multiline_armor_closed_unclosed_and_pre_mkdir(
    tmp_path: pathlib.Path,
) -> None:
    # 1. Armored PGP/SSH2/RSA with quoted Comment header and 2 leading blank lines
    armor_cases: list[tuple[str, tuple[str, ...]]] = [
        (
            "private_key='-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
            'Comment: "Alice key"\n\n'
            "lQOY_synth_pgp_qhdr_123\n-----END PGP PRIVATE KEY BLOCK-----'",
            ("lQOY_synth_pgp_qhdr_123",),
        ),
        (
            'private_key="-----BEGIN PGP PRIVATE KEY BLOCK-----\n'
            "Comment: 'my key'\n\n"
            'lQOY_synth_pgp_sqhdr_456\n-----END PGP PRIVATE KEY BLOCK-----"',
            ("lQOY_synth_pgp_sqhdr_456",),
        ),
        (
            'private_key="\n\n-----BEGIN RSA PRIVATE KEY-----\n'
            'MIIE_two_blank_lines_789\n-----END RSA PRIVATE KEY-----"',
            ("MIIE_two_blank_lines_789",),
        ),
        # 2. Closed multiline secrets containing '{', '[', INFO:, inner quotes, escaped quotes
        (
            'secret="\n{\\"payload\\": \\"synth_ml_json_secret_999\\"}"',
            ("synth_ml_json_secret_999",),
        ),
        (
            'secret="hdr\n[synth_ml_array_secret_999]"',
            ("synth_ml_array_secret_999",),
        ),
        (
            'secret="part1_secret\n{\\"note\\":\\"ok\\"}\npart3_synth_leak"',
            ("part1_secret", "part3_synth_leak"),
        ),
        (
            'password="line1\nINFO: not a log line\nline3_synth_leak"',
            ("line1", "line3_synth_leak"),
        ),
        (
            'cookie="a=1;\nfoo=\\"bar\\";\nsession_id=synth_ml_cookie_leak"',
            ("synth_ml_cookie_leak",),
        ),
        (
            "secret='part1\nfoo=\"synth_ml_inner_dq_leak\"'",
            ("synth_ml_inner_dq_leak",),
        ),
        # 3. Truncated outer JSON with multiline edq secret ending at unescaped '"'
        (
            r'{"msg": "\"secret\": \"line1' + "\nline2_edq_trunc\"",
            ("line1", "line2_edq_trunc"),
        ),
    ]
    for raw, bads in armor_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=2000)
        for bad in bads:
            assert bad not in out_p, f"pii ml leaked {bad!r} in {out_p!r}"
            assert bad not in out_u, f"url ml leaked {bad!r} in {out_u!r}"

    # 4. Unclosed quote before Cyrillic KV, healthy status/fps lines, and healthy JSON
    cyr_next = 'secret="unclosed_1\napi_key_пользователя="synth_cyr_q_leak2"'
    out_cn = _scrub.scrub_pii_text(cyr_next)
    assert "unclosed_1" not in out_cn and "synth_cyr_q_leak2" not in out_cn, repr(out_cn)
    assert "\napi_key_пользователя=" in out_cn, repr(out_cn)

    blank_healthy = 'secret="\nstatus=ok\nfps=60\n'
    out_bh = _scrub.scrub_pii_text(blank_healthy)
    assert "status=ok" in out_bh and "fps=60" in out_bh, repr(out_bh)

    unclosed_json = 'secret="unclosed_1\n{"status": "ok", "fps": 60}\n'
    out_uj = _scrub.scrub_pii_text(unclosed_json)
    assert "unclosed_1" not in out_uj and '"fps": 60' in out_uj, repr(out_uj)

    # 5. SEC-028 pre-mkdir Win32 validation: trailing-dot dir MUST NOT create directory on disk
    bad_dir = tmp_path / "dotdir."
    _diag_log.record_unhandled_exception(
        RuntimeError, RuntimeError("boom"), None, source="test", data_dir=bad_dir
    )
    assert not (tmp_path / "dotdir").exists()
    assert not bad_dir.exists()
    with pytest.raises(ValueError):
        _diag_log._GuardedRotatingFileHandler(bad_dir / "logs" / "diag.log", level=logging.INFO)
