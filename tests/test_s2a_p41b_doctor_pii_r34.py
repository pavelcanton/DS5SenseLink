"""Round 34 regression proofs for P41B_DOCTOR_PII (extra_secrets, pipe tables, triples, qhdrs)."""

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


def test_p41b_r34_sec_003_perf_002_json_extra_secrets_single_pass_and_pipe_url_table() -> None:
    """SEC-003 + PERF-002: single-pass JSON extra_secrets & pipe URL vs Markdown table split."""
    # 1. Single-pass extra_secrets on top-level, embedded, newline-embedded, nested & numeric JSON
    top_json = '{"url": "https://ex.com/v1/my_secret_999"}'
    out_top = _fs_primitives.scrub_url_secrets(
        top_json, extra_secrets=["my_secret_999", "ed"], max_len=1000
    )
    assert out_top == '{"url": "https://ex.com/v1/<redacted>"}', repr(out_top)
    assert json.loads(out_top)["url"] == "https://ex.com/v1/<redacted>"

    emb_json = 'prefix {"url": "https://ex.com/v1/my_secret_999"}'
    out_emb = _fs_primitives.scrub_url_secrets(
        emb_json, extra_secrets=["my_secret_999", "ed"], max_len=1000
    )
    assert out_emb == 'prefix {"url": "https://ex.com/v1/<redacted>"}', repr(out_emb)

    nl_emb = 'log\npayload={"url": "https://ex.com/v1/my_secret_999"}'
    out_nl = _fs_primitives.scrub_url_secrets(
        nl_emb, extra_secrets=["my_secret_999", "ed", "e"], max_len=1000
    )
    assert "<r<redacted>" not in out_nl and "my_secret_999" not in out_nl, repr(out_nl)
    assert out_nl.count("<redacted>") == 2, repr(out_nl)

    nested_json = json.dumps({"inner": json.dumps({"msg": "my_secret_1"})})
    out_nested = _fs_primitives.scrub_url_secrets(
        nested_json, extra_secrets=["my_secret_1", "ed"], max_len=1000
    )
    parsed_nested = json.loads(out_nested)
    assert json.loads(parsed_nested["inner"])["msg"] == "<redacted>", repr(out_nested)

    num_json = '{"pin": 987654, "ok": true}'
    out_num = _fs_primitives.scrub_url_secrets(
        num_json, extra_secrets=["987654", "ed"], max_len=1000
    )
    assert "987654" not in out_num and "<r<redacted>" not in out_num, repr(out_num)
    assert json.loads(out_num)["ok"] is True

    # 2. Pipe-wrapped URLs with pipe-delimited query secrets MUST NOT leak
    pipe_secret_cases: list[tuple[str, tuple[str, ...]]] = [
        (
            "|https://api.example.com/v1?scope=read|write|synth_secret_999|",
            ("synth_secret_999",),
        ),
        (
            "|https://api.example.com/v1?tok=a|synth_b_999|synth_c_888|",
            ("synth_b_999", "synth_c_888"),
        ),
        (
            "|https://api.example.com/v1?scope=read|synth_secret_999|OK|200ms|",
            ("synth_secret_999",),
        ),
    ]
    for raw, bads in pipe_secret_cases:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for bad in bads:
            assert bad not in out, f"leaked {bad!r} in {out!r}"

    # 3. Markdown table rows with queried/fragmented URLs MUST preserve trailing table columns
    table_cases: list[tuple[str, str, tuple[str, ...]]] = [
        ("|https://api.example.com/v1?sig=synth_4|OK|", "synth_4", ("|OK|",)),
        (
            "|https://api.example.com/v1?sig=synth_4|status=OK|200ms|",
            "synth_4",
            ("|status=OK|200ms|",),
        ),
        (
            "|https://api.example.com/v1#frag_secret_9|OK|200ms|",
            "frag_secret_9",
            ("|OK|200ms|",),
        ),
        (
            "|https://a.com/x?sig=synth_1|https://b.com/y?tok=synth_2|",
            "synth_1",
            ("https://a.com/x", "https://b.com/y"),
        ),
    ]
    for raw, bad, keeps in table_cases:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        assert bad not in out and "synth_2" not in out, repr(out)
        for keep in keeps:
            assert keep in out, f"lost {keep!r} in {out!r}"

    # 4. Strict O(N) on 10k-pipe flood
    flood = "|https://api.example.com/v1?q=" + ("a|" * 10_000)
    t0 = time.perf_counter()
    res_flood = _fs_primitives.scrub_url_secrets(flood, max_len=280)
    assert time.perf_counter() - t0 < 0.25
    assert "api.example.com" in res_flood


def test_p41b_r34_sec_004_005_chained_keys_qhdr_containers_bearer_and_nbsp() -> None:
    """SEC-004 + SEC-005: chained-key accuracy, qhdr containers/quotes, Bearer py-prefix, NBSP."""
    # 1. Chained-key heuristic MUST NOT leak keyword-bearing secret values or newline-colon values
    non_chain_cases: list[tuple[str, str, str]] = [
        ('Error "token": "my_token_val_999": "expired"', "my_token_val_999", '"expired"'),
        ('"api_key": "synth_secret_999": "invalid"', "synth_secret_999", '"invalid"'),
        ('"password": "user_pwd_999" = "bad"', "user_pwd_999", '"bad"'),
        (
            '"api_key": "api_key_live_999": {"reason": "revoked"}',
            "api_key_live_999",
            '"revoked"',
        ),
        ('"token":\n"synth_val_999": invalid format', "synth_val_999", "invalid format"),
    ]
    for raw, bad, keep in non_chain_cases:
        pii = _scrub.scrub_pii_text(raw)
        url = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        assert bad not in pii and keep in pii, repr(pii)
        assert bad not in url and keep in url, repr(url)

    py_chain_cases: list[tuple[str, str]] = [
        ('"token": b"password": b"synth_py_chain_999"', "synth_py_chain_999"),
        ('"token":\nb"secret": b"synth_py_bytes_999"', "synth_py_bytes_999"),
    ]
    for raw, bad in py_chain_cases:
        assert bad not in _scrub.scrub_pii_text(raw), repr(_scrub.scrub_pii_text(raw))
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    # 2. Quoted raw HTTP headers: container prefix tails, quoted braces/brackets, [REDACTED], defer
    qhdr_cases: list[tuple[str, str]] = [
        ('"Cookie": [1, 2]; session_id=synth_ck_arr_999', "synth_ck_arr_999"),
        ('"Cookie": {"t": 1}; session_id=synth_ck_obj_999', "synth_ck_obj_999"),
        (
            '"Authorization": Digest username="alice", nonce="}", '
            'response="synth_digest_resp_999"',
            "synth_digest_resp_999",
        ),
        ('"Cookie": prefs="}"; session_id=synth_qhdr_rbrace_999', "synth_qhdr_rbrace_999"),
        ("'Cookie': prefs={'a': ']'}; session_id=synth_sqhdr_rbrack_999", "synth_sqhdr_rbrack_999"),
        ('"Cookie": a="1, \\"k\\": 2"; session_id=synth_qhdr_comma_999', "synth_qhdr_comma_999"),
    ]
    for raw, bad in qhdr_cases:
        p1 = _scrub.scrub_pii_text(raw)
        p2 = _scrub.scrub_pii_text(p1)
        assert bad not in p1, f"pass 1 leaked {bad!r}: {p1!r}"
        assert p1 == p2, f"non-idempotent: {p1!r} != {p2!r}"
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    assert _scrub.scrub_pii_text('"Cookie": [REDACTED]') == '"Cookie": [REDACTED]'

    sq_wrap = """msg='"Cookie": a=1; sid=synth_in_sq_999' status=healthy_ok"""
    sq_out = _scrub.scrub_pii_text(sq_wrap)
    assert "synth_in_sq_999" not in sq_out and "status=healthy_ok" in sq_out, repr(sq_out)
    assert sq_out.endswith("' status=healthy_ok"), repr(sq_out)

    # 3. Python-prefixed Bearer tokens MUST NOT double-redact
    b_out = _scrub.scrub_pii_text("Bearer b'synth_bearer_bytes_999'")
    assert b_out == "Bearer b'[REDACTED]'", repr(b_out)
    bt_out = _scrub.scrub_pii_text('Bearer b"""\nsynth_unclosed_bearer_triple_999\nline2')
    assert "synth_unclosed_bearer_triple_999" not in bt_out and "line2" not in bt_out
    assert bt_out == 'Bearer b"""[REDACTED]', repr(bt_out)

    # 4. NBSP (\u00a0) around quoted-key separators
    nbsp_cases: list[tuple[str, str]] = [
        ('"secret":\u00a0"synth_nbsp_after_999"', "synth_nbsp_after_999"),
        ('"secret"\u00a0:\u00a0"synth_nbsp_both_999"', "synth_nbsp_both_999"),
        ("'token':\u00a0'synth_nbsp_sq_999'", "synth_nbsp_sq_999"),
        ('"api_key":\u00a0synth_nbsp_val_5', "synth_nbsp_val_5"),
    ]
    for raw, bad in nbsp_cases:
        assert bad not in _scrub.scrub_pii_text(raw), repr(_scrub.scrub_pii_text(raw))
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)


def test_p41b_r34_sec_005_006_bug_055_unclosed_triple_bt_md_bold_yaml_and_paths() -> None:
    """SEC-005 + SEC-006 + BUG-055: unclosed triples/backticks, MD bold, YAML, possessive paths."""
    # 1. Unclosed multiline triple-quoted secrets, PEMs, escaped triple quotes, and log boundaries
    triple_cases: list[tuple[str, tuple[str, ...], str | None]] = [
        (
            'secret="""\nsynth_unclosed_tdq_999\nsynth_line2_888',
            ("synth_unclosed_tdq_999", "synth_line2_888"),
            None,
        ),
        (
            "password='''\nsynth_unclosed_tsq_999\nline2_888",
            ("synth_unclosed_tsq_999", "line2_888"),
            None,
        ),
        ('secret=b"""\nsynth_b_tdq_999\nline2', ("synth_b_tdq_999", "line2"), None),
        ('secret=r"""\nsynth_r_tdq_999\nline2', ("synth_r_tdq_999", "line2"), None),
        ('"secret": """\nsynth_qk_tdq_999\nline2', ("synth_qk_tdq_999", "line2"), None),
        (
            'secret=\\"\\"\\"\nsynth_edq_triple_999\nline2',
            ("synth_edq_triple_999", "line2"),
            None,
        ),
        (
            'private_key="""\n-----BEGIN PRIVATE KEY-----\nMIIE_unclosed_dq_999\n'
            "2026-12-13 INFO healthy_next_line",
            ("MIIE_unclosed_dq_999", "BEGIN PRIVATE KEY"),
            "2026-12-13 INFO healthy_next_line",
        ),
        (
            "secret='''\n-----BEGIN PRIVATE KEY-----\nMIIE_unclosed_sq_999\n"
            "2026-12-13 INFO healthy_next_line",
            ("MIIE_unclosed_sq_999", "BEGIN PRIVATE KEY"),
            "2026-12-13 INFO healthy_next_line",
        ),
    ]
    for raw, bads, keep in triple_cases:
        pii = _scrub.scrub_pii_text(raw)
        url = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for bad in bads:
            assert bad not in pii, f"pii leaked {bad!r}: {pii!r}"
            assert bad not in url, f"url leaked {bad!r}: {url!r}"
        if keep is not None:
            assert keep in pii, f"lost {keep!r} in {pii!r}"

    # 2. Empty backticks, unclosed fenced backticks, and 2-line log streak rewind
    assert _scrub.scrub_pii_text("api_key=`` status=healthy_ok") == "api_key=`` status=healthy_ok"
    assert _scrub.scrub_pii_text("api_key=``` status=healthy_ok") == "api_key=``` status=healthy_ok"
    tbl_bt = _scrub.scrub_pii_text("| `api_key=`` | OK | 200ms |")
    assert "| OK | 200ms |" in tbl_bt, repr(tbl_bt)

    fenced = "secret=```\nsynth_unclosed_3bt_999\n2026-12-13 INFO healthy_next_line"
    fenced_out = _scrub.scrub_pii_text(fenced)
    assert "synth_unclosed_3bt_999" not in fenced_out
    assert "2026-12-13 INFO healthy_next_line" in fenced_out, repr(fenced_out)

    log_streak = 'secret="unclosed_999\nINFO: starting\nERROR: failed" extra'
    ls_out = _scrub.scrub_pii_text(log_streak)
    assert "unclosed_999" not in ls_out
    assert "INFO: starting" in ls_out and 'ERROR: failed" extra' in ls_out, repr(ls_out)

    # 3. Markdown bold/italic/bold-italic KV & MAC (no-space, newline, ***, >512B) + YAML indented
    md_cases: list[tuple[str, str]] = [
        ('**api_key:**"synth_md_ns_2"', "synth_md_ns_2"),
        ('- **api_key:**\n  `synth_md_nl_999`', "synth_md_nl_999"),
        (("x" * 600) + ' - **api_key:**\n  `synth_md_long_nl_999`', "synth_md_long_nl_999"),
        ("- ***secret:*** `synth_md_bi_999`", "synth_md_bi_999"),
        ("- **bt_mac:**`aabbccddeeff`", "aabbccddeeff"),
        ("- **bt_mac:**aabbccddeeff", "aabbccddeeff"),
        ('**bt_mac:**"aabbccddeeff"', "aabbccddeeff"),
        ("api_key:\n  synth_yaml_indented_999", "synth_yaml_indented_999"),
    ]
    for raw, bad in md_cases:
        pii = _scrub.scrub_pii_text(raw)
        url = _fs_primitives.scrub_url_secrets(raw, max_len=2000)
        assert bad not in pii, f"pii leaked {bad!r}: {pii!r}"
        assert bad not in url, f"url leaked {bad!r}: {url!r}"
    assert "host: localhost" in _scrub.scrub_pii_text("api_key:\n  host: localhost")

    # 4. Plural possessive Windows directory directly before backslash / slash
    for raw_p in (
        r"C:\Users\Alice\Users'\synth_plural_dir_999.txt",
        "C:\\Users\\Alice\\Users\u2019\\synth_plural_curly_999.txt",
    ):
        assert "synth_plural" not in _scrub.scrub_pii_text(raw_p)
        assert "synth_plural" not in _fs_primitives.scrub_url_secrets(raw_p, max_len=1000)
        assert "synth_plural" not in _fs_primitives.scrub_windows_paths(raw_p)

    # 5. End-to-end report export bundle zero-PII across Cookie container, MD bold & triple PEM
    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem(
                code="D1",
                title="T1",
                level="error",
                summary='"Cookie": {"t": 1}; session_id=synth_export_ck_999',
                recommendation='Check **api_key:**"synth_export_md_999"',
                details={
                    "note": (
                        'private_key="""\n-----BEGIN PRIVATE KEY-----\n'
                        "MIIE_export_triple_999\nline2"
                    )
                },
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep, app_version="1.0.0", os_build=22631, device_meta={}
    )
    json_str = json.dumps(bundle["json"], allow_nan=False)
    md_str = str(bundle["markdown"])
    for text_out in (json_str, md_str):
        for bad in ("synth_export_ck_999", "synth_export_md_999", "MIIE_export_triple_999"):
            assert bad not in text_out, f"export leaked {bad!r}"
