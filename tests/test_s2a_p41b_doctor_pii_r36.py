"""Round 36 regression proofs for P41B_DOCTOR_PII (extra_secrets order, MACs, qhdr parity, YAML)."""

from __future__ import annotations

import json

from dualsense_bridge.doctor import _fs_primitives, _scrub


def test_p41b_r36_sec_003_perf_002_url_extra_order_placeholders_and_strict_md_cells() -> None:
    """SEC-003 + PERF-002: extra_secrets after PII/path scrub, shielded placeholders, strict MD."""
    # 1. extra_secrets MUST NOT split Windows paths, MACs, emails, or KV secrets mid-token
    win_err = (
        r"Staging error at C:\Users\Alice\AppData\Local"
        r"\cache_nx_token_777\private_profile\tokens.dat"
    )
    out_win = _fs_primitives.scrub_url_secrets(
        win_err, extra_secrets=["nx_token_777"], max_len=1000
    )
    assert out_win == "Staging error at <path>", repr(out_win)

    out_mac = _fs_primitives.scrub_url_secrets(
        "Peer 11:22:33:44:55:66 disconnected", extra_secrets=["11:22:33"], max_len=1000
    )
    assert out_mac == "Peer <mac> disconnected", repr(out_mac)

    out_mail = _fs_primitives.scrub_url_secrets(
        "Contact alice@corp-private.example.com", extra_secrets=["alice"], max_len=1000
    )
    assert out_mail == "Contact <email>", repr(out_mail)

    out_kv = _fs_primitives.scrub_url_secrets(
        "api_key=real_secret_val_999", extra_secrets=["api_key"], max_len=1000
    )
    assert "real_secret_val_999" not in out_kv, repr(out_kv)

    # Shield ALL standard placeholders on post-obfuscation JSON with short extra_secrets
    obf_j = 'log {\x1b[31m"p": "C:\\\\Users\\\\Alice\\\\f.txt", "e": "a@b.co", "i": "10.0.0.5"}'
    out_ph = _fs_primitives.scrub_url_secrets(
        obf_j, extra_secrets=["at", "ip", "mail", "ed"], max_len=1000
    )
    assert "<path>" in out_ph and "<email>" in out_ph and "<ip>" in out_ph, repr(out_ph)
    assert "<p<redacted>h>" not in out_ph and "<<redacted>>" not in out_ph, repr(out_ph)

    # Case-insensitive JSON MAC OUI extra_secrets
    out_oui = _fs_primitives.scrub_url_secrets(
        '{"bt_mac": "aa:bb:cc:dd:ee:ff"}', extra_secrets=["aa:bb:cc"], max_len=1000
    )
    assert "aa:bb:cc" not in out_oui.lower() and json.loads(out_oui)["bt_mac"], repr(out_oui)

    # 2. _md_pipe_split MUST validate full cell against closed status vocab (no word wildcards)
    leak_cases: list[tuple[str, str]] = [
        ("|https://api.example.com/v1?tok=a|topsecretpw |", "topsecretpw"),
        ("|https://api.example.com/v1?q=1|mysecretpass (check) |", "mysecretpass"),
        ("|https://api.example.com/v1?q=1|SECRETTOKEN ok |", "SECRETTOKEN"),
        ("INFO |https://api.example.com/v1?q=1|topsecretpw failed | retry=1", "topsecretpw"),
        ("log_ts |https://api.example.com/v1?token=abc|mysecretval done | ok", "mysecretval"),
    ]
    for raw, bad in leak_cases:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        assert bad not in out, f"leaked {bad!r} in {out!r}"

    # Legitimate GFM tables still preserved
    for raw, bad, keep in (
        ("|https://api.example.com/v1?tok=s_1|200 OK|", "s_1", "|200 OK|"),
        ("|https://api.example.com/v1?sig=s_4|All Good|200ms|", "s_4", "|All Good|200ms|"),
        ("|https://api.example.com/v1?sig=s_4|Работает|200ms|", "s_4", "|Работает|200ms|"),
    ):
        out = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        assert bad not in out and keep in out, repr(out)


def test_p41b_r36_sec_004_005_compound_quoted_mac_qhdr_parity_parens_chained_and_bearer() -> None:
    """SEC-004 + SEC-005: compound quoted MACs, qhdr parity/parens, chained keys, Bearer b\\'."""
    # 1. Compound quoted/YAML MACs MUST NOT drop key context or leak trailing MACs/tokens
    mac_cases: list[tuple[str, tuple[str, ...]]] = [
        ('mac="AABBCCDDEEFF / 112233445566"', ("AABBCCDDEEFF", "112233445566")),
        ('bt_mac="AA:BB:CC:DD:EE:FF (owner_alice_secret)"', ("owner_alice_secret", "AA:BB:CC")),
        ('mac="AABBCCDDEEFF_secret_suffix"', ("AABBCCDDEEFF", "secret_suffix")),
        ("mac=`AABBCCDDEEFF secret_inside_bt`", ("AABBCCDDEEFF", "secret_inside_bt")),
        ('bt_mac="112233445566; backup=aabbccddeeff"', ("112233445566", "aabbccddeeff")),
        ('bt_mac=\\"112233445566; backup=aabbccddeeff\\"', ("112233445566", "aabbccddeeff")),
        ('bt_mac: b\\"aabbccddeeff\\"', ("aabbccddeeff",)),
        ("bt_mac:\n  - aabbccddeeff", ("aabbccddeeff",)),
        ("bt_mac:\n  b'aabbccddeeff'", ("aabbccddeeff",)),
        ('bt_mac:\n  "primary: aabbccddeeff"', ("aabbccddeeff",)),
    ]
    for raw, bads in mac_cases:
        pii = _scrub.scrub_pii_text(raw)
        url = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for bad in bads:
            assert bad not in pii, f"pii leaked {bad!r}: {pii!r}"
            assert bad not in url, f"url leaked {bad!r}: {url!r}"
    assert "<mac>" in _scrub.scrub_pii_text("prefix mac='AABBCCDDEEFF' suffix")

    # 2. Parity-keyed no_close & parenthesis depth tracking in scan_balanced_qhdr_end
    qhdr_cases: list[tuple[str, str]] = [
        (
            r'\"Cookie\": \"unclosed; "a}" ; session_id=secret_fwd_edq_desync',
            "secret_fwd_edq_desync",
        ),
        (
            r'\"Cookie\": x=1; "unclosed; \"a}\" ; session_id=secret_rev_edq_desync',
            "secret_rev_edq_desync",
        ),
        (
            r'\"Authorization\": x=1; "unclosed; \"a, \"k\": 1\" ; tok=secret_rev_comma_edq_desync',
            "secret_rev_comma_edq_desync",
        ),
        (
            '"Authorization": Digest (a, "b": c), response=synth_auth_paren_999',
            "synth_auth_paren_999",
        ),
    ]
    for raw, bad in qhdr_cases:
        assert bad not in _scrub.scrub_pii_text(raw), repr(_scrub.scrub_pii_text(raw))
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    # 3. Chained secret keys with arbitrary realistic qualifiers (zero test-prefix hardcoding)
    chain_cases: list[tuple[str, str]] = [
        ('"token":\n"secret_access_key": "real_aws_sak"', "real_aws_sak"),
        ('"token":\n"private_key_pem": "real_pem_body"', "real_pem_body"),
        ('"token":\n"api_key_prod": "real_prod_key_999"', "real_prod_key_999"),
        ('"token":\n"sha256_secret": "real_sha_val"', "real_sha_val"),
        ('"token":\n"x509_private_key": "real_x509_val"', "real_x509_val"),
        ('"token":\n"oauth2024_token": "real_oauth_val"', "real_oauth_val"),
        ('"token":\n"cookie_jar": "real_jar_val"', "real_jar_val"),
        ('"token": "aws_secret_access_key": "actual_aws_999"', "actual_aws_999"),
        ('"token": "my_api_key": "actual_secret_value_999"', "actual_secret_value_999"),
        ('"token": "oauth_token_v2": "actual_v2_value_999"', "actual_v2_value_999"),
        ('"token": "db_password": super_secret_db_pass_999', "super_secret_db_pass_999"),
    ]
    for raw, bad in chain_cases:
        assert bad not in _scrub.scrub_pii_text(raw), repr(_scrub.scrub_pii_text(raw))
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    # Error-reason preservation still holds
    err_out = _scrub.scrub_pii_text('Error "token": "my_token_val_999": "expired"')
    assert "my_token_val_999" not in err_out and '"expired"' in err_out, repr(err_out)
    rev_out = _scrub.scrub_pii_text('"api_key": "api_key_live_999": {"reason": "revoked"}')
    assert "api_key_live_999" not in rev_out and '"revoked"' in rev_out, repr(rev_out)

    # 4. Escaped single-quote Python-prefixed Bearer token
    esq_b = r"Bearer b\'synth_edq_sq_999\'"
    assert "synth_edq_sq_999" not in _scrub.scrub_pii_text(esq_b)


def test_p41b_r36_sec_005_006_bug_055_yaml_lists_blocks_eq_and_empty_bt_b64() -> None:
    """SEC-005 + SEC-006 + BUG-055: YAML multi-item lists, block scalars, = scalars, empty-bt."""
    bt_cases: list[tuple[str, str]] = [
        ("secret=`` c3ludGhfc2VjcmV0Xzk5OQ==", "c3ludGhfc2VjcmV0Xzk5OQ=="),
        ("secret=``` c3ludGhfc2VjcmV0Xzk5OQ==", "c3ludGhfc2VjcmV0Xzk5OQ=="),
        ("secret=`` urn:live:real_secret_val", "real_secret_val"),
        ("token=`` jwt_hdr.payload.sig=", "jwt_hdr.payload.sig="),
    ]
    for raw, bad in bt_cases:
        assert bad not in _scrub.scrub_pii_text(raw), repr(_scrub.scrub_pii_text(raw))
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    yaml_cases: list[tuple[str, tuple[str, ...], str | None]] = [
        ("password:\n  live=synth_eq_pass_999", ("synth_eq_pass_999",), None),
        ("api_key:\n  dG9rZW4=synth_b64_999", ("synth_b64_999",), None),
        ("secret:\n  foo=bar_yaml_eq_secret_999", ("bar_yaml_eq_secret_999",), None),
        (
            "api_key:\n  - first_secret_111\n  - second_secret_222\nstatus: ok",
            ("first_secret_111", "second_secret_222"),
            "status: ok",
        ),
        (
            "Cookie:\n  - session_id=yaml_cookie_111\n  - session_id=yaml_cookie_222\nstatus: ok",
            ("yaml_cookie_111", "yaml_cookie_222"),
            "status: ok",
        ),
        (
            "api_key: |\n  synth_yaml_pipe_secret_999\n  line2_secret_888\nstatus: ok",
            ("synth_yaml_pipe_secret_999", "line2_secret_888"),
            "status: ok",
        ),
        (
            "api_key: >\n  synth_yaml_fold_secret_999\n  fold_line2_888\nstatus: ok",
            ("synth_yaml_fold_secret_999", "fold_line2_888"),
            "status: ok",
        ),
    ]
    for raw, bads, keep in yaml_cases:
        pii = _scrub.scrub_pii_text(raw)
        url = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for bad in bads:
            assert bad not in pii, f"pii leaked {bad!r}: {pii!r}"
            assert bad not in url, f"url leaked {bad!r}: {url!r}"
        if keep is not None:
            assert keep in pii, f"lost {keep!r} in {pii!r}"
