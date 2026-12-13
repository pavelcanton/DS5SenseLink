"""Round 37 regression proofs for P41B_DOCTOR_PII (paths+KV, chained RHS, YAML, esq, MACs)."""

from __future__ import annotations

import json

from dualsense_bridge.doctor import _fs_primitives, _scrub


def test_p41b_r37_sec_003_006_path_kv_boundaries_ui_text_and_hyphen_mac_oui() -> None:
    """SEC-003 + SEC-006: path regex stops at KV keys & USB/IP prose; hyphen MAC OUI extra."""
    # 1. Path regexes MUST NOT swallow trailing KV keys or UI acronyms across '/'
    path_kv_cases: list[tuple[str, str, str]] = [
        (
            r"Config C:\Users\Alice\app\settings api_key: live_key_val_999",
            "live_key_val_999",
            "api_key:",
        ),
        (
            r"Config \\srv\share\dir password=live_unc_pw_999",
            "live_unc_pw_999",
            "password=",
        ),
        (
            "Config ~/app/cfg token: live_tilde_tok_999",
            "live_tilde_tok_999",
            "token:",
        ),
        (
            r"Config %APPDATA%\dir serial: live_env_ser_999",
            "live_env_ser_999",
            "serial:",
        ),
        (
            r"Config C:\Users\Alice\dir mac=AABBCCDDEEFF",
            "AABBCCDDEEFF",
            "<path>",
        ),
        (
            r"Failed reading C:\Users\Alice\device.ini and s/n: live_sn_1234567890",
            "live_sn_1234567890",
            "s/n:",
        ),
        (
            r"Failed reading C:\Users\Alice\cfg.json for oauth/token: live_oauth_val_999",
            "live_oauth_val_999",
            "oauth/token:",
        ),
    ]
    for raw, bad, keep in path_kv_cases:
        for fn_name, out in (
            ("pii", _scrub.scrub_pii_text(raw)),
            ("url", _fs_primitives.scrub_url_secrets(raw, max_len=1000)),
            ("win", _fs_primitives.scrub_windows_paths(raw, max_len=1000)),
        ):
            assert bad not in out, f"{fn_name} leaked {bad!r}: {out!r}"
            assert keep in out, f"{fn_name} dropped {keep!r}: {out!r}"

    # UI diagnostic text with USB/IP or DSX/UDP after a path MUST survive intact
    ui_raw = r"Driver C:\Windows\System32\drivers\usbip2.sys for USB/IP port 3241 ready"
    for out in (
        _scrub.scrub_pii_text(ui_raw),
        _fs_primitives.scrub_url_secrets(ui_raw, max_len=1000),
        _fs_primitives.scrub_windows_paths(ui_raw, max_len=1000),
    ):
        assert out == "Driver <path> for USB/IP port 3241 ready", repr(out)

    # 2. Hyphen vs colon separator-insensitive JSON MAC OUI extra_secrets
    for raw_json, ex in (
        ('{"bt_mac": "aa-bb-cc-dd-ee-ff"}', ["aa-bb-cc"]),
        ('{"bt_mac": "aa-bb-cc-dd-ee-ff"}', ["aa:bb:cc"]),
        ('{"bt_mac": "aa:bb:cc:dd:ee:ff"}', ["aa-bb-cc"]),
        ('prefix {"bt_mac": "aa-bb-cc-dd-ee-ff"} suffix', ["aa-bb-cc"]),
    ):
        out = _fs_primitives.scrub_url_secrets(raw_json, extra_secrets=ex, max_len=1000)
        assert "aa:bb:cc" not in out.lower() and "aa-bb-cc" not in out.lower(), repr(out)
        if raw_json.startswith("{"):
            assert json.loads(out)["bt_mac"] == "<redacted>", repr(out)


def test_p41b_r37_sec_004_005_chained_rhs_mod4_esq_qhdr_and_compound_macs() -> None:
    """SEC-004 + SEC-005: strict closed-vocab chained RHS, mod-4 esq/qhdr, compound/esq MACs."""
    # 1. Chained keys with error-word prefixes/multi-word secrets/payload objects MUST NOT leak
    chain_cases: list[tuple[str, str]] = [
        ('"token": "password": bad$my_pass_123!', "bad$my_pass_123!"),
        ('"token": "password": bad.super_secret_999', "super_secret_999"),
        ('"token": "api_key": error/live_key_999', "live_key_999"),
        ('"token": "db_password": expired live_pass_999', "live_pass_999"),
        ('"api_key": "password": "bad horse secret999"', "secret999"),
        ('"api_key": "token": "expired my_secret_999"', "my_secret_999"),
        ('"token":\n"api_key": "bad real_secret_999"', "real_secret_999"),
        ('"token":\n"secret_key": {"status": "ok", "value": "real_json_val_999"}', "real_json_val"),
        (
            '"token":\n"secret_key": {"status": "active", "body": "real_obj_secret_999"}',
            "real_obj_secret_999",
        ),
        (
            '"token":\n"oauth_secret": {"code": "real_oauth_code_999", "data": "real_data_999"}',
            "real_oauth_code_999",
        ),
    ]
    for raw, bad in chain_cases:
        assert bad not in _scrub.scrub_pii_text(raw), repr(_scrub.scrub_pii_text(raw))
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    # Pure closed-vocab diagnostic error phrases/objects (EN & RU) still redact the leaked key
    for raw, bad, keep in (
        ('Error "token": "my_token_val_999": "expired"', "my_token_val_999", '"expired"'),
        ('"api_key": "api_key_live_999": {"reason": "revoked"}', "api_key_live_999", '"revoked"'),
        ('Error "token": "my_token_val_999": "истёк"', "my_token_val_999", '"истёк"'),
    ):
        out = _scrub.scrub_pii_text(raw)
        assert bad not in out and keep in out, repr(out)

    # 2. Mod-4 escape parity in scan_esq_val, _advance_qhdr_quote & escaped-single-quote keys
    esq_cases: list[tuple[str, str]] = [
        (r"Bearer b\'it\\\'s_real_secret_999\'", "s_real_secret_999"),
        (r"token=b\'part1\\\'part2_secret_999\'", "part2_secret_999"),
        (r"password=\'abc\\\'kv_esq_3bs_999\'", "kv_esq_3bs_999"),
        (
            r'\"Cookie\": x=1; \"a=\\\"b}\\\"\"; session_id=qhdr_3bs_unq_999',
            "qhdr_3bs_unq_999",
        ),
        (
            r"{\'api_key\': \'py_repr_secret_999\', \'Cookie\': \'session_id=py_repr_cookie_999\'}",
            "py_repr_secret_999",
        ),
        (
            r"{\'api_key\': \'py_repr_secret_999\', \'Cookie\': \'session_id=py_repr_cookie_999\'}",
            "py_repr_cookie_999",
        ),
    ]
    for raw, bad in esq_cases:
        assert bad not in _scrub.scrub_pii_text(raw), repr(_scrub.scrub_pii_text(raw))
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    # 3. Bare escaped single-quote & unquoted compound/suffixed MACs
    mac_cases: list[tuple[str, tuple[str, ...]]] = [
        (r"bt_mac=\'aabbccddeeff\'", ("aabbccddeeff",)),
        (r"bt_mac=\'112233445566; backup=aabbccddeeff\'", ("112233445566", "aabbccddeeff")),
        ("bt_mac=AABBCCDDEEFF / 112233445566", ("AABBCCDDEEFF", "112233445566")),
        ("bt_mac=AABBCCDDEEFF/112233445566", ("AABBCCDDEEFF", "112233445566")),
        ("bt_mac:\n  AABBCCDDEEFF / 112233445566", ("AABBCCDDEEFF", "112233445566")),
        ("bt_mac=AABBCCDDEEFF_secret_suffix", ("AABBCCDDEEFF", "secret_suffix")),
    ]
    for raw, bads in mac_cases:
        pii = _scrub.scrub_pii_text(raw)
        url = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for bad in bads:
            assert bad not in pii, f"pii leaked {bad!r}: {pii!r}"
            assert bad not in url, f"url leaked {bad!r}: {url!r}"


def test_p41b_r37_sec_005_bug_055_yaml_zero_indent_quoted_keys_ind_and_blanks() -> None:
    """SEC-005 + BUG-055: 0-indent PyYAML lists, quoted YAML keys, |2 indent, blank/comments."""
    yaml_cases: list[tuple[str, tuple[str, ...], str | None]] = [
        (
            "api_key:\n- real_yaml_item_1\n- real_yaml_item_2\nstatus: ok",
            ("real_yaml_item_1", "real_yaml_item_2"),
            "status: ok",
        ),
        (
            "Cookie:\n- sid=zero_cookie_111\n- sid=zero_cookie_222\nstatus: ok",
            ("zero_cookie_111", "zero_cookie_222"),
            "status: ok",
        ),
        (
            "bt_mac:\n- aabbccddeeff\n- 112233445566\nstatus: ok",
            ("aabbccddeeff", "112233445566"),
            "status: ok",
        ),
        (
            '"api_key":\n  - q_secret_111\n  - q_secret_222\nstatus: ok',
            ("q_secret_111", "q_secret_222"),
            "status: ok",
        ),
        (
            "'api_key':\n  - sq_secret_111\n  - sq_secret_222\nstatus: ok",
            ("sq_secret_111", "sq_secret_222"),
            "status: ok",
        ),
        (
            '"Cookie":\n  - sid=q_cookie_111\n  - sid=q_cookie_222\nstatus: ok',
            ("q_cookie_111", "q_cookie_222"),
            "status: ok",
        ),
        (
            '"Cookie": |\n  sid=q_blk_111\n  sid=q_blk_222\nstatus: ok',
            ("q_blk_111", "q_blk_222"),
            "status: ok",
        ),
        (
            '"Authorization": |\n  Bearer auth_blk_111\n  extra_auth_222\nstatus: ok',
            ("auth_blk_111", "extra_auth_222"),
            "status: ok",
        ),
        (
            "api_key: |2\n    indented_line1_111\n  less_indented_secret_222\nstatus: ok",
            ("indented_line1_111", "less_indented_secret_222"),
            "status: ok",
        ),
        (
            "bt_mac: | # inline comment\n  aabbccddeeff\n  112233445566\nstatus: ok",
            ("aabbccddeeff", "112233445566"),
            "status: ok",
        ),
        (
            "api_key:\n  - blank_first_111\n\n  - blank_second_222\nstatus: ok",
            ("blank_first_111", "blank_second_222"),
            "status: ok",
        ),
        (
            "api_key:\n  - cmt_first_111\n  # yaml list comment\n  - cmt_second_222\nstatus: ok",
            ("cmt_first_111", "cmt_second_222"),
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
