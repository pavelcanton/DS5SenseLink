"""Round 38 regression proofs for P41B_DOCTOR_PII (paths, esq parity, MACs, YAML, uq-val UI)."""

from __future__ import annotations

import json

from dualsense_bridge.doctor import _fs_primitives, _scrub


def test_p41b_r38_sec_003_006_real_paths_cyrillic_spaced_kv_and_full_mac_extra() -> None:
    """SEC-003 + SEC-006: zero path truncation regressions, spaced KV/Bearer, full MAC extra."""
    # 1. Real Windows/Steam/Cyrillic/POSIX/legal # & = paths MUST scrub cleanly to <path>
    full_paths: list[tuple[str, str]] = [
        (
            r"Failed loading C:\Program Files (x86)\Steam\steamapps\common"
            r"\Indiana Jones and the Great Circle\mods\alice_priv.dll",
            "alice_priv.dll",
        ),
        (
            r"Failed loading C:\Users\Alice\Shadow of the Tomb Raider\mods\alice_priv.dll",
            "alice_priv.dll",
        ),
        (r"Failed loading C:\Users\Alice\Lord of the Rings\AlicePrivate\save.dat", "AlicePrivate"),
        (r"Failed loading C:\Users\Alice\Games and DLC\AlicePrivate\wallet.dat", "AlicePrivate"),
        (r"Failed loading C:\Users\Alice\backups in 2026\AlicePrivate\keys.pem", "AlicePrivate"),
        (
            r"Failed loading C:\Users\Alice\Documents and Settings\AlicePrivate\wallet.dat",
            "AlicePrivate",
        ),
        (
            r"Failed loading C:\Users\Alice\Documents\notes for alice\wallet_keys.txt",
            "wallet_keys.txt",
        ),
        (
            r"Failed loading C:\Users\Alice\Dead Space (2023 Remake)\AlicePrivate\save.dat",
            "AlicePrivate",
        ),
        (
            r"Failed loading C:\Users\Иван\Мои Документы и Настройки\ИванСекрет\keys.txt",
            "ИванСекрет",
        ),
        (r"Failed loading C:\Users\Иван\Игры и Моды\ИванСекрет\secret.txt", "ИванСекрет"),
        (r"Failed loading C:\Users\Иван\Игры для ПК\ИванСекрет\save.bin", "ИванСекрет"),
        (r"Failed loading C:\Users\Alice\C#\secret_project\keys.json", "secret_project"),
        (r"Failed loading C:\Users\Alice\dir\opt=1\secret_priv.bin", "secret_priv.bin"),
        ("Failed loading /Users/alice/projects and notes/secret_wallet.dat", "secret_wallet.dat"),
        ("Failed loading /Users/alice/notes for bob/secret_wallet.txt", "secret_wallet.txt"),
    ]
    for raw, bad in full_paths:
        for fn_name, out in (
            ("pii", _scrub.scrub_pii_text(raw)),
            ("url", _fs_primitives.scrub_url_secrets(raw, max_len=1000)),
            ("win", _fs_primitives.scrub_windows_paths(raw, max_len=1000)),
        ):
            assert bad not in out and out == "Failed loading <path>", f"{fn_name}: {out!r}"

    # 2. UI diagnostic prose after paths MUST survive intact (USB/IP, HTTP/2, DualSense/BT, ver)
    for raw, expected in (
        (
            r"Driver C:\Windows\System32\drivers\usbip2.sys for USB/IP port 3241 ready",
            "Driver <path> for USB/IP port 3241 ready",
        ),
        (
            r"Driver C:\Windows\System32\drivers\usbip2.sys uses HTTP/2 protocol",
            "Driver <path> uses HTTP/2 protocol",
        ),
        (
            r"Driver C:\Windows\System32\drivers\usbip2.sys using DualSense/BT mode",
            "Driver <path> using DualSense/BT mode",
        ),
        (
            r"Driver C:\Windows\System32\drivers\usbip2 for version 1.0 ready",
            "Driver <path> for version 1.0 ready",
        ),
    ):
        for out in (
            _scrub.scrub_pii_text(raw),
            _fs_primitives.scrub_url_secrets(raw, max_len=1000),
            _fs_primitives.scrub_windows_paths(raw, max_len=1000),
        ):
            assert out == expected, repr(out)

    # 3. Two-word spaced KV/MAC keys, Bearer, and dotted '=' values after paths MUST scrub
    for raw, bad in (
        (r"Config C:\Users\alice\dir api key: live_spkey_999", "live_spkey_999"),
        (r"Config C:\Users\alice\dir private key: live_privkey_999", "live_privkey_999"),
        (r"Config C:\Users\alice\dir serial number: live_sernum_999", "live_sernum_999"),
        (r"Config C:\Users\alice\dir mac address: aabbccddeeff", "aabbccddeeff"),
        (r"Config C:\Users\alice\dir w1 w2 w3 Bearer live_bearer_jwt_999", "live_bearer_jwt_999"),
        (r"Config C:\Users\Alice\dir api_key=my_secret.v1", "my_secret.v1"),
    ):
        for out in (
            _scrub.scrub_pii_text(raw),
            _fs_primitives.scrub_url_secrets(raw, max_len=1000),
            _fs_primitives.scrub_windows_paths(raw, max_len=1000),
        ):
            assert bad not in out, repr(out)

    # 4. Full MAC & compact hex OUI in extra_secrets MUST redact JSON MAC OUI completely
    for raw_json, ex in (
        ('{"bt_mac": "aa-bb-cc-dd-ee-ff"}', ["aa-bb-cc-dd-ee-ff"]),
        ('{"bt_mac": "aa-bb-cc-dd-ee-ff"}', ["aa:bb:cc:dd:ee:ff"]),
        ('{"bt_mac": "aa:bb:cc:dd:ee:ff"}', ["aabbcc"]),
        ('{"bt_mac": "aa-bb-cc-dd-ee-ff"}', ["aabbcc"]),
    ):
        out = _fs_primitives.scrub_url_secrets(raw_json, extra_secrets=ex, max_len=1000)
        assert "aa:bb:cc" not in out.lower() and json.loads(out)["bt_mac"] == "<redacted>", (
            repr(out)
        )


def test_p41b_r38_sec_004_005_esq_parity_containers_triple_pem_bearer_macs_and_uq_ui() -> None:
    """SEC-004 + SEC-005: esq containers/triple/PEM/Bearer, word-internal quotes, MACs, uq UI."""
    # 1. Bare escaped-single-quote Bearer, containers, triple quotes, PEM & word-internal quotes
    esq_cases: list[tuple[str, str]] = [
        (r"Bearer \'my_live_jwt_secret_999\'", "my_live_jwt_secret_999"),
        (r"Bearer \'part1\\\'part2_secret_999\'", "part2_secret_999"),
        (r"{\'api_key\': {\'a\': \'x}y\', \'b\': \'real_dict_secret_999\'}}", "real_dict_secret"),
        (r"{\'token\': [\'x]y\', \'real_list_secret_999\']}", "real_list_secret_999"),
        (r"{\'bt_mac\': {\'a\': \'x}y\', \'b\': \'aabbccddeeff\'}}", "aabbccddeeff"),
        (r"{\'api_key\': \'\'\'triple_esq_secret_999\'\'\'}", "triple_esq_secret_999"),
        (r"token=\'\'\'unquoted_key_triple_esq_999\'\'\'", "unquoted_key_triple_esq_999"),
        (
            r"{\'private_key\': \'-----BEGIN PRIVATE KEY-----" + "\n"
            + "MIIE_real_nl_esq_pem_999\n-----END PRIVATE KEY-----" + r"\'}",
            "MIIE_real_nl_esq_pem_999",
        ),
        (r"'error: password=it\'s_my_secret_999'", "s_my_secret_999"),
        (r"'error: Bearer it\'s_bearer_999'", "s_bearer_999"),
        ("password=it's_my_secret_999", "s_my_secret_999"),
        (r'password=abc\"def_secret_999', "def_secret_999"),
        ('"token": "db_password": expired mysecretpass', "mysecretpass"),
    ]
    for raw, bad in esq_cases:
        assert bad not in _scrub.scrub_pii_text(raw), repr(_scrub.scrub_pii_text(raw))
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    # 2. All suffixed / 0x / 4-group / slash-chained / quoted-slash MAC variants
    mac_cases: list[tuple[str, tuple[str, ...]]] = [
        ("bt_mac=0xaabbccddeeff_extra_999", ("aabbccddeeff", "extra_999")),
        ("bt_mac=aabb-ccdd-eeff_extra_999", ("aabb-ccdd-eeff", "extra_999")),
        ("bt_mac=aabbccddeeff/112233445566_suf", ("aabbccddeeff", "112233445566", "_suf")),
        ("bt_mac=aabb.ccdd.eeff_extra_999", ("aabb.ccdd.eeff", "extra_999")),
        ("bt_mac='aabbccddeeff' / '112233445566'", ("aabbccddeeff", "112233445566")),
    ]
    for raw, bads in mac_cases:
        pii = _scrub.scrub_pii_text(raw)
        url = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for bad in bads:
            assert bad not in pii, f"pii leaked {bad!r}: {pii!r}"
            assert bad not in url, f"url leaked {bad!r}: {url!r}"

    # 3. UI/UX cleanliness: NO [REDACTED]] corruption & preserve benign diagnostic tokens
    b_out = _scrub.scrub_pii_text("Ошибка авторизации: token=Bearer live_tok_999, status=401")
    assert "live_tok_999" not in b_out and "[REDACTED]]" not in b_out and "status=401" in b_out, (
        repr(b_out)
    )
    tag_out = _scrub.scrub_pii_text("password=custom [diag_tag]")
    assert "[REDACTED]]" not in tag_out and "[diag_tag]" in tag_out, repr(tag_out)
    for raw, keep in (
        ("token=ok v2.3.1", "v2.3.1"),
        ("serial=unknown v1.0.2", "v1.0.2"),
        ("token=missing usb_device_1", "usb_device_1"),
    ):
        assert keep in _scrub.scrub_pii_text(raw), repr(_scrub.scrub_pii_text(raw))


def test_p41b_r38_sec_005_bug_055_yaml_leading_comments_blanks_list_blocks_and_child_maps() -> None:
    """SEC-005 + BUG-055: YAML leading blank/comment lines, list blocks, wrapped cont, maps."""
    yaml_cases: list[tuple[str, tuple[str, ...], str | None]] = [
        ("api_key:\n\n  - blank_before_111\nstatus: ok", ("blank_before_111",), "status: ok"),
        (
            "api_key:\n  # rotated\n  - cmt_before_111\nstatus: ok",
            ("cmt_before_111",),
            "status: ok",
        ),
        (
            "api_key: # inline comment\n  - inline_cmt_111\nstatus: ok",
            ("inline_cmt_111",),
            "status: ok",
        ),
        (
            "Cookie:\n  # auth cookies\n  - sid=ck_cmt_111\nstatus: ok",
            ("ck_cmt_111",),
            "status: ok",
        ),
        ("Cookie:\n\n  - sid=blank_before_c1\nstatus: ok", ("blank_before_c1",), "status: ok"),
        ("bt_mac:\n  # controllers\n  - aabbccddeeff\nstatus: ok", ("aabbccddeeff",), "status: ok"),
        (
            "api_key:\n  - |\n    yaml_list_block_secret_111\n"
            "    yaml_list_block_secret_222\nstatus: ok",
            ("yaml_list_block_secret_111", "yaml_list_block_secret_222"),
            "status: ok",
        ),
        (
            "Cookie:\n  - |\n    sid=yaml_cookie_blk_111\nstatus: ok",
            ("yaml_cookie_blk_111",),
            "status: ok",
        ),
        (
            "api_key:\n  - first_part_111\n    second_part_222\n  - third_item_333\nstatus: ok",
            ("first_part_111", "second_part_222", "third_item_333"),
            "status: ok",
        ),
        (
            "ssh_private_key:\n  pem: miie_yaml_secret_999\nstatus: ok",
            ("miie_yaml_secret_999",),
            "status: ok",
        ),
        (
            "api_key:\n  - key_val: nested_yaml_secret_999\n  - second_item_999\nstatus: ok",
            ("nested_yaml_secret_999", "second_item_999"),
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
