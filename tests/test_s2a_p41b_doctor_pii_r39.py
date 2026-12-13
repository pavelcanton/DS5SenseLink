"""Round 39 proofs for P41B_DOCTOR_PII (dotted dirs, slash prose, YAML maps, MACs, esq)."""

from __future__ import annotations

import json

from dualsense_bridge.doctor import _fs_primitives, _scrub


def test_p41b_r39_sec_003_006_paths_prose_comma_kv_and_mac_extra() -> None:
    """SEC-003 + SEC-006: dotted dirs, slash prose, comma KV, long parens, bare roots, MAC extra."""
    # 1. Real Windows/POSIX/JSON paths with dotted folders & 6+ word parens MUST scrub to <path>
    dotted_and_paren_paths: list[tuple[str, str]] = [
        (r"Failed loading C:\Users\Alice\Node.js Projects\AlicePrivate\secret.key", "AlicePrivate"),
        (r"Failed loading C:\Users\Alice\ASP.NET Core\AlicePrivate\keys.pem", "AlicePrivate"),
        (r"Failed loading C:\Users\Alice\alice.smith docs\AlicePrivate\wallet.dat", "AlicePrivate"),
        (r"Failed loading C:\Users\Alice\app.config backup\AlicePrivate\save.dat", "AlicePrivate"),
        (r"Failed loading C:\Program Files\Paint.NET Plugins\AlicePrivate\key.dat", "AlicePrivate"),
        (
            r"Failed loading C:\Users\Alice\example.com mirror\AlicePrivate\secret.txt",
            "AlicePrivate",
        ),
        (
            r"Failed loading C:\Users\Иван\Мои проекты\app.v2 релиз\ИванСекрет\pass.txt",
            "ИванСекрет",
        ),
        ("Failed loading /Users/alice/node.js projects/secret_wallet.dat", "secret_wallet.dat"),
        ("Failed loading /Users/alice/Node.js Projects/AlicePrivate/keys.pem", "AlicePrivate"),
        (
            r"Failed loading C:\Users\Alice\mods\Game (Edition 1 2 3 4 5)\AlicePrivate\save.dat",
            "AlicePrivate",
        ),
    ]
    for raw, bad in dotted_and_paren_paths:
        for fn_name, out in (
            ("pii", _scrub.scrub_pii_text(raw)),
            ("url", _fs_primitives.scrub_url_secrets(raw, max_len=1000)),
            ("win", _fs_primitives.scrub_windows_paths(raw, max_len=1000)),
        ):
            assert bad not in out and out == "Failed loading <path>", f"{fn_name}: {out!r}"

    j_in = r'{"path": "C:\\Users\\Alice\\Node.js Projects\\AlicePrivate\\keys.pem"}'
    assert json.loads(_scrub.scrub_pii_text(j_in))["path"] == "<path>"
    assert json.loads(_fs_primitives.scrub_url_secrets(j_in, max_len=1000))["path"] == "<path>"

    # 2. Extensionless Windows paths followed by bilingual slash diagnostic prose MUST keep prose
    slash_prose_cases: list[tuple[str, str]] = [
        (
            r"Directory C:\Users\Alice\mods does not support read/write access",
            "not support read/write access",
        ),
        (
            r"Ошибка: каталог C:\Users\Иван\Моды недоступен для чтения/записи",
            "для чтения/записи",
        ),
        (
            r"Driver C:\Windows\System32\drivers\usbip2 for DualSense/USB-C mode failed",
            "for DualSense/USB-C mode failed",
        ),
        (
            r"DualSense config at C:\Users\Alice\AppData\Local\DualSense"
            " has trigger/haptics disabled",
            "trigger/haptics disabled",
        ),
        (
            r"Cannot open C:\Users\Alice\AppData\Roaming\DS5SenseLink\profiles for read/write",
            "for read/write",
        ),
        (
            r"Backup directory C:\Users\Alice\Backups\2026 failed on 12/14/2026",
            "on 12/14/2026",
        ),
        (
            r"Checked C:\Program Files\DualSenseBridge for Wired/Bluetooth mode",
            "for Wired/Bluetooth mode",
        ),
        (
            r"Mod dir C:\Users\Alice\Games\MyGame missing audio/haptics config",
            "audio/haptics config",
        ),
        (
            r"Driver C:\Windows\System32\drivers\usbip2 for USB/IP port 3241 ready",
            "for USB/IP port 3241 ready",
        ),
        (
            r"Config C:\Users\Alice\MyApp failed during read/write operation",
            "read/write operation",
        ),
    ]
    for raw, keep in slash_prose_cases:
        for fn_name, out in (
            ("pii", _scrub.scrub_pii_text(raw)),
            ("url", _fs_primitives.scrub_url_secrets(raw, max_len=1000)),
            ("win", _fs_primitives.scrub_windows_paths(raw, max_len=1000)),
        ):
            assert keep in out and "Alice" not in out and "Иван" not in out, f"{fn_name}: {out!r}"

    # 3. Bare system roots in _WIN_PATH_RE MUST preserve trailing prose
    for raw, keep in (
        (r"Checking \Program Files for DualSense drivers", "for DualSense drivers"),
        (r"Checking \Windows for ViGEmBus driver", "for ViGEmBus driver"),
    ):
        assert keep in _fs_primitives.scrub_windows_paths(raw, max_len=1000)
        assert keep in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    # 4. Comma-adjacent KV secrets & structured status right after paths
    for raw, bad in (
        (r"Path C:\Users\Alice\dir,api_key: live_ak_999", "live_ak_999"),
        (r"Path C:\Users\Alice\dir,password: live_pw_999", "live_pw_999"),
        (r"Path C:\Users\Alice\dir,s/n: live_csn2_999", "live_csn2_999"),
        (r"Path C:\Users\Alice\dir,api key: live_cspk_999", "live_cspk_999"),
        (r"Path C:\Users\Alice\dir,mac address: aabbccddeeff", "aabbccddeeff"),
    ):
        for out in (
            _scrub.scrub_pii_text(raw),
            _fs_primitives.scrub_url_secrets(raw, max_len=1000),
            _fs_primitives.scrub_windows_paths(raw, max_len=1000),
        ):
            assert bad not in out and "Alice" not in out, repr(out)

    st_out = _scrub.scrub_pii_text(r"Log: dir=C:\Users\Alice\MyGame,status: ok")
    assert st_out == "Log: dir=<path>,status: ok", repr(st_out)

    # 5. Cisco-dot & space-separated MACs in extra_secrets MUST redact JSON MAC OUI
    for ex in (["aabb.ccdd.eeff"], ["aa bb cc dd ee ff"], ["aa.bb.cc"], ["aa bb cc"]):
        out = _fs_primitives.scrub_url_secrets(
            '{"bt_mac": "aa:bb:cc:dd:ee:ff"}', extra_secrets=ex, max_len=1000
        )
        assert "aa:bb:cc" not in out.lower() and json.loads(out)["bt_mac"] == "<redacted>", (
            repr(out)
        )


def test_p41b_r39_sec_004_esq_apostrophes_escaped_symbol_quotes_and_uq_auth_paren_ui() -> None:
    """SEC-004: esq apostrophes, symbol-escaped quotes, open auth schemes, parenthesized UI."""
    # 1. Word-internal apostrophes inside escaped-single-quoted secrets, containers & PEM
    esq_cases: list[tuple[str, str]] = [
        (r"Bearer \'it's_my_live_secret_999\'", "my_live_secret_999"),
        (r"token=\'it's_my_live_secret_999\'", "my_live_secret_999"),
        (
            r"{\'api_key\': {\'note\': \'it's}\', \'val\': \'real_esq_container_secret_999\'}}",
            "real_esq_container_secret_999",
        ),
        (
            r"{\'api_key\': [\'it's]\', \'real_esq_list_secret_999\']}",
            "real_esq_list_secret_999",
        ),
        (
            r"{\'private_key\': \'-----BEGIN PRIVATE KEY-----" + "\n"
            + "user's key note\nMIIE_esq_apostrophe_pem_999\n-----END PRIVATE KEY-----" + r"\'}",
            "MIIE_esq_apostrophe_pem_999",
        ),
        (r'password=abc\"-secret_999', "secret_999"),
        (r"Bearer it\'!my_secret_999", "my_secret_999"),
    ]
    for raw, bad in esq_cases:
        assert bad not in _scrub.scrub_pii_text(raw), repr(_scrub.scrub_pii_text(raw))
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    # 2. Open HTTP/API auth schemes & qualifiers (no brittle closed allowlist)
    auth_cases: list[tuple[str, str]] = [
        ("token=JWT eyJhbGciOiJIUzI1NiJ9.payload.sig", "eyJhbGciOiJIUzI1NiJ9"),
        ("token=DPoP eyJhbGciOiJIUzI1NiJ9.payload.sig", "eyJhbGciOiJIUzI1NiJ9"),
        ("token=Bot MTIzNDU2Nzg5.abcdef.123456", "MTIzNDU2Nzg5"),
        ("api_key=prod live_key_999", "live_key_999"),
        ("password=primary my_pwd_999", "my_pwd_999"),
        ("token=Basic mysecretpassword", "mysecretpassword"),
        ("password=old mysecretpassword", "mysecretpassword"),
    ]
    for raw, bad in auth_cases:
        assert bad not in _scrub.scrub_pii_text(raw), repr(_scrub.scrub_pii_text(raw))
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    # 3. Parenthesized diagnostic notes MUST stay balanced & intact in UI/Doctor exports
    paren_ui_cases: list[tuple[str, str]] = [
        (
            "Ошибка авторизации: token=expired (код 401)",
            "Ошибка авторизации: token=[REDACTED] (код 401)",
        ),
        ("token=expired (HTTP 401)", "token=[REDACTED] (HTTP 401)"),
        ("password=invalid (retry 3)", "password=[REDACTED] (retry 3)"),
        ("secret=revoked (expired)", "secret=[REDACTED] (expired)"),
    ]
    for raw, expected in paren_ui_cases:
        assert _scrub.scrub_pii_text(raw) == expected, repr(_scrub.scrub_pii_text(raw))
        assert _fs_primitives.scrub_url_secrets(raw, max_len=1000) == expected


def test_p41b_r39_sec_005_bug_055_yaml_maps_quoted_keys_dash_nl_and_mac_chains() -> None:
    """SEC-005 + BUG-055: multi-key YAML maps, quoted keys, blank lines, dash-nl, MAC chains."""
    # 1. Multi-key YAML maps (benign metadata first), quoted parent keys, blank lines, dash-nl
    yaml_cases: list[tuple[str, tuple[str, ...], str]] = [
        (
            "ssh_private_key:\n  type: rsa\n  pem: miie_rsa_priv_999\nstatus: ok",
            ("miie_rsa_priv_999",),
            "status: ok",
        ),
        (
            "api_key:\n  name: prod\n  value: my_prod_apikey_999\nstatus: ok",
            ("my_prod_apikey_999",),
            "status: ok",
        ),
        (
            "api_key:\n  host: localhost\n  value: live_val_after_host_999\nstatus: ok",
            ("live_val_after_host_999",),
            "status: ok",
        ),
        (
            "api_key:\n  provider: github\n  value: super_secret_999\nstatus: ok",
            ("super_secret_999",),
            "status: ok",
        ),
        (
            "api_key:\n  version: 2\n  key_material: km_secret_999\nstatus: ok",
            ("km_secret_999",),
            "status: ok",
        ),
        (
            "Cookie:\n  name: session_id\n  value: cookie_sid_999\nstatus: ok",
            ("cookie_sid_999",),
            "status: ok",
        ),
        (
            "Authorization:\n  type: bearer\n  payload: auth_payload_999\nstatus: ok",
            ("auth_payload_999",),
            "status: ok",
        ),
        (
            "bt_mac:\n  type: ble\n  raw: aabbccddeeff\nstatus: ok",
            ("aabbccddeeff",),
            "status: ok",
        ),
        (
            "private_key:\n  env: prod\n  body: |\n    -----BEGIN PRIVATE KEY-----\n"
            "    miie_yaml_body_999\n    -----END PRIVATE KEY-----\nstatus: ok",
            ("miie_yaml_body_999",),
            "status: ok",
        ),
        (
            '"api_key":\n  pem: dq_yaml_map_999\nstatus: ok',
            ("dq_yaml_map_999",),
            "status: ok",
        ),
        (
            '"ssh_private_key":\n  pem: miie_quoted_yaml_999\nstatus: ok',
            ("miie_quoted_yaml_999",),
            "status: ok",
        ),
        (
            "'api_key':\n  key_val: live_sq_yaml_999\nstatus: ok",
            ("live_sq_yaml_999",),
            "status: ok",
        ),
        (
            "ssh_private_key:\n  pem: secret_part_1\n\n"
            "  passphrase_raw: secret_part_2\nstatus: ok",
            ("secret_part_1", "secret_part_2"),
            "status: ok",
        ),
        (
            "api_key:\n  -\n    dash_newline_secret_999\nstatus: ok",
            ("dash_newline_secret_999",),
            "status: ok",
        ),
        (
            "api_key:\n  -\n    value: multiline_dash_secret_999\nstatus: ok",
            ("multiline_dash_secret_999",),
            "status: ok",
        ),
        (
            "api_key:\n  - # comment\n    secret_after_dash_cmt_999\nstatus: ok",
            ("secret_after_dash_cmt_999",),
            "status: ok",
        ),
        (
            "api_key:\n  - \n  - secret_second_item_999\nstatus: ok",
            ("secret_second_item_999",),
            "status: ok",
        ),
    ]
    for raw, bads, keep in yaml_cases:
        pii = _scrub.scrub_pii_text(raw)
        url = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for bad in bads:
            assert bad not in pii, f"pii leaked {bad!r}: {pii!r}"
            assert bad not in url, f"url leaked {bad!r}: {url!r}"
        assert keep in pii, f"lost {keep!r} in {pii!r}"

    # Preserve benign-only YAML child map
    assert _scrub.scrub_pii_text("api_key:\n  host: localhost") == "api_key:\n  host: localhost"

    # 2. Multi-MAC suffixed chains, mixed-quote lists & 0x-colon suffixed MACs
    mac_cases: list[tuple[str, tuple[str, ...]]] = [
        ("bt_mac=aabbccddeeff, 112233445566_tail", ("aabbccddeeff", "112233445566", "_tail")),
        ("bt_mac=aabbccddeeff; 112233445566_tail", ("aabbccddeeff", "112233445566", "_tail")),
        ("bt_mac=0xaabbccddeeff, 0x112233445566_tail", ("aabbccddeeff", "112233445566", "_tail")),
        ("bt_mac=aabbccddeeff / 112233445566_tail", ("aabbccddeeff", "112233445566", "_tail")),
        ("bt_mac=aabbccddeeff | 112233445566_tail", ("aabbccddeeff", "112233445566", "_tail")),
        ("bt_mac='aabbccddeeff' , '112233445566_tail'", ("aabbccddeeff", "112233445566", "_tail")),
        ("bt_mac='aabbccddeeff' / \"112233445566\"", ("aabbccddeeff", "112233445566")),
        ("bt_mac=0xaa:bb:cc:dd:ee:ff_extra", ("aa:bb:cc", "_extra")),
    ]
    for raw, bads in mac_cases:
        pii = _scrub.scrub_pii_text(raw)
        url = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for bad in bads:
            assert bad not in pii, f"pii leaked {bad!r}: {pii!r}"
            assert bad not in url, f"url leaked {bad!r}: {url!r}"
