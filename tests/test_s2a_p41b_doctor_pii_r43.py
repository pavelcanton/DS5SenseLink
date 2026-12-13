"""Round 43 1:1 disjoint per-spec regression & perf proofs for P41B_DOCTOR_PII (zero mocks)."""

from __future__ import annotations

import json
import time

from dualsense_bridge.doctor import _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport
from dualsense_bridge.web.http_utils import sanitize_error_message


def test_p41b_r43_sec_003_html_tag_peel_boolean_attr_colon_paths_and_bilingual_prose() -> None:
    """SEC-003: strict HTML peel, boolean attrs, colon paths, stopword dirs & EN/RU prose."""
    # 1. Trailing HTML peel must NEVER re-append arbitrary secret tails
    html_url_leaks: list[tuple[str, str]] = [
        ("https://api.example.com/v1/item?token=abc</a>secret_tail_999", "secret_tail_999"),
        ("https://api.example.com/v1/item?x=<br>my_secret_token_999", "my_secret_token_999"),
        ("https://api.example.com/v1/item#session<hr>frag_secret_999", "frag_secret_999"),
        ("https://alice:top_secret_pw<br/>extra@example.com/v1", "top_secret_pw"),
        ("/v1/callback?code=123<br>rel_secret_999", "rel_secret_999"),
        ("?token=</a>leaked_bq_999", "leaked_bq_999"),
        ("https://api.example.com/v1/item?k=1</div>alice_tok_999", "alice_tok_999"),
    ]
    for raw, bad in html_url_leaks:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=400)
        assert bad not in out, f"html peel leaked {bad!r}: {out!r}"
    assert _fs_primitives.scrub_url_secrets(
        "https://api.example.com/v1/item?k=1</a>"
    ) == "https://api.example.com/v1/item</a>"

    # 2. HTML open tags with boolean attributes preserve markup and scrub email/query
    bool_a = _scrub.scrub_pii_text(
        "<a download href=https://example.com:8443>user@example.com</a>"
    )
    assert bool_a == "<a download href=https://example.com:8443><email></a>", bool_a
    bool_u = _fs_primitives.scrub_url_secrets(
        "<a hidden href=https://example.com:8443?k=1>click</a>"
    )
    assert bool_u == "<a hidden href=https://example.com:8443>click</a>", bool_u

    # 3. Colon-terminated paths & deep/lowercase/Cyrillic Title-Case stopword dirs scrub cleanly
    path_cases: list[tuple[str, str, str | None]] = [
        (
            "Error reading C:/Users/Alice/private_wallet.json: access denied",
            "private_wallet",
            "access denied",
        ),
        (
            r"Error reading C:\Users\Alice\SubDir/private_wallet.txt: access denied",
            "private_wallet",
            "access denied",
        ),
        (
            "Error reading /Users/alice/private/credentials.json: invalid",
            "credentials.json",
            "invalid",
        ),
        ("Error reading //srv/share/alice/secret_doc.docx: locked", "secret_doc.docx", "locked"),
        (
            "Файл C:/Users/Иван/Документы/мой_пароль.txt: отказано в доступе",
            "мой_пароль",
            "отказано в доступе",
        ),
        (r"C:\Users\Alice\Documents and Settings/Alice/Desktop", "Desktop", None),
        ("C:/Users/Alice/Documents and Settings/Alice/Desktop", "Desktop", None),
        (r"C:\Users\Иван\Документы и настройки/Иван/Документы", "Документы", None),
        (r"C:\Users\Alice\Documents and Settings/a/b/c/d/secret.txt", "secret.txt", None),
        ("/Device/HarddiskVolume3/Documents and Settings/Alice/Desktop", "Desktop", None),
        (r"C:\Users\Alice\Documents and Settings/alice/notes", "notes", None),
        (r"C:\Users\Alice\Documents and Settings/secret", "secret", None),
        (r"C:\Users\Иван\Мои документы и файлы/паспорт", "паспорт", None),
        (r"C:\Users\Alice\My Photos and Videos/passport-scan", "passport-scan", None),
        (r"C:\Users\Alice\Documents and Settings/aliceprivate", "aliceprivate", None),
        (r"C:\Users\Alice\Documents and Settings/SECRET999", "SECRET999", None),
    ]
    for raw, bad, keep in path_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=400)
        assert bad not in out_p and "Alice" not in out_p and "Иван" not in out_p, out_p
        assert bad not in out_u, out_u
        if keep is not None:
            assert keep in out_p, f"lost reason {keep!r}: {out_p!r}"

    # 4. DualSense EN/RU diagnostic slash/eq prose preserved verbatim
    prose_cases: list[tuple[str, str]] = [
        (r"Check C:\Users\Alice\app for USB/DualSense connection", "USB/DualSense connection"),
        ("Check C:/Users/Alice/pad for USB/DualSense controller", "USB/DualSense controller"),
        ("Check C:/Users/Alice/mods for HidHide/ViGEmBus conflict", "HidHide/ViGEmBus conflict"),
        ("Check C:/Users/Alice/app for Steam/PlayStation input", "Steam/PlayStation input"),
        ("Check C:/Users/Alice/audio for audio/sub_bass mode", "audio/sub_bass mode"),
        ("Проверьте C:/Users/Иван/app и конфликт Steam/DualSense", "Steam/DualSense"),
        ("Open C:/Users/Alice/mods for audio/haptics test. See guide.md", "See guide.md"),
        (r"Open C:\Users\Alice\dir status=ok mode=wired/bt", "status=ok mode=wired/bt"),
    ]
    for raw, keep in prose_cases:
        out = _scrub.scrub_pii_text(raw)
        assert "Alice" not in out and "Иван" not in out, out
        assert keep in out, f"swallowed {keep!r}: {out!r}"


def test_p41b_r43_sec_004_obf_device_nt_and_escaped_qkeys() -> None:
    """SEC-004: ANSI/ZWSP cuts before /Device/, /??/ & backslash-escaped quoted secret keys."""
    cases: list[tuple[str, str]] = [
        ("err\x1b[31m/Device/HarddiskVolume3/Users/Alice/secret.txt", "HarddiskVolume3"),
        ("err\u200b/Device/HarddiskVolume3/Users/Alice/secret.txt", "HarddiskVolume3"),
        ("err\x1b[31m/??/Volume{12345678-1234-1234-1234-1234567890ab}/Alice/secret.txt", "Alice"),
        ("err\x1b[31m/??/UNC/srv/share/Alice/secret.txt", "Alice"),
        ('prefix\x1b[31m"secret\\tkey": r43_tab_999', "r43_tab_999"),
        ('prefix\x1b[31m"a\\\\secret": r43_bs_999', "r43_bs_999"),
        ('prefix\x1b[31m"api_key\\u003a": r43_ucol_999', "r43_ucol_999"),
        ('prefix\x1b[31m"secret\\nkey": r43_nesc_999', "r43_nesc_999"),
    ]
    for raw, bad in cases:
        assert bad not in _scrub.scrub_pii_text(raw), raw
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=400), raw


def test_p41b_r43_sec_005_ipv6_colon_prefix_env_spaced_yaml_over8k_and_mac_long_cmt() -> None:
    """SEC-005: colon-prefixed IPv6, spaced %ENV%, IDN email, >8KB YAML/PEM & long MAC cmt."""
    # 1. Colon-prefixed & backslash-f/b IPv6
    v6_cases: list[tuple[str, str]] = [
        ("ip:2001:db8::dead:beef", "dead:beef"),
        ("host:2001:db8::1", "2001:db8"),
        ("peer_ip:fe80::1234:5678%eth0", "5678"),
        ("src:2001:db8:1:2:3:4:5:6", "2001:db8"),
        ("remote:2001:db8:1:2:3:4:5:6", "2001:db8"),
        (r"err\f:2001:db8::dead:beef", "dead:beef"),
        (r"err\b:2001:db8::dead:beef", "dead:beef"),
        (r"peer\f:1::dead:beef", "dead:beef"),
        (r"peer\b:1234::5678", "5678"),
        ('{"ip":"ip:2001:db8::dead:beef"}', "dead:beef"),
        ('{"ip":"line1\\b:1234::5678"}', "5678"),
    ]
    for raw, bad in v6_cases:
        out = _scrub.scrub_pii_text(raw)
        assert bad not in out, f"ipv6 leaked {bad!r}: {out!r}"
    assert _scrub.scrub_pii_text("src:fe80::1%eth0") == "src:<ip>"
    assert "line1" in _scrub.scrub_pii_text('{"ip":"line1\\b:1234::5678"}')

    # 2. Spaced %ENV% paths in scrub_hw_net_and_env_pii and http_utils.sanitize_error_message
    env_raw = r"File %USERPROFILE%\My Documents\alice_secret.txt failed"
    assert "alice_secret.txt" not in _scrub.scrub_hw_net_and_env_pii(env_raw)
    assert "alice_secret.txt" not in sanitize_error_message(RuntimeError(env_raw))

    # 3. Punycode IDN email & non-JSON UPN on quoted line
    assert _scrub.scrub_pii_text("mail user@sub.xn--p1ai ok") == "mail <email> ok"
    upn_out = _scrub.scrub_pii_text(r'User "admin" failed: CORP\nick.smith@corp.example.com')
    assert upn_out == 'User "admin" failed: CORP\\<email>', upn_out

    # 4. >8KB YAML block/list/PEM, YAML plain keys with '/#, empty quoted key & >16ch MAC comment
    blk8k = "api_key: |\n  " + ("A" * 8250) + "\n  tail_block_secret_999\nstatus: ok"
    lst8k = "api_key:\n  - " + ("A" * 8250) + "\n  - tail_list_secret_999\nstatus: ok"
    pem_dq = (
        'private_key="-----BEGIN PRIVATE KEY-----\n'
        + ("A" * 8250)
        + '\ntail_dq_pem_999\n-----END PRIVATE KEY-----"\nstatus: ok'
    )
    pem_tq = (
        'private_key="""-----BEGIN PRIVATE KEY-----\n'
        + ("A" * 16500)
        + '\ntail_tq_pem_999\n-----END PRIVATE KEY-----"""\nstatus: ok'
    )
    mac_long = (
        ("info: padding line for length over 512 bytes\n" * 15)
        + "bt_mac: # comment longer than sixteen characters here\n  - aabbccddeeff\nstatus: ok"
    )
    for raw, bad in (
        (blk8k, "tail_block_secret_999"),
        (lst8k, "tail_list_secret_999"),
        (pem_dq, "tail_dq_pem_999"),
        (pem_tq, "tail_tq_pem_999"),
        ("api_key:\n  O'Neil: r43_apos_999\nstatus: ok", "r43_apos_999"),
        ("api_key:\n  foo#1: r43_hash_999\nstatus: ok", "r43_hash_999"),
        ('api_key:\n  "" : r43_emptyq_999\nstatus: ok', "r43_emptyq_999"),
        (mac_long, "aabbccddeeff"),
    ):
        out = _scrub.scrub_pii_text(raw)
        assert bad not in out and "status: ok" in out, f"leaked {bad!r}: {out[-100:]!r}"


def test_p41b_r43_sec_006_doctor_export_bundle_colon_paths_ipv6_and_dash_prose() -> None:
    """SEC-006: Doctor & Support exports scrub colon paths/IPv6/stopword dirs & keep guidance."""
    rep = DiagnosticReport(
        os_build=26100,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="COLON_V6",
                title="Проверка файлов",
                level="warn",
                summary="Файл C:/Users/Иван/Документы/мой_пароль.txt: отказано в доступе",
                recommendation=(
                    r"ip:2001:db8::dead:beef; see C:\Users\Alice\Documents and Settings/alice/notes"
                    "\n"
                    r"Файл C:\Users\Иван\app.cfg — проверьте провод/Bluetooth режим"
                ),
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(rep, app_version="0.8.1", os_build=26100)
    support = report_export.build_support_bundle(
        rep, app_version="0.8.1", os_build=26100, runtime_summary={"status": "ok"}
    )
    doc_sec = support["doctor"]
    assert isinstance(doc_sec, dict)
    for blob in (
        str(bundle["markdown"]),
        json.dumps(bundle["json"], ensure_ascii=False),
        str(doc_sec["markdown"]),
        json.dumps(support, ensure_ascii=False),
    ):
        for bad in ("мой_пароль", "dead:beef", "alice/notes", "Alice", "Иван"):
            assert bad not in blob, f"leaked {bad!r} in export"
        assert "отказано в доступе" in blob
        assert "проверьте провод/Bluetooth режим" in blob


def test_p41b_r43_perf_002_uncapped_yaml_and_spaced_env_linear() -> None:
    """PERF-002: >16KB YAML block/list & spaced %ENV% paths stay fast and scrub completely."""
    big_blk = "api_key: |\n" + ("  " + ("B" * 80) + "\n") * 220 + "  tail_perf_blk_999\nstatus: ok"
    t0 = time.perf_counter()
    out_blk = _scrub.scrub_pii_text(big_blk)
    dt_blk = (time.perf_counter() - t0) * 1000.0
    assert "tail_perf_blk_999" not in out_blk and "status: ok" in out_blk
    assert dt_blk < 200.0, f"big YAML block slow: {dt_blk:.1f}ms"

    env_rep = (r"File %USERPROFILE%\My Documents\alice_secret.txt failed; " * 200)
    t1 = time.perf_counter()
    out_env = _scrub.scrub_hw_net_and_env_pii(env_rep)
    dt_env = (time.perf_counter() - t1) * 1000.0
    assert "alice_secret.txt" not in out_env
    assert dt_env < 250.0, f"spaced %ENV% scrub slow: {dt_env:.1f}ms"


def test_p41b_r43_bug_055_doctor_export_preserves_bilingual_dash_and_slash_guidance() -> None:
    """BUG-055: Doctor exports preserve EN/RU dash-separated & parenthesized diagnostic guidance."""
    rep = DiagnosticReport(
        os_build=26100,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="AUDIO_DASH",
                title="Аудио",
                level="warn",
                summary=(
                    r"Ошибка драйвера: C:\Users\Иван Петров\AppData\Local\DS5\audio.ini"
                    " — проверьте 24-bit/48kHz и Простой/Профи"
                ),
                recommendation=(
                    r"Error in C:\Users\Alice\app.ini — check 24-bit/48kHz audio mode; "
                    "Open C:/Users/Alice/mods for dev/prod mode (config_v2.json); "
                    "Файл C:/Users/Иван/mods для провод/Bluetooth (bridge.log)"
                ),
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(rep, app_version="0.8.1", os_build=26100)
    for blob in (str(bundle["markdown"]), json.dumps(bundle["json"], ensure_ascii=False)):
        assert "Иван" not in blob and "Alice" not in blob and "audio.ini" not in blob
        assert "проверьте 24-bit/48kHz и Простой/Профи" in blob
        assert "check 24-bit/48kHz audio mode" in blob
        assert "dev/prod mode (config_v2.json)" in blob
        assert "провод/Bluetooth (bridge.log)" in blob
