"""Stage 2A P41B_DOCTOR_PII Round 46 1:1 disjoint TDD regression tests (zero mocks)."""

from __future__ import annotations

import json
import pathlib
import time

import pytest

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor._scrub_core import paths as _paths
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r46_sec_003_html_url_boundary_custom_tags_and_quoted_lt() -> None:
    """SEC-003: HTML URL creds vs boundary tags, nested @, custom/long tags & quoted '<' attrs."""
    cases: list[tuple[str, str, str]] = [
        (
            "https://alice.smith</b>:synth_secret_999@localhost/api",
            "https://<redacted>@localhost/api",
            "https://localhost/api",
        ),
        (
            "<a href=https://alice.smith</b>:synth_secret_999@localhost/api>go</a>",
            "<a href=https://<redacted>@localhost/api>go</a>",
            "<a href=https://localhost/api>go</a>",
        ),
        (
            "https://alice.smith:1234</b>@example.com/api",
            "https://<redacted>@example.com/api",
            "https://example.com/api",
        ),
        (
            "https://alice:<b>pw@a.co/synth_tail_777</b>@example.com/api",
            "https://<redacted>@example.com/api",
            "https://example.com/api",
        ),
        (
            "https://user:<b>a@b.co/x@c.co/y</b>@example.com/api",
            "https://<redacted>@example.com/api",
            "https://example.com/api",
        ),
        (
            "https://alice:<my-custom-tag>pw99</my-custom-tag>@example.com/api",
            "https://<redacted>@example.com/api",
            "https://example.com/api",
        ),
        (
            "https://alice:<very-long-custom-html-tag-name>pw99"
            "</very-long-custom-html-tag-name>@example.com/api",
            "https://<redacted>@example.com/api",
            "https://example.com/api",
        ),
        (
            "<b>https://alice:pw99@example.com</b><p>alice@private-corp.internal</p>",
            "<b>https://<redacted>@example.com</b><p><email></p>",
            "<b>https://example.com</b><p><email></p>",
        ),
        (
            "https://alice:pw99@example.com</b>/api/@bob",
            "https://<redacted>@example.com</b>/api/@bob",
            "https://example.com</b>/api/@bob",
        ),
        (
            "https://example.com<br/>alice@example.org",
            "https://example.com<br/><email>",
            "https://example.com<br/><email>",
        ),
        (
            "https://docs.example.org<br/>alice@private-corp.internal",
            "https://docs.example.org<br/><email>",
            "https://docs.example.org<br/><email>",
        ),
        (
            "https://example.com:8443<br/>alice@private-corp.internal",
            "https://example.com:8443<br/><email>",
            "https://example.com:8443<br/><email>",
        ),
        (
            "https://docs.example.org<span>alice@private-corp.internal</span>",
            "https://docs.example.org<span><email></span>",
            "https://docs.example.org<span><email></span>",
        ),
        (
            "https://example.com<br/>https://user:secret_pw@other.com",
            "https://example.com<br/>https://<redacted>@other.com",
            "https://example.com<br/>https://other.com",
        ),
        (
            "https://alice:<b>pw99</b>@example.com/api/@bob",
            "https://<redacted>@example.com/api/@bob",
            "https://example.com/api/@bob",
        ),
        (
            '<a title="1<2" href=https://example.com/p?token=secret123>Guide</a>',
            '<a title="1<2" href=https://example.com/p?token=[REDACTED]>Guide</a>',
            '<a title="1<2" href=https://example.com/p>Guide</a>',
        ),
        (
            '<a title="a<b" data-x="c<d" href=https://example.com/p?token=secret123>Click</a>',
            '<a title="a<b" data-x="c<d" href=https://example.com/p?token=[REDACTED]>Click</a>',
            '<a title="a<b" data-x="c<d" href=https://example.com/p>Click</a>',
        ),
    ]
    for raw, exp_pii, exp_url in cases:
        assert _scrub.scrub_pii_text(raw) == exp_pii, repr(raw)
        assert _fs_primitives.scrub_url_secrets(raw, max_len=2000) == exp_url, repr(raw)


def test_p41b_r46_sec_004_ipv6_5digit_1digit_ports_esc_colons_and_mac_chains() -> None:
    """SEC-004: 5-digit/1-digit IPv6 ports, \\f/\\b colons, 12-octet MAC pairs & MAC:IPv6."""
    cases: list[tuple[str, str]] = [
        ("2001:db8:1:2:3:4:5:6:54321", "<ip>:54321"),
        ("2001:db8:1:2:3:4:5:6:27017", "<ip>:27017"),
        ("2001:db8:1:2:3:4:5:6:65535", "<ip>:65535"),
        ("2001:db8::1:54321", "<ip>:54321"),
        ("fe80::1:54321", "<ip>:54321"),
        ("fd00:1:2:3:4:5:6:7:12345", "<ip>:12345"),
        ("2001:db8:1:2:3:4:5:6:8", "<ip>:8"),
        (r"err\f:::2001:db8::1", r"err\f:::<ip>"),
        (r"err\b:::2001:db8::1", r"err\b:::<ip>"),
        (r"err\f:::fe80::1%eth0", r"err\f:::<ip>"),
        (r"err\f::2001:db8::1", r"err\f::<ip>"),
        ("err:::2001:db8::1", "err:::<ip>"),
        (r"err\f::::dead:beef", r"err\f::<ip>"),
        (r"err\f:::2001:db8:1:2:3:4:5:6", r"err\f:::<ip>"),
        (r'"\f200:db8:1:2:3:4:5:6:8080"', r'"\f<ip>:8080"'),
        ("aa:bb:cc:dd:ee:ff:11:22:33:44:55:66", "<mac>:<mac>"),
        ("01:02:03:04:05:06:07:08:09:0a:0b:0c", "<mac>:<mac>"),
        ("aa:bb:cc:dd:ee:ff:2001:db8::1", "<mac>:<ip>"),
        ("aa:bb:cc:dd:ee:ff:fe80::1", "<mac>:<ip>"),
        ("aa:bb:cc:dd:ee:ff:fe80::1:54321", "<mac>:<ip>:54321"),
        ("aa:bb:cc:dd:ee:ff:2001:db8:1:2:3:4:5:6", "<mac>:<ip>"),
        ("1:2:3:4:5:6:7:8:8080", "1:2:3:4:5:6:7:8:8080"),
        ("dead:2001:db8:1:2:3:4:5:6:54321", "dead:<ip>:54321"),
    ]
    for raw, exp in cases:
        assert _scrub.scrub_pii_text(raw) == exp, repr(raw)


def test_p41b_r46_sec_005_yaml_doubled_sq_commented_headers_unclosed_tok_and_depth(
    tmp_path: pathlib.Path,
) -> None:
    """SEC-005: YAML 1.2 '' values, commented raw headers, unclosed tok ML, depth & meta keys."""
    yaml_sq_cases: list[tuple[str, str]] = [
        ("api_key: 'pa''ssword_secret_999'", "api_key: '[REDACTED]'"),
        ("'api_key': 'pa''ssword_secret_999'", "'api_key': '[REDACTED]'"),
        ("token='pa''ssword_999'", "token='[REDACTED]'"),
        ("api_key: 'line1\n  pa''ssword_999'", "api_key: '[REDACTED]'"),
        ("token=''", "token=''"),
    ]
    for raw, exp in yaml_sq_cases:
        assert _scrub.scrub_pii_text(raw) == exp, repr(raw)

    commented_cases: list[tuple[str, str]] = [
        (
            "# Authorization: |\n  usb_mode: wired\n  port: 3240",
            "# Authorization: |\n  usb_mode: wired\n  port: 3240",
        ),
        (
            "# Cookie: |\n  usb_mode: wired\n  port: 3240",
            "# Cookie: |\n  usb_mode: wired\n  port: 3240",
        ),
        ('# "Authorization": |\n  usb_mode: wired', '# "Authorization": |\n  usb_mode: wired'),
        ('# "Authorization":\n  usb_mode: wired', '# "Authorization":\n  usb_mode: wired'),
        ('# "Cookie":\n  - wired_mode', '# "Cookie":\n  - wired_mode'),
        (
            "root:\n  # Authorization: |\n    usb_mode: wired",
            "root:\n  # Authorization: |\n    usb_mode: wired",
        ),
        (
            "# Authorization: Bearer synth_comm_secret_999\n  usb_mode: wired",
            "# Authorization: [REDACTED]\n  usb_mode: wired",
        ),
        (
            '# "Authorization": Bearer synth_qcomm_999\n  usb_mode: wired',
            '# "Authorization": [REDACTED]\n  usb_mode: wired',
        ),
    ]
    for raw, exp in commented_cases:
        assert _scrub.scrub_pii_text(raw) == exp, repr(raw)

    tok_before_log = 'token="synth_part_1\nsynth_part_2_888\nINFO bridge_ok\n'
    out_tok = _scrub.scrub_pii_text(tok_before_log)
    assert "synth_part_1" not in out_tok and "synth_part_2_888" not in out_tok
    assert "INFO bridge_ok" in out_tok

    jwt_before_ts = (
        '2026-12-13 10:00:00 WARNING token="eyJhbGciOiJIUzI1NiIs\n'
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0\n"
        "2026-12-13 10:00:01 INFO bridge_status=ready"
    )
    out_jwt = _scrub.scrub_pii_text(jwt_before_ts)
    assert "eyJzdWIiOiIxMjM0NTY3ODkwIn0" not in out_jwt
    assert "2026-12-13 10:00:01 INFO bridge_status=ready" in out_jwt

    pem_bracket_log = (
        'private_key="-----BEGIN RSA PRIVATE KEY-----\n'
        "MIIE_pem_body_999\n"
        "[INFO] bridge_status=ready"
    )
    out_pem = _scrub.scrub_pii_text(pem_bracket_log)
    assert "MIIE_pem_body_999" not in out_pem and "[INFO] bridge_status=ready" in out_pem

    deep_json = tmp_path / "deep.json"
    deep_json.write_text("[" * 100 + "]" * 100, encoding="utf-8")
    with pytest.raises(ValueError, match="Corrupt"):
        _fs_primitives.read_bounded_json_file(deep_json)

    meta_out = _scrub.scrub_diag_value({"client_host": "my-pc-01", "session_id": "opaque_sess_999"})
    assert meta_out == {"client_host": "[REDACTED]", "session_id": "[REDACTED]"}


def test_p41b_r46_sec_006_fwd_slash_hyphen_comma_nested_stopwords_and_triads() -> None:
    """SEC-006: Forward-slash hyphen/comma/nested stopword paths & EN/RU triad preservation."""
    assert len(_paths.PATH_PII_RE.pattern) < 14_000
    path_cases: list[tuple[str, str]] = [
        ("C:/Users/Alice/My Game - Private/save.dat", "<path>"),
        (r"C:\Users\Alice\My Game - Private/save.dat", "<path>"),
        ("~/My Game - Private/save.dat", "<path>"),
        ("/Users/alice/My Game - Private/save.dat", "<path>"),
        ("~/Work - Private/id_rsa", "<path>"),
        ("C:/Users/Alice/Backups, 2025/Private/wallet.dat", "<path>"),
        ("~/Backups, 2025/Private/wallet.dat", "<path>"),
        ("C:/Users/Alice/Doe, Alice/secret.txt", "<path>"),
        ("/home/alice/Backups, 2025/Private/keys.txt", "<path>"),
        ("C:/Users/Alice/Backups of 2025/Notes of Alice/secret.txt", "<path>"),
        (r"C:\Users\Alice\Папка для работы/Алиса/секрет заблокирована", "<path> заблокирована"),
        (r"C:\Users\Alice\Files from Home/alice/secret access denied", "<path> access denied"),
        (r"C:\Users\Alice\Files from Home/alice/secret contains keys", "<path> contains keys"),
        (
            r"C:\Users\Alice\Backups of 2025/alice/keys could not be read",
            "<path> could not be read",
        ),
        (
            r"C:\Users\Alice\Backups of 2025/Private Keys/secret_dir/notes access denied",
            "<path> access denied",
        ),
        (
            r"Folder C:\Users\Alice\DualSense - switch Easy/Pro mode",
            "Folder <path> - switch Easy/Pro mode",
        ),
        (
            r"Папка C:\Users\Alice\DualSense - переключите провод/Bluetooth режим",
            "Папка <path> - переключите провод/Bluetooth режим",
        ),
        (
            r"See C:\Users\Alice\App, check USB/Bluetooth mode.",
            "See <path>, check USB/Bluetooth mode.",
        ),
        (
            r"Проверьте C:\Users\Alice\DualSense и выберите L2/R2/Haptics.",
            "Проверьте <path> и выберите L2/R2/Haptics.",
        ),
        (
            r"Open C:\Users\Alice\DualSense for USB/Bluetooth/DSX.",
            "Open <path> for USB/Bluetooth/DSX.",
        ),
        (
            r"Folder C:\Users\Alice\DualSense and switch Easy/Pro/OBS.",
            "Folder <path> and switch Easy/Pro/OBS.",
        ),
        (r"Check C:\Users\Alice\DualSense for ok/warn/error", "Check <path> for ok/warn/error"),
        (r"Check C:\Users\Alice\DualSense in ok/warn/error", "Check <path> in ok/warn/error"),
    ]
    for raw, exp in path_cases:
        assert _scrub.scrub_pii_text(raw) == exp, repr(raw)

    report = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="DOC_R46",
                title="R46 Path & HTML Export",
                level="warn",
                summary=(
                    "C:/Users/Alice/My Game - Private/save.dat | "
                    "<b>https://alice:pw99@example.com</b><p>alice@private-corp.internal</p> | "
                    "Проверьте C:\\Users\\Alice\\DualSense и выберите L2/R2/Haptics."
                ),
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(
        report,
        app_version="1.0.0",
        os_build=22631,
        device_meta={"client_host": "alice-workstation", "session_id": "sess_opaque_999"},
    )
    for blob in (str(bundle["markdown"]), json.dumps(bundle["json"], ensure_ascii=False)):
        for bad in (
            "Alice", "Private/save.dat", "pw99", "private-corp.internal", "sess_opaque_999"
        ):
            assert bad not in blob, f"Leaked {bad!r} in export"
        assert "и выберите L2/R2/Haptics." in blob


def test_p41b_r46_perf_002_fail_floor_cache_with_info_blank_and_quoted_log_tails(
    tmp_path: pathlib.Path,
) -> None:
    """PERF-002: O(N) fail-floor cache survives trailing INFO/blank/quoted-INFO & alt logs."""
    flood = 'ERR {"a":"1", "b": "unclosed token="secret_val\n' * 800
    payloads: list[tuple[str, str]] = [
        ("6_info", flood + ("INFO bridge_ok\n" * 6)),
        ("1_q_info", flood + '2026-12-13 10:00:01 INFO "bridge_ready"\n'),
        ("6_blanks", flood + ("\n" * 6)),
        ("alt_q_info", 'ERR "foo token="val\nINFO "ok"\n' * 800),
        ("edq_6_info", (r'ERR \"a\" token=\"secret_val' + "\n") * 800 + ("INFO ok\n" * 6)),
    ]
    for label, text in payloads:
        t0 = time.perf_counter()
        _ = _scrub.scrub_pii_text(text)
        dt = time.perf_counter() - t0
        assert dt < 0.45, f"{label} regressed O(N^2): {dt:.3f}s"

    (tmp_path / "logs").mkdir()
    log_path = tmp_path / "logs" / "bridge.log"
    log_path.write_text(
        'ERR {"a":"1", "b": "unclosed token="secret_val\n' * 1200 + ("INFO bridge_ok\n" * 6),
        encoding="utf-8",
    )
    t0 = time.perf_counter()
    tail = _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=400)
    dt_tail = time.perf_counter() - t0
    assert dt_tail < 0.45 and len(tail) == 400, (dt_tail, len(tail))


def test_p41b_r46_bug_055_non_pem_unclosed_quote_preserves_ts_logs_and_traceback(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-055: Truncated non-PEM quote never swallows subsequent timestamped logs or tracebacks."""
    sample = (
        '2026-12-13 10:00:00 WARNING token="truncated_mid_quote_secret\n'
        "2026-12-13 10:00:01 INFO bridge_alive mode=usb\n"
        "Traceback (most recent call last):\n"
        '  File "bridge.py", line 42, in run\n'
        "    raise ValueError('unexpected char \"x')\n"
        "ValueError: unexpected char\n"
    )
    out = _scrub.scrub_pii_text(sample)
    assert "truncated_mid_quote_secret" not in out
    assert "2026-12-13 10:00:01 INFO bridge_alive mode=usb" in out
    assert "Traceback (most recent call last):" in out
    assert 'File "bridge.py", line 42, in run' in out
    assert "raise ValueError" in out

    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "bridge.log").write_text(sample, encoding="utf-8")
    tail_text = "\n".join(_diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=50))
    assert "truncated_mid_quote_secret" not in tail_text
    assert "2026-12-13 10:00:01 INFO bridge_alive mode=usb" in tail_text
    assert "Traceback (most recent call last):" in tail_text
