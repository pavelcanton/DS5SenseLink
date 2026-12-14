"""Stage 2A P41B_DOCTOR_PII Round 47 1:1 disjoint TDD regression tests (zero mocks)."""

from __future__ import annotations

import json
import pathlib
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, diag_logging, report_export
from dualsense_bridge.doctor._scrub_core import paths as _paths
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r47_sec_003_html_multi_url_chains_tag_runs_and_unlimited_lt_attrs() -> None:
    """SEC-003: HTML-separated multi-URL creds, later tag runs, /@mention & 9+ '<' attributes."""
    cases: list[tuple[str, str, str]] = [
        (
            "https://alice:synth_first_111@localhost<br/>https://bob:synth_second_222@other.com",
            "https://<redacted>@localhost<br/>https://<redacted>@other.com",
            "https://localhost<br/>https://other.com",
        ),
        (
            "https://u1:p1@10.0.0.1:80<br/>https://u2:p2@10.0.0.2:80"
            "<br/>https://u3:p3@10.0.0.3:80",
            "https://<redacted>@<ip><br/>https://<redacted>@<ip><br/>https://<redacted>@<ip>",
            "https://<ip><br/>https://<ip><br/>https://<ip>",
        ),
        (
            "https://alice:pa;ssword99@site1.example.com<br/>https://bob:pw2@site2.example.com",
            "https://<redacted>@site1.example.com<br/>https://<redacted>@site2.example.com",
            "https://site1.example.com<br/>https://site2.example.com",
        ),
        (
            "<a href=https://alice:synth_s1@localhost>x</a><br/>https://bob:synth_s2@other.com",
            "<a href=https://<redacted>@localhost>x</a><br/>https://<redacted>@other.com",
            "<a href=https://localhost>x</a><br/>https://other.com",
        ),
        (
            "https://alice:<b>synth_pw1</b>@site1.example.com"
            "<br/>https://bob:<b>synth_pw2</b>@site2.example.com",
            "https://<redacted>@site1.example.com<br/>https://<redacted>@site2.example.com",
            "https://site1.example.com<br/>https://site2.example.com",
        ),
        (
            "https://alice:pw99@example.com<br/>https://other.com/api/@bob",
            "https://<redacted>@example.com<br/>https://other.com/api/@bob",
            "https://example.com<br/>https://other.com/api/@bob",
        ),
        (
            "https://alice:pw1@ex1.com<br/>alice@private-corp.internal"
            "<br/>https://bob:pw2@ex2.com",
            "https://<redacted>@ex1.com<br/><email><br/>https://<redacted>@ex2.com",
            "https://ex1.com<br/><email><br/>https://ex2.com",
        ),
        (
            "https://example.com<b>/api</b>alice@private-corp.internal",
            "https://example.com<b>/api</b><email>",
            "https://example.com<b>/api</b><email>",
        ),
        (
            "https://example.com/<b>bold</b>?tok=synth_s1<br>https://other.com/b?tok=synth_s2",
            "https://example.com/<b>bold</b>?tok=synth_s1<br>https://other.com/b?tok=synth_s2",
            "https://example.com/<b>bold</b><br>https://other.com/b",
        ),
        (
            "<a title='1<2<3<4<5<6<7<8<9<10' href=https://example.com/p?token=secret123>Guide</a>",
            "<a title='1<2<3<4<5<6<7<8<9<10' "
            "href=https://example.com/p?token=[REDACTED]>Guide</a>",
            "<a title='1<2<3<4<5<6<7<8<9<10' href=https://example.com/p>Guide</a>",
        ),
    ]
    for raw, exp_pii, exp_url in cases:
        assert _scrub.scrub_pii_text(raw) == exp_pii, repr(raw)
        assert _fs_primitives.scrub_url_secrets(raw, max_len=2000) == exp_url, repr(raw)


def test_p41b_r47_sec_004_ipv6_port0_leading0_multicast_colon_status_rev_mac_unicode_zone() -> None:
    """SEC-004: IPv6 :0, :08080, multicast 5-digit, :error/:failed, ipv6:mac & Unicode zones."""
    cases: list[tuple[str, str]] = [
        ("bind=2001:db8:1:2:3:4:5:6:0", "bind=<ip>:0"),
        ("2001:db8::1:08080", "<ip>:08080"),
        ("fe80::1:08080", "<ip>:08080"),
        ("ff02::1:54321", "<ip>:54321"),
        ("Peer 2001:db8:1:2:3:4:5:6:error", "Peer <ip>:error"),
        ("Peer 2001:db8::1:failed to bind", "Peer <ip>:failed to bind"),
        ("Peer 2001:db8::1:denied", "Peer <ip>:denied"),
        ("Peer 2001:db8::1:error", "Peer <ip>:error"),
        ("2001:db8::1:aa:bb:cc:dd:ee:ff", "<ip>:<mac>"),
        ("2001:db8:1:2:3:4:5:6:aa:bb:cc:dd:ee:ff", "<ip>:<mac>"),
        ("fe80::1%Беспроводная_Алиса", "<ip>"),
        ("[fe80::1%Беспроводная_Алиса]:8080", "<ip>"),
    ]
    for raw, exp in cases:
        assert _scrub.scrub_pii_text(raw) == exp, repr(raw)


def test_p41b_r47_sec_005_markdown_bold_kv_after_unclosed_quote_and_strict_json() -> None:
    """SEC-005: Unclosed quote hard-breaks before Markdown-bold secret KV; strict bundle JSON."""
    md_cases: list[tuple[str, tuple[str, ...]]] = [
        (
            'token="unclosed_first\nprose line with spaces\n'
            '**api_key**: "synth_secret_val_999\nsecond_secret_line"\nstatus=ok',
            ("synth_secret_val_999", "second_secret_line"),
        ),
        (
            'token="unclosed_first\nprose line with spaces\n'
            '- **api_key:** "synth_md_bullet_999\nline2_bullet_secret"\nstatus=ok',
            ("synth_md_bullet_999", "line2_bullet_secret"),
        ),
    ]
    for raw, bads in md_cases:
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"Leaked {bad!r} in {out!r}"
        assert "status=ok" in out, repr(out)

    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(DiagnosticItem(code="DOC_OK", title="OK", level="ok", summary="ok"),),
    )
    rendered = diag_logging.format_doctor_support_bundle_json(rep, app_version="1.0.0")
    assert json.loads(rendered)["kind"] == report_export.SUPPORT_BUNDLE_KIND


def test_p41b_r47_sec_006_for_in_use_comma_paren_paths_and_bilingual_en_ru_triads() -> None:
    """SEC-006: Forward-slash for/in/use/comma/paren paths scrubbed; EN/RU triads preserved."""
    assert len(_paths.PATH_PII_RE.pattern) < 14_000
    cases: list[tuple[str, str]] = [
        (r"C:\Users\Alice\Docs for Alice/Private/Keys.txt", "<path>"),
        ("C:/Users/Alice/Backups for Work/AlicePrivate/SecretKeys", "<path>"),
        ("C:/Users/Alice/Files in Home/AlicePrivate/Wallet", "<path>"),
        ("~/Backups for Work/AlicePrivate/SecretKeys", "<path>"),
        (r"C:\Users\Alice\How to use/AlicePrivate/Keys.txt", "<path>"),
        ("C:/Users/Alice/Backups, 2025/Notes, Private/wallet.dat", "<path>"),
        ("C:/Users/Alice/My Game - Private/Notes, Private/wallet.dat", "<path>"),
        ("C:/Users/Alice/My Game - Private/Private (2025)/wallet.dat", "<path>"),
        ("~/Backups, 2025/Notes, Private/wallet.dat", "<path>"),
        ("/home/alice/Backups, 2025/Notes, Private/id_rsa", "<path>"),
        (
            r"Проверьте C:\Users\Alice\DualSense для USB/Bluetooth/DSX",
            "Проверьте <path> для USB/Bluetooth/DSX",
        ),
        (
            r"Откройте C:\Users\Alice\DualSense для USB/Bluetooth/DSX.",
            "Откройте <path> для USB/Bluetooth/DSX.",
        ),
        (
            r"Проверьте C:\Users\Alice\DualSense в режиме USB/Bluetooth/DSX.",
            "Проверьте <path> в режиме USB/Bluetooth/DSX.",
        ),
        (
            r"Откройте C:\Users\Alice\DualSense в ok/warn/error.",
            "Откройте <path> в ok/warn/error.",
        ),
        (
            r"Откройте C:\Users\Alice\DualSense с L2/R2/Haptics.",
            "Откройте <path> с L2/R2/Haptics.",
        ),
        (
            r"Open C:\Users\Alice\DualSense with USB/Bluetooth/DSX.",
            "Open <path> with USB/Bluetooth/DSX.",
        ),
    ]
    for raw, exp in cases:
        assert _scrub.scrub_pii_text(raw) == exp, repr(raw)

    report = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="DOC_R47",
                title="R47 Bilingual & Multi-URL Export",
                level="warn",
                summary=(
                    r"C:\Users\Alice\Docs for Alice/Private/Keys.txt | "
                    "https://alice:synth_first_111@localhost<br/>"
                    "https://bob:synth_second_222@other.com | "
                    r"Откройте C:\Users\Alice\DualSense для USB/Bluetooth/DSX."
                ),
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(report, app_version="1.0.0", os_build=22631)
    for blob in (str(bundle["markdown"]), json.dumps(bundle["json"], ensure_ascii=False)):
        for bad in ("Alice", "Keys.txt", "synth_first_111", "synth_second_222"):
            assert bad not in blob, f"Leaked {bad!r} in export"
        assert "для USB/Bluetooth/DSX." in blob


def test_p41b_r47_perf_002_linear_ml_info_q_tok_pem_and_balanced_html_tag_floods(
    tmp_path: pathlib.Path,
) -> None:
    """PERF-002: O(N) runtime on ML info-quote/tok/PEM floods and balanced HTML-tag '@' floods."""
    ml_payloads: list[tuple[str, str]] = [
        ("info_q_streak", 'ERR "a token="v1\nINFO x\nINFO "y"\n'),
        ("edq_info_q", r'ERR \"a token=\"v1' + '\nINFO x\nINFO \\"y\\"\n'),
        ("sq_info_q", "ERR 'a token='v1\nINFO x\nINFO 'y'\n"),
        ("tok_info", 'ERR "foo token="val\nsingle_tok_line\nINFO ok\n'),
        ("tok_blank", 'ERR "foo token="val\nsingle_tok_line\n\n'),
        ("pem_info", 'token="-----BEGIN RSA PRIVATE KEY-----\npem_body_secret\nINFO bridge_ok\n'),
        ("info_q_api_tok", 'INFO "ok" api_key="val\nsingle_tok\n'),
    ]
    for label, unit in ml_payloads:
        t0 = time.perf_counter()
        _ = _scrub.scrub_pii_text(unit * 400)
        dt = time.perf_counter() - t0
        assert dt < 0.45, f"{label} O(N^2) regression: {dt:.3f}s"

    (tmp_path / "logs").mkdir()
    log_path = tmp_path / "logs" / "bridge.log"
    for label, unit in (ml_payloads[0], ml_payloads[3], ml_payloads[5]):
        log_path.write_text(unit * 400, encoding="utf-8")
        t0 = time.perf_counter()
        tail = _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=400)
        dt_tail = time.perf_counter() - t0
        assert dt_tail < 0.45 and len(tail) > 0, (label, dt_tail, len(tail))

    flood_url = "https://u:" + ("<b></b>@a" * 2000) + "@example.com/api"
    t0 = time.perf_counter()
    _ = _scrub.scrub_pii_text(flood_url)
    dt_pii = time.perf_counter() - t0
    t1 = time.perf_counter()
    _ = _fs_primitives.scrub_url_secrets(flood_url, max_len=30_000)
    dt_url = time.perf_counter() - t1
    assert dt_pii < 0.45 and dt_url < 0.45, (dt_pii, dt_url)


def test_p41b_r47_bug_055_yaml_leading_triple_single_quote_preserves_config_lines() -> None:
    """BUG-055: YAML 1.2 leading-apostrophe scalars ('''x', '''') never swallow following lines."""
    cases: list[tuple[str, str]] = [
        (
            "api_key: '''secret_999'\nusb_mode: wired\ncontroller: DualSense\nstatus: ok\n",
            "api_key: '[REDACTED]'\nusb_mode: wired\ncontroller: DualSense\nstatus: ok\n",
        ),
        (
            "api_key: ''''\nusb_mode: wired\ncontroller: DualSense\n",
            "api_key: '[REDACTED]'\nusb_mode: wired\ncontroller: DualSense\n",
        ),
        ("api_key: '''a''b'\nport: 3240\n", "api_key: '[REDACTED]'\nport: 3240\n"),
        (
            "api_key: '''line1\nsecret_line2\n'''\nport: 3240\n",
            "api_key: '''[REDACTED]'''\nport: 3240\n",
        ),
        ("api_key: '''a'''\nstatus: ok\n", "api_key: '''[REDACTED]'''\nstatus: ok\n"),
        ("api_key: ''''''\nstatus: ok\n", "api_key: ''''''\nstatus: ok\n"),
    ]
    for raw, exp in cases:
        assert _scrub.scrub_pii_text(raw) == exp, repr(raw)
