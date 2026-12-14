"""Stage 2A P41B_DOCTOR_PII Round 48 1:1 disjoint TDD regression tests (zero mocks)."""

from __future__ import annotations

import pathlib
import time
from collections.abc import Callable

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, diag_logging
from dualsense_bridge.doctor._scrub_core import paths as _paths


def test_p41b_r48_sec_003_unicode_ipv6_zone_urls_and_second_url_at_mention() -> None:
    """SEC-003: Localized Unicode IPv6 zone URLs strip query/fragment cleanly & preserve HTML."""
    url_cases: list[tuple[str, str]] = [
        (
            "https://[fe80::1%Беспроводная_Алиса]:8080/callback#session_bearer_synth_999",
            "https://<ip>/callback",
        ),
        (
            "https://[fe80::1%Беспроводная_Алиса]:8080/p?synth_raw_secret_999",
            "https://<ip>/p",
        ),
        (
            "<a href=https://[fe80::1%Беспроводная_Алиса]:8080/p?k=synth_secret>Link</a>",
            "<a href=https://<ip>/p>Link</a>",
        ),
        (
            "https://[fe80::1%Беспроводная_Алиса]:8080<br/>alice@private-corp.internal",
            "https://<ip><br/><email>",
        ),
    ]
    for raw, exp in url_cases:
        assert _fs_primitives.scrub_url_secrets(raw, max_len=2000) == exp, repr(raw)

    chain = "https://alice:synth_pw1@ex1.com<br/>https://bob:synth_pw2@ex2.com/api/@carol"
    assert _scrub.scrub_pii_text(chain) == (
        "https://<redacted>@ex1.com<br/>https://<redacted>@ex2.com/api/@carol"
    )
    assert _fs_primitives.scrub_url_secrets(chain, max_len=2000) == (
        "https://ex1.com<br/>https://ex2.com/api/@carol"
    )


def test_p41b_r48_sec_004_ipv6_overflow_port_v4_embedded_hyphen_dot_mac_and_space_zone() -> None:
    """SEC-004: IPv6 :65536, :bad, IPv4-embedded:port, hyphen/dot/colon+port MAC & space zones."""
    cases: list[tuple[str, str]] = [
        ("2001:db8::1:65536", "<ip>:65536"),
        ("fe80::1:65536", "<ip>:65536"),
        ("2001:db8:1:2:3:4:5:6:65536", "<ip>:65536"),
        ("Peer 2001:db8:1:2:3:4:5:6:bad", "Peer <ip>:bad"),
        ("Peer 2001:db8:1:2:3:4:5:6:dead peer", "Peer <ip>:dead peer"),
        ("2001:db8:1:2:3:4:192.168.1.50:8080", "<ip>:8080"),
        ("2001:db8:dead:beef::192.168.1.50:443", "<ip>:443"),
        ("2001:db8::1:aa-bb-cc-dd-ee-ff", "<ip>:<mac>"),
        ("fe80::1:aa-bb-cc-dd-ee-ff", "<ip>:<mac>"),
        ("2001:db8::1:aabb.ccdd.eeff", "<ip>:<mac>"),
        ("2001:db8:cafe:babe::1:aa:bb:cc:dd:ee:ff:8080", "<ip>:<mac>:8080"),
        ("ff02:1:2:3:4:5:6:7:8080", "<ip>:8080"),
        ("[fe80::1%wi-fi alice]:8080", "<ip>"),
        ("[fe80::1%беспроводная сеть]:8080", "<ip>"),
    ]
    for raw, exp in cases:
        assert _scrub.scrub_pii_text(raw) == exp, repr(raw)


def test_p41b_r48_sec_005_skip_redacted_yaml_continuation_compound_seps_and_multiline_sq() -> None:
    """SEC-005: >512B '[REDACTED]'' continuation, compound KV separators & multiline '''."""
    pad = "ok " * 200
    assert _scrub.scrub_pii_text(pad + "api_key: '[REDACTED]''synth_secret_999'") == (
        pad + "api_key: '[REDACTED]'"
    )
    compound_cases: list[tuple[str, str]] = [
        ("serial #: synth_ser_f123456789abcdef", "serial #: [REDACTED]"),
        ("s/n #: synth_ser_f123456789abcdef", "s/n #: [REDACTED]"),
        ("serial#: synth_ser_f123456789abcdef", "serial#: [REDACTED]"),
        ("serial # = synth_ser_f123456789abcdef", "serial # = [REDACTED]"),
        ("api_key := synth_secret_999", "api_key := [REDACTED]"),
        ("password == synth_secret_999", "password == [REDACTED]"),
    ]
    for raw, exp in compound_cases:
        assert _scrub.scrub_pii_text(raw) == exp, repr(raw)

    ml_py = "api_key='''foo'\nsynth_secret_line_2\nsynth_secret_line_3'''\nstatus=ok\n"
    assert _scrub.scrub_pii_text(ml_py) == "api_key='''[REDACTED]'''\nstatus=ok\n"


def test_p41b_r48_sec_006_parenthesized_comma_dirs_and_tight_triad_scrubbing() -> None:
    """SEC-006: Parenthesized comma dirs and private paths after stopwords scrub without leaks."""
    assert len(_paths.PATH_PII_RE.pattern) < 14_000
    cases: list[tuple[str, str]] = [
        (r"C:\Users\Alice\Backups (Alice, 2025)\Private\wallet.dat", "<path>"),
        ("C:/Users/Alice/Backups (Alice, 2025)/Private/wallet.dat", "<path>"),
        ("/home/alice/Backups (Alice, 2025)/Private/id_rsa", "<path>"),
        ("C:/Users/Alice/Backups for PC/AlicePrivate/Keys", "<path>"),
        ("C:/Users/Alice/Files in USB/AlicePrivate/Secret", "<path>"),
        ("C:/Users/Alice/Notes in dev/alice/keys", "<path>"),
        (r"C:\Users\Alice\Папка для USB/АлисаЛичное/Пароли", "<path>"),
        (
            r"Откройте C:\Users\Alice\DualSense для USB/Bluetooth/DSX.",
            "Откройте <path> для USB/Bluetooth/DSX.",
        ),
        (
            r"Откройте C:\Users\Alice\DualSense в ok/warn/error.",
            "Откройте <path> в ok/warn/error.",
        ),
    ]
    for raw, exp in cases:
        assert _scrub.scrub_pii_text(raw) == exp, repr(raw)


def test_p41b_r48_perf_002_linear_sq_doubled_ml_frontier_html_chains_and_angle_fast_reject(
    tmp_path: pathlib.Path,
) -> None:
    """PERF-002: Strict O(N) on ''+': floods, ML frontier cache, HTML chains & non-HTML '='."""
    cases: list[tuple[str, Callable[[str], str], str]] = [
        ("q1_sq_flood", _scrub.scrub_pii_text, ("''" + "':" * 500 + "\n") * 8),
        ("q1_sq_x_flood", _scrub.scrub_pii_text, ("''" + "x': " * 200 + "\n") * 20),
        ("ml_unclosed_1600", _scrub.scrub_pii_text, ('x"a_token="val\n' * 1600) + "prose words\n"),
        (
            "html_chain_1600",
            lambda s: _fs_primitives.scrub_url_secrets(s, max_len=100_000),
            "https://u:p@ex.com<br/>" * 1600,
        ),
        (
            "html_email_1600",
            lambda s: _fs_primitives.scrub_url_secrets(s, max_len=100_000),
            "https://ex.com<br/>a@b.com<br/>" * 1600,
        ),
        (
            "angle_no_lt_1600",
            lambda s: _fs_primitives.scrub_url_secrets(s, max_len=100_000),
            "href=https://ex.com/p?t=1 " * 1600,
        ),
    ]
    for label, fn, payload in cases:
        t0 = time.perf_counter()
        _ = fn(payload)
        dt = time.perf_counter() - t0
        assert dt < 0.45, f"{label} regressed O(N^2): {dt:.3f}s"

    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "bridge.log").write_text(
        ('x"a_token="val\n' * 800) + "prose words\n", encoding="utf-8"
    )
    t0 = time.perf_counter()
    tail = _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=400)
    dt_tail = time.perf_counter() - t0
    assert dt_tail < 0.45 and len(tail) == 400, (dt_tail, len(tail))


def test_p41b_r48_bug_055_ensure_diagnostic_logging_preserves_active_ring(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-055: Repeated ensure_diagnostic_logging(debug_log=False) preserves active ring buffer."""
    diag_logging.shutdown_diagnostic_logging()
    try:
        state = diag_logging.ensure_diagnostic_logging(data_dir=tmp_path, debug_log=False)
        assert state is not None
        ring_before = _diag_log._ACTIVE_RING
        assert ring_before is not None
        second = diag_logging.ensure_diagnostic_logging(data_dir=tmp_path, debug_log=False)
        assert second is None
        assert _diag_log._ACTIVE_RING is ring_before
    finally:
        diag_logging.shutdown_diagnostic_logging()
