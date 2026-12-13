"""Stage 2A P41B R45 tests: O(N) ml fail-floor, cross-log PEM, HTML URLs, IPv6, YAML & prose."""

from __future__ import annotations

import json
import pathlib
import sys
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r45_sec_003_html_url_nested_long_tags_anchor_rfc3986_and_mention() -> None:
    """SEC-003: unlimited/nested/case-insensitive HTML URL tags, @mention & RFC3986/long anchors."""
    url_cases: list[tuple[str, str, str]] = [
        (
            "https://user:<b>super_long_password_12345</b>@example.com/api",
            "https://<redacted>@example.com/api",
            "https://example.com/api",
        ),
        (
            "https://user:<i><b>pass99</b></i>@example.com/api",
            "https://<redacted>@example.com/api",
            "https://example.com/api",
        ),
        (
            "https://user:<B>pass99</b>@example.com/api",
            "https://<redacted>@example.com/api",
            "https://example.com/api",
        ),
        (
            "https://user:pass</b>@example.com/api",
            "https://<redacted>@example.com/api",
            "https://example.com/api",
        ),
        (
            "https://alice:pw_leak_777<b><i>/</i></b>@example.com/v1",
            "https://<redacted>@example.com/v1",
            "https://example.com/v1",
        ),
        (
            "https://alice:secret<span>longer_than_sixteen_chars/</span>@example.com/v1",
            "https://<redacted>@example.com/v1",
            "https://example.com/v1",
        ),
        (
            "https://alice:secret<b/>x/y@example.com/v1",
            "https://<redacted>@example.com/v1",
            "https://example.com/v1",
        ),
        (
            "https://alice:pw<foo>@example.com/api/@mention",
            "https://<redacted>@example.com/api/@mention",
            "https://example.com/api/@mention",
        ),
        (
            "<a href=https://user:<b>super_long_password_12345</b>@example.com/api>click</a>",
            "<a href=https://<redacted>@example.com/api>click</a>",
            "<a href=https://example.com/api>click</a>",
        ),
    ]
    for raw, exp_pii, exp_url in url_cases:
        assert _scrub.scrub_pii_text(raw) == exp_pii
        assert _fs_primitives.scrub_url_secrets(raw, max_len=600) == exp_url

    assert (
        _scrub.scrub_pii_text("<a href=git+https://example.com/p?token=secret123>Repo</a>")
        == "<a href=git+https://example.com/p?token=[REDACTED]>Repo</a>"
    )
    assert (
        _scrub.scrub_pii_text("<a href=custom+tls://example.com/guide?token=abc123>label</a>")
        == "<a href=custom+tls://example.com/guide?token=[REDACTED]>label</a>"
    )
    attrs = " ".join(f"k{i}=v{i}" for i in range(30))
    long_a = f"<a {attrs} href=https://example.com/{'a' * 200}?token=secret123>Инструкция</a>"
    assert _scrub.scrub_pii_text(long_a).endswith("?token=[REDACTED]>Инструкция</a>")
    assert _fs_primitives.scrub_url_secrets(long_a, max_len=1000).endswith(">Инструкция</a>")


def test_p41b_r45_sec_004_ipv6_triple_colon_esc_short_hex_chains_and_ports() -> None:
    """SEC-004: IPv6 after \\f:::/\\b:::, \\f200, multi-group chains, MAC+IPv6 & IPv6:port."""
    cases: list[tuple[str, str]] = [
        (r"err\f:::dead:beef", r"err\f:<ip>"),
        (r"err\b:::dead:beef", r"err\b:<ip>"),
        (r"err\f:::2001:db8:1", r"err\f:<ip>"),
        (r'"\f200:db8::1"', r'"\f<ip>"'),
        ("12:34:56:2001:db8:1:2:3:4:5:6", "12:34:56:<ip>"),
        ("dead:beef:2001:db8:1:2:3:4:5:6", "dead:beef:<ip>"),
        ("aa:bb:cc:dd:ee:ff:2001:db8:1:2:3:4:5:6", "<mac>:<ip>"),
        ("2001:db8:1:2:3:4:5:6:8080", "<ip>:8080"),
    ]
    for raw, exp in cases:
        assert _scrub.scrub_pii_text(raw) == exp


def test_p41b_r45_sec_005_yaml12_top_sq_keys_log_pem_formats_and_worker_kv() -> None:
    """SEC-005: top-level YAML 1.2 '' keys, commented key/empty Auth & all cross-log PEM forms."""
    yaml_cases: list[tuple[str, str]] = [
        ("'api_key''s': top_secret_999\nnext: ok", "'api_key''s': [REDACTED]\nnext: ok"),
        ("'token''s': secret_val_999", "'token''s': [REDACTED]"),
        ("'my ''token''': secret_val_999", "'my ''token''': [REDACTED]"),
        ("root:\n  'api''key': secret_val_999", "root:\n  'api''key': [REDACTED]"),
        (
            "'password''s': |\n  block_secret_666\nnext: ok",
            "'password''s': |\n  [REDACTED]\nnext: ok",
        ),
        (
            "root:\n  Authorization: |\n  sibling: keep_me_visible",
            "root:\n  Authorization: |\n  sibling: keep_me_visible",
        ),
        ("# api_key:\n  usb_mode: wired", "# api_key:\n  usb_mode: wired"),
    ]
    for raw, exp in yaml_cases:
        assert _scrub.scrub_pii_text(raw) == exp

    log_prefixes: list[tuple[str, str, str]] = [
        (
            "[2026-12-13 10:00:00] WARNING ",
            "[2026-12-13 10:00:01] INFO bridge_status=ready",
            "[2026-12-13 10:00:02] WARNING ",
        ),
        (
            "WARNING:dualsense_bridge.doctor: ",
            "INFO:dualsense_bridge.doctor: bridge_status=ready",
            "WARNING:dualsense_bridge.doctor: ",
        ),
        (
            "INFO [dualsense_bridge.doctor] ",
            "INFO [dualsense_bridge.doctor] bridge_healthy=ok",
            "INFO [dualsense_bridge.doctor] ",
        ),
        (
            "ERROR dualsense_bridge.web.routes: ",
            "INFO dualsense_bridge.web.routes: bridge_healthy=ok",
            "ERROR dualsense_bridge.web.routes: ",
        ),
        ("[worker] ", "INFO bridge_healthy=ok", "[worker] "),
        ("req=1 ", "INFO bridge_healthy=ok", "req=2 "),
    ]
    for p1, mid, p2 in log_prefixes:
        for q in ('"""', "'''", "```", '"'):
            payload = (
                f"{p1}private_key={q}-----BEGIN PRIVATE KEY-----\n"
                "FIRST_PEM_BODY_111\n"
                f"{mid}\n"
                f"{p2}private_key={q}-----BEGIN PRIVATE KEY-----\n"
                "SECOND_PEM_BODY_222\n"
                f"-----END PRIVATE KEY-----{q}\n"
            )
            cleaned = _scrub.scrub_pii_text(payload)
            assert "FIRST_PEM_BODY_111" not in cleaned
            assert "SECOND_PEM_BODY_222" not in cleaned
            assert "bridge_status=ready" in cleaned or "bridge_healthy=ok" in cleaned

    worker_out = _scrub.scrub_pii_text(
        '[worker] token="secret_alpha_111\n[worker] token="secret_beta_222'
    )
    assert "secret_alpha_111" not in worker_out and "secret_beta_222" not in worker_out


def test_p41b_r45_sec_006_exports_subdir_spaces_error_sentences_and_hyphen_comma_prose() -> None:
    """SEC-006: scrub stopword subdirs with spaces/dots/verbs & preserve EN/RU hyphen/comma UI."""
    path_cases: list[tuple[str, str]] = [
        ("C:/Users/Alice/Backups of 2025/Private Keys/wallet.dat", "<path>"),
        (r"C:\Users\Alice\Backups of 2025/Private Keys/wallet.dat", "<path>"),
        ("C:/Users/Alice/Files from Home/alice.smith/secret.txt", "<path>"),
        ("~/Backups of 2025/Private Keys/wallet.dat", "<path>"),
        (r"C:\Users\Alice\my docs and settings/alice/notes was not found", "<path> was not found"),
        (r"C:\Users\Alice\Files from Home/alice/secret failed to open", "<path> failed to open"),
        (r"C:\Users\Alice\Files from Home/alice/secret отсутствует", "<path> отсутствует"),
        (r"C:\Users\Alice\Папка для работы/Алиса/секрет отсутствует", "<path> отсутствует"),
        (r"C:\Users\Alice\docs and files/alice_secret/notes was locked", "<path> was locked"),
        ("~/My Documents and Settings/alice/notes was not found", "<path> was not found"),
        (
            r"Folder C:\Users\Alice\DualSense - switch Easy/Pro mode",
            "Folder <path> - switch Easy/Pro mode",
        ),
        (
            r"Папка C:\Users\Alice\DualSense - переключите провод/Bluetooth режим",
            "Папка <path> - переключите провод/Bluetooth режим",
        ),
        (r"%ProgramFiles(x86)%\App - switch Easy/Pro mode", "<path> - switch Easy/Pro mode"),
        (
            r"See C:\Users\Alice\App, check USB/Bluetooth mode.",
            "See <path>, check USB/Bluetooth mode.",
        ),
        (
            r"Check C:\Users\Alice\config.json, restart audio/haptics engine",
            "Check <path>, restart audio/haptics engine",
        ),
        (
            r"Проверьте C:\Users\Alice\config.json, откройте вкладку Easy/Pro",
            "Проверьте <path>, откройте вкладку Easy/Pro",
        ),
        (r"C:\Users\Alice\My Game - Private\save.dat", "<path>"),
    ]
    for raw, exp in path_cases:
        assert _scrub.scrub_pii_text(raw) == exp

    rep = DiagnosticReport(
        os_build=26100,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="UI_DIAG",
                title="Проверка",
                level="warn",
                summary=(
                    r"Папка C:\Users\Alice\DualSense - переключите провод/Bluetooth режим; "
                    r"Check C:\Users\Alice\config.json, restart audio/haptics engine"
                ),
                recommendation=(
                    r"C:\Users\Alice\Backups of 2025/Private Keys/wallet.dat; "
                    r"C:\Users\Alice\Files from Home/alice/secret отсутствует; "
                    "https://user:<b>super_long_password_12345</b>@example.com/api"
                ),
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(rep, app_version="0.8.1", os_build=26100)
    support = report_export.build_support_bundle(
        rep, app_version="0.8.1", os_build=26100, runtime_summary={"status": "ok"}
    )
    for blob in (
        str(bundle["markdown"]),
        json.dumps(bundle["json"], ensure_ascii=False),
        json.dumps(support, ensure_ascii=False),
    ):
        for bad in ("Alice", "Private Keys", "wallet.dat", "super_long_password_12345"):
            assert bad not in blob, f"leaked {bad!r} in export"
        for keep in ("переключите провод/Bluetooth режим", "restart audio/haptics engine"):
            assert keep in blob, f"lost {keep!r} in export"


def test_p41b_r45_perf_002_linear_even_quote_unclosed_ml_fail_floor() -> None:
    """PERF-002: Strict O(N) runtime via fail-floor cache on even-quote unclosed KV floods."""
    cov_mul = 3.5 if sys.gettrace() is not None else 1.0
    _ = _scrub.scrub_pii_text("warmup")
    for label, unit in (
        ("w_dq", '[w] "foo token="val\n'),
        ("err_json_dq", 'ERR {"a":"1", "b": "unclosed token="secret_val\n'),
        ("foo_dq", 'foo "a token="unclosed\n'),
        ("foo_edq", 'foo \\"a token=\\"unclosed\n'),
        ("foo_sq", "foo 'a token='unclosed\n"),
    ):
        t0 = time.perf_counter()
        _scrub.scrub_pii_text(unit * 800)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        assert dt_ms < 300.0 * cov_mul, f"{label} O(N^2) stall: {dt_ms:.1f}ms"


def test_p41b_r45_bug_055_bounded_log_tail_even_quote_dos_and_logger_pem_isolation(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-055: read_bounded_log_tail stays fast on even-quote floods & isolates logger PEMs."""
    cov_mul = 3.5 if sys.gettrace() is not None else 1.0
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_path = logs_dir / "bridge.log"
    lines = ['ERR {"a":"1", "b": "unclosed token="secret_val' for _ in range(550)]
    lines.extend([
        'WARNING:dualsense_bridge.doctor: private_key="""-----BEGIN PRIVATE KEY-----',
        "FIRST_LOGGER_PEM_111",
        "INFO:dualsense_bridge.doctor: bridge_status=ready",
        'WARNING:dualsense_bridge.doctor: private_key="""-----BEGIN PRIVATE KEY-----',
        "SECOND_LOGGER_PEM_222",
        '-----END PRIVATE KEY-----"""',
    ])
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    t0 = time.perf_counter()
    tail_lines = _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=400)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    tail = "\n".join(tail_lines)

    assert dt_ms < 450.0 * cov_mul, f"read_bounded_log_tail even-quote stall: {dt_ms:.1f}ms"
    assert "FIRST_LOGGER_PEM_111" not in tail
    assert "SECOND_LOGGER_PEM_222" not in tail
    assert "bridge_status=ready" in tail
