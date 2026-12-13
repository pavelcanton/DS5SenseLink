"""Stage 2A P41B Round 44 tests: O(N) PEM/HTML bounds, IPv6/URL/YAML1.2/path & bilingual prose."""

from __future__ import annotations

import json
import pathlib
import sys
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r44_sec_003_url_html_userinfo_multi_at_anchor_and_tilde_env_paths() -> None:
    """SEC-003: HTML inline tags/multi-@ in URL userinfo, anchor close & space-aware tilde/env."""
    url_cases: list[tuple[str, str, str]] = [
        (
            "https://alice:top_secret_pw<br/>extra@example.com/v1",
            "https://<redacted>@example.com/v1",
            "https://example.com/v1",
        ),
        (
            "https://alice:pw999<b>x</b>@example.com/v1",
            "https://<redacted>@example.com/v1",
            "https://example.com/v1",
        ),
        (
            "https://alice:top_secret_pw<b>/</b>@example.com/v1",
            "https://<redacted>@example.com/v1",
            "https://example.com/v1",
        ),
        (
            "https://user@domain<br/>pass@example.com/api",
            "https://<redacted>@example.com/api",
            "https://example.com/api",
        ),
        (
            "https://user@domain<br/>pass@sub@example.com/api/@mention",
            "https://<redacted>@example.com/api/@mention",
            "https://example.com/api/@mention",
        ),
    ]
    for raw, exp_pii, exp_url in url_cases:
        assert _scrub.scrub_pii_text(raw) == exp_pii
        assert _fs_primitives.scrub_url_secrets(raw, max_len=400) == exp_url

    assert (
        _scrub.scrub_pii_text("<p>https://example.com</p>user@example.com")
        == "<p>https://example.com</p><email>"
    )
    assert (
        _scrub.scrub_pii_text("<a href=https://example.com/guide?token=abc123>label</a>")
        == "<a href=https://example.com/guide?token=[REDACTED]>label</a>"
    )
    assert (
        _fs_primitives.scrub_url_secrets("<a href=https://example.com/guide?token=abc123>label</a>")
        == "<a href=https://example.com/guide>label</a>"
    )

    tilde_env = (
        r"Open ~/My Documents/alice_secret.txt, ~\My Documents\bob_key.txt, "
        r"and %ProgramFiles(x86)%\App\secret.dll"
    )
    for out in (_scrub.scrub_pii_text(tilde_env), _scrub.scrub_hw_net_and_env_pii(tilde_env)):
        assert out == "Open <path>, <path>, and <path>", out


def test_p41b_r44_sec_004_ipv6_esc_f_b_hex_label_and_colon_v4_embedded() -> None:
    """SEC-004: IPv6 after \\f:/\\b:, hex labels, and colon-terminated IPv4-embedded forms."""
    cases: list[tuple[str, str]] = [
        (r"err\f:2001:db8:1:2:3:4:5:6", r"err\f:<ip>"),
        (r"err\b:2001:db8:1:2:3:4:5:6", r"err\b:<ip>"),
        (r"err\f:fe80::1%eth0", r"err\f:<ip>"),
        (r"err\f:2001:db8::dead:beef", r"err\f:<ip>"),
        ("dead:2001:db8:1:2:3:4:5:6", "dead:<ip>"),
        ("bad:2001:db8:1:2:3:4:5:6", "bad:<ip>"),
        ("1:2001:db8:1:2:3:4:5:6", "1:<ip>"),
        ("fd:2001:db8:1:2:3:4:5:6", "fd:<ip>"),
        ("2001:db8:0:0:0:0:192.168.1.50: failed", "<ip>: failed"),
        ("ip:2001:db8:0:0:0:0:192.168.1.50: timeout", "ip:<ip>: timeout"),
        ("dead:0:0:0:0:0:0:0:1", "dead:0:0:0:0:0:0:0:1"),
    ]
    for raw, exp in cases:
        assert _scrub.scrub_pii_text(raw) == exp, f"{raw!r} -> {_scrub.scrub_pii_text(raw)!r}"
        assert _scrub.scrub_hw_net_and_env_pii(raw) == exp


def test_p41b_r44_sec_005_yaml12_doubled_apos_uncapped_comments_and_unclosed_pem() -> None:
    """SEC-005: YAML 1.2 '', uncapped blanks/comments, empty block, >8KB dq & PEM isolation."""
    yaml_cases: list[tuple[str, str]] = [
        (
            "api_key:\n  'O''Neil': secret_val_999\nnext: ok",
            "api_key:\n  'O''Neil': [REDACTED]\nnext: ok",
        ),
        (
            "api_key: |\n\n\n\n  secret_val_999\nnext: ok",
            "api_key: |\n\n\n\n  [REDACTED]\nnext: ok",
        ),
        (
            "api_key:\n  # c1\n  # c2\n  # c3\n  secret_child: secret_val_999\nnext: ok",
            "api_key:\n  # c1\n  # c2\n  # c3\n  secret_child: [REDACTED]\nnext: ok",
        ),
        (
            "api_key:\n  # c1\n  # c2\n  # c3\n  # c4\n  # c5\n  - secret_val_999\nnext: ok",
            "api_key:\n  # c1\n  # c2\n  # c3\n  # c4\n  # c5\n  - [REDACTED]\nnext: ok",
        ),
        (
            "root:\n  api_key: |\n  sibling: keep_me_visible",
            "root:\n  api_key: |\n  sibling: keep_me_visible",
        ),
        (
            "mac_list: # " + ("c" * 700) + "\n  - AA:BB:CC:DD:EE:FF\nnext: ok",
            "mac_list: # " + ("c" * 700) + "\n  - [REDACTED]\nnext: ok",
        ),
    ]
    for raw, exp in yaml_cases:
        assert _scrub.scrub_pii_text(raw) == exp

    big_dq = 'token="line1\n' + ("ABCDEF1234567890\n" * 600) + 'TAIL_SECRET_XYZ"\nnext: ok'
    out_big = _scrub.scrub_pii_text(big_dq)
    assert "TAIL_SECRET_XYZ" not in out_big and "next: ok" in out_big

    for q in ('"""', "'''", "```", '"', "'"):
        payload = (
            f"2026-12-13 10:00:00 INFO private_key={q}-----BEGIN PRIVATE KEY-----\n"
            "FIRST_PEM_SECRET_AAA\n"
            "2026-12-13 10:00:01 INFO bridge_healthy=ok\n"
            f"2026-12-13 10:00:02 INFO private_key={q}-----BEGIN PRIVATE KEY-----\n"
            "SECOND_PEM_SECRET_BBB\n"
            f"-----END PRIVATE KEY-----{q}\n"
        )
        cleaned = _scrub.scrub_pii_text(payload)
        assert "FIRST_PEM_SECRET_AAA" not in cleaned, (q, cleaned)
        assert "SECOND_PEM_SECRET_BBB" not in cleaned, (q, cleaned)
        assert "bridge_healthy=ok" in cleaned, (q, cleaned)


def test_p41b_r44_sec_006_exports_bilingual_prose_punctuation_and_multi_subdir_paths() -> None:
    """SEC-006: Doctor/support exports preserve EN/RU guidance & scrub nested/HTML/mixed paths."""
    prose_pairs: list[tuple[str, str]] = [
        (
            r"See C:\Users\Alice\config.json. Check USB/Bluetooth mode.",
            "See <path>. Check USB/Bluetooth mode.",
        ),
        (
            r"See C:\Users\Alice\config.json, check 24-bit/48kHz output.",
            "See <path>, check 24-bit/48kHz output.",
        ),
        (
            r"Folder C:\Users\Alice\DualSense — switch Easy/Pro mode",
            "Folder <path> — switch Easy/Pro mode",
        ),
        (r"C:\Users\Alice\My Game — Private\save.dat", "<path>"),
        (r"C:\Users\Alice\App and USB/DualSense connection", "<path> and USB/DualSense connection"),
        (r"C:\Users\Alice\App и провод/Bluetooth режим", "<path> и провод/Bluetooth режим"),
        (r"C:\Users\Alice\Моды в режиме провод/Bluetooth", "<path> в режиме провод/Bluetooth"),
        (r"C:\Users\Alice\App of 24-bit/48kHz audio", "<path> of 24-bit/48kHz audio"),
        (
            r"C:\Users\Alice\Mods and HidHide/ViGEmBus conflict",
            "<path> and HidHide/ViGEmBus conflict",
        ),
        (
            r"C:\Users\Alice\Документы и конфликт Steam/DualSense",
            "<path> и конфликт Steam/DualSense",
        ),
        (r"C:\Users\Alice\DS5Bridge and switch Easy/Pro mode", "<path> and switch Easy/Pro mode"),
        (r"C:\Users\Alice\my docs and settings/alice/notes", "<path>"),
        (r"C:\Users\Alice\Files from Home/alice/secret", "<path>"),
    ]
    for raw, exp in prose_pairs:
        assert _scrub.scrub_pii_text(raw) == exp, f"{raw!r} -> {_scrub.scrub_pii_text(raw)!r}"

    rep = DiagnosticReport(
        os_build=26100,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="UI_GUIDE",
                title="Диагностика",
                level="warn",
                summary=(
                    r"Folder C:\Users\Alice\DualSense — switch Easy/Pro mode; "
                    r"see C:\Users\Alice\config.json. Check USB/Bluetooth mode."
                ),
                recommendation=(
                    r"Check C:\Users\Alice\App и провод/Bluetooth режим; "
                    r"secret url https://alice:top_secret_pw<br/>extra@example.com/v1 and "
                    r"C:\Users\Alice\my docs and settings/alice/notes"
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
        for bad in ("Alice", "top_secret_pw", "notes"):
            assert bad not in blob, f"leaked {bad!r} in export"
        for keep in ("switch Easy/Pro mode", "Check USB/Bluetooth mode.", "провод/Bluetooth режим"):
            assert keep in blob, f"lost {keep!r} in export"


def test_p41b_r44_perf_002_linear_unclosed_pem_html_attrs_and_yaml_comments() -> None:
    """PERF-002: Strict O(N) runtime on unclosed PEMs, single-line HTML URLs & YAML comments."""
    cov_mul = 3.5 if sys.gettrace() is not None else 1.0
    _ = _scrub.scrub_pii_text("warmup")

    pem_big = '2026-12-13 10:00:00 INFO private_key="-----BEGIN PRIVATE KEY-----\n' * 400
    t0 = time.perf_counter()
    _scrub.scrub_pii_text(pem_big)
    dt_pem = (time.perf_counter() - t0) * 1000.0
    assert dt_pem < 300.0 * cov_mul, f"unclosed PEM O(N^2) stall: {dt_pem:.1f}ms"

    html_line = " ".join(
        f"<a k{i}=v{i} href=https://u{i}:p{i}@ex{i}.com/a>x</a>" for i in range(320)
    )
    t1 = time.perf_counter()
    out_html = _scrub.scrub_pii_text(html_line)
    dt_html = (time.perf_counter() - t1) * 1000.0
    assert dt_html < 300.0 * cov_mul, f"single-line HTML URL O(N^2) stall: {dt_html:.1f}ms"
    assert "p319@" not in out_html

    cmt_spam = "# mac_list: # comment\n" * 1000 + "normal: ok"
    t2 = time.perf_counter()
    _scrub.scrub_pii_text(cmt_spam)
    dt_cmt = (time.perf_counter() - t2) * 1000.0
    assert dt_cmt < 200.0 * cov_mul, f"YAML comment flood O(N^2) stall: {dt_cmt:.1f}ms"


def test_p41b_r44_bug_055_bounded_log_tail_unclosed_pems_and_triple_quote_isolation(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-055: read_bounded_log_tail stays fast on 60KB unclosed PEM logs without leaking PEMs."""
    cov_mul = 3.5 if sys.gettrace() is not None else 1.0
    logs_dir = tmp_path / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_path = logs_dir / "bridge.log"
    lines = [
        '2026-12-13 10:00:00 INFO private_key="-----BEGIN PRIVATE KEY-----'
        for _ in range(700)
    ]
    lines.extend([
        '2026-12-13 10:01:00 INFO private_key="""-----BEGIN PRIVATE KEY-----',
        "UNCLOSED_TRIPLE_BODY_111",
        "2026-12-13 10:01:01 INFO bridge_tick_ok=true",
        '2026-12-13 10:01:02 INFO private_key="""-----BEGIN PRIVATE KEY-----',
        "CLOSED_TRIPLE_BODY_222",
        '-----END PRIVATE KEY-----"""',
        "2026-12-13 10:01:03 INFO private_key=```-----BEGIN PRIVATE KEY-----",
        "UNCLOSED_BT_BODY_333",
        "2026-12-13 10:01:04 INFO final_health_ok=true",
        "2026-12-13 10:01:05 INFO private_key=```-----BEGIN PRIVATE KEY-----",
        "CLOSED_BT_BODY_444",
        "-----END PRIVATE KEY-----```",
    ])
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    t0 = time.perf_counter()
    tail_lines = _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=400)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    tail = "\n".join(tail_lines)

    assert dt_ms < 500.0 * cov_mul, f"read_bounded_log_tail PEM stall: {dt_ms:.1f}ms"
    for leaked in (
        "UNCLOSED_TRIPLE_BODY_111",
        "CLOSED_TRIPLE_BODY_222",
        "UNCLOSED_BT_BODY_333",
        "CLOSED_BT_BODY_444",
    ):
        assert leaked not in tail, f"leaked {leaked!r} in bounded tail"
    assert "bridge_tick_ok=true" in tail
    assert "final_health_ok=true" in tail
