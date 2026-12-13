"""Round 40 1:1 disjoint per-spec regression & perf proofs for P41B_DOCTOR_PII."""

from __future__ import annotations

import contextlib
import io
import json
import logging
import pathlib
import sys
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r40_sec_003_mixed_paths_hwid_and_slash_prose() -> None:
    """SEC-003: mixed-separator paths, file:// + UNC, HWID retention & slash diagnostic prose."""
    # 1. Mixed-separator Windows/UNC/file:// paths MUST scrub cleanly to <path>
    mixed_paths: list[tuple[str, str]] = [
        (r"Failed loading C:/Users/Alice\AlicePrivate\key.pem", "AlicePrivate"),
        (r"Failed loading C:\Users\Alice/My Projects\AlicePrivate\key.pem", "AlicePrivate"),
        (r"Failed loading D:\Games\My Game/Sub Dir\AlicePrivate\save.dat", "AlicePrivate"),
        (r"Failed loading file:///C:\Users\Alice\AlicePrivate\secret.txt", "AlicePrivate"),
        (r"Failed loading file://C:\Users\Alice\AlicePrivate\secret.txt", "AlicePrivate"),
        (r"Failed loading /\server\share\AlicePrivate\secret.txt", "AlicePrivate"),
        (r"Failed loading C:\Users\Alice\My Projects/AlicePrivate/secret.key", "AlicePrivate"),
        (r"Failed loading C:\Users\Alice/SubDir\AlicePrivate\secret.key", "AlicePrivate"),
    ]
    for raw, bad in mixed_paths:
        for fn_name, out in (
            ("pii", _scrub.scrub_pii_text(raw)),
            ("url", _fs_primitives.scrub_url_secrets(raw, max_len=1000)),
            ("win", _fs_primitives.scrub_windows_paths(raw, max_len=1000)),
        ):
            assert bad not in out and out == "Failed loading <path>", f"{fn_name}: {out!r}"

    # 2. DualSense USB/HID VID/PID identifiers MUST survive on same line as local paths
    hwid_cases: list[tuple[str, str, str]] = [
        (
            r"Loaded profile from C:\Users\Alice\AppData\Local\DS5SenseLink\profiles "
            r"for HID\VID_054C&PID_0CE6\7&1a2b3c4d&0&0000",
            r"for HID\VID_054C&PID_0CE6\<redacted>",
            "1a2b3c4d",
        ),
        (
            r"Mod dir C:\Users\Alice\mods for device USB\VID_054C&PID_0CE6\ser999 failed",
            r"for device USB\VID_054C&PID_0CE6\<redacted> failed",
            "ser999",
        ),
    ]
    for raw, keep, bad in hwid_cases:
        out = _scrub.scrub_pii_text(raw)
        assert keep in out and bad not in out and "Alice" not in out, repr(out)

    # 3. Saved file + trailing relative path & forward-slash/POSIX/mixed slash diagnostic prose
    prose_cases: list[tuple[str, str]] = [
        (r"Saved C:\Users\Alice\report.txt into logs\error.log", r"into logs\error.log"),
        (
            "Cannot open C:/Users/Alice/AppData/Local/DS5SenseLink/bridge.log for read/write",
            "for read/write",
        ),
        (
            "Directory C:/Users/Alice/mods does not support read/write access",
            "does not support read/write access",
        ),
        (
            "Ошибка: каталог C:/Users/Иван/Моды недоступен для чтения/записи",
            "недоступен для чтения/записи",
        ),
        (
            "Checked /Users/alice/DualSenseBridge for Wired/Bluetooth mode",
            "for Wired/Bluetooth mode",
        ),
        (
            "Directory /Users/alice/mods does not support read/write access",
            "does not support read/write access",
        ),
        (
            "Backup dir /Users/alice/backups failed on 12/14/2026",
            "failed on 12/14/2026",
        ),
        (
            r"Failed loading C:\Users\Alice\AppData\Local/DualSense for read/write",
            "for read/write",
        ),
    ]
    for raw, keep in prose_cases:
        for fn_name, out in (
            ("pii", _scrub.scrub_pii_text(raw)),
            ("url", _fs_primitives.scrub_url_secrets(raw, max_len=1000)),
            ("win", _fs_primitives.scrub_windows_paths(raw, max_len=1000)),
        ):
            assert keep in out and "Alice" not in out and "Иван" not in out, f"{fn_name}: {out!r}"


def test_p41b_r40_sec_004_esq_plural_apostrophes_and_soft_hyphen() -> None:
    """SEC-004: plural possessive/contraction apostrophes in esq & soft hyphen obfuscation."""
    cases: list[tuple[str, str]] = [
        (r"Bearer \'users' live_secret_999\'", "live_secret_999"),
        (r"token=\'users' live_secret_999\'", "live_secret_999"),
        (r"token=\'rock 'n' roll_secret_999\'", "roll_secret_999"),
        (
            r"{\'api_key\': {\'note\': \'users' }\', \'val\': \'real_esq_plural_999\'}}",
            "real_esq_plural_999",
        ),
        (
            r"{\'api_key\': {\'note\': \'users'}\', \'val\': \'real_esq_plural_999\'}}",
            "real_esq_plural_999",
        ),
        (
            r"{\'private_key\': \'-----BEGIN PRIVATE KEY-----" + "\n"
            + "users' key note\nmiie_plural_pem_999\n-----END PRIVATE KEY-----" + r"\'}",
            "miie_plural_pem_999",
        ),
        ("api\u00adkey=live_shy_secret_999", "live_shy_secret_999"),
    ]
    for raw, bad in cases:
        pii = _scrub.scrub_pii_text(raw)
        url = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        assert bad not in pii, f"pii leaked {bad!r}: {pii!r}"
        assert bad not in url, f"url leaked {bad!r}: {url!r}"


def test_p41b_r40_sec_005_yaml_qchild_nested_hdrs_mixed_macs_and_auth() -> None:
    """SEC-005: quoted YAML children, nested headers, p_ind, mixed MACs, auth schemes, status UI."""
    # 1. Quoted YAML child keys, indented quoted parents with comment/blank & nested HTTP headers
    yaml_cases: list[tuple[str, str, str]] = [
        ('api_key:\n  "value": live_qchild_999\nstatus: ok', "live_qchild_999", "status: ok"),
        ("api_key:\n  'value': live_sqchild_999\nstatus: ok", "live_sqchild_999", "status: ok"),
        ('"api_key":\n  "pem": live_qq_999\nstatus: ok', "live_qq_999", "status: ok"),
        (
            'ssh_private_key:\n  "pem": "miie_quoted_child_999"\nstatus: ok',
            "miie_quoted_child_999",
            "status: ok",
        ),
        (
            'api_key:\n  "type": "prod"\n  "value": "qchild_dq_999"\nstatus: ok',
            "qchild_dq_999",
            "status: ok",
        ),
        ('bt_mac:\n  "raw": aabbccddeeff\nstatus: ok', "aabbccddeeff", "status: ok"),
        (
            'auth:\n  "api_key":\n\n    pem: live_ind_blank_999\n  status: ok',
            "live_ind_blank_999",
            "status: ok",
        ),
        (
            '"api_key":\n  # comment\n  pem: live_qp0_cmt_999\nstatus: ok',
            "live_qp0_cmt_999",
            "status: ok",
        ),
        (
            'config:\n  "api_key":\n    # comment\n    value: ind_q_cmt_999\n  status: ok',
            "ind_q_cmt_999",
            "status: ok",
        ),
        (
            "config:\n  'api_key':\n    # comment\n    pem: live_sq2_cmt_999\n  status: ok",
            "live_sq2_cmt_999",
            "status: ok",
        ),
        (
            "Authorization:\n  nested:\n    payload: unq_auth_nested_999\nstatus: ok",
            "unq_auth_nested_999",
            "status: ok",
        ),
        (
            '"Authorization":\n  nested:\n    payload: qauth_nested_999\nstatus: ok',
            "qauth_nested_999",
            "status: ok",
        ),
        (
            "Cookie:\n  nested:\n    sid: unq_cookie_nested_999\nstatus: ok",
            "unq_cookie_nested_999",
            "status: ok",
        ),
    ]
    for raw, bad, keep in yaml_cases:
        pii = _scrub.scrub_pii_text(raw)
        url = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        assert bad not in pii and keep in pii, f"pii: {pii!r}"
        assert bad not in url, f"url: {url!r}"

    # 2. Mixed quoted/unquoted & space-separated compact MAC chains
    mac_cases: list[tuple[str, tuple[str, ...]]] = [
        ('bt_mac="aabbccddeeff", 112233445566', ("aabbccddeeff", "112233445566")),
        ("bt_mac=aabbccddeeff, '112233445566'", ("aabbccddeeff", "112233445566")),
        ('bt_mac=aabbccddeeff, "112233445566_tail"', ("aabbccddeeff", "112233445566", "_tail")),
        ("bt_mac='aabbccddeeff', 112233445566_tail", ("aabbccddeeff", "112233445566", "_tail")),
        ("bt_mac=aabbccddeeff 112233445566", ("aabbccddeeff", "112233445566")),
    ]
    for raw, bads in mac_cases:
        pii = _scrub.scrub_pii_text(raw)
        url = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for bad in bads:
            assert bad not in pii, f"pii leaked {bad!r}: {pii!r}"
            assert bad not in url, f"url leaked {bad!r}: {url!r}"

    # 3. Alphanumeric/long auth schemes scrub while bare HTTP status codes & em-dashes survive
    for raw, bad in (
        ("token=AWS4 live_aws_sig_999", "live_aws_sig_999"),
        ("token=OAuth2 live_oauth_999", "live_oauth_999"),
        ("token=aws4_sig live_aws4_999", "live_aws4_999"),
        ("token=CustomAuthScheme live_custom_999", "live_custom_999"),
    ):
        assert bad not in _scrub.scrub_pii_text(raw)
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000)

    for raw, expected in (
        ("Auth failed: token=expired 401", "Auth failed: token=[REDACTED] 401"),
        ("token=invalid 403", "token=[REDACTED] 403"),
        ("token=expired — переподключите", "token=[REDACTED] — переподключите"),
    ):
        assert _scrub.scrub_pii_text(raw) == expected, repr(_scrub.scrub_pii_text(raw))


def test_p41b_r40_sec_006_doctor_export_bundle_zero_pii_and_prose() -> None:
    """SEC-006: build_doctor_export_bundle scrubs mixed paths/YAML/MACs & keeps prose/HWIDs."""
    report = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem(
                code="usb_profile",
                title="Profile Check",
                level="warn",
                summary=(
                    r"Loaded profile from C:\Users\Alice\AppData\Local\DS5SenseLink\profiles "
                    r"for HID\VID_054C&PID_0CE6\7&1a2b3c4d&0&0000; "
                    "Ошибка: каталог C:/Users/Иван/Моды недоступен для чтения/записи; "
                    'bt_mac="aabbccddeeff", 112233445566; Auth failed: token=expired 401'
                ),
                recommendation=(
                    r"Verify C:/Users/Alice\AlicePrivate\key.pem and "
                    'api_key:\n  "value": live_export_qchild_999\nstatus: ok'
                ),
                details={
                    "yaml_hdr": "Authorization:\n  nested:\n    payload: export_nested_auth_999"
                },
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(report, app_version="0.8.1", os_build=22631)
    md = str(bundle["markdown"])
    js_txt = json.dumps(bundle["json"], ensure_ascii=False)
    for blob in (md, js_txt):
        for bad in (
            "AlicePrivate", "1a2b3c4d", "aabbccddeeff", "112233445566",
            "live_export_qchild_999", "export_nested_auth_999", "Иван",
        ):
            assert bad not in blob, f"leaked {bad!r} in export"
        assert "VID_054C&PID_0CE6" in blob
        assert "недоступен для чтения/записи" in blob
        assert "401" in blob


def test_p41b_r40_perf_002_yaml_scanners_strict_linear_scaling() -> None:
    """PERF-002: zero O(L^2) DoS on repeated empty YAML dash comments & benign YAML staircases."""
    cases: list[tuple[str, str, str]] = [
        ("dash_cookie", "- # Cookie:\n" * 500, "- # Cookie:\n" * 1000),
        ("dash_apikey", "- # api_key:\n" * 1000, "- # api_key:\n" * 2000),
        ("dash_nl_apikey", "-\n# api_key:\n" * 500, "-\n# api_key:\n" * 1000),
        ("host_q_apikey", '  host: "api_key":\n\n' * 1000, '  host: "api_key":\n\n' * 2000),
        (
            "benign_staircase",
            "".join(f"{' ' * i}api_key:\n{' ' * (i + 1)}host: h{i}\n" for i in range(150)),
            "".join(f"{' ' * i}api_key:\n{' ' * (i + 1)}host: h{i}\n" for i in range(300)),
        ),
    ]
    cov_mul = 3.5 if sys.gettrace() is not None else 1.0
    for name, small, big in cases:
        t0 = time.perf_counter()
        _scrub.scrub_pii_text(small)
        dt_s = max(0.001, (time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter()
        _scrub.scrub_pii_text(big)
        dt_b = (time.perf_counter() - t0) * 1000
        assert dt_b < 250.0 * cov_mul, f"{name}: big took {dt_b:.1f}ms (small {dt_s:.1f}ms)"
        t0 = time.perf_counter()
        _fs_primitives.scrub_url_secrets(big, max_len=2000)
        dt_u = (time.perf_counter() - t0) * 1000
        assert dt_u < 350.0 * cov_mul, f"{name}: url big took {dt_u:.1f}ms"


def test_p41b_r40_bug_055_diag_log_handle_error_scrubs_raw_path(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-055: _RetryRotatingFileHandler.handleError scrubs raw local path from stderr."""
    secret_dir = tmp_path / "AlicePrivateFolder"
    secret_dir.mkdir(parents=True, exist_ok=True)
    log_path = secret_dir / "bridge.log"
    handler = _diag_log._RetryRotatingFileHandler(
        log_path, mode="a", maxBytes=128, backupCount=1, encoding="utf-8", delay=True
    )
    buf = io.StringIO()
    prev_raise = logging.raiseExceptions
    logging.raiseExceptions = True
    try:
        with contextlib.redirect_stderr(buf):
            try:
                raise PermissionError(13, "Access denied", str(log_path))
            except PermissionError:
                rec = logging.LogRecord("dsb", logging.ERROR, str(log_path), 1, "boom", (), None)
                handler.handleError(rec)
    finally:
        logging.raiseExceptions = prev_raise
        handler.close()
    err_txt = buf.getvalue()
    assert "AlicePrivateFolder" not in err_txt, f"raw path leaked to stderr: {err_txt!r}"
