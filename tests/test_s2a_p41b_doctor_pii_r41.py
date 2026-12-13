"""Round 41 1:1 disjoint per-spec regression & perf proofs for P41B_DOCTOR_PII (zero mocks)."""

from __future__ import annotations

import contextlib
import io
import json
import logging
import pathlib
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport
from dualsense_bridge.web.http_utils import sanitize_error_message


def test_p41b_r41_sec_003_fs_stopword_paths_win32_nt_and_angle_urls() -> None:
    """SEC-003: FS stopword paths (extensionless/spaced), //?/|/??/ NT paths & <> URLs."""
    # 1. Forward-slash/POSIX/mixed stopword directories with extensionless & spaced filenames
    path_cases: list[tuple[str, str]] = [
        ("C:/Users/Alice/Documents and Settings/AlicePrivate", "AlicePrivate"),
        ("/Users/alice/Documents and Settings/id_rsa", "id_rsa"),
        ("/home/alice/keys for alice/id_ed25519", "id_ed25519"),
        ("C:/Users/Иван/Файлы и ключи/ИванСекрет", "ИванСекрет"),
        ("C:/Users/Alice/Documents and Settings/my backup.zip", "my backup.zip"),
        (
            "/Users/alice/Library/Application Support/Game of Thrones/save data.json",
            "save data.json",
        ),
        (r"C:\Users\Alice\AppData\Local/My Docs and Keys/my secret.txt", "my secret.txt"),
        ("C:/Users/bob/Downloads Via AliceLaptop/alice_keys.pem", "alice_keys.pem"),
        ("//?/Volume{12345678-1234-1234-1234-123456789abc}/Alice/secret.txt", "Alice"),
        ("//?/UNC/corp_srv/private/Alice/secret.txt", "corp_srv"),
        ("/??/UNC/corp_srv/private/Alice/secret.txt", "corp_srv"),
        ("/??/Volume{12345678-1234-1234-1234-123456789abc}/Alice/secret.txt", "Alice"),
    ]
    for raw, bad in path_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=400)
        out_w = _fs_primitives.scrub_windows_paths(raw)
        assert bad not in out_p, f"pii leaked {bad!r}: {out_p!r}"
        assert bad not in out_u, f"url leaked {bad!r}: {out_u!r}"
        assert bad not in out_w, f"win_paths leaked {bad!r}: {out_w!r}"

    # 2. User-facing diagnostic slash triads & prose must be preserved
    triad_l2 = _scrub.scrub_pii_text(r"Check C:\Users\Alice\mods for L2/R2/Haptics trigger")
    assert "Alice" not in triad_l2 and "L2/R2/Haptics" in triad_l2, triad_l2
    triad_bt = _scrub.scrub_pii_text(r"Check C:\Users\Alice\mods for Wired/Bluetooth/USB mode")
    assert "Alice" not in triad_bt and "Wired/Bluetooth/USB" in triad_bt, triad_bt
    rw = _scrub.scrub_pii_text("Open C:/Users/Alice/app for read/write")
    assert "Alice" not in rw and "read/write" in rw, rw

    # 3. Angle brackets in JSON/quoted/bare URLs and > in URL userinfo must not leak secrets
    json_lt = '{"url": "https://api.example.com/v1/item?x=a<b&sig=r41_j_lt_999"}'
    out_jlt = _fs_primitives.scrub_url_secrets(json_lt, max_len=400)
    assert "r41_j_lt_999" not in out_jlt
    assert json.loads(out_jlt)["url"].endswith("/v1/item"), out_jlt

    bare_lt = "https://api.example.com/v1/item?x=a<b&sig=r41_lt_999#frag_lt_999"
    out_blt = _fs_primitives.scrub_url_secrets(bare_lt, max_len=400)
    assert "r41_lt_999" not in out_blt and "frag_lt_999" not in out_blt, out_blt

    bare_gt = "https://api.example.com/v1/item?x=a>b&sig=r41_gt_999#frag_gt_999"
    out_bgt = _fs_primitives.scrub_url_secrets(bare_gt, max_len=400)
    assert "r41_gt_999" not in out_bgt and "frag_gt_999" not in out_bgt, out_bgt

    ui_gt = '"https://alice:pa>ss999@api.example.com/v1/item"'
    out_ui_p = _scrub.scrub_pii_text(ui_gt)
    out_ui_u = _fs_primitives.scrub_url_secrets(ui_gt, max_len=400)
    assert "alice" not in out_ui_p and "pa>ss999" not in out_ui_p, out_ui_p
    assert "alice" not in out_ui_u and "pa>ss999" not in out_ui_u, out_ui_u

    # 4. Angle-wrapped URLs and HTML anchor tags still terminate cleanly at >
    ang_wrap = _fs_primitives.scrub_url_secrets("<https://api.example.com/v1/item?k=1> ok")
    assert ang_wrap == "<https://api.example.com/v1/item> ok", ang_wrap
    html_a = _scrub.scrub_pii_text("<a href=https://example.com:8443>user@example.com</a>")
    assert "https://example.com:8443><email></a>" in html_a, html_a


def test_p41b_r41_sec_004_obf_esq_pyprefix_cuts_and_non_sn_esq_apos() -> None:
    """SEC-004: ANSI/ZWSP/NUL cut boundaries for esq/py-prefix keys, esq apostrophes & schemes."""
    obf_cases: list[tuple[str, str]] = [
        ("prefix\x1b[31m\\'api_key\\': sec_ansi_esq_999", "sec_ansi_esq_999"),
        ("prefix\u200b\\'api_key\\': sec_zwsp_esq_999", "sec_zwsp_esq_999"),
        ("prefix\x00\\'api_key\\': sec_nul_esq_999", "sec_nul_esq_999"),
        ("prefix\x1b[31m\\'Cookie\\': sid=sec_esq_ck_999", "sec_esq_ck_999"),
        ("123\u200b\\'api_key\\': live_zw_esq_dig_999", "live_zw_esq_dig_999"),
        ("prefix\x1b[31mb'api_key': sec_ansi_b_999", "sec_ansi_b_999"),
        ('prefix\x1b[31mr"api_key": sec_ansi_r_999', "sec_ansi_r_999"),
    ]
    for raw, bad in obf_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=400)
        assert bad not in out_p, f"pii leaked {bad!r}: {out_p!r}"
        assert bad not in out_u, f"url leaked {bad!r}: {out_u!r}"

    # Non-s/n bare apostrophe inside escaped-single-quote Bearer & multiline PEM
    esq_bearer = r"Bearer \'secret1' live_esq_leak_999\'"
    assert "live_esq_leak_999" not in _scrub.scrub_pii_text(esq_bearer)
    assert "live_esq_leak_999" not in _fs_primitives.scrub_url_secrets(esq_bearer, max_len=400)

    pem_esq = (
        "private_key=\\'-----BEGIN PRIVATE KEY-----\n"
        "chunk1' comment\n"
        "miie_non_s_pem_999\n"
        "-----END PRIVATE KEY-----\\'\nstatus: ok"
    )
    out_pem = _scrub.scrub_pii_text(pem_esq)
    assert "miie_non_s_pem_999" not in out_pem and "status: ok" in out_pem, out_pem

    # Multi-segment hyphenated & short alphanumeric unquoted auth schemes
    scheme_cases: list[tuple[str, str]] = [
        ("token=AWS4-HMAC-SHA256 cred_aws4_999", "cred_aws4_999"),
        ("token=x_custom_auth-v1 cred_xca_999", "cred_xca_999"),
        ("token=v2 cred_v2_999", "cred_v2_999"),
    ]
    for raw, bad in scheme_cases:
        assert bad not in _scrub.scrub_pii_text(raw), raw
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=400), raw


def test_p41b_r41_sec_005_yaml_generalized_child_keys_and_escaped_parents() -> None:
    """SEC-005: indented YAML child maps with spaced/slash/digit/Unicode/escaped/long keys."""
    yaml_cases: list[tuple[str, str]] = [
        ('api_key:\n  "my key": live_space_child_999\nstatus: ok', "live_space_child_999"),
        ('api_key:\n  "my/key": live_slash_child_999\nstatus: ok', "live_slash_child_999"),
        ("api_key:\n  0: live_num_child_999\nstatus: ok", "live_num_child_999"),
        ("bt_mac:\n  0: aabbccddeeff\nstatus: ok", "aabbccddeeff"),
        ('bt_mac:\n  "pad 1": aabbccddeeff\nstatus: ok', "aabbccddeeff"),
        ("api_key:\n  ключ: live_ru_child_999\nstatus: ok", "live_ru_child_999"),
        ('api_key:\n  "ключ": live_qru_child_999\nstatus: ok', "live_qru_child_999"),
        ('api_key:\n  "value" : live_spcolon_999\nstatus: ok', "live_spcolon_999"),
        (
            "api_key:\n  very_long_yaml_child_key_name_exceeding_33_chars:"
            " live_long_999\nstatus: ok",
            "live_long_999",
        ),
        (
            '\\"api_key\\":\n  \\"value\\": \\"live_edq_child_999\\"\nstatus: ok',
            "live_edq_child_999",
        ),
        (
            "\\'api_key\\':\n  \\'value\\': \\'live_esq_child_999\\'\nstatus: ok",
            "live_esq_child_999",
        ),
    ]
    for raw, bad in yaml_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=400)
        assert bad not in out_p and "status: ok" in out_p, f"pii failed: {out_p!r}"
        assert bad not in out_u, f"url failed: {out_u!r}"


def test_p41b_r41_sec_006_doctor_export_bundle_yaml_children_and_fs_paths() -> None:
    """SEC-006: doctor/support export bundles scrub YAML children & stopword FS paths."""
    rep = DiagnosticReport(
        os_build=26100,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="YAML_CHILD",
                title="YAML check",
                level="warn",
                summary="C:/Users/Alice/Documents and Settings/my backup.zip",
                recommendation=(
                    'api_key:\n  "ключ": live_export_cyr_999\n'
                    'bt_mac:\n  "pad 1": aabbccddeeff\nstatus: ok'
                ),
            ),
            DiagnosticItem(
                code="NT_PATH",
                title="NT check",
                level="warn",
                summary="/??/UNC/corp_srv/private/Alice/id_rsa",
                recommendation=r"Check C:\Users\Alice\mods for L2/R2/Haptics trigger",
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(rep, app_version="0.8.1", os_build=26100)
    support = report_export.build_support_bundle(
        rep, app_version="0.8.1", os_build=26100, runtime_summary={"status": "ok"}
    )
    doc_section = support["doctor"]
    assert isinstance(doc_section, dict)
    for blob in (
        str(bundle["markdown"]),
        json.dumps(bundle["json"], ensure_ascii=False),
        str(doc_section["markdown"]),
        json.dumps(support, ensure_ascii=False),
    ):
        for bad in (
            "live_export_cyr_999",
            "aabbccddeeff",
            "my backup.zip",
            "corp_srv",
            "id_rsa",
            "Alice",
        ):
            assert bad not in blob, f"leaked {bad!r} in export"
        assert "L2/R2/Haptics" in blob


def test_p41b_r41_perf_002_ipv6_fast_path_and_bounded_yaml_map() -> None:
    """PERF-002: fast IPv6/email/token paths stay well under budget & YAML map scan is bounded."""
    _ = sanitize_error_message(ValueError("C:\\a FILE:///a"))
    _ = _scrub.scrub_hw_net_and_env_pii("apikey: ")

    file_10k = "FILE:///a " * 10_000
    t0 = time.perf_counter()
    _ = _scrub.scrub_hw_net_and_env_pii(file_10k)
    dt_hw_file = (time.perf_counter() - t0) * 1000.0
    assert dt_hw_file < 6.0, f"scrub_hw_net_and_env_pii FILE:///a 10k too slow: {dt_hw_file:.2f}ms"

    t1 = time.perf_counter()
    _ = _scrub._KNOWN_TOKEN_RE.sub("[REDACTED]", file_10k)
    dt_tok = (time.perf_counter() - t1) * 1000.0
    assert dt_tok < 8.0, f"_KNOWN_TOKEN_RE FILE:///a 10k too slow: {dt_tok:.2f}ms"

    col_50k = "apikey: " * 50_000
    t2 = time.perf_counter()
    _ = _scrub.scrub_hw_net_and_env_pii(col_50k)
    dt_col = (time.perf_counter() - t2) * 1000.0
    assert dt_col < 15.0, f"scrub_hw_net_and_env_pii apikey: 50k too slow: {dt_col:.2f}ms"

    # Real IPv6 addresses (plain and JSON-escaped) still scrub accurately
    assert "dead:beef" not in _scrub.scrub_pii_text("peer=2001:db8::dead:beef")
    assert "dead:beef" not in _scrub.scrub_pii_text(r'{"msg":"err\n2001:db8::dead:beef"}')

    # Bounded 16KB benign YAML indented map stays strictly fast
    big_map = "api_key:\n" + ("  host: example.local\n" * 800)
    t3 = time.perf_counter()
    _ = _scrub.scrub_pii_text(big_map)
    dt_ym = (time.perf_counter() - t3) * 1000.0
    assert dt_ym < 120.0, f"large benign YAML map slow: {dt_ym:.2f}ms"


def test_p41b_r41_bug_055_handle_error_long_traceback_trailing_newline_and_scrub(
    tmp_path: pathlib.Path,
) -> None:
    """BUG-055: truncated scrubbed handleError stderr output still ends with newline & zero PII."""
    secret_dir = tmp_path / "AlicePrivateLongTrace"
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
                long_msg = f"fail at {log_path} " + ("x" * 3000)
                raise PermissionError(13, long_msg, str(log_path))
            except PermissionError:
                rec = logging.LogRecord("dsb", logging.ERROR, str(log_path), 1, "boom", (), None)
                handler.handleError(rec)
    finally:
        logging.raiseExceptions = prev_raise
        handler.close()
    err_txt = buf.getvalue()
    assert "AlicePrivateLongTrace" not in err_txt, f"raw path leaked: {err_txt!r}"
    assert err_txt.endswith("\n"), (
        f"truncated handleError output missing trailing newline: {err_txt[-40:]!r}"
    )
