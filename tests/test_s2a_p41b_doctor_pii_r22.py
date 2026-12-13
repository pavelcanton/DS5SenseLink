"""Stage 2A P41B_DOCTOR_PII Round 22 adversarial regression & O(N) tests (zero mocks)."""

from __future__ import annotations

import json
import pathlib
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r22_sec_003_005_long_url_and_mid_url_ansi_with_embedded_json() -> None:
    # 1. URLs exceeding 96 chars before embedded JSON delimiters MUST NOT split
    long_q = (
        "https://api.example.com/v1/items?p="
        + ("a" * 110)
        + '={"x":"synth_qs_val"},sig=synth_tail_val#synth_frag'
    )
    out_q = _fs_primitives.scrub_url_secrets(long_q, max_len=500)
    for bad in ("synth_qs_val", "synth_tail_val", "synth_frag"):
        assert bad not in out_q, f"long query URL leaked {bad!r}: {out_q!r}"

    long_f = "https://example.com/cb#state=" + ("a" * 110) + ':{"sub":"synth_longurl_f_999"}'
    out_f = _fs_primitives.scrub_url_secrets(long_f, max_len=500)
    assert "synth_longurl_f_999" not in out_f

    long_ui = "https://alice_priv:" + ("a" * 110) + ':{"x":"synth_pw_part"},more@example.com/api'
    for out_ui in (
        _scrub.scrub_pii_text(long_ui),
        _fs_primitives.scrub_url_secrets(long_ui, max_len=500),
    ):
        assert "alice_priv" not in out_ui and "synth_pw_part" not in out_ui

    # 2. Mid-URL ANSI/ZWSP next to IPv4/MAC + embedded JSON MUST NOT split URL
    ansi_url = (
        "GET https://ex.test/cb?host=srv\x1b[33m192.168.1.50\x1b[0m"
        '&sig=synth_sig_555#frag_555 body={"ok": true}'
    )
    out_ansi = _fs_primitives.scrub_url_secrets(ansi_url, max_len=500)
    assert "synth_sig_555" not in out_ansi and "frag_555" not in out_ansi
    assert "192.168.1.50" not in out_ansi

    # 3. CJK fullwidth parens preserve trailing localized prose
    fw_out = _fs_primitives.scrub_url_secrets("（https://ex.test/p?sig=synth_fw）完了")
    assert "synth_fw" not in fw_out and "）完了" in fw_out


def test_p41b_r22_sec_005_006_nested_quoted_paren_crlf_headers_and_bearer() -> None:
    cases: list[tuple[str, str]] = [
        # Nested & quoted & paren & wide-space & CRLF secret/MAC KV containers
        ('password={"nested": {"raw": "synth_pass_leak_1"}}', "synth_pass_leak_1"),
        ('api_key: {"data": {"v": "synth_apikey_leak_2"}}', "synth_apikey_leak_2"),
        ('api_key = [\n  {"k": "synth_arr_leak_3"}\n]', "synth_arr_leak_3"),
        ('api_key = ( {"k": "synth_paren_leak_5"} )', "synth_paren_leak_5"),
        ('secret = (\'{"a": "synth_paren_sq"}\')', "synth_paren_sq"),
        ('secret = (({"a": "synth_dbl_paren"}))', "synth_dbl_paren"),
        ('secret=(1, {"k": "synth_tup_1"})', "synth_tup_1"),
        ("api_key='prefix {\"a\": \"synth_sq_secret\"} suffix'", "synth_sq_secret"),
        ("password='prefix {\"k\": \"synth_sq_13\"} synth_sq_tail'", "synth_sq_tail"),
        ('api_key' + (' ' * 70) + '={"k": "synth_wide_ws_999"}', "synth_wide_ws_999"),
        ('api_key:\r\n{"k": "synth_crlf_999"}', "synth_crlf_999"),
        ('bt_mac:\r\n{"a": "aabbccddeeff"}', "aabbccddeeff"),
        ('bt_mac={"device": {"addr": "aabbccddeeff"}}', "aabbccddeeff"),
        ('bt_macs: [\n  {"addr": "aabbccddeeff"}\n]', "aabbccddeeff"),
        ('mac=(\'{"m": "aabbccddeeff"}\')', "aabbccddeeff"),
        ("mac='prefix {\"m\": \"aabbccddeeff\"} suffix'", "aabbccddeeff"),
        # Delimiter-prefixed & quoted Authorization / Cookie headers
        ('req(Cookie: sid=synth_c1; prefs={"x": "synth_c2"}; csrf=synth_c3)', "synth_c3"),
        ('hdr[Authorization: Basic tok1 {"x": "synth_a1"} synth_a2]', "synth_a2"),
        ('log|Cookie: a=1 {"k": "synth_pipe_1"} session=synth_pipe_2', "synth_pipe_2"),
        ('hdr:Cookie: a=1 {"k": "synth_col_1"} session=synth_col_2', "synth_col_2"),
        ('log "Authorization": {"nested": {"tok": "synth_pauth_1"}}', "synth_pauth_1"),
        ('log "Cookie": {"nested": {"sid": "synth_pcook_1"}}', "synth_pcook_1"),
        # Bearer JSON container
        ('Bearer {"jwt": "synth_b_jwt_999"}', "synth_b_jwt_999"),
        ('Bearer ["synth_b_arr_999"]', "synth_b_arr_999"),
    ]
    for raw, bad in cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        assert bad not in out_p, f"scrub_pii_text leaked {bad!r} from {raw!r} -> {out_p!r}"
        assert bad not in out_u, f"scrub_url_secrets leaked {bad!r} from {raw!r} -> {out_u!r}"

    # UX nit: None / non-finite float in device_meta must not render empty double-backticks ``
    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="CRLF_TEST",
                title="CRLF",
                level="warn",
                summary='api_key:\r\n{"k": "synth_crlf_bundle_999"}',
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep, app_version="1.0.0", os_build=22631, device_meta={"battery_pct": None}
    )
    md = str(bundle["markdown"])
    assert "synth_crlf_bundle_999" not in md
    assert "``" not in md


def test_p41b_r22_sec_004_005_nested_obf_json_strings_and_dict_keys() -> None:
    nested_cases: list[tuple[str, str]] = [
        (
            json.dumps({"inner": '\x1b[31m{"\\u0073ecret": "synth_ansi_u1"}\x1b[0m'}),
            "synth_ansi_u1",
        ),
        (json.dumps({"inner": '\u200b{"\\u0074oken": "synth_zw_u2"}'}), "synth_zw_u2"),
        (json.dumps({"inner": '\ufeff{"\\u0070assword": "synth_bom_u3"}'}), "synth_bom_u3"),
        (json.dumps({"inner": '\x0b{"\\u0073ecret": "synth_vt_u4"}\x0c'}), "synth_vt_u4"),
        (json.dumps({"inner": '\u200b{"bt_mac": 12345678}'}), "12345678"),
        (
            json.dumps({"inner": '\x1b[31m{"secret": {"a": {"b": "synth_ansi_deep"}}}\x1b[0m'}),
            "synth_ansi_deep",
        ),
        (
            json.dumps({"raw": 'Authori\u200bzation: Basic tok1 {"k": "v"} synth_nested_auth_999'}),
            "synth_nested_auth_999",
        ),
        # JSON-encoded dict key containing unicode-escaped secret key
        (json.dumps({'{"\\u0073ecret": "synth_dictkey_u_999"}': "ok"}), "synth_dictkey_u_999"),
        # file:// dict key with secret word must still evaluate raw key sensitivity
        (
            json.dumps({"file:///C:/Users/Alice/password.txt": "synth_file_secret"}),
            "synth_file_secret",
        ),
    ]
    for raw, bad in nested_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        assert bad not in out_p, f"pii leaked {bad!r} in {raw!r} -> {out_p!r}"
        assert bad not in out_u, f"url leaked {bad!r} in {raw!r} -> {out_u!r}"

    # api_key:// scheme key with extra_secrets=['api_key'] still redacts value
    ak_url = json.dumps({"api_key://foo": "synth_ak_scheme_val", "ok": True})
    ak_out = _fs_primitives.scrub_url_secrets(ak_url, extra_secrets=["api_key"], max_len=500)
    assert "synth_ak_scheme_val" not in ak_out


def test_p41b_r22_perf_002_bug_055_linear_repeated_unclosed_containers_and_quotes(
    tmp_path: pathlib.Path,
) -> None:
    # 1. Repeated unclosed containers MUST scale linearly O(N), not O(N^2)
    for label, unit in (
        ("token", "token={unclosed_trunc\n"),
        ("edq", '\\"token\\": {unclosed_trunc\n'),
        ("auth", '"Authorization": {unclosed_trunc\n'),
        ("mac", "mac={unclosed_trunc\n"),
    ):
        payload = (unit * 1000) + "ok_tail"
        t0 = time.perf_counter()
        out = _scrub.scrub_pii_text(payload)
        dt = time.perf_counter() - t0
        assert dt < 0.25, f"O(N^2) unclosed container scan ({label}): {dt:.3f}s"
        assert "ok_tail" in out and "unclosed_trunc" not in out

    # Also with a trailing '}' at EOF (adversarial closer at EOF)
    payload_eof = ("token={unclosed_trunc\n" * 1000) + "}\nok_tail\n"
    t1 = time.perf_counter()
    out_eof = _scrub.scrub_pii_text(payload_eof)
    dt_eof = time.perf_counter() - t1
    assert dt_eof < 0.25, f"O(N^2) unclosed container with EOF closer: {dt_eof:.3f}s"
    assert "ok_tail" in out_eof

    # 2. Unclosed quote inside unclosed container MUST NOT swallow subsequent lines
    lines = ['token={"a": "synth_trunc_secret'] + [
        f"INFO healthy_line_{idx}" for idx in range(1, 20)
    ] + ['INFO later_closer: "}']
    buf = "\n".join(lines)
    scrubbed = _scrub.scrub_pii_text(buf)
    assert "synth_trunc_secret" not in scrubbed
    assert len(scrubbed.splitlines()) == 21
    assert "healthy_line_19" in scrubbed

    # End-to-end read_bounded_log_tail on 800 unclosed lines stays fast & intact
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / "bridge.log").write_text(
        ("2026-12-13 INFO app: token={unclosed_trunc\n" * 800) + "2026-12-13 INFO app: tail_ok\n",
        encoding="utf-8",
    )
    t2 = time.perf_counter()
    tail = _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=400)
    dt_tail = time.perf_counter() - t2
    assert dt_tail < 0.35, f"read_bounded_log_tail O(N^2) blowup: {dt_tail:.3f}s"
    assert tail and "tail_ok" in tail[-1]
