"""Stage 2A P41B_DOCTOR_PII Round 21 adversarial regression & scaling tests."""

from __future__ import annotations

import json
import logging
import os
import pathlib
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r21_sec_005_006_json_dict_keys_all_15_pii_classes() -> None:
    prev_user = os.environ.get("USERNAME")
    prev_host = os.environ.get("COMPUTERNAME")
    os.environ["USERNAME"] = "SynthUserKey99"
    os.environ["COMPUTERNAME"] = "SYNTH-HOST-KEY99"
    _scrub._IDENTITY_CACHE = None
    try:
        assert _assert_json_dict_keys_all_15_pii_classes() is True
    finally:
        if prev_user is None:
            os.environ.pop("USERNAME", None)
        else:
            os.environ["USERNAME"] = prev_user
        if prev_host is None:
            os.environ.pop("COMPUTERNAME", None)
        else:
            os.environ["COMPUTERNAME"] = prev_host
        _scrub._IDENTITY_CACHE = None


def _assert_json_dict_keys_all_15_pii_classes() -> bool:

    key_cases: list[tuple[str, str]] = [
        ("D:/AlicePrivate/wallet/keys.txt", "AlicePrivate"),
        ("c:/users/alice_low/secret.txt", "alice_low"),
        ("~/AliceHome/id_rsa", "AliceHome"),
        ("%USERPROFILE%/secret.txt", "USERPROFILE"),
        ("192.168.1.55", "192.168.1.55"),
        ("fe80::1234:5678", "1234:5678"),
        ("aa:bb:cc:dd:ee:ff", "dd:ee:ff"),
        ("{0.0.0.00000000}.{11111111-2222-3333-4444-555555555555}", "11111111-2222"),
        ("USB#VID_054C&PID_0CE6#synth_ser_999", "synth_ser_999"),
        ("BTHENUM#DEV_aabbccddeeff", "aabbccddeeff"),
        ("ghp_SecretToken99999", "SecretToken99999"),
        ("Bearer synth_key_bearer_999", "synth_key_bearer_999"),
        ("Authorization: Basic dXNlcjpwYXNzOTk=", "dXNlcjpwYXNzOTk"),
        ("SynthUserKey99", "SynthUserKey99"),
        ("SYNTH-HOST-KEY99", "SYNTH-HOST-KEY99"),
    ]
    for raw_k, forbidden in key_cases:
        payload = json.dumps({raw_k: "ok", "keep": True})
        out_pii = _scrub.scrub_pii_text(payload)
        assert forbidden not in out_pii, f"scrub_pii_text leaked key {raw_k!r}: {out_pii!r}"
        assert json.loads(out_pii)["keep"] is True
        out_url = _fs_primitives.scrub_url_secrets(payload, max_len=1000)
        assert forbidden not in out_url, f"scrub_url_secrets leaked key {raw_k!r}: {out_url!r}"
        assert json.loads(out_url)["keep"] is True

    # Relative URL query secret in JSON key + extra_secrets with quote in key
    rel_payload = json.dumps({"/api/dl?sig=synth_key_qs_999": "Forbidden", "ok": True})
    rel_out = _fs_primitives.scrub_url_secrets(rel_payload, max_len=500)
    assert "synth_key_qs_999" not in rel_out
    assert json.loads(rel_out).get("/api/dl") == "Forbidden"

    q_payload = json.dumps({'a"b_secret': "val_hidden", "ok": True})
    q_out = _fs_primitives.scrub_url_secrets(
        q_payload, extra_secrets=['a"b_secret'], max_len=500
    )
    assert "b_secret" not in q_out and "val_hidden" not in q_out
    assert json.loads(q_out)["ok"] is True

    # End-to-end export bundle & support bundle with forward-slash path in JSON dict key
    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="DOC_KEY_TEST",
                title="Key check",
                level="warn",
                summary=json.dumps({"D:/AlicePrivate/a.txt": "seen", "ok": True}),
                details={"note": json.dumps({"192.168.1.55": "ip"})},
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep, app_version="1.0.0", os_build=22631
    )
    assert "AlicePrivate" not in str(bundle["markdown"])
    assert "AlicePrivate" not in json.dumps(bundle["json"])
    assert "192.168.1.55" not in json.dumps(bundle["json"])
    support = report_export.build_support_bundle(
        rep, app_version="1.0.0", os_build=22631
    )
    dumped_sup = json.dumps(support)
    assert "AlicePrivate" not in dumped_sup and "192.168.1.55" not in dumped_sup
    return True


def test_p41b_r21_sec_003_005_single_quote_and_multiline_hdr_and_colon_embed() -> None:
    # 1. Single-quoted secret/MAC KVs and URLs MUST NOT bypass scrubbing via embedded JSON
    sq_cases: list[tuple[str, str]] = [
        ("api_key='{\"k\": \"synth_sq_secret_999\"}'", "synth_sq_secret_999"),
        ("password='[\"synth_sq_pwd_999\"]'", "synth_sq_pwd_999"),
        ("mac='{\"a\": \"aabbccddeeff\"}'", "aabbccddeeff"),
        ("serial # '{\"k\": \"synth_sn_sq_999\"}'", "synth_sn_sq_999"),
        ("api_key:\n{\"k\": \"synth_ml_secret_999\"}", "synth_ml_secret_999"),
        (
            'ok\nCookie: a=1; prefs={"sid": "synth_ml_cook"}; csrf=synth_tail_csrf',
            "synth_ml_cook",
        ),
        (
            'ok\nCookie: a=1; prefs={"sid": "synth_ml_cook"}; csrf=synth_tail_csrf',
            "synth_tail_csrf",
        ),
        ("ok\nAuthorization: Basic tok1 {\"k\": \"synth_ml_auth\"} tail_auth_999", "tail_auth_999"),
    ]
    for raw, bad in sq_cases:
        assert bad not in _scrub.scrub_pii_text(raw), f"pii leaked {bad!r} from {raw!r}"
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=500), (
            f"url leaked {bad!r} from {raw!r}"
        )

    url_sq_cases: list[tuple[str, str]] = [
        ("https://ex.test/p?payload='{\"a\":\"1\"}'&sig=synth_sq_url_999", "synth_sq_url_999"),
        ("https://ex.test/p?x='{\"a\":\"1\"}'#frag_sq_url_999", "frag_sq_url_999"),
        ("https://alice:pa'{\"a\":\"1\"}'ss@ex.test/p", "alice"),
        ("https://ex.test/p#{\"k\":\"synth_frag_999\"}", "synth_frag_999"),
    ]
    for raw, bad in url_sq_cases:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        assert bad not in out, f"url leaked {bad!r}: {out!r}"

    # 2. _ScrubFormatter colon-space log lines, log({...}), trailing . ] } ! ?, and 200-line logs
    inner_arr = json.dumps(["prim", json.dumps({"h": "Authorization: Basic dXNlcjpwYXNzOTk="})])
    for line in (
        f"2026-12-13 12:00:00 INFO dualsense_bridge.core: {inner_arr}",
        f"log({inner_arr})",
        f"body: {inner_arr}.",
        f"sent {inner_arr}!",
        f"wrapped [{inner_arr}]",
    ):
        out_u = _fs_primitives.scrub_url_secrets(line, max_len=1000)
        assert "dXNlcjpwYXNzOTk" not in out_u, f"leaked Basic creds in {line!r} -> {out_u!r}"

    # Unicode-escaped secret key in 200-line log with [INFO] prefixes & an earlier truncated line
    lines = [f"[INFO] line {idx} ok" for idx in range(30)]
    lines.append('2026-12-13 [WARNING] dualsense_bridge.core: {"truncated": "unclosed_line')
    lines.append(
        '2026-12-13 [INFO] dualsense_bridge.core: {"\\u0073ecret": "synth_u_200", "ok": true}'
    )
    big_log = "\n".join(lines)
    scrubbed_big = _scrub.scrub_pii_text(big_log)
    assert "synth_u_200" not in scrubbed_big
    last_json = scrubbed_big.splitlines()[-1].split("dualsense_bridge.core: ", 1)[1]
    assert json.loads(last_json)["ok"] is True

    # End-to-end _ScrubFormatter with multiline JSON log + path
    fmt = _diag_log._ScrubFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    rec = logging.LogRecord(
        name="dualsense_bridge.core.engine",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=json.dumps({"log": "line1\nD:\\AlicePrivate\\secret_file.txt", "ok": True}),
        args=(),
        exc_info=None,
    )
    formatted = fmt.format(rec)
    assert "AlicePrivate" not in formatted and "secret_file.txt" not in formatted
    parsed_fmt = json.loads(formatted.split("dualsense_bridge.core.engine: ", 1)[1])
    assert parsed_fmt["ok"] is True and parsed_fmt["log"] == "line1\n<path>"

    # Plain/truncated JSON fallback lookbehinds for D:/, ~/, IPv4, BTH/USB HWID after \n
    for trunc, bad in (
        ('{"log": "a\\nD:/AlicePrivate/secret.txt', "AlicePrivate"),
        ('{"log": "a\\n~/AliceHome/id_rsa', "AliceHome"),
        ('{"log": "a\\n192.168.1.55', "192.168.1.55"),
        ('{"log": "a\\nBTHENUM#DEV_aabbccddeeff', "aabbccddeeff"),
        ('{"log": "a\\nUSB#VID_054C&PID_0CE6#synth_ser_999', "synth_ser_999"),
    ):
        assert bad not in _scrub.scrub_pii_text(trunc), f"truncated fallback leaked {bad!r}"


def test_p41b_r21_sec_003_004_obf_ctrl_single_line_and_cjk_closers() -> None:
    # 1. Control chars / ANSI / BOM / NUL wrapping JSON MUST NOT survive or bypass scrubbing
    for raw, bad_ctrl in (
        ('\x0b{"token": "synth_vt_999"}\x0c', ("\x0b", "\x0c")),
        ('\u2028{"token": "synth_ls_999"}\u2029', ("\u2028", "\u2029")),
        ('\x85{"token": "synth_nel_999"}\x85', ("\x85",)),
    ):
        out = _scrub.scrub_pii_text(raw)
        assert "synth_" not in out
        for ch in bad_ctrl:
            assert ch not in out, f"raw control {ch!r} survived in {out!r}"

    ansi_j = '\x1b[31m{"log": "a\\nD:\\\\AlicePrivate\\\\secret.txt", "ok": true}\x1b[0m'
    out_ansi = _scrub.scrub_pii_text(ansi_j)
    assert "AlicePrivate" not in out_ansi and "secret.txt" not in out_ansi
    assert json.loads(out_ansi)["ok"] is True

    bom_j = '\ufeff{"token": "synth_bom_999", "ok": true}\x00'
    out_bom = _scrub.scrub_pii_text(bom_j)
    assert "synth_bom_999" not in out_bom and "\ufeff" not in out_bom and "\x00" not in out_bom

    # 2. Obfuscated KV keys, headers, and vertical-tab URL query splits
    for raw, bad in (
        ('api\u200b_key={"k": "synth_zw_kv_secret_999"}', "synth_zw_kv_secret_999"),
        ('sec\x1b[31mret={"k": "synth_ansi_kv_999"}', "synth_ansi_kv_999"),
        ('Authori\u200bzation: Basic tok1 {"k": "v"} synth_after_auth_999', "synth_after_auth_999"),
        ('Coo\u200bkie: a=1 {"k": "v"} session_id=synth_zw_cookie_999', "synth_zw_cookie_999"),
    ):
        assert bad not in _scrub.scrub_pii_text(raw), f"pii leaked {bad!r}"
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=500), f"url leaked {bad!r}"

    vt_url = 'GET https://ex.test/p?a=1\x0b{"k":"v"};sig=synth_semi_leak_999'
    assert "synth_semi_leak_999" not in _fs_primitives.scrub_url_secrets(vt_url, max_len=500)

    # 3. scrub_url_secrets MUST return single-line output (no raw \r\n\t) on embedded & pretty JSON
    emb_nl = 'prefix\r\n\t{"a": "https://ex.test/p?sig=synth_1"}'
    out_emb = _fs_primitives.scrub_url_secrets(emb_nl, max_len=500)
    assert "synth_1" not in out_emb
    assert "\r" not in out_emb and "\n" not in out_emb and "\t" not in out_emb

    pretty_j = json.dumps({"url": "https://ex.test/p?sig=synth_2", "ok": True}, indent=2)
    out_pretty = _fs_primitives.scrub_url_secrets(pretty_j, max_len=500)
    assert "synth_2" not in out_pretty
    assert "\r" not in out_pretty and "\n" not in out_pretty and "\t" not in out_pretty
    assert json.loads(out_pretty)["ok"] is True

    # 4. CJK closing quote immediately followed by non-space text preserves trailing prose
    cjk_out = _fs_primitives.scrub_url_secrets("「https://ex.test/p?sig=synth_cjk」done")
    assert "synth_cjk" not in cjk_out and "」done" in cjk_out


def test_p41b_r21_sec_005_bug_010_mac_json_parity_and_strict_rfc8259_float() -> None:
    # 1. Overflow float 1e500 MUST NOT emit non-RFC8259 Infinity in either scrubber
    inf_j = '{"x": 1e500, "token": "synth_tok_123"}'
    out_pii = _scrub.scrub_pii_text(inf_j)
    out_url = _fs_primitives.scrub_url_secrets(inf_j, max_len=500)
    for out in (out_pii, out_url):
        assert "Infinity" not in out and "synth_tok_123" not in out
        assert "1e500" in out

    # 2. All MAC value variants under bt_mac / bt_macs / mac MUST be redacted
    mac_cases: list[tuple[str, str]] = [
        ('{"bt_mac": "AABBCCDDEEFF (Controller 1)", "ok": true}', "AABBCCDDEEFF"),
        ('{"mac": "aabbccddeeff (DualSense)", "ok": true}', "aabbccddeeff"),
        ('{"bt_mac": "0x112233445566 (primary)", "ok": true}', "112233445566"),
        ('{"bt_mac": "00:11:22:33:44:55 and aabbccddeeff", "ok": true}', "aabbccddeeff"),
        ('{"bt_mac": "aa:bb:cc:dd:ee", "ok": true}', "aa:bb:cc:dd:ee"),
        ('{"bt_macs": 1.23456789012e11, "ok": true}', "1.23456789012"),
        ('{"bt_mac": 12345678, "ok": true}', "12345678"),
    ]
    for raw, bad in mac_cases:
        out = _scrub.scrub_pii_text(raw)
        assert bad not in out, f"MAC value leaked {bad!r} in {out!r}"
        assert json.loads(out)["ok"] is True


def test_p41b_r21_bug_055_unclosed_kv_container_preserves_subsequent_log_lines(
    tmp_path: pathlib.Path,
) -> None:
    log_lines = ["2026-12-13 INFO app: token={unclosed_truncated_secret_999"] + [
        f"2026-12-13 INFO app: healthy_record_{idx}" for idx in range(1, 50)
    ]
    buf = "\n".join(log_lines)
    scrubbed = _scrub.scrub_pii_text(buf)
    assert "unclosed_truncated_secret_999" not in scrubbed
    out_lines = scrubbed.splitlines()
    assert len(out_lines) == 50
    assert "healthy_record_49" in out_lines[-1]

    # Also verify via read_bounded_log_tail
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "bridge.log"
    log_file.write_text(buf + "\n", encoding="utf-8")
    tail = _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=60)
    assert len(tail) == 50
    assert "unclosed_truncated_secret_999" not in "\n".join(tail)
    assert "healthy_record_49" in tail[-1]

    # Closed multi-line container is STILL fully redacted
    ml_closed = 'token={\n  "secret": "synth_ml_closed_999"\n}\nkeep_after_closed'
    out_closed = _scrub.scrub_pii_text(ml_closed)
    assert "synth_ml_closed_999" not in out_closed and "keep_after_closed" in out_closed


def test_p41b_r21_perf_002_linear_embed_guard_and_kv_quote_scanning() -> None:
    # 1. '={' * 8000 + '"' MUST NOT trigger O(N^2) backward scan in _can_start_embedded_json
    eq_payload = "={" * 8000 + '"'
    t0 = time.perf_counter()
    _scrub.scrub_pii_text(eq_payload)
    dt_eq = time.perf_counter() - t0
    assert dt_eq < 0.25, f"O(N^2) embed guard regression on '={{'*8000: {dt_eq:.3f}s"

    # 2. 400 escaped-quote KV matches + 800k safe 'z' MUST NOT slice O(N^2) line_rest
    kv_payload = ('token="a\\" x="1" ' * 400) + ("z" * 800_000)
    t1 = time.perf_counter()
    _scrub.scrub_pii_text(kv_payload)
    dt_kv = time.perf_counter() - t1
    assert dt_kv < 0.25, f"O(N^2) line slicing regression in _is_opening_kv_quote: {dt_kv:.3f}s"

    # 3. Deep/unclosed JSON-like opens MUST stay strictly O(N)
    for bad_open in ('{"a":' * 2000 + '"', "[" * 10_000 + '"'):
        t2 = time.perf_counter()
        _scrub.scrub_pii_text(bad_open)
        dt_open = time.perf_counter() - t2
        assert dt_open < 0.25, f"O(N^2) unclosed JSON open regression: {dt_open:.3f}s"
