"""Stage 2A P41B_DOCTOR_PII Round 23 adversarial regression, O(N) & UX tests (zero mocks)."""

from __future__ import annotations

import json
import logging
import pathlib
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r23_sec_005_006_search_prefix_near_sep_long_buffer_no_truncation() -> None:
    pad = "2026-12-13 INFO dualsense_bridge.core: healthy_status_ok " * 12
    cases: list[tuple[str, str]] = [
        (pad + 'INFO: "serial_number": "synth_sn_long_1"', "synth_sn_long_1"),
        (pad + 'INFO: "client_secret": "synth_cs_long_2"', "synth_cs_long_2"),
        (pad + 'INFO: "refresh_token": "synth_rt_long_3"', "synth_rt_long_3"),
        (pad + 'INFO: "Authorization": "Basic synth_au_long_4"', "synth_au_long_4"),
        (pad + "INFO: client_secret_1: synth_uq_long_5", "synth_uq_long_5"),
        (pad + 'INFO: "access_token":   "synth_ws_long_6"', "synth_ws_long_6"),
    ]
    for raw, bad in cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=4000)
        assert bad not in out_p, f"pii leaked {bad!r} in long buffer"
        assert bad not in out_u, f"url leaked {bad!r} in long buffer"


def test_p41b_r23_sec_005_006_dualsense_hwid_and_escaped_quotes_preserve_json() -> None:
    fmt = _diag_log._ScrubFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    json_payloads: list[tuple[dict[str, object], tuple[str, ...]]] = [
        (
            {
                "usb": r"USB\VID_054C&PID_0CE6\synth_e2e_usb_999",
                "hid": r"HID\VID_054C&PID_0CE6&MI_03\7&abcdef12&0&0000",
                "bth": r"BTHENUM\DEV_AABBCCDDEEFF\8&123456&0&0000",
                "hash_usb": "USB#VID_054C&PID_0CE6#synth_hash_ser_1",
                "bt_mac": 12345678,
                "\u0073ecret": "synth_s2",
                "ok": True,
            },
            (
                "synth_e2e_usb_999", "abcdef12", "AABBCCDDEEFF",
                "synth_hash_ser_1", "12345678", "synth_s2",
            ),
        ),
        (
            {
                "cmd": r'C:\Users\Alice\run.exe --name "Pad 1"',
                "ru": r'C:\Users\Иван\test.exe "параметр"',
                "bt_macs": 123456789012.0,
                "bt_mac": 12345678,
                "ok": True,
            },
            ("Alice", "Иван", "123456789012", "12345678"),
        ),
        (
            {
                "h": 'Bearer tok"en',
                "bq": 'Bearer "synth_bearer_q_99"',
                "m": 'token=abc"def',
                "unclosed_sq": r"open 'C:\Users\Alice\a.txt",
                "important_status": "healthy'",
                "unclosed_br": "token={unclosed_x",
                "status": "healthy_tail",
                "bt_mac": 12345678,
                "ok": True,
            },
            ("synth_bearer_q_99", "Alice", "unclosed_x", "12345678"),
        ),
    ]
    for obj, forbidden in json_payloads:
        raw_j = json.dumps(obj, ensure_ascii=False)
        # Also inject literal \u0073ecret JSON-escaped key
        raw_j = raw_j.replace('"secret":', r'"\u0073ecret":')
        rec = logging.LogRecord(
            name="dualsense_bridge.core.engine",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg=raw_j,
            args=(),
            exc_info=None,
        )
        formatted = fmt.format(rec)
        for bad in forbidden:
            assert bad not in formatted, f"formatter leaked {bad!r}: {formatted!r}"
        parsed = json.loads(formatted.split("dualsense_bridge.core.engine: ", 1)[1])
        assert parsed["ok"] is True
        if "important_status" in obj:
            assert parsed["important_status"] == "healthy'"
            assert parsed["status"] == "healthy_tail"
        out_u = _fs_primitives.scrub_url_secrets("INFO: " + raw_j, max_len=4000)
        for bad in forbidden:
            assert bad not in out_u, f"url leaked {bad!r}: {out_u!r}"

    # Plain quoted Bearer token and raw double-escaped PnP IDs outside JSON
    assert "synth_bearer_plain_99" not in _scrub.scrub_pii_text(
        'log: Bearer "synth_bearer_plain_99"'
    )
    assert "synth_ser_raw" not in _scrub.scrub_pii_text(r"USB\\VID_054C&PID_0CE6\\synth_ser_raw")
    assert "synth_hid_raw" not in _scrub.scrub_pii_text(r"HID\\VID_054C&PID_0CE6\\synth_hid_raw")


def test_p41b_r23_sec_003_004_005_ansi_terminators_multiline_and_url_userinfo() -> None:
    # 1. Non-m CSI/OSC ANSI terminators wrapping top-level & nested JSON
    for suffix in ("\x1b[K", "\x1b[0K", "\x1b[2J", "\x1b[?25h", "\x1b]0;title\x1b\\"):
        raw = (
            '\x1b[31m{"cmd": "C:\\\\Users\\\\Alice\\\\a.exe --x \\"y\\"", '
            '"\\u0073ecret": "synth_ansi_k_999", "bt_mac": 12345678}'
            + suffix
        )
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for out in (out_p, out_u):
            assert "synth_ansi_k_999" not in out and "12345678" not in out and "Alice" not in out
        nested = json.dumps({"inner": raw})
        assert "synth_ansi_k_999" not in _scrub.scrub_pii_text(nested)
        assert "synth_ansi_k_999" not in _fs_primitives.scrub_url_secrets(nested, max_len=1000)

    # 2. Multiline quoted headers/KVs, unquoted header newline container, & CRLF/LF paren containers
    ml_cases: list[tuple[str, str]] = [
        ('"Authorization":\nBasic synth_auth_nl_1', "synth_auth_nl_1"),
        ('"Cookie":\nsession_id=synth_ck_nl_2', "synth_ck_nl_2"),
        ('"api_key":\nsynth_nl_ak_999', "synth_nl_ak_999"),
        ('Authorization:\n{"jwt": "synth_raw_auth_nl_999"}', "synth_raw_auth_nl_999"),
        ('api_key:\r\n("synth_crlf_paren_999")', "synth_crlf_paren_999"),
        ('api_key:\n("synth_lf_paren_999")', "synth_lf_paren_999"),
        ('bt_mac:\r\n("aabbccddeeff")', "aabbccddeeff"),
    ]
    for raw, bad in ml_cases:
        assert bad not in _scrub.scrub_pii_text(raw), f"pii leaked {bad!r} from {raw!r}"
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=1000), (
            f"url leaked {bad!r} from {raw!r}"
        )

    # 3. Single-quoted JSON inside URL userinfo in scrub_pii_text too
    sq_ui = "GET https://alice_sq_priv:p'{\"k\":\"v\"}'w@ex.test/p"
    assert "alice_sq_priv" not in _scrub.scrub_pii_text(sq_ui)
    assert "alice_sq_priv" not in _fs_primitives.scrub_url_secrets(sq_ui, max_len=500)


def test_p41b_r23_sec_005_perf_002_bug_055_zero_fail_open_budget_and_depth(
    tmp_path: pathlib.Path,
) -> None:
    # 1. Bracket flood prefix MUST NOT exhaust budget and fail open on later embedded JSON
    flood = (
        ("[" * 25)
        + '"x"'
        + ("," * 100)
        + ("1" * 100)
        + '!\n2026-12-13 INFO app: {"\\u0073ecret": "synth_budget_999", "ok": true}'
    )
    t0 = time.perf_counter()
    out_flood_p = _scrub.scrub_pii_text(flood)
    out_flood_u = _fs_primitives.scrub_url_secrets(flood, max_len=2000)
    dt_flood = time.perf_counter() - t0
    assert dt_flood < 0.25, f"bracket flood slow: {dt_flood:.3f}s"
    assert "synth_budget_999" not in out_flood_p and "synth_budget_999" not in out_flood_u

    # 2. Truncated unclosed containers + 300 lines MUST NOT fail open on later closed multiline
    lines = ["2026-12-13 INFO app: token={unclosed_trunc"] * 8
    lines.extend(f"2026-12-13 INFO app: healthy_record_{idx}" for idx in range(300))
    lines.append('2026-12-13 INFO app: api_key={\n  "raw": "synth_budget_leak_999"\n}')
    lines.append('2026-12-13 INFO app: "Authorization": {\n  "jwt": "synth_auth_budget_999"\n}')
    # Deeply nested (>32) closed multiline secret container
    lines.append("api_key=" + ("[" * 40) + '\n"synth_deep_ml_999"\n' + ("]" * 40))
    log_text = "\n".join(lines) + "\n"

    t1 = time.perf_counter()
    out_log = _scrub.scrub_pii_text(log_text)
    dt_log = time.perf_counter() - t1
    assert dt_log < 0.35, f"mixed unclosed/closed log slow: {dt_log:.3f}s"
    for bad in ("synth_budget_leak_999", "synth_auth_budget_999", "synth_deep_ml_999"):
        assert bad not in out_log, f"fail-open leaked {bad!r}"
    assert "healthy_record_299" in out_log

    # Also check sentinel-collision & extra_secrets overlap NEVER loops or leaks
    col = 'prefix {__dsbjs0__0z} {"\\u0073ecret": "synth_col_1", "ok": true}'
    out_c = _scrub.scrub_pii_text(col)
    assert "{__dsbjs0__0z}" in out_c and "synth_col_1" not in out_c
    out_es = _fs_primitives.scrub_url_secrets(
        'prefix {"\\u0073ecret": "synth_es_1", "ok": true}',
        extra_secrets=["__dsbjs", "__dsbjs0__", "q8v38"],
        max_len=500,
    )
    assert "synth_es_1" not in out_es and '"ok": true' in out_es

    # Also verify via read_bounded_log_tail
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / "bridge.log").write_text(log_text, encoding="utf-8")
    tail = "\n".join(_diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=400))
    for bad in ("synth_budget_leak_999", "synth_auth_budget_999", "synth_deep_ml_999"):
        assert bad not in tail


def test_p41b_r23_sec_005_localized_path_delimiters_and_markdown_table_hygiene() -> None:
    # 1. Russian guillemets, Markdown backticks, and CJK brackets preserve trailing user message
    ru = r"Ошибка: файл «C:\Users\Иван\Документы\отчёт.txt» не найден в каталоге."
    out_ru = _scrub.scrub_pii_text(ru)
    assert "Иван" not in out_ru and "отчёт.txt" not in out_ru
    assert "» не найден в каталоге." in out_ru

    bt = r"Проверьте файл `C:\Users\Иван\config.json` и перезапустите приложение."
    out_bt = _scrub.scrub_pii_text(bt)
    assert "Иван" not in out_bt and "config.json" not in out_bt
    assert "`<path>` и перезапустите приложение." in out_bt

    cjk = r"Файл 「C:\Users\Alice\doc.txt」 повреждён."
    out_cjk = _scrub.scrub_pii_text(cjk)
    assert "Alice" not in out_cjk and "doc.txt" not in out_cjk
    assert "」 повреждён." in out_cjk

    # 2. Markdown report_export: no empty `` for empty code, no \| inside backticks in bullets
    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(code="", title="Empty code", level="info", summary="ok"),
            DiagnosticItem(
                code="A|B",
                title="Pipe code",
                level="warn",
                summary="Check pipe",
                recommendation=r"Open `C:\Users\Иван\config.json` and retry | fallback.",
            ),
        ),
    )
    md = str(
        report_export.build_doctor_export_bundle(
            rep, app_version="1.0.0", os_build=22631
        )["markdown"]
    )
    assert "``" not in md
    actions_sec = md.split("### Recommended Actions", 1)[1]
    assert "`A\\|B`" not in actions_sec and "**`A|B`:**" in actions_sec
    assert "Иван" not in md and "and retry | fallback." in actions_sec
