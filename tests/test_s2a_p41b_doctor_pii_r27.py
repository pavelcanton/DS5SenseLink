"""Stage 2A P41B_DOCTOR_PII Round 27 adversarial regression, O(N) & UX tests (zero mocks)."""

from __future__ import annotations

import json
import os
import pathlib
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r27_bug_010_sec_005_compressed_depth_no_recursion_error_or_overlap_leak(
    tmp_path: pathlib.Path,
) -> None:
    # 1. Compressed '[' run inside outer JSON object/array MUST NOT crash with RecursionError
    deep_obj = 'INFO: {"a":' + ("[" * 1200) + "1" + ("]" * 1200) + "}"
    deep_arr = "LOG: [" + ("[" * 1500) + '{"k":"v"}' + ("]" * 1500) + ', "s"]'
    for payload in (deep_obj, deep_arr):
        out_p = _scrub.scrub_pii_text(payload)
        out_u = _fs_primitives.scrub_url_secrets(payload, max_len=2000)
        assert isinstance(out_p, str) and isinstance(out_u, str)

    # Also through read_bounded_log_tail (which feeds GET /api/doctor/bundle)
    log_dir = tmp_path / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / "bridge.log").write_text(deep_obj + "\nINFO ok_tail\n", encoding="utf-8")
    tail = _diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=50)
    assert tail and "ok_tail" in tail[-1]

    # 2. Depth 36-41 compressed '[' run beside unicode-escaped secret MUST NOT overlap or leak
    overlap_cases: list[tuple[str, str]] = [
        (
            'INFO: {"a":'
            + ("[" * 36)
            + '"x"'
            + ("]" * 36)
            + ', "\\u0073ecret": "synth_overlap_q_36"}',
            "synth_overlap_q_36",
        ),
        (
            'LOG: {"a": ['
            + ("[" * 40)
            + '{"k": "1"}'
            + ("]" * 40)
            + '], "\\u0073ecret": "synth_leak_b3"}',
            "synth_leak_b3",
        ),
    ]
    for raw, bad in overlap_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        assert bad not in out_p, f"pii overlap leaked {bad!r}: {out_p!r}"
        assert bad not in out_u, f"url overlap leaked {bad!r}: {out_u!r}"


def test_p41b_r27_sec_004_005_sec_006_rewind_adjacent_json_and_raw_tab_lf_json() -> None:
    # 1. str_open preservation, adjacent string-then-brace, and equal-floor rewind
    rewind_cases: list[tuple[str, str]] = [
        (
            'INFO: [1, "unclosed {":": "val", "\\u0073ecret": "synth_colon_leak"}',
            "synth_colon_leak",
        ),
        (
            'INFO: [1, "unclosed {" ": "val", "\\u0073ecret": "synth_space_leak"}',
            "synth_space_leak",
        ),
        (
            'INFO: [1, "unclosed {",": "val", "\\u0073ecret": "synth_comma_leak"}',
            "synth_comma_leak",
        ),
        ('{"a": "prefix"{"\\u0073ecret": "synth_leak_a2"}}', "synth_leak_a2"),
        ('["x"{"\\u0073ecret": "synth_leak_a3"}]', "synth_leak_a3"),
        ('{"a": "x" {"\\u0073ecret": "synth_leak_a4"}}', "synth_leak_a4"),
        ('{"a": "x{"{"\\u0073ecret": "synth_leak_a"}"}', "synth_leak_a"),
        (
            'INFO: {"msg": "ok"} ["note" {"\\u006d\\u0061\\u0063": "aabbccddeeff"}]',
            "aabbccddeeff",
        ),
    ]
    for raw, bad in rewind_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        assert bad not in out_p, f"pii leaked {bad!r}: {out_p!r}"
        assert bad not in out_u, f"url leaked {bad!r}: {out_u!r}"

    # 2. Raw TAB / LF inside top-level, embedded, nested JSON, and Markdown _md_cell
    ctrl_cases: list[tuple[str, str]] = [
        ('{"\\u0073ecret": "synth_tab_top\tmore"}', "synth_tab_top"),
        ('INFO: {"\\u0073ecret": "synth_tab_emb\tmore"}', "synth_tab_emb"),
        (
            json.dumps({"msg": 'INFO: {"\\u0073ecret": "synth_inner_lf\nmore"}'}),
            "synth_inner_lf",
        ),
        (
            json.dumps({"msg": 'INFO: {"\\u0073ecret": "synth_inner_tab\tmore"}'}),
            "synth_inner_tab",
        ),
    ]
    for raw, bad in ctrl_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        assert bad not in out_p, f"pii leaked {bad!r}: {out_p!r}"
        assert bad not in out_u, f"url leaked {bad!r}: {out_u!r}"

    # Markdown table cell flattens & scrubs raw LF/TAB unicode-escaped JSON secrets
    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="TAB_LF",
                title="TabLf",
                level="warn",
                summary='INFO: {"\\u0073ecret": "synth_md_lf\nmore"}',
                recommendation="Check logs",
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(rep, app_version="0.8.2", os_build=22631)
    md = str(bundle["markdown"])
    assert "synth_md_lf" not in md and "### Recommended Actions" in md

    # Valid DiagnosticLevel enum literals survive USERNAME='Warn' collision
    prev_user = os.environ.get("USERNAME")
    os.environ["USERNAME"] = "Warn"
    try:
        d_out = rep.to_dict()
        items_out = d_out["items"]
        assert isinstance(items_out, list) and items_out[0]["level"] == "warn"
    finally:
        if prev_user is None:
            os.environ.pop("USERNAME", None)
        else:
            os.environ["USERNAME"] = prev_user


def test_p41b_r27_sec_003_005_wrapped_quoted_csv_urls_and_relative_csv_and_nits() -> None:
    # 1. Wrapped URL + punctuated/KV/bracketed/mailto/nested/multi-field CSV emails
    wrapped_cases: list[tuple[str, str, str]] = [
        (
            "(https://example.com),alice@private-corp.internal.",
            "(https://example.com),<email>.",
            "private-corp.internal",
        ),
        (
            "[https://example.com],mail=alice@private-corp.internal",
            "[https://example.com],mail=<email>",
            "private-corp.internal",
        ),
        (
            "[https://example.com],[alice@private-corp.internal]",
            "[https://example.com],[<email>]",
            "private-corp.internal",
        ),
        (
            "[https://example.com],mailto:alice@private-corp.internal",
            "[https://example.com],mailto:<email>",
            "private-corp.internal",
        ),
        (
            "(https://example.com),(alice@private-corp.internal)",
            "(https://example.com),(<email>)",
            "private-corp.internal",
        ),
        (
            "[https://example.com],<alice@private-corp.internal>",
            "[https://example.com],<<email>>",
            "private-corp.internal",
        ),
        (
            "((https://example.com),alice_priv@private-corp.internal)",
            "((https://example.com),<email>)",
            "private-corp.internal",
        ),
        (
            "[[https://example.com],alice_priv@private-corp.internal]",
            "[[https://example.com],<email>]",
            "private-corp.internal",
        ),
        (
            "(https://example.com),foo=bar,alice_priv@private-corp.internal",
            "(https://example.com),foo=bar,<email>",
            "private-corp.internal",
        ),
        (
            '"https://example.com",alice@private-corp.internal',
            '"https://example.com",<email>',
            "private-corp.internal",
        ),
        (
            '"https://example.com";alice@private-corp.internal',
            '"https://example.com";<email>',
            "private-corp.internal",
        ),
    ]
    for raw, expect, forbidden in wrapped_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        assert out_p == expect and forbidden not in out_p, f"pii {raw!r} -> {out_p!r}"
        assert out_u == expect and forbidden not in out_u, f"url {raw!r} -> {out_u!r}"

    # 2. Double-quoted CSV URL with query + status, Russian prose wrapped URL, and relative CSV URL
    assert (
        _fs_primitives.scrub_url_secrets('"https://example.com/a?x=1",status=ok', max_len=500)
        == '"https://example.com/a",status=ok'
    )
    out_ru_u = _fs_primitives.scrub_url_secrets(
        "См. (https://example.com/guide?token=abc),alice@private-corp.internal.", max_len=500
    )
    assert out_ru_u == "См. (https://example.com/guide),<email>."
    out_rel = _fs_primitives.scrub_url_secrets(
        "[https://example.com/a?k=1],/b?rawsecret_tail_999", max_len=500
    )
    assert out_rel == "[https://example.com/a],/b" and "rawsecret_tail_999" not in out_rel

    # Email with query param after bracketed URL
    out_eq = _fs_primitives.scrub_url_secrets(
        "[https://example.com],alice@corp.test?tok=synth_tok_5", max_len=500
    )
    assert "example.com" in out_eq and "corp.test" not in out_eq and "synth_tok_5" not in out_eq

    # 3. Path punctuation ergonomics nit ('. ' and em-dash ' — ')
    assert (
        _scrub.scrub_pii_text(r"Путь C:\Users\Иван\Папка. Повторите попытку.")
        == "Путь <path>. Повторите попытку."
    )
    assert (
        _scrub.scrub_pii_text(r"Ошибка доступа к C:\Users\Иван\Desktop — проверьте права.")
        == "Ошибка доступа к <path> — проверьте права."
    )


def test_p41b_r27_perf_002_wrapped_csv_urls_and_nonfinite_suffix_linear() -> None:
    # 1. 4000 comma-separated wrapped URLs without whitespace stay strictly linear
    csv_4k = ",".join("[https://a.test]" for _ in range(4_000))
    t0 = time.perf_counter()
    out_csv = _fs_primitives.scrub_url_secrets(csv_4k, max_len=100_000)
    dt_csv = time.perf_counter() - t0
    assert dt_csv < 0.65, f"wrapped CSV URLs O(N^2) blowup: {dt_csv * 1000:.1f}ms"
    assert out_csv.startswith("[https://a.test],[https://a.test]")

    # 2. Depth-31 JSON with 1e500f and 1e500. finds token offset on first scan (no 31x rescan)
    for bad_tok in ("1e500f", "1e500."):
        payload = "INFO: " + ("[" * 31) + '{"a":[' + ("1," * 90_000) + f"{bad_tok}]}}" + ("]" * 31)
        t1 = time.perf_counter()
        _ = _scrub.scrub_pii_text(payload)
        dt_tok = time.perf_counter() - t1
        assert dt_tok < 0.85, f"{bad_tok} repeated regex rescan stall: {dt_tok * 1000:.1f}ms"
