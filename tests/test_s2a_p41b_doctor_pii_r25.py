"""Stage 2A P41B_DOCTOR_PII Round 25 adversarial regression, O(N) & UX tests (zero mocks)."""

from __future__ import annotations

import json
import logging
import os
import pathlib
import stat
import time

from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub
from dualsense_bridge.web.http_utils import sanitize_error_message


def test_p41b_r25_perf_002_hwid_guards_deep_json_flat_json_and_cyrillic_linear() -> None:
    # 1. HWID substring pre-checks keep sanitize_error_message well below the 50ms budget
    noisy = "C:\\a " * 10_000
    t0 = time.perf_counter()
    _ = _scrub.scrub_hw_net_and_env_pii(noisy)
    dt_hw = time.perf_counter() - t0
    assert dt_hw < 0.025, f"scrub_hw_net_and_env_pii slow on 50KB backslashes: {dt_hw * 1000:.2f}ms"

    t1 = time.perf_counter()
    _ = sanitize_error_message(noisy)  # type: ignore[arg-type]
    dt_san = time.perf_counter() - t1
    assert dt_san < 0.12, f"sanitize_error_message exceeded 120ms budget: {dt_san * 1000:.2f}ms"

    # Real HWIDs (mixed case) must still scrub cleanly
    assert "synth_bth_9" not in _scrub.scrub_hw_net_and_env_pii(r"bth\dev_synth_bth_9")
    assert "synth_hid_9" not in _scrub.scrub_hw_net_and_env_pii(
        r"hid\vid&0002054c_pid&0ce6\synth_hid_9"
    )
    usb_out = _scrub.scrub_hw_net_and_env_pii(r"usb\VID_054C&PID_0CE6\synth_usb_9")
    assert "VID_054C&PID_0CE6" in usb_out and "synth_usb_9" not in usb_out

    # 2. 200k-deep concentric brackets (<512 KiB) stay strictly linear (zero O(N^2) slicing)
    deep_200k = "INFO: " + ("[" * 200_000) + '{"a":1e500}' + ("]" * 200_000)
    t2 = time.perf_counter()
    _ = _scrub.scrub_pii_text(deep_200k)
    dt_deep = time.perf_counter() - t2
    assert dt_deep < 0.90, f"200k-deep brackets O(N^2) stall: {dt_deep * 1000:.1f}ms"

    # 3. Depth-32 x 400KB trailing-comma and 1e500 inner errors skip redundant parses
    mal_tcomma = "INFO: " + ("[" * 32) + '{"a":[' + ("1," * 100_000) + "]}" + ("]" * 32)
    t3 = time.perf_counter()
    _ = _scrub.scrub_pii_text(mal_tcomma)
    dt_tc = time.perf_counter() - t3
    assert dt_tc < 0.60, f"depth-32 x 400KB trailing-comma stall: {dt_tc * 1000:.1f}ms"

    mal_inf = "INFO: " + ("[" * 32) + '{"a":[' + ("1," * 100_000) + "1e500]}" + ("]" * 32)
    t4 = time.perf_counter()
    _ = _scrub.scrub_pii_text(mal_inf)
    dt_inf = time.perf_counter() - t4
    assert dt_inf < 0.60, f"depth-32 x 400KB 1e500 stall: {dt_inf * 1000:.1f}ms"

    # Valid inner JSON whose start equals parent JSONDecodeError.pos MUST still be scrubbed
    eq_pos_out = _scrub.scrub_pii_text('INFO: {{"\\u0073ecret": "synth_eq_pos_1"}: 1}')
    assert "synth_eq_pos_1" not in eq_pos_out

    # 4. 16,000 flat JSON spans stay strictly linear in mask + restore
    flat_16k = " ".join(['{"a":"1"}'] * 16_000)
    t5 = time.perf_counter()
    out_flat = _scrub.scrub_pii_text(flat_16k)
    dt_flat = time.perf_counter() - t5
    assert dt_flat < 1.20, f"16k flat JSON spans O(N^2) stall: {dt_flat * 1000:.1f}ms"
    assert out_flat.startswith('{"a":"1"}')

    # 5. 200KB clean Cyrillic text skips redundant post-normalization pass
    cyr_200k = "Информация: " + ("тест " * 20_000) + '{"\\u0073ecret": "synth_ru_perf_1"}'
    t6 = time.perf_counter()
    out_cyr = _fs_primitives.scrub_url_secrets(cyr_200k, max_len=250_000)
    dt_cyr = time.perf_counter() - t6
    assert dt_cyr < 0.60, f"200KB Cyrillic scrub_url_secrets stall: {dt_cyr * 1000:.1f}ms"
    assert "synth_ru_perf_1" not in out_cyr


def test_p41b_r25_sec_004_005_bytes_raw_prefixes_stray_quotes_and_mismatched_openers() -> None:
    # 1. Python bytes/raw/f/u single-quoted literals inside containers must not end scan early
    prefix_cases: list[tuple[str, str]] = [
        ("api_key={'raw': b'abc}def', 'x': 'synth_bytes_1'}", "synth_bytes_1"),
        ("api_key={\n  'raw': b'abc}def',\n  'x': 'synth_bytes_2'\n}", "synth_bytes_2"),
        ("api_key={'raw': r'abc}def', 'x': 'synth_raw_3'}", "synth_raw_3"),
        ("api_key={'raw': rb'abc}def', 'x': 'synth_rb_4'}", "synth_rb_4"),
        ("api_key={'raw': br'abc}def', 'x': 'synth_br_5'}", "synth_br_5"),
        ("api_key={'raw': f'abc}def', 'x': 'synth_f_6'}", "synth_f_6"),
        ("bt_mac=(b'foo)bar', 'aabbccddeeff')", "aabbccddeeff"),
    ]
    for raw, bad in prefix_cases:
        assert bad not in _scrub.scrub_pii_text(raw), f"pii leaked {bad!r} in {raw!r}"
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=500), (
            f"url leaked {bad!r} in {raw!r}"
        )

    # 2. Stray inch marks, leading/delimiter apostrophes, Windows trailing-backslash dirs,
    #    syntax-error quotes, inline comment quotes, unclosed inner quotes, and mismatched openers
    stray_cases: list[tuple[str, str]] = [
        ('Monitor 27" api_key=(\n "synth_inch_1",\n "x"\n)', "synth_inch_1"),
        ('Monitor 27" Authorization: {\n \'jwt\': \'synth_inch_2\'\n}', "synth_inch_2"),
        ('Monitor 27" bt_mac={\n \'addr\': \'aabbccddeeff\'\n}', "aabbccddeeff"),
        ('Monitor 27" Bearer (\n "synth_inch_3"\n)', "synth_inch_3"),
        ('Display 27" api_key={"a": "val"\n  "b": "synth_inch_4"\n}', "synth_inch_4"),
        ('Monitor 27\\" \\"api_key\\": {\n \\"k\\": \\"synth_edq_1\\"\n}', "synth_edq_1"),
        ("In the '90s, api_key=(\n 'synth_90s_1',\n 'x'\n)", "synth_90s_1"),
        ("'tis broken, token=[\n 'synth_tis_1'\n]", "synth_tis_1"),
        ("We got 'em api_key={\n 'k': 'synth_em_1'\n}", "synth_em_1"),
        ("'cause it failed api_key={\n 'k': 'synth_cause_1'\n}", "synth_cause_1"),
        (
            'device ("DualSense")\'s api_key={\n \'k\': \'synth_paren_apos_1\'\n}',
            "synth_paren_apos_1",
        ),
        ("`DualSense`'s api_key={\n 'k': 'synth_bt_apos_1'\n}", "synth_bt_apos_1"),
        ("[DualSense]'s api_key={\n 'k': 'synth_br_apos_1'\n}", "synth_br_apos_1"),
        (r'dir="C:\Users\Alice\" api_key={' + "\n 'k': 'synth_win_bs_1'\n}", "synth_win_bs_1"),
        (
            r'dir="C:\Users\Alice\" "Authorization": {' + "\n 'jwt': 'synth_win_bs_2'\n}",
            "synth_win_bs_2",
        ),
        ('err "unclosed: secret={\n \'k\': \'synth_uncl_1\'\n}', "synth_uncl_1"),
        ('SyntaxError: expected " before secret={\n \'k\': \'synth_syn_1\'\n}', "synth_syn_1"),
        ("SyntaxError: unexpected ' before secret={\n 'k': 'synth_syn_2'\n}", "synth_syn_2"),
        ("api_key={ # 'unclosed\n 'k': 'synth_cmt_sq_1'\n}", "synth_cmt_sq_1"),
        ('api_key={"a": "unclosed\n  "b": "synth_unclosed_ml"\n}', "synth_unclosed_ml"),
        ('api_key={\n  foo(bar\n  "k": "synth_unm_1"\n}', "synth_unm_1"),
        ("api_key={foo(bar}\n 'k': 'synth_unm_2'\n}", "synth_unm_2"),
        ('api_key={\n  "a": "synth_unm_3",\n  foo(bar}', "synth_unm_3"),
    ]
    for raw, bad in stray_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        assert bad not in out_p, f"pii leaked {bad!r} in {out_p!r}"
        assert bad not in out_u, f"url leaked {bad!r} in {out_u!r}"

    # 3. _QUOTED_PATH_DQ_RE must not swallow following key after Windows trailing-backslash dir
    win_dir_msg = r'dir="C:\Users\Alice\" error="USB\VID_054C&PID_0CE6 failed"'
    out_wd = _scrub.scrub_pii_text(win_dir_msg)
    assert out_wd == 'dir="<path>" error="USB\\VID_054C&PID_0CE6 failed"'


def test_p41b_r25_sec_003_005_bracketed_url_email_and_nested_padded_extra_secrets() -> None:
    # 1. Compact bracketed/braced/paren URL followed by comma + email preserves host & redacts email
    for raw, expect_host in (
        ("[https://example.com],alice@corp.test", "[https://example.com],<email>"),
        ("{https://example.com},alice@corp.test", "{https://example.com},<email>"),
        ("(https://example.com),alice@corp.test", "(https://example.com),<email>"),
    ):
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        assert out_p == expect_host, f"pii corrupted bracketed URL: {out_p!r}"
        assert out_u == expect_host, f"url corrupted bracketed URL: {out_u!r}"

    cred_brk = "[https://u_secret:p_secret@example.com],alice@corp.test"
    out_cp = _scrub.scrub_pii_text(cred_brk)
    out_cu = _fs_primitives.scrub_url_secrets(cred_brk, max_len=500)
    for out in (out_cp, out_cu):
        assert "example.com" in out and "<email>" in out
        assert "u_secret" not in out and "p_secret" not in out and "corp.test" not in out

    # 2. Nested embedded JSON inside JSON strings forwards extra_secrets cleanly
    nested_json = (
        '{"outer": "prefix {\\"ok\\": true, \\"k\\": \\"synth_v1\\",'
        ' \\"token\\": \\"synth_nested_tok\\"}"}'
    )
    for secs in (["0"], ["0", "dsbjs"], ["z", "q", "w", "m", "x"]):
        out_n = _fs_primitives.scrub_url_secrets(nested_json, extra_secrets=secs, max_len=500)
        parsed = json.loads(out_n)
        assert "__dsbjs" not in out_n and "synth_nested_tok" not in out_n
        assert "ok" in parsed["outer"] and "synth_v1" in parsed["outer"]

    # 3. Whitespace-padded extra_secrets never corrupt embedded JSON into raw sentinel text
    embed = 'INFO: {"ok": true, "msg": "hello", "token": "synth_tok_1"}'
    for secs in ([" 0 "], ["\t0\n"], [" dsbjs "], [" __dsbjs0__ "], [" zqvpm "]):
        out_e = _fs_primitives.scrub_url_secrets(embed, extra_secrets=secs, max_len=500)
        assert "synth_tok_1" not in out_e
        assert '"msg": "hello"' in out_e
        assert "__dsbjs" not in out_e and "<redacted>__" not in out_e

    # 4. Typographic curly single quotes (\u2018 / \u2019) preserve closing quote & trailing prose
    p_sq = _scrub.scrub_pii_text("\u2018C:\\Users\\Alice\\file.txt\u2019 end")
    assert p_sq == "\u2018<path>\u2019 end"
    u_sq = _fs_primitives.scrub_url_secrets(
        "\u2018https://u_sec:p_sec@ex.test/guide?tok=synth_q\u2019 next"
    )
    assert "synth_q" not in u_sq and "u_sec" not in u_sq and "\u2019 next" in u_sq
    kv_sq = _scrub.scrub_pii_text("Ключ \u2018token=synth_curly_sq\u2019 недействителен")
    assert "synth_curly_sq" not in kv_sq and "\u2019 недействителен" in kv_sq


def test_p41b_r25_bug_055_readonly_backup_rollover(tmp_path: pathlib.Path) -> None:
    log_path = tmp_path / "bridge.log"
    bak_path = tmp_path / "bridge.log.1"
    bak_path.write_text("old-backup\n", encoding="utf-8")
    os.chmod(bak_path, stat.S_IREAD)
    handler = _diag_log._RetryRotatingFileHandler(
        log_path, maxBytes=32, backupCount=1, encoding="utf-8"
    )
    try:
        rec = logging.LogRecord(
            "test", logging.INFO, __file__, 1, "hello-rollover-payload", (), None
        )
        handler.emit(rec)
        handler.doRollover()
        assert bak_path.exists()
        assert "hello-rollover-payload" in bak_path.read_text(encoding="utf-8")
    finally:
        handler.close()
        if bak_path.exists():
            os.chmod(bak_path, stat.S_IWRITE | stat.S_IREAD)
