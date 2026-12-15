"""Stage 2A P41B_DOCTOR_PII Round 24 adversarial regression & UX tests (zero mocks)."""

from __future__ import annotations

import json
from typing import Any, cast

from dualsense_bridge.doctor import _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport
from dualsense_bridge.web.http_utils import sanitize_error_message


def test_p41b_r24_sec_005_hw_net_env_pii_preserves_usb_hid_vid_pid() -> None:
    usb = r"Failed to open DualSense USB\VID_054C&PID_0CE6\synth_serial_abc123"
    hid = r"Failed to open DualSense HID\VID_054C&PID_0CE6&MI_03\7&abcdef12&0&0000"
    hsh = "Failed to open DualSense USB#VID_054C&PID_0CE6#synth_serial_abc123"

    for raw, expect_vid, forbidden in (
        (usb, "VID_054C&PID_0CE6", "synth_serial_abc123"),
        (hid, "VID_054C&PID_0CE6&MI_03", "abcdef12"),
        (hsh, "VID_054C&PID_0CE6", "synth_serial_abc123"),
    ):
        out_hw = _scrub.scrub_hw_net_and_env_pii(raw)
        out_http = sanitize_error_message(raw)  # type: ignore[arg-type]
        for out in (out_hw, out_http):
            assert expect_vid in out, f"VID/PID destroyed in {out!r}"
            assert forbidden not in out, f"serial leaked in {out!r}"


def test_p41b_r24_sec_004_005_prose_apostrophes_and_bracket_mismatch_and_url_brackets() -> None:
    # 1. Mid-word apostrophes in localized prose MUST NOT disable multiline container scrubbing
    apostrophe_cases: list[tuple[str, str]] = [
        ("controller's api_key={\n  'k': 'synth_apos_1'\n}", "synth_apos_1"),
        ("can't open secret=(\n  'synth_apos_2',\n  'x'\n)", "synth_apos_2"),
        ("O'Brien bt_mac={\n  'addr': 'aabbccddeeff'\n}", "aabbccddeeff"),
        ("l'appareil token=[\n  'synth_apos_4'\n]", "synth_apos_4"),
    ]
    for raw, bad in apostrophe_cases:
        assert bad not in _scrub.scrub_pii_text(raw), f"pii leaked {bad!r}"
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=500), f"url leaked {bad!r}"

    # 2. Mismatched closers inside same-line containers MUST NOT terminate scanning early
    mm_cases: list[tuple[str, str]] = [
        ("api_key={foo)synth_mm_1}", "synth_mm_1"),
        ('"Authorization": {foo) "jwt": "synth_mm_5"}', "synth_mm_5"),
        ("bt_mac=(foo]aabbccddeeff)", "aabbccddeeff"),
    ]
    for raw, bad in mm_cases:
        assert bad not in _scrub.scrub_pii_text(raw), f"pii leaked {bad!r}"
        assert bad not in _fs_primitives.scrub_url_secrets(raw, max_len=500), f"url leaked {bad!r}"

    # 3. URL userinfo containing ']' MUST be redacted in scrub_pii_text too
    for url_u in (
        'https://alice_arr_u:p["a"]@host.test/api',
        "https://alice_arr_u:p[1]@host.test/api",
    ):
        assert "alice_arr_u" not in _scrub.scrub_pii_text(url_u)
        assert "alice_arr_u" not in _fs_primitives.scrub_url_secrets(url_u, max_len=500)


def test_p41b_r24_sec_003_004_005_obf_embed_inner_malformed_outer_and_deep_indent() -> None:
    # 1. scrub_url_secrets handles ANSI CSI and ZWSP inside embedded JSON objects
    for raw in (
        'INFO: {\x1b[32m"\\u0073ecret": "synth_ansi_1", "bt_mac": 12345678}',
        'INFO: {\u200b"\\u0073ecret": "synth_zw_2", "bt_mac": 12345678}',
    ):
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        assert "synth_" not in out_u and "12345678" not in out_u, f"url leaked: {out_u!r}"

    # 2. Outer malformed/overflow/depth>32 JSON preserves valid inner JSON scrubbing
    inner_cases: list[tuple[str, str]] = [
        (
            'INFO: [{"\\u0070assword": "synth_tcomma_1", "bt_mac": 12345678}, ]',
            "synth_tcomma_1",
        ),
        (
            'INFO: {"x": 1e500, "sub": {"\\u0073ecret": "synth_inf_sub_2", "bt_mac": 12345678}}',
            "synth_inf_sub_2",
        ),
        (
            "INFO: "
            + ("[" * 34)
            + '{"\\u0073ecret": "synth_d34_3", "bt_mac": 12345678}'
            + ("]" * 34),
            "synth_d34_3",
        ),
        # 20-space pretty-printed indentation after '{\n'
        (
            'INFO: {\n' + (" " * 20) + '"\\u0073ecret": "synth_ind20_4", "bt_mac": 12345678\n}',
            "synth_ind20_4",
        ),
    ]
    for raw, bad in inner_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=1000)
        for out in (out_p, out_u):
            assert bad not in out and "12345678" not in out, f"leaked {bad!r} in {out!r}"


def test_p41b_r24_sec_005_006_extra_secrets_sentinel_and_markdown_table_and_nits() -> None:
    # 1. extra_secrets matching placeholder suffix ('0z', '0', '1') MUST NOT corrupt JSON output
    sample = 'INFO: {"ok": true, "msg": "hello"}'
    for sec in ("0z", "0", "1", "dsbjs"):
        out = _fs_primitives.scrub_url_secrets(sample, extra_secrets=[sec], max_len=500)
        assert "__dsbjs" not in out and '"msg": "hello"' in out, f"sentinel corrupted: {out!r}"

    # 2. GFM table code=r'FOO\|BAR' escapes backslash before pipe cleanly (still 4 columns)
    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code=r"FOO\|BAR",
                title="Backslash pipe",
                level="warn",
                summary="ok",
                recommendation="Check pipe | here",
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep,
        app_version="1.0|beta",
        os_build=22631,
        device_meta={"a|b": "ok"},
    )
    md = str(bundle["markdown"])
    assert r"`FOO\\\|BAR`" in md
    assert "`1.0|beta`" in md and "**a|b:**" in md

    # 3. Backtick URL & localized KV closing delimiters preserve trailing prose
    u_bt = _fs_primitives.scrub_url_secrets("См. `https://ex.test/p?sig=synth_bt` далее")
    assert "synth_bt" not in u_bt and "` далее" in u_bt
    kv_ru = _scrub.scrub_pii_text("Ключ «token=synth_ru_kv» недействителен")
    assert "synth_ru_kv" not in kv_ru and "» недействителен" in kv_ru

    # 4. Dynamically tainted DiagnosticItem.level is scrubbed in to_dict() JSON too
    bad_item = DiagnosticItem(
        code="LVL_TEST",
        title="Level",
        level=cast(Any, r"C:\Users\Alice\secret.txt"),
        summary="ok",
    )
    dumped = json.dumps(
        DiagnosticReport(os_build=22631, recommended_usbip_port=3240, items=(bad_item,)).to_dict()
    )
    assert "Alice" not in dumped
