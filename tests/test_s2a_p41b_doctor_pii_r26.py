"""Stage 2A P41B_DOCTOR_PII Round 26 adversarial regression, O(N) & UX tests (zero mocks)."""

from __future__ import annotations

import json
import time

from dualsense_bridge.doctor import _fs_primitives, _scrub, _scrub_json, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport
from dualsense_bridge.web.http_utils import sanitize_error_message


def test_p41b_r26_sec_003_005_wrapped_csv_urls_ipv6_semicolon_and_rfc3986_subdelims() -> None:
    # 1. Bracketed/paren/braced CSV list with SECOND URL must still scrub the second URL
    second_url_cases: list[tuple[str, str]] = [
        ("[https://example.com],https://evil.test/cb#secret_frag_999", "secret_frag_999"),
        ("(https://example.com),https://api.test/v1/dl?raw_secret_tok_999", "raw_secret_tok_999"),
        ("{https://example.com},https://[::1]:8080/cb#ipv6_frag_leak_888", "ipv6_frag_leak_888"),
        ("[https://example.com],https://evil.test/a&sig=leaked_amp_sig", "leaked_amp_sig"),
    ]
    for raw, bad in second_url_cases:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        assert bad not in out, f"second URL leaked {bad!r} in {out!r}"
        assert "example.com" in out

    # 2. Unwrapped and wrapped RFC-3986 userinfo sub-delims '),' must NOT leak creds/query/frag
    rfc_cases: list[tuple[str, tuple[str, ...]]] = [
        (
            "https://alice:12345),pw2@example.com/api?rawsecret999#synth_frag_1",
            ("alice", "12345", "pw2", "rawsecret999", "synth_frag_1"),
        ),
        (
            "https://alice.smith),pw@example.com/api?rawsecret999#synth_frag_2",
            ("alice.smith", "rawsecret999", "synth_frag_2"),
        ),
        (
            "(https://alice:12345),pw2@example.com/api#synth_frag_4)",
            ("alice", "12345", "pw2", "synth_frag_4"),
        ),
        (
            "(https://alice:12345),pw2@example.com)",
            ("alice", "12345", "pw2"),
        ),
    ]
    for raw, forbidden in rfc_cases:
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        out_p = _scrub.scrub_pii_text(raw)
        assert "example.com" in out_u and "example.com" in out_p
        for bad in forbidden:
            assert bad not in out_u, f"url leaked {bad!r} in {out_u!r}"
        assert "alice" not in out_p and "pw2" not in out_p

    # 3. Bracketed IPv6 URL + CSV/semicolon email preserves IPv6 host and redacts email domain
    ipv6_csv_cases: list[tuple[str, str, str]] = [
        (
            "[https://[::1]:8080],alice_priv@private-corp.internal",
            "[https://[::1]:8080],<email>",
            "private-corp.internal",
        ),
        (
            "(https://[2001:db8::1]:443),bob_priv@secret-org.example",
            "<email>",
            "secret-org.example",
        ),
        (
            "[https://example.com];alice@corp.test",
            "[https://example.com];<email>",
            "corp.test",
        ),
    ]
    for raw, must_have, forbidden_dom in ipv6_csv_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        for out in (out_p, out_u):
            assert must_have in out, f"expected {must_have!r} in {out!r}"
            assert forbidden_dom not in out, f"leaked {forbidden_dom!r} in {out!r}"

    # Bracketed URL with path/query followed by ',status=ok' preserves trailing ',status=ok'
    out_stat = _fs_primitives.scrub_url_secrets(
        "[https://example.com/docs?v=1],status=ok", max_len=500
    )
    assert out_stat == "[https://example.com/docs],status=ok"


def test_p41b_r26_sec_004_005_obf_nested_json_raw_ctrl_and_stray_quote_tree() -> None:
    # 1. Obfuscated (ZWSP/ANSI/NUL/VT) embedded JSON inside outer JSON strings is scrubbed
    obf_nested: list[tuple[str, str]] = [
        (
            json.dumps(
                {"msg": 'INFO: {\u200b"\\u0073ecret": "synth_obf_zw_1", "bt_mac": 12345678}'}
            ),
            "synth_obf_zw_1",
        ),
        (
            json.dumps(
                {"msg": 'INFO: {\x1b[31m"\\u0070assword": "synth_obf_ansi_2", "bt_mac": 12345678}'}
            ),
            "synth_obf_ansi_2",
        ),
        (
            json.dumps({"msg": 'INFO: {\x00"\\u0073ecret": "synth_obf_nul_3"}'}),
            "synth_obf_nul_3",
        ),
        (
            json.dumps({"msg": 'INFO: {\x0b"\\u0073ecret": "synth_obf_vt_4"}'}),
            "synth_obf_vt_4",
        ),
    ]
    for raw, bad in obf_nested:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        assert bad not in out_p and "12345678" not in out_p, f"pii leaked {bad!r}: {out_p!r}"
        assert bad not in out_u and "12345678" not in out_u, f"url leaked {bad!r}: {out_u!r}"

    # Doctor export bundle also redacts obfuscated embedded JSON inside item summaries
    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3240,
        items=(
            DiagnosticItem(
                code="OBF_NEST",
                title="Obf",
                level="warn",
                summary=obf_nested[0][0],
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(rep, app_version="0.8.2", os_build=22631)
    assert "synth_obf_zw_1" not in json.dumps(bundle["json"], allow_nan=False)

    # 2. scrub_url_secrets still catches raw LF/CRLF/TAB inside unicode-escaped JSON strings
    for raw, bad in (
        ('INFO: {"\\u0073ecret": "synth_lf_1\nmore"}', "synth_lf_1"),
        ('INFO: {"\\u0073ecret": "synth_crlf_1\r\nmore"}', "synth_crlf_1"),
        ('INFO: {"\\u0073ecret": "synth_tab_1\tmore"}', "synth_tab_1"),
        ('{"\\u0073ecret": "synth_top_tab\tmore"}', "synth_top_tab"),
    ):
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        assert bad not in out_u, f"raw ctrl JSON leaked {bad!r}: {out_u!r}"

    # 3. Stray/unclosed quote in bracket/brace prefix never blinds subsequent unicode-escaped JSON
    stray_json_cases: list[tuple[str, str]] = [
        ('INFO: [27" monitor] {"\\u0073ecret": "synth_inch_json_1"}', "synth_inch_json_1"),
        ('INFO: [12" OLED] {"\\u006d\\u0061\\u0063": "aabbccddeeff"}', "aabbccddeeff"),
        ('INFO: {"a": "unclosed} {"\\u0073ecret": "synth_uncl_obj_1"}', "synth_uncl_obj_1"),
        ('INFO: [1, "unclosed] {"\\u0074oken": "synth_uncl_arr_1"}', "synth_uncl_arr_1"),
        ('INFO: [true "stray] {"\\u0070assword": "synth_true_1"}', "synth_true_1"),
    ]
    for raw, bad in stray_json_cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        assert bad not in out_p, f"pii leaked {bad!r}: {out_p!r}"
        assert bad not in out_u, f"url leaked {bad!r}: {out_u!r}"

    # 4. Pre-filled deterministic stems cannot force mask_embedded_json_spans bailout
    alpha = "jmnpqvwxz"
    poison = " ".join(
        "".join(alpha[(step + k * 3) % len(alpha)] for k in range(6 + (step // 8) * 2))
        for step in range(48)
    )
    poison_msg = poison + ' {"\\u0073ecret": "synth_stem_bypass_1"}'
    assert "synth_stem_bypass_1" not in _scrub.scrub_pii_text(poison_msg)
    assert "synth_stem_bypass_1" not in _fs_primitives.scrub_url_secrets(poison_msg, max_len=2000)


def test_p41b_r26_sec_005_container_quotes_unindented_deep_unwind_headers_and_nits() -> None:
    # 1. Escaped quotes after '=' or inside double-escaped Windows paths must not close early
    # 2. Unindented multiline continuations, >16 stray inner openers, next-line header tail
    cases: list[tuple[str, str]] = [
        ('api_key=(msg="escaped \\" ) still inside", extra="synth_eq_leak")', "synth_eq_leak"),
        (
            'api_key={\'path\': "C:\\\\Users\\\\Alice\\\\\\" } rest", \'k\': \'synth_winbs_leak\'}',
            "synth_winbs_leak",
        ),
        ("api_key={ # \"unclosed\nk: 'synth_unindented_leak'\n}", "synth_unindented_leak"),
        ('api_key={\n' + ('(' * 25) + '\n"k": "synth_deep_unwind_1"\n}', "synth_deep_unwind_1"),
        (
            "Authorization:\n{\n  'jwt': 'hdr_sec_1'\n} bearer_tail_secret_2",
            "bearer_tail_secret_2",
        ),
    ]
    for raw, bad in cases:
        out_p = _scrub.scrub_pii_text(raw)
        out_u = _fs_primitives.scrub_url_secrets(raw, max_len=600)
        assert bad not in out_p, f"pii leaked {bad!r}: {out_p!r}"
        assert bad not in out_u, f"url leaked {bad!r}: {out_u!r}"

    # 3. No placeholder wrap-around collision under 2-char fallback alphabet
    two_char_secs = list("jmnpqvwxzbcdfghklrtuy23456789")
    many_spans = " ".join(f'{{"id":{i},"k":"v{i}"}}' for i in range(60))
    _, pairs = _scrub_json.mask_embedded_json_spans(many_spans, extra_secrets=two_char_secs)
    assert len(pairs) == len({ph for ph, _ in pairs}), "placeholder collision detected"

    # 4. Nits: quoted Windows dir before '.', Russian stopwords, and 'hid' suffix perf guard
    dot_path = r'Failed at "C:\Users\Alice\". Next error="USB\VID_054C&PID_0CE6"'
    assert _scrub.scrub_pii_text(dot_path) == (
        'Failed at "<path>". Next error="USB\\VID_054C&PID_0CE6"'
    )
    ru_path = r"Путь C:\Users\Иван\Папка не найден в системе"
    assert _scrub.scrub_pii_text(ru_path) == "Путь <path> не найден в системе"
    t0 = time.perf_counter()
    _ = sanitize_error_message(("C:\\a " * 10_000) + " hid")  # type: ignore[arg-type]
    assert (time.perf_counter() - t0) < 0.12


def test_p41b_r26_perf_002_deep_siblings_and_nonfinite_minus_linear() -> None:
    # 1. Depth>32 siblings inside concentric '[' wrappers stay strictly linear (no O(N^2) extend)
    sib_32k = "INFO: " + ('[{"a":1},' * 32_000) + "{}" + ("]" * 32_000)
    t0 = time.perf_counter()
    _ = _scrub_json._parse_json_candidate_tree(sib_32k)
    dt_sib = time.perf_counter() - t0
    assert dt_sib < 0.85, f"depth>32 sibling tree O(N^2) blowup: {dt_sib * 1000:.1f}ms"

    # 2. Depth-31 array with 1e500-1 finds error offset on first attempt (no 31x regex rescan)
    inf_minus = "INFO: " + ("[" * 31) + '{"a":[' + ("1," * 90_000) + "1e500-1]}" + ("]" * 31)
    t1 = time.perf_counter()
    _ = _scrub.scrub_pii_text(inf_minus)
    dt_im = time.perf_counter() - t1
    assert dt_im < 0.85, f"1e500-1 repeated regex rescan stall: {dt_im * 1000:.1f}ms"
