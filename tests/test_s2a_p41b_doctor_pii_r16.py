"""Stage 2A Phase 4.1B Round 16 Tier-1 regression tests (P41B_DOCTOR_PII)."""

from __future__ import annotations

import json

from dualsense_bridge.doctor import _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r16_sec_003_dq_url_preservation_quoted_params_and_compact_rel_urls() -> None:
    # 1. Double-quoted URLs followed by '.', ';', ':', '>', '!', '?' MUST preserve closing quote
    assert _fs_primitives.scrub_url_secrets(
        'Failed fetching "https://cdn.example.test/mod.zip?sig=secret_tok_999". Please retry.'
    ) == 'Failed fetching "https://cdn.example.test/mod.zip". Please retry.'
    j_key = _fs_primitives.scrub_url_secrets(
        '{"https://cdn.example.test/mod.zip?sig=secret_tok_999": "Forbidden"}'
    )
    assert json.loads(j_key) == {"https://cdn.example.test/mod.zip": "Forbidden"}
    assert _fs_primitives.scrub_url_secrets(
        'url="https://cdn.example.test/mod.zip?sig=secret_tok_999"; status=403'
    ) == 'url="https://cdn.example.test/mod.zip"; status=403'
    assert _fs_primitives.scrub_url_secrets(
        '<a href="https://cdn.example.test/mod.zip?sig=secret_tok_999">retry</a>'
    ) == '<a href="https://cdn.example.test/mod.zip">retry</a>'

    # 2. Matched-prefix whitespace check, quoted query params, & compact/ANSI relative URLs
    cases = [
        (
            'GET https://example.com/p?a=1&\x0bapi_key="1"&sig=synth_http_sig_999 HTTP/1.1',
            ("synth_http_sig_999",),
        ),
        (
            'GET https://example.com/p?a=1&\x1b[0mapi_key="1"&sig=synth_http_sig_999 HTTP/1.1',
            ("synth_http_sig_999",),
        ),
        (
            'https://example.com/p?a=1&q="1",2&sig=synth_qcomma_999#frag_qcomma',
            ("synth_qcomma_999", "frag_qcomma"),
        ),
        (
            'https://cdn.example.test/p?a=1&j={"k":"v"}&sig=synth_dl_secret_999#frag_999',
            ("synth_dl_secret_999", "frag_999"),
        ),
        (
            'GET /dl?a=1&api_key="1"&sig=synth_dl_rel_999#frag_999 HTTP/1.1',
            ("synth_dl_rel_999", "frag_999"),
        ),
        ("?a=1&x='1'&sig=synth_bare_sq_999#frag_999", ("synth_bare_sq_999", "frag_999")),
        ('{"url":"/dl?token=\x0bsynth_compact_json_999"}', ("synth_compact_json_999",)),
        ('href="/dl?token=\x0bsynth_href_rel_999"', ("synth_href_rel_999",)),
        ("url=/dl?token=\x0bsynth_url_eq_999", ("synth_url_eq_999",)),
        ("url=/dl?synth_bare_rel_999", ("synth_bare_rel_999",)),
        ('"\x1b[31m/dl?token=\x0bsynth_dl_qansi_999"', ("synth_dl_qansi_999",)),
    ]
    for raw, bads in cases:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"


def test_p41b_r16_sec_004_nbsp_and_space_delimited_kv_ansi_protection() -> None:
    cases = [
        ("Bearer\u00a0tok1\x1b[31m192.168.1.50_nbsp_bearer_tail_999", "_nbsp_bearer_tail_999"),
        ("api_key:\u00a0tok1\x1b[31m192.168.1.50_nbsp_kv_tail_999", "_nbsp_kv_tail_999"),
        ("api key=tok1\x1b[31m192.168.1.50_sp_ak_tail_999", "_sp_ak_tail_999"),
        ("private key=tok1\x1b[31m192.168.1.50_sp_pk_tail_999", "_sp_pk_tail_999"),
        ("serial number=tok1\x1b[31m192.168.1.50_sp_sn_tail_999", "_sp_sn_tail_999"),
        ("api\u00a0key=tok1\x1b[31m192.168.1.50_nbsp_ak_tail_999", "_nbsp_ak_tail_999"),
    ]
    for raw, bad in cases:
        out = _scrub.scrub_pii_text(raw)
        assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"


def test_p41b_r16_sec_005_sq_url_subdelims_query_and_mac_nbsp_kv_parity() -> None:
    # 1. Single-quoted URL creds with sub-delimiters, bare username, or ?/# after host
    for raw, bads in (
        ("'https://alice.smith:1234',secret!pw_999@example.com?k=1'", ("alice.smith", "secret!")),
        ("'https://secret_user',secret!pw_999@example.com?a=1'", ("secret_user", "secret!")),
        ("'https://alice',my_secret_999;pw@corp.example.com", ("alice", "my_secret_999")),
        ("'https://example.com:8080',secret!pw_999@corp.example.com", ("secret!",)),
        ("'https://alice.admin:1234',secret_pw_999@example.com#frag'", ("alice.admin", "1234")),
        ("'https://alice_secret_user',secret_pw_999@example.com?a=1'", ("alice_secret_user",)),
    ):
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"

    # 2. 48-bit int MAC, 0x hex MAC, camelCase/space/num+suffix MACs, unquoted ;/| MACs, NBSP KV
    for raw_j, bad in (
        ('{"device_mac": 187723572702975, "ok": true}', "187723572702975"),
        ('{"bt_mac": "0xAABBCCDDEEFF", "ok": true}', "AABBCCDDEEFF"),
        ('{"btMacPrimary": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
        ('{"bt mac": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
        ('{"mac1_primary": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
        ('{"bt_mac1_primary": "112233445566", "ok": true}', "112233445566"),
        ('{"api\u00a0key": "synth_nbsp_ak_999", "ok": true}', "synth_nbsp_ak_999"),
    ):
        j_out = _scrub.scrub_pii_text(raw_j)
        assert json.loads(j_out)["ok"] is True and bad not in j_out

    for raw_txt, bad in (
        ("bt_mac=aabbccddeeff;112233445566", "112233445566"),
        ("bt_mac=aabbccddeeff|112233445566", "112233445566"),
        ("api\u00a0key=synth_nbsp_ak_999", "synth_nbsp_ak_999"),
        ("private\u00a0key: synth_nbsp_pk_999", "synth_nbsp_pk_999"),
    ):
        assert bad not in _scrub.scrub_pii_text(raw_txt)


def test_p41b_r16_sec_006_numbered_suffixed_mac_keys() -> None:
    payload: dict[str, object] = {
        "mac1_primary": "aabbccddeeff",
        "bt_mac1_primary": "112233445566",
    }
    d_diag = json.dumps(_scrub.scrub_diag_value(payload), allow_nan=False)
    assert "aabbccddeeff" not in d_diag and "112233445566" not in d_diag

    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(DiagnosticItem(code="K16", title="T", level="ok", summary="S", details=payload),),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep, app_version="0.8.2", os_build=22631, device_meta=payload
    )
    d_b = json.dumps(bundle["json"], allow_nan=False)
    assert "aabbccddeeff" not in d_b and "112233445566" not in d_b
