"""Stage 2A Phase 4.1B Round 17 Tier-1 regression tests (P41B_DOCTOR_PII)."""

from __future__ import annotations

import json

from dualsense_bridge.doctor import _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport


def test_p41b_r17_sec_003_json_url_scanner_hdr_breaks_and_rfc3986_colon() -> None:
    # 1. JSON-serialized URLs / relative paths / bare queries with escaped quotes stay valid JSON
    j_url = json.dumps(
        {"url": 'https://cdn.example.test/p?j={"k":"v"}&sig=synth_json_q_999#f99', "ok": True}
    )
    out_j_url = _fs_primitives.scrub_url_secrets(j_url, max_len=500)
    assert json.loads(out_j_url) == {"url": "https://cdn.example.test/p", "ok": True}

    j_rel = json.dumps({"url": '/dl?a=1&j={"k":"v"}&sig=synth_relesc_999#frag_s6', "ok": True})
    out_j_rel = _fs_primitives.scrub_url_secrets(j_rel, max_len=500)
    assert json.loads(out_j_rel) == {"url": "/dl", "ok": True}

    j_bq = '{"q": "?a=1&x=\\"1\\"&sig=synth_bq3#frag3", "ok": true}'
    out_j_bq = _fs_primitives.scrub_url_secrets(j_bq, max_len=500)
    assert json.loads(out_j_bq) == {"q": "", "ok": True}

    # 2. Prose-prefixed URLs inside JSON (incl. Cyrillic, compact, double-JSON, ANSI-prefixed)
    for raw_j, bad in (
        (
            '{"msg": "Fetch failed: https://cdn.example.test/mod.zip?sig=synth_s1", "code": 500}',
            "synth_s1",
        ),
        ('{"msg":"Error https://cdn.example.test/mod.zip?sig=synth_s3","ok":true}', "synth_s3"),
        (
            '{"ошибка": "Не удалось: https://cdn.example.test/мод.zip?sig=секрет_999", "ok": true}',
            "секрет_999",
        ),
        ('{"msg": "GET /dl?token=synth_s7", "ok": true}', "synth_s7"),
        ('{"msg":"GET /dl?token=synth_s8","ok":true}', "synth_s8"),
        ('{"q": "search ?token=synth_bq1", "ok": true}', "synth_bq1"),
        ('{"url":"\x1b[31m/dl?token=\x0bsynth_qansi_999","ok":true}', "synth_qansi_999"),
        (json.dumps({"err": 'Failed "https://cdn.example.test/mod.zip?sig=synth_s4"'}), "synth_s4"),
    ):
        out = _fs_primitives.scrub_url_secrets(raw_j, max_len=500)
        assert bad not in out, f"{bad!r} leaked in {out!r}"
        json.loads(out)  # MUST remain valid JSON!

    # 3. Single-quoted prose URLs & escaped-sq relative URLs
    assert _fs_primitives.scrub_url_secrets(
        "Failed fetching 'https://cdn.example.test/mod.zip?sig=synth_s10'! Retry"
    ) == "Failed fetching 'https://cdn.example.test/mod.zip'! Retry"
    assert _fs_primitives.scrub_url_secrets(
        "url='https://a.test/x?k=synth_s11',next='https://b.test/y?k=synth_s12'"
    ) == "url='https://a.test/x',next='https://b.test/y'"
    out_sqe = _fs_primitives.scrub_url_secrets("'/dl?a=1&x=\\'1\\'&sig=synth_rsqe_999#frag_rsqe'")
    assert "synth_rsqe_999" not in out_sqe and "frag_rsqe" not in out_sqe

    # 4. HTTP header breakouts after ?/&/= + vbreak/ANSI, and RFC3986 ':' in relative paths
    for raw, bad in (
        ("GET https://example.com/p?a=1&\x0bCookie: sid=synth_cookie_999", "synth_cookie_999"),
        (
            "GET https://example.com/p?a=1&\x0bAuthorization: Basic synth_basic_999",
            "synth_basic_999",
        ),
        ("GET https://example.com/p?a=1&\x1b[0mSet-Cookie: sid=synth_sc_999", "synth_sc_999"),
        ("GET /api/v1/user:123?token=\x0bsynth_colon_vb_999 HTTP/1.1", "synth_colon_vb_999"),
        ("GET /api/v1/user:123?synth_colon_bare_999 HTTP/1.1", "synth_colon_bare_999"),
    ):
        out = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"


def test_p41b_r17_sec_004_raw_http_headers_with_nbsp() -> None:
    cases = [
        ("Authorization\u00a0: Basic synth_nbsp_auth_999", "synth_nbsp_auth_999"),
        ("Proxy-Authorization\u00a0: Digest synth_nbsp_pauth_999", "synth_nbsp_pauth_999"),
        ("Cookie\u00a0: theme=dark; session_id=synth_nbsp_cook_999", "synth_nbsp_cook_999"),
        ("Set-Cookie\u00a0: theme=dark; sid=synth_nbsp_scook_999", "synth_nbsp_scook_999"),
        (
            "api_key=tok1\x1b[0mAuthorization\u00a0: Basic synth_glued_auth_999",
            "synth_glued_auth_999",
        ),
    ]
    for raw, bad in cases:
        out = _scrub.scrub_pii_text(raw)
        assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"


def test_p41b_r17_sec_005_esc_url_creds_3label_domain_bluetoothmac_and_sony_oui() -> None:
    # 1. JSON-escaped quote in URL userinfo + 3-label domain + embedded '@' in sq URL
    j_cred = json.dumps({"url": 'https://alice:pa"ss_999@example.com/api'})
    out_jc = _scrub.scrub_pii_text(j_cred)
    assert "ss_999" not in out_jc and "alice" not in out_jc and json.loads(out_jc)

    for raw, bads in (
        ("'https://alice.admin:1234',secret_pw_999@api.example.com#frag'", ("alice.admin", "1234")),
        ("'https://alice.admin:1234',secret_pw_999@api.example.com?k=1'", ("alice.admin", "1234")),
        ("'https://alice.admin:1234',secret_pw_999@api.example.com/v1'", ("alice.admin", "1234")),
        (
            "'https://alice:pa@secret_mid_999',secret!pw_999@example.com/api'",
            ("secret_mid_999", "secret!"),
        ),
    ):
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"

    # 2. bluetoothMac/meshMac, leading-zero Sony OUI MAC ints/hex(), space/dash/NBSP/dotted keys
    for raw_j, bad in (
        ('{"bluetoothMac": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
        ('{"bluetoothMac": ["aabbccddeeff"], "ok": true}', "aabbccddeeff"),
        ('{"meshMacAddress": "112233445566", "ok": true}', "112233445566"),
        ('{"bt_mac": 17711152076, "ok": true}', "17711152076"),
        ('{"bt_mac": 4328719365, "ok": true}', "4328719365"),
        ('{"bt_mac": "0x1a7dda7113", "ok": true}', "1a7dda7113"),
        ('{"bt_mac": "0x4766eaabbcc", "ok": true}', "4766eaabbcc"),
        ('{"bt_mac": "\u00a0aabbccddeeff\u00a0", "ok": true}', "aabbccddeeff"),
        ('{"bt_mac": "AA BB CC DD EE FF", "ok": true}', "DD EE FF"),
        ('{"bt_mac": "aabb-ccdd-eeff", "ok": true}', "ccdd-eeff"),
        ('{"auth.api_key": "synth_dot_ak_999", "ok": true}', "synth_dot_ak_999"),
        ('{"device.mac": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
        ('{"bt/mac": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
        ('{"primary bt mac": "aabbccddeeff", "ok": true}', "aabbccddeeff"),
    ):
        j_out = _scrub.scrub_pii_text(raw_j)
        assert json.loads(j_out)["ok"] is True and bad not in j_out
    assert "112233445566" not in _scrub.scrub_pii_text('bt_mac="aabbccddeeff\u00a0112233445566"')


def test_p41b_r17_sec_006_bluetoothmac_dict_and_hmac_mode_non_overredaction() -> None:
    payload: dict[str, object] = {
        "bluetoothmac": "aabbccddeeff",
        "bluetoothmac1": "112233445566",
        "meshmac": "deadbeefcafe",
        "switchmac": "001122334455",
        "hmac_mode": "sha256",
    }
    diag = _scrub.scrub_diag_value(payload)
    dumped = json.dumps(diag, allow_nan=False)
    for bad in ("aabbccddeeff", "112233445566", "deadbeefcafe", "001122334455"):
        assert bad not in dumped, f"{bad!r} leaked in {dumped!r}"
    assert diag["hmac_mode"] == "sha256"

    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(DiagnosticItem(code="K17", title="T", level="ok", summary="S", details=payload),),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep, app_version="0.8.2", os_build=22631, device_meta=payload
    )
    bundle_json = bundle["json"]
    assert isinstance(bundle_json, dict)
    d_b = json.dumps(bundle_json, allow_nan=False)
    for bad in ("aabbccddeeff", "112233445566", "deadbeefcafe", "001122334455"):
        assert bad not in d_b
    dev_meta = bundle_json["device_meta"]
    assert isinstance(dev_meta, dict)
    assert dev_meta["hmac_mode"] == "sha256"
