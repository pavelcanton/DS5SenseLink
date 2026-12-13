"""Stage 2A Phase 4.1B Round 14 Tier-1 regression tests (P41B_DOCTOR_PII)."""

from __future__ import annotations

import asyncio
import json
import pathlib
import time

from aiohttp.test_utils import TestClient, TestServer

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.doctor import _diag_log, _fs_primitives, _scrub, report_export
from dualsense_bridge.doctor.models import DiagnosticItem, DiagnosticReport
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.server import create_web_app


def test_p41b_r14_sec_003_prefixed_urls_and_delim_vbreaks() -> None:
    # 1. URLs immediately preceded by '-', '+', '.', or digits MUST NOT bypass scrubbing
    for prefix in ("-", "+", "1.", "200.", "diff-"):
        raw = f"{prefix}https://alice:synth_pw_999@localhost:8080/p?raw_q_999#frag_999"
        out_url = _fs_primitives.scrub_url_secrets(raw)
        out_pii = _scrub.scrub_pii_text(raw)
        for bad in ("alice", "synth_pw_999", "raw_q_999", "frag_999"):
            assert bad not in out_url, f"{bad!r} leaked in scrub_url_secrets: {out_url!r}"
        assert "synth_pw_999" not in out_pii, f"pw leaked in scrub_pii_text: {out_pii!r}"
    assert _fs_primitives.scrub_url_secrets(
        "-https://alice:synth_pw_999@localhost:8080/p?raw_q_999#frag_999"
    ) == "-https://localhost:8080/p"

    # 2. Vertical controls & bare CR right after ?, &, #, = (incl. relative URLs) MUST NOT leak
    cases = [
        ("https://example.com/p?token=\x0bsynth_val_999", ("synth_val_999",)),
        ("https://example.com/p?token=\rsynth_cr_val_999", ("synth_cr_val_999",)),
        ("https://example.com/p?\rsynth_raw_cr_999", ("synth_raw_cr_999",)),
        ("https://example.com/p#\rsynth_cr_frag_999", ("synth_cr_frag_999",)),
        ("https://example.com/p?a=1&\rsig=synth_cr_amp_999", ("synth_cr_amp_999",)),
        ("https://example.com/p#frag1\x0bfrag_mid_999", ("frag_mid_999",)),
        ("GET /dl?token=\x0bsynth_rel_vt_999 HTTP/1.1", ("synth_rel_vt_999",)),
        ("GET /dl?\rsynth_rel_cr_999 HTTP/1.1", ("synth_rel_cr_999",)),
        ("GET /dl\r?synth_rel_q_999 HTTP/1.1", ("synth_rel_q_999",)),
    ]
    for raw, bads in cases:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"


def test_p41b_r14_sec_004_slash_delimited_kv_and_pct_ipv6_zone() -> None:
    out_kv = _scrub.scrub_pii_text("foo/api_key=tok1\x1b[31m192.168.1.50_slash_tail_999")
    assert "_slash_tail_999" not in out_kv and "192.168.1.50" not in out_kv

    out_zone = _scrub.scrub_pii_text("Peer [fe80::1%25corp%20wifi]:8080 failed")
    assert "corp" not in out_zone and "wifi" not in out_zone and "%20" not in out_zone


def test_p41b_r14_sec_005_truncated_padded_numeric_macs_and_tarmac() -> None:
    # 1. Truncated/unclosed quotes & space-padded compact MACs MUST NOT leak
    for raw, bad in (
        ('{"bt_mac": "aabbccddeeff', "aabbccddeeff"),
        ('mac="aabbccddeeff', "aabbccddeeff"),
        ('{"bt_mac": " aabbccddeeff ", "ok": true}', "aabbccddeeff"),
        ("bt_mac_1=deadbeefcafe", "deadbeefcafe"),
    ):
        out = _scrub.scrub_pii_text(raw)
        assert bad not in out, f"{bad!r} leaked in {out!r}"

    # 2. 12-digit numeric JSON & double-JSON MACs stay valid JSON
    j_num = '{"bt_mac": 112233445566, "ok": true}'
    out_num = _scrub.scrub_pii_text(j_num)
    parsed = json.loads(out_num)
    assert parsed["ok"] is True and "112233445566" not in out_num

    outer = json.dumps({"msg": '{"bt_mac": 112233445566, "ok": true}', "keep": 1})
    out_outer = _scrub.scrub_pii_text(outer)
    inner = json.loads(json.loads(out_outer)["msg"])
    assert inner["ok"] is True and "112233445566" not in out_outer

    # 3. Space-padded JSON MAC stays valid JSON & non-MAC word 'tarmac' not over-redacted
    parsed_pad = json.loads(_scrub.scrub_pii_text('{"bt_mac": " aabbccddeeff ", "ok": true}'))
    assert parsed_pad["ok"] is True
    assert "asphalt" in _scrub.scrub_pii_text('{"tarmac": ["asphalt"], "ok": true}')


def test_p41b_r14_sec_006_nbsp_policy_keys_and_md_cell_escapes() -> None:
    payload = {
        "api\u00a0key": "nbsp_api_999",
        "user\u00a0name": "nbsp_user_999",
        "mac\u00a0address": "aabbccddeeff",
    }
    dumped = json.dumps(_scrub.scrub_diag_value(payload), allow_nan=False)
    for bad in ("nbsp_api_999", "nbsp_user_999", "aabbccddeeff"):
        assert bad not in dumped, f"{bad!r} leaked in {dumped!r}"

    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem(
                code="MD14",
                title="col\\|check",
                level="ok",
                summary="left\\|right\tcell",
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep, app_version="0.8.2", os_build=22631, device_meta={"label\tkey": "val"}
    )
    md = str(bundle["markdown"])
    assert "\t" not in md
    row = next(line for line in md.splitlines() if "`MD14`" in line)
    # Count unescaped pipes in the 4-column GFM row: must be exactly 5 (| c1 | c2 | c3 | c4 |)
    unescaped_pipes = 0
    bs = 0
    for ch in row:
        if ch == "\\":
            bs += 1
        else:
            if ch == "|" and bs % 2 == 0:
                unescaped_pipes += 1
            bs = 0
    assert unescaped_pipes == 5, f"Broken GFM row ({unescaped_pipes} pipes): {row!r}"


def test_p41b_r14_bug_055_multiline_crash_traceback_and_http_bundle(
    tmp_path: pathlib.Path,
) -> None:
    multiline_payload = json.dumps(
        {
            "ssh_private_key": {"pem": "miie_ml_crash_pem_999"},
            "Cookie": "sid=synth_ml_crash_ck_999",
            "secret": ["synth_ml_crash_arr_999"],
            "bt_mac": ["aabbccddeeff"],
        },
        indent=2,
    )
    try:
        raise RuntimeError(multiline_payload)
    except RuntimeError as exc:
        rec = _diag_log.record_unhandled_exception(
            type(exc), exc, exc.__traceback__, data_dir=tmp_path
        )
    assert rec is not None
    dumped_rec = json.dumps(rec, allow_nan=False)
    disk_text = (tmp_path / "logs" / "last_crash.json").read_text(encoding="utf-8")
    secrets = (
        "miie_ml_crash_pem_999",
        "synth_ml_crash_ck_999",
        "synth_ml_crash_arr_999",
        "aabbccddeeff",
    )
    for bad in secrets:
        assert bad not in dumped_rec, f"{bad!r} leaked in build_crash_record: {dumped_rec!r}"
        assert bad not in disk_text, f"{bad!r} leaked in last_crash.json"

    # Also verify multiline JSON in bridge.log tail & live HTTP GET /api/doctor/bundle
    (tmp_path / "logs" / "bridge.log").write_text(
        "2026 WARN: payload=\n" + multiline_payload + "\n", encoding="utf-8"
    )
    tail_text = "\n".join(_diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=50))
    for bad in secrets:
        assert bad not in tail_text, f"{bad!r} leaked in bridge.log tail"

    async def _fetch_bundle() -> str:
        mock = MockDualSenseTransport()
        mock.open()
        try:
            engine = DualSenseWorkbenchEngine(
                mock, profile_dir=tmp_path / "profiles", os_build=22631, explicit_mock=True
            )
            app = create_web_app(engine)
            async with TestClient(TestServer(app)) as client:
                resp = await client.get("/api/doctor/bundle")
                assert resp.status == 200
                return await resp.text()
        finally:
            mock.close()

    _diag_log.install_diagnostic_logging(data_dir=tmp_path, debug_log=False)
    try:
        body_text = asyncio.run(_fetch_bundle())
        for bad in secrets:
            assert bad not in body_text, f"{bad!r} leaked via /api/doctor/bundle"
    finally:
        _diag_log.shutdown_diagnostic_logging()


def test_p41b_r14_perf_002_linear_kv_prefix_no_redos() -> None:
    t0 = time.perf_counter()
    out_uq = _scrub.scrub_pii_text(("secret" * 4000) + " ok:")
    out_q = _scrub.scrub_pii_text('"' + ("secret" * 4000) + '" ok:')
    out_mac = _scrub.scrub_pii_text(("mac" * 4000) + " ok:")
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.25, f"Quadratic _KV_PREFIX_RE ReDoS: {elapsed:.3f}s"
    assert out_uq and out_q and out_mac
