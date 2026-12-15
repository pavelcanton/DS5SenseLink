"""Stage 2A Phase 4.1B Round 15 Tier-1 regression tests (P41B_DOCTOR_PII)."""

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


def test_p41b_r15_sec_003_rel_start_vbreaks_x01_path_quoted_param_and_mac_suffix() -> None:
    cases = [
        # 1. Start-of-string, bare-query, post-vbreak, post-ANSI, & quoted relative URLs
        ("/dl?token=\x0bsynth_rel_start_999", ("synth_rel_start_999",)),
        ("/oauth/callback?code=\x0bsynth_oauth_code_999", ("synth_oauth_code_999",)),
        ("/dl?token=\rsynth_cr_rel_999", ("synth_cr_rel_999",)),
        ("/dl?\rsynth_raw_cr_999", ("synth_raw_cr_999",)),
        ("?token=\x0bsynth_bare_start_999", ("synth_bare_start_999",)),
        ("err\x0b/dl?token=\x0bsynth_vbreak_rel_999", ("synth_vbreak_rel_999",)),
        ("\x1b[31m/dl?token=\x0bsynth_ansi_rel_999", ("synth_ansi_rel_999",)),
        ("line1\u2028/dl?token=\x0bsynth_ls_rel_999", ("synth_ls_rel_999",)),
        ('"/dl?token=\x0bsynth_qrel_999"', ("synth_qrel_999",)),
        ("'/dl?sig=\rsynth_sq_rel_999'", ("synth_sq_rel_999",)),
        # 2. Numeric & suffixed MAC keys glued after URL
        ("https://example.com/p?a=1\x1b[0mbt_mac_1: aabbccddeeff", ("aabbccddeeff",)),
        ("https://example.com/p?a=1\x1b[0mmac_addr_2: 112233445566", ("112233445566",)),
        ("https://example.com/p?a=1\x1b[0mbt_mac_primary: deadbeefcafe", ("deadbeefcafe",)),
        # 3. Quoted KV param right after &/\x0b MUST NOT leak trailing query & fragment
        (
            'https://example.com/p?a=1&\x0bapi_key="1"&sig=synth_q_sig_999#frag_999',
            ("synth_q_sig_999", "frag_999"),
        ),
        # 4. Obfuscated relative path right before '?' + ANSI IPv4 inside query
        (
            "GET /dl\x00?raw_part1\x1b[0m192.168.1.50secret_999 HTTP/1.1",
            ("raw_part1", "192.168.1.50", "secret_999"),
        ),
        (
            "GET /dl\x1b[31m?192.168.1.50\x1b[31mraw_tail_999 HTTP/1.1",
            ("192.168.1.50", "raw_tail_999"),
        ),
    ]
    for raw, bads in cases:
        out = _fs_primitives.scrub_url_secrets(raw, max_len=500)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"


def test_p41b_r15_sec_004_slash_spaced_kv_and_url_path_query_kv() -> None:
    cases = [
        ("foo/api_key: tok1\x1b[31m192.168.1.50_sp_tail_999", ("_sp_tail_999",)),
        ("foo/s/n: f1234\x1b[31m192.168.1.50_sn_tail_999", ("_sn_tail_999",)),
        ("foo/api_key:\x1b[31m192.168.1.50\x1b[0m_col_tail_999", ("_col_tail_999",)),
        (
            "https://example.com/api_key=tok1\x1b[31m192.168.1.50_url_tail_999",
            ("_url_tail_999",),
        ),
        (
            "https://example.com/p?api_key=tok1\x1b[31m192.168.1.50_q_tail_999",
            ("_q_tail_999",),
        ),
        ("api_key:\u00a0synth_nbsp_val_999", ("synth_nbsp_val_999",)),
        ("Bearer\u00a0synth_nbsp_jwt_999", ("synth_nbsp_jwt_999",)),
    ]
    for raw, bads in cases:
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r} from {raw!r}"
    assert "_url_tail_999" not in _fs_primitives.scrub_url_secrets(
        "https://example.com/api_key=tok1\x1b[31m192.168.1.50_url_tail_999"
    )


def test_p41b_r15_sec_005_sq_url_digits_suffixed_and_multi_mac_and_space_kv() -> None:
    # 1. Single-quoted URLs with user:digits password prefix before ', or ')
    for raw, bads in (
        ("'https://alice:1234',secret_pw_999@localhost/api'", ("alice", "1234", "secret_pw_999")),
        ("'https://alice:9999',pw_part2@127.0.0.1:8080/p'", ("alice", "9999", "pw_part2")),
        ("'https://alice:1234')secret_pw_999@localhost/api'", ("alice", "1234", "secret_pw_999")),
        ("'https://alice:1234',secret_pw_999@example.com/api'", ("alice", "1234", "secret_pw_999")),
    ):
        out = _scrub.scrub_pii_text(raw)
        for bad in bads:
            assert bad not in out, f"{bad!r} leaked in {out!r}"
    # Real CSV single-quoted URL + email still preserved
    csv_ok = _scrub.scrub_pii_text("'https://example.com:8080',bob@example.com")
    assert "'https://example.com:8080'" in csv_ok and "bob@example.com" not in csv_ok

    # 2. Suffixed MAC keys & comma/space-delimited multi-MAC values stay valid JSON
    j_cases: tuple[tuple[str, tuple[str, ...]], ...] = (
        ('{"bt_mac_primary": "aabbccddeeff", "ok": true}', ("aabbccddeeff",)),
        ('{"bt_mac_primary": ["aabbccddeeff"], "ok": true}', ("aabbccddeeff",)),
        ('{"mac_primary": "aabbccddeeff", "ok": true}', ("aabbccddeeff",)),
        ('{"bt_mac": "aabbccddeeff,112233445566", "ok": true}', ("aabbccddeeff", "112233445566")),
        ('{"bt_mac": "aabbccddeeff 112233445566", "ok": true}', ("aabbccddeeff", "112233445566")),
        ('{"private key": "synth_sp_pk_999", "api key": "synth_sp_ak_999", "ok": true}',
         ("synth_sp_pk_999", "synth_sp_ak_999")),
    )
    for raw_j, j_bads in j_cases:
        j_out = _scrub.scrub_pii_text(raw_j)
        parsed = json.loads(j_out)
        assert parsed["ok"] is True
        for bad in j_bads:
            assert bad not in j_out, f"{bad!r} leaked in {j_out!r}"


def test_p41b_r15_sec_006_bytes_keys_numeric_macs_and_numbered_mac_keys() -> None:
    payload: dict[object, object] = {
        b"sn": "bytes_sn_999",
        b"user": "bytes_usr_999",
        b"pass": "bytes_pw_999",
        b"pwd": "bytes_pwd_999",
        b"mac": "aabbccddeeff",
        b"s/n": "bytes_slash_sn_999",
        memoryview(b"token"): "ba_tok_999",
        "bt_mac": 112233445566,
        "device_mac": 187723572702975,
        "mac1": "deadbeefcafe",
        "mac2": "112233445566",
    }
    bads = (
        "bytes_sn_999", "bytes_usr_999", "bytes_pw_999", "bytes_pwd_999",
        "aabbccddeeff", "bytes_slash_sn_999", "ba_tok_999",
        "112233445566", "187723572702975", "deadbeefcafe",
    )
    diag = _scrub.scrub_diag_value(payload)
    dumped_d = json.dumps(diag, allow_nan=False)
    for bad in bads:
        assert bad not in dumped_d, f"{bad!r} leaked in scrub_diag_value: {dumped_d!r}"

    rep = DiagnosticReport(
        os_build=22631,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem(
                code="K15",
                title="T",
                level="ok",
                summary="S",
                details=payload,  # type: ignore[arg-type]
            ),
        ),
    )
    bundle = report_export.build_doctor_export_bundle(
        rep,
        app_version="0.8.2",
        os_build=22631,
        device_meta=payload,  # type: ignore[arg-type]
    )
    dumped_b = json.dumps(bundle["json"], allow_nan=False)
    for bad in bads:
        assert bad not in dumped_b, f"{bad!r} leaked in export bundle"


def test_p41b_r15_bug_055_64k_crash_and_log_tail_window_straddle(
    tmp_path: pathlib.Path,
) -> None:
    # 1. >64 KiB multiline JSON exception MUST NOT chop opening key or leak secrets
    pad = "x" * 66_000
    huge_payload = (
        '{\n  "ssh_private_key": {\n    "pad": "' + pad + '",\n'
        '    "pem": "miie_http_crash_64k_leak_999"\n  }\n}'
    )
    try:
        raise RuntimeError(huge_payload)
    except RuntimeError as exc:
        rec = _diag_log.record_unhandled_exception(
            type(exc), exc, exc.__traceback__, data_dir=tmp_path
        )
    assert rec is not None
    assert "miie_http_crash_64k_leak_999" not in json.dumps(rec, allow_nan=False)
    assert "miie_http_crash_64k_leak_999" not in (
        tmp_path / "logs" / "last_crash.json"
    ).read_text(encoding="utf-8")

    # 2. bridge.log multiline JSON straddling max_lines=5 AND default max_lines=200 cutoff
    log_file = tmp_path / "logs" / "bridge.log"
    straddle_lines = [
        '2026 WARN: {',
        '  "ssh_private_key": {',
        '    "pem": "synth_straddle_pem_941"',
        '  }',
        '}',
        *(f"2026 INFO: filler_line_{idx}" for idx in range(197)),
    ]
    log_file.write_text("\n".join(straddle_lines) + "\n", encoding="utf-8")
    tail_5 = "\n".join(_diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=5))
    tail_200 = "\n".join(_diag_log.read_bounded_log_tail(data_dir=tmp_path, max_lines=200))
    assert "synth_straddle_pem_941" not in tail_5
    assert "synth_straddle_pem_941" not in tail_200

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
        body = asyncio.run(_fetch_bundle())
        assert "miie_http_crash_64k_leak_999" not in body
        assert "synth_straddle_pem_941" not in body
    finally:
        _diag_log.shutdown_diagnostic_logging()


def test_p41b_r15_perf_002_linear_suffixed_mac_and_multi_mac() -> None:
    t0 = time.perf_counter()
    a = _scrub.scrub_pii_text(("bt_mac_primary" * 2000) + " ok:")
    b = _scrub.scrub_pii_text('{"bt_mac": "' + ("aabbccddeeff," * 1000) + '112233445566"}')
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.25 and a and "112233445566" not in b
