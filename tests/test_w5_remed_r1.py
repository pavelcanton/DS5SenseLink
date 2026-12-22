"""Wave 5 Remediation Round 1 tests: CVE-2026-115557 guard, spec hardening, and mutation killers."""

from __future__ import annotations

import ast
import asyncio
import importlib.util
import pathlib
import ssl
import threading
import time
from typing import Any

import pytest
from aiohttp import web

from dualsense_bridge.audio import _com_primitives, channel_test
from dualsense_bridge.core.power_guardian import PowerGuardian, PowerGuardianConfig
from dualsense_bridge.doctor import _scrub
from dualsense_bridge.mods._http_safe import (
    AiohttpSafeFetcher,
    _has_header_ctrl,
    _validate_request_url,
    is_global_ip_address,
    validate_redirect_location,
)
from dualsense_bridge.protocol.constants import BT_CRC_SEED_INPUT, BT_CRC_SEED_OUTPUT
from dualsense_bridge.protocol.crc32 import (
    append_bt_crc32,
    compute_bt_crc32,
    extract_bt_feature_report,
    verify_bt_crc32,
    verify_bt_frame_crc32,
    write_bt_crc32_into,
)
from dualsense_bridge.protocol.reports import InputState, _parse_semver_prefix

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


def _load_build_exe_module() -> Any:
    script_path = REPO_ROOT / "scripts" / "build_exe.py"
    spec = importlib.util.spec_from_file_location("build_exe_w5r1", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# W5R1-CVE-01: CPython CVE-2026-115557 build guard, spec hardening & hygiene
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_w5r1_build_exe_rejects_cve_2026_115557_vulnerable_cpython() -> None:
    """scripts/build_exe.py must fail closed on CPython builds vulnerable to CVE-2026-115557."""
    build_mod = _load_build_exe_module()
    assert hasattr(build_mod, "assert_safe_cpython_runtime")

    for vuln in ((3, 11, 17), (3, 12, 15), (3, 13, 17), (3, 14, 9), (3, 15, 1)):
        with pytest.raises(RuntimeError, match="CVE-2026-115557"):
            build_mod.assert_safe_cpython_runtime(vuln)

    for safe in ((3, 11, 18), (3, 12, 16), (3, 13, 18), (3, 14, 10), (3, 15, 2), (3, 16, 0)):
        assert build_mod.assert_safe_cpython_runtime(safe) == safe

    with pytest.raises(RuntimeError, match="CVE-2026-115557"):
        build_mod.build_executable(onedir=False, skip_icon=True, python_version=(3, 13, 17))


@pytest.mark.unit
def test_w5r1_spec_excludes_pyexpat_and_bundles_libmpdec_notice() -> None:
    """dualsense_bridge.spec must exclude dead pyexpat/xml and include libmpdec BSD-2-Clause."""
    spec_text = (REPO_ROOT / "dualsense_bridge.spec").read_text(encoding="utf-8")
    tree = ast.parse(spec_text)
    excludes: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "EXCLUDES":
                    assert isinstance(node.value, ast.List)
                    excludes = [
                        elt.value
                        for elt in node.value.elts
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                    ]
    assert "pyexpat" in excludes
    assert "xml" in excludes
    assert "xmlrpc" in excludes
    assert "build_consolidated_license_texts" in spec_text
    legal_text = (REPO_ROOT / "src" / "dualsense_bridge" / "legal.py").read_text(encoding="utf-8")
    assert "libmpdec" in legal_text
    assert "Stefan Krah" in legal_text
    assert "BSD-2-Clause" in legal_text

    ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert '"3.13.18"' in ci_text


@pytest.mark.unit
def test_w5r1_bounded_dll_cache_interruptible_wait_and_css_readme_hygiene() -> None:
    """Bounded lru_cache on DLL loader, Event.wait in channel_test, 24px pill-btn, Edge docs."""
    info = _com_primitives._get_cached_system_dll.cache_info()
    assert info.maxsize is not None and 8 <= info.maxsize <= 64

    src = (REPO_ROOT / "src" / "dualsense_bridge" / "audio" / "channel_test.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "sleep":
            raise AssertionError("channel_test.py must not use time.sleep")
    t0 = time.monotonic()
    assert channel_test._sleep_interruptible(0.005, None) is False
    assert (time.monotonic() - t0) >= 0.0
    ev = threading.Event()
    ev.set()
    assert channel_test._sleep_interruptible(0.05, ev) is True

    css = (REPO_ROOT / "src" / "dualsense_bridge" / "web" / "static" / "ui_polish.css").read_text(
        encoding="utf-8"
    )
    pill_idx = css.index(".pill-btn")
    pill_block = css[pill_idx : css.index("}", pill_idx)]
    assert "min-height: 24px" in pill_block

    readme_ru = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    readme_en = (REPO_ROOT / "README.en.md").read_text(encoding="utf-8")
    assert "слотов профилей и упоров курков" not in readme_ru
    assert "profile slots, and trigger stop status" not in readme_en


# ---------------------------------------------------------------------------
# W5R1-MUT-01: High-precision mutation killers (crc32, _http_safe, reports, power_guardian, _scrub)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_w5r1_crc32_exact_boundary_mutation_killers() -> None:
    """Kill every boundary mutant in protocol/crc32.py (seed 0 / 0xFFFFFFFF, frame_size 5)."""
    # Exact boundary seeds: 0 and 0xFFFFFFFF must succeed; -1 and 0x100000000 must fail
    for seed in (0, 0xFFFFFFFF):
        crc = compute_bt_crc32(b"\x31", seed)
        assert isinstance(crc, int) and 0 <= crc <= 0xFFFFFFFF
        appended = append_bt_crc32(b"\x31", seed=seed)
        assert len(appended) == 5
        assert verify_bt_crc32(appended, seed=seed) is True
        assert verify_bt_frame_crc32(appended, 5, seed=seed) is True
        buf = bytearray(b"\x31\x00\x00\x00\x00")
        written = write_bt_crc32_into(buf, seed=seed)
        assert written == appended
        assert extract_bt_feature_report(appended, 5, seed=seed) == appended

    for bad_seed in (-1, 0x100000000):
        with pytest.raises(ValueError, match="CRC-32 seed"):
            compute_bt_crc32(b"\x31", bad_seed)
        with pytest.raises(ValueError, match="CRC-32 seed"):
            append_bt_crc32(b"\x31", seed=bad_seed)
        with pytest.raises(ValueError, match="CRC-32 seed"):
            verify_bt_crc32(b"\x31\x00\x00\x00\x00", seed=bad_seed)
        with pytest.raises(ValueError, match="CRC-32 seed"):
            verify_bt_frame_crc32(b"\x31\x00\x00\x00\x00", 5, seed=bad_seed)
        with pytest.raises(ValueError, match="CRC-32 seed"):
            write_bt_crc32_into(bytearray(5), seed=bad_seed)

    with pytest.raises(ValueError, match=">= 5"):
        verify_bt_frame_crc32(b"\x31\x00\x00\x00\x00", 4, seed=BT_CRC_SEED_INPUT)
    with pytest.raises(ValueError, match=">= 5"):
        extract_bt_feature_report(b"\x31\x00\x00\x00\x00", 4, seed=BT_CRC_SEED_OUTPUT)

    # Exact len == size with bad CRC -> None; padded buffer with valid full CRC -> full buf
    bad5 = b"\x31\x00\x00\x00\x00"
    assert extract_bt_feature_report(bad5, 5, seed=BT_CRC_SEED_INPUT) is None
    padded = append_bt_crc32(b"\x05\x11\x22\x33\x44", seed=BT_CRC_SEED_INPUT)
    assert len(padded) == 9
    assert extract_bt_feature_report(padded, 5, seed=BT_CRC_SEED_INPUT) == padded


@pytest.mark.unit
def test_w5r1_http_safe_exact_boundary_mutation_killers() -> None:
    """Kill surviving mutants in mods/_http_safe.py (HTTPS ssl context & exact limits)."""
    # Line 57: non-str, empty str, zone-id '%'
    assert is_global_ip_address("") is False
    assert is_global_ip_address("1.1.1.1%eth0") is False
    assert is_global_ip_address("1.1.1.1") is True

    # Line 151: space (0x20) is valid in HTTP header value; 0x1F and 0x7F are rejected
    assert _has_header_ctrl("Bearer token 123") is False
    assert _has_header_ctrl("a\x1fb") is True
    assert _has_header_ctrl("a\x7fb") is True

    # Lines 158 & 160: URL length 2048 allowed, 2049 rejected; ASCII 0x21 '!' & 0x7E '~' ok
    base = "https://example.com/!~"
    exact_url = base + ("a" * (2048 - len(base)))
    assert len(exact_url) == 2048
    assert _validate_request_url(exact_url) == exact_url
    with pytest.raises(ValueError, match="malformed"):
        _validate_request_url(exact_url + "a")
    with pytest.raises(ValueError, match="malformed"):
        _validate_request_url("https://example.com/\x20x")
    with pytest.raises(ValueError, match="malformed"):
        _validate_request_url("https://example.com/\x7fx")

    # Lines 180 & 183: redirect Location exact length 2048 & boundary chars '!' (0x21) / '~' (0x7E)
    exact_loc = "/!~" + ("b" * (2048 - 3))
    assert len(exact_loc) == 2048
    assert validate_redirect_location(exact_loc) == exact_loc
    with pytest.raises(ValueError, match="redirect"):
        validate_redirect_location(exact_loc + "b")
    with pytest.raises(ValueError, match="redirect"):
        validate_redirect_location("/a\x7fb")

    # Line 241: HTTPS MUST create an ssl.SSLContext; HTTP MUST set ssl=False
    async def _check_connectors() -> None:
        fetcher = AiohttpSafeFetcher(block_private_ips=False)
        conn_https = fetcher._build_connector("https://example.com/file.zip", False)
        conn_http = fetcher._build_connector("http://example.com/file.zip", False)
        try:
            assert isinstance(conn_https._ssl, ssl.SSLContext)
            assert conn_http._ssl is False
        finally:
            await conn_https.close()
            await conn_http.close()

    asyncio.run(_check_connectors())

    # Lines 286 & 291: exact max_bytes match (both Content-Length and chunked stream) MUST succeed
    async def _check_exact_max_bytes() -> None:
        payload = b"0123456789abcdef"  # 16 bytes

        async def handle_cl(_req: web.Request) -> web.Response:
            return web.Response(body=payload, headers={"Content-Length": str(len(payload))})

        async def handle_chunked(req: web.Request) -> web.StreamResponse:
            resp = web.StreamResponse(status=200)
            resp.enable_chunked_encoding()
            await resp.prepare(req)
            await resp.write(payload[:8])
            await resp.write(payload[8:])
            await resp.write_eof()
            return resp

        app = web.Application()
        app.router.add_get("/exact-cl", handle_cl)
        app.router.add_get("/exact-chunked", handle_chunked)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        try:
            sockets = getattr(site._server, "sockets", ())
            assert sockets
            port = sockets[0].getsockname()[1]
            fetcher = AiohttpSafeFetcher(block_private_ips=False, timeout_seconds=10.0)

            res_cl = await fetcher.get(
                f"http://127.0.0.1:{port}/exact-cl", headers={}, max_bytes=len(payload)
            )
            assert res_cl.status == 200 and res_cl.body == payload

            with pytest.raises(ValueError, match="safety limit"):
                await fetcher.get(
                    f"http://127.0.0.1:{port}/exact-cl", headers={}, max_bytes=len(payload) - 1
                )

            res_ch = await fetcher.get(
                f"http://127.0.0.1:{port}/exact-chunked", headers={}, max_bytes=len(payload)
            )
            assert res_ch.status == 200 and res_ch.body == payload

            with pytest.raises(ValueError, match="safety limit"):
                await fetcher.get(
                    f"http://127.0.0.1:{port}/exact-chunked",
                    headers={},
                    max_bytes=len(payload) - 1,
                )
        finally:
            await runner.cleanup()

    asyncio.run(_check_exact_max_bytes())


@pytest.mark.unit
def test_w5r1_reports_power_guardian_and_scrub_mutation_killers() -> None:
    """Kill surviving mutants in protocol/reports.py, power_guardian.py, and doctor/_scrub.py."""
    # reports.py line 862: internal whitespace in non-empty version string must return None
    assert _parse_semver_prefix("1.0 2") is None
    assert _parse_semver_prefix("v1.2.3") == (1, 2, 3, 1)
    assert _parse_semver_prefix("1") == (1, 0, 0, 1)

    # power_guardian.py line 199: exact _TRIGGER_DELTA (8) change on l2/r2 must count as activity
    pg = PowerGuardian(PowerGuardianConfig(enabled=True, idle_disarm_seconds=60))
    s0 = InputState(l2=10, r2=10)
    d0 = pg.evaluate(s0, connection_mode="usb", connected=True, now=100.0)
    assert d0.idle_seconds == 0.0
    s1 = InputState(l2=18, r2=10)  # exact +8 == _TRIGGER_DELTA
    d1 = pg.evaluate(s1, connection_mode="usb", connected=True, now=110.0)
    assert d1.idle_seconds == 0.0
    s2 = InputState(l2=18, r2=18)  # exact +8 on r2
    d2 = pg.evaluate(s2, connection_mode="usb", connected=True, now=120.0)
    assert d2.idle_seconds == 0.0
    s3 = InputState(l2=18, r2=25)  # +7 < _TRIGGER_DELTA -> stays idle
    d3 = pg.evaluate(s3, connection_mode="usb", connected=True, now=130.0)
    assert d3.idle_seconds == 10.0

    # doctor/_scrub.py line 388: pos=0 with non-newline char (tests j < 0 or text[j] in \r\n)
    assert _scrub._structured_open_delim("token=secret", 0) == "\n"
    assert _scrub._structured_open_delim("   token=secret", 3) == "\n"
    assert _scrub._structured_open_delim("abc\ntoken=secret", 4) == "\n"
    assert _scrub._structured_open_delim("abc: token=secret", 5) == ":"
    assert _scrub._structured_open_delim("abc token=secret", 4) is None
