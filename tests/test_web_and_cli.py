"""Independent Red-Team HTTP/WebSocket security, REST contract, and CLI test suite.

Design principles:
- Live loopback TCP aiohttp server (both aiohttp TestServer and real AppRunner/TCPSite
  plus raw TCP HTTP/1.1 wire requests for unnormalized path traversal & malformed probes).
- Strict independent security oracles: never weaken assertions to mask src/ bugs.
- Zero personal PII; never touches external host services or ports.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import io
import json
import os
import pathlib
import runpy
import socket
import subprocess
import sys
import time
import zipfile
from collections.abc import AsyncIterator
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request
from pydantic import BaseModel, Field, ValidationError, model_validator
from tests._waiver_helpers import allow_mock

from dualsense_bridge import __version__
from dualsense_bridge.audio.playback import AudioEndpointInfo
from dualsense_bridge.audio.wasapi_com import WasapiEndpointDescriptor
from dualsense_bridge.cli import _run_serve
from dualsense_bridge.cli import main as cli_main
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_scanner import InstalledGame
from dualsense_bridge.doctor.checks import DiagnosticItem, DiagnosticReport
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.mods.installer import MAX_ZIP_UPLOAD_BYTES, ModInstaller
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.http_utils import (
    CSRF_TOKEN_HEADER,
    MAX_JSON_BODY_BYTES,
    UnsupportedMediaTypeError,
    _expected_server_port,
    _is_local_host,
    _is_local_origin,
    parse_json_object,
    read_json_text,
    require_json_content_type,
    sanitize_error_message,
)
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY
from dualsense_bridge.web.routes_mods import (
    APP_MOD_DOWNLOADER_KEY,
    APP_MOD_INSTALLER_KEY,
    _BoundedMultipartStream,
    _MultipartSizeLimitError,
    _read_bounded_part_bytes,
    _read_bounded_part_text,
    _read_multipart_zip,
)
from dualsense_bridge.web.server import (
    APP_WS_BROADCASTER_KEY,
    APP_WS_CLIENTS_KEY,
    MAX_WS_CLIENTS,
    _WsBroadcaster,
    create_web_app,
)

# Every mutating POST route exposed across server.py, routes_live.py, and routes_mods.py.
ALL_MUTATING_JSON_ROUTES: tuple[tuple[str, dict[str, Any]], ...] = (
    ("/api/profiles/select", {"profile_id": "default"}),
    ("/api/profiles/save", {"id": "csrf_probe", "name": "Probe"}),
    ("/api/triggers", {"side": "right", "trigger": {"mode": "off"}}),
    ("/api/output", {"lightbar_rgb": [0, 112, 243]}),
    ("/api/audio/haptics", {"crossover_hz": 160.0, "run_test_burst": False}),
    ("/api/audio/mic-dsp", {"enabled": True, "run_test_signal": False}),
    ("/api/recorder/start", {"name": "csrf_rec"}),
    ("/api/recorder/stop", {}),
    ("/api/recorder/replay", {"speed": 2.0}),
    ("/api/recorder/import", {"name": "csrf_imp", "frames": []}),
    ("/api/dsx/test", {"instructions": [{"type": 11, "parameters": [0]}]}),
    ("/api/mock/input", {"l2": 10}),
    ("/api/audio/live/start", {"sink_mode": "mock"}),
    ("/api/audio/live/stop", {}),
    ("/api/telemetry/start", {}),
    ("/api/telemetry/stop", {}),
    ("/api/telemetry/simulate", {"source": "forza"}),
    ("/api/connection/policy", {"auto_profile_enabled": True}),
    ("/api/mods/download", {"mod_ids": ["awalol_ds5dongle"]}),
    ("/api/mods/install", {"mod_id": "missing_mod", "target_dir": "C:\\nonexistent_probe"}),
    ("/api/mods/uninstall", {"mod_id": "missing_mod"}),
)


def _find_free_tcp_port(family: socket.AddressFamily = socket.AF_INET) -> int:
    bind_host = "::1" if family == socket.AF_INET6 else "127.0.0.1"
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.bind((bind_host, 0))
        return int(sock.getsockname()[1])


def _find_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _make_clean_zip(entries: dict[str, bytes] | None = None) -> bytes:
    payload = entries or {"mod_readme.txt": b"safe-mod-content"}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, data in payload.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _parse_csp_directives(csp_header: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for raw_part in csp_header.split(";"):
        tokens = raw_part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = tokens[1:]
    return directives


def _assert_baseline_security_headers(headers: Any) -> None:
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"
    assert headers.get("Referrer-Policy") == "no-referrer"
    csp = headers.get("Content-Security-Policy", "")
    assert csp, "Missing Content-Security-Policy header"
    assert "unsafe-eval" not in csp.lower()
    assert "unsafe-inline" not in csp.lower()
    directives = _parse_csp_directives(csp)
    assert directives.get("default-src") == ["'self'"]
    assert directives.get("script-src") == ["'self'"]
    assert directives.get("frame-ancestors") == ["'none'"]
    assert directives.get("base-uri") == ["'none'"]
    assert directives.get("object-src") == ["'none'"]
    assert directives.get("form-action") == ["'self'"]
    assert directives.get("connect-src") == ["'self'"]


@contextlib.asynccontextmanager
async def _open_live_server(
    tmp_path: pathlib.Path, *, enable_dsx: bool = True
) -> AsyncIterator[tuple[TestClient[Any, Any], aiohttp.web.Application, DsxUdpServer | None]]:
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    engine = DualSenseWorkbenchEngine(
        mock, profile_dir=tmp_path / "profiles", os_build=19045, explicit_mock=True
    )
    dsx: DsxUdpServer | None = None
    if enable_dsx:
        dsx = DsxUdpServer(engine, host="127.0.0.1", port=0)
        await dsx.start()
    cat = ModCatalog()
    dl = ModDownloader(cat, staging_root=tmp_path / "mods")
    inst = ModInstaller(staging_root=tmp_path / "mods", backup_root=tmp_path / "backups")
    app = create_web_app(engine, dsx, mod_catalog=cat, mod_downloader=dl, mod_installer=inst)
    async with TestClient(TestServer(app)) as client:
        try:
            yield client, app, dsx
        finally:
            if dsx is not None:
                await dsx.stop()
            await engine.stop()


async def _get_csrf_token(client: TestClient[Any, Any]) -> str:
    resp = await client.get("/api/state")
    assert resp.status == 200
    assert resp.headers.get("Cache-Control") == "no-store"
    body = await resp.json()
    assert body["ok"] is True
    token = str(body["data"]["csrf_token"])
    assert len(token) >= 32
    return token


async def _raw_http_request(host: str, port: int, raw_request: bytes) -> tuple[int, str, bytes]:
    """Send an unnormalized raw HTTP/1.1 request over loopback TCP (bypasses URL normalization)."""
    reader, writer = await asyncio.open_connection(host, port)
    try:
        writer.write(raw_request)
        await writer.drain()
        raw_resp = await asyncio.wait_for(reader.read(65_536), timeout=3.0)
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
    head, _, body = raw_resp.partition(b"\r\n\r\n")
    head_text = head.decode("latin-1", errors="replace")
    status_line = head_text.splitlines()[0] if head_text else ""
    parts = status_line.split(" ", 2)
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return status, head_text, body


async def _poll_state_ready(host: str, port: int) -> dict[str, Any]:
    url_host = f"[{host}]" if ":" in host else host
    async with aiohttp.ClientSession() as session:
        for _ in range(40):
            try:
                async with session.get(f"http://{url_host}:{port}/api/state") as resp:
                    if resp.status == 200:
                        data: dict[str, Any] = (await resp.json())["data"]
                        return data
            except aiohttp.ClientError:
                await asyncio.sleep(0.05)
    raise AssertionError(f"Server on {host}:{port} did not become ready in time")


async def _send_multipart_upload(
    client: TestClient[Any, Any],
    headers: dict[str, str],
    *,
    query: str = "",
) -> aiohttp.ClientResponse:
    form = aiohttp.FormData()
    form.add_field("mod_id", "nexus_rdr2_ps_icons")
    form.add_field("file", _make_clean_zip(), filename="probe.zip")
    return await client.post(f"/api/mods/upload-zip{query}", data=form, headers=headers)


# ---------------------------------------------------------------------------
# 1. Adversarial HTTP & WebSocket Security Oracles
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_security_headers_csp_hardening_and_cache_control(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_live_server(tmp_path) as (client, _app, _dsx):
            token = await _get_csrf_token(client)
            auth = {CSRF_TOKEN_HEADER: token}

            for path, expected_status in (
                ("/", 200),
                ("/favicon.ico", 200),
                ("/static/app.js", 200),
                ("/api/state", 200),
                ("/nonexistent-route", 404),
            ):
                resp = await client.get(path)
                assert resp.status == expected_status
                _assert_baseline_security_headers(resp.headers)
                if path == "/api/state":
                    assert resp.headers.get("Cache-Control") == "no-store"

            # Disallowed HTTP methods (PUT / DELETE) must return 405 with security headers
            for bad_method in ("PUT", "DELETE"):
                resp_m = await client.request(bad_method, "/api/state", headers=auth)
                assert resp_m.status == 405
                _assert_baseline_security_headers(resp_m.headers)

            # Denied 403 and 415 responses must still carry full security headers
            r_403 = await client.post(
                "/api/output", json={}, headers={"Origin": "https://evil.com"}
            )
            assert r_403.status == 403
            _assert_baseline_security_headers(r_403.headers)

            r_415 = await client.post(
                "/api/output",
                data=b"{}",
                headers={"Content-Type": "text/plain", CSRF_TOKEN_HEADER: token},
            )
            assert r_415.status == 415
            _assert_baseline_security_headers(r_415.headers)

    asyncio.run(_run())


@pytest.mark.e2e
def test_csp_connect_src_allows_ipv6_loopback_websocket(tmp_path: pathlib.Path) -> None:
    """W3C CSP Level 3 / Chromium oracle:
    1) `connect-src` MUST include `'self'` (which matches same-origin `ws://[::1]:<port>`) and
       MUST NOT contain Chromium-invalid bracketed `ws://[::1]:*`.
    2) A real IPv6 `::1` loopback server MUST allow `ws://[::1]:<port>/ws` with matching
       `Origin: http://[::1]:<port>` and reject cross-port `Origin: http://[::1]:<other>` (403).
    """

    async def _run() -> None:
        async with _open_live_server(tmp_path) as (client, _app, _dsx):
            resp = await client.get("/")
            assert resp.status == 200
            csp = resp.headers["Content-Security-Policy"]
            directives = _parse_csp_directives(csp)
            connect_src = set(directives.get("connect-src", []))
            assert "'self'" in connect_src
            assert "ws://[::1]:*" not in connect_src
            assert "ws://[::1]:*" not in csp

        # Spin up an actual IPv6 ::1 loopback server when IPv6 loopback is supported on host
        try:
            ipv6_port = _find_free_tcp_port(socket.AF_INET6)
        except OSError:
            return

        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p_ipv6", os_build=19045)
        app = create_web_app(engine, dsx_server=None)
        runner = aiohttp.web.AppRunner(app)
        await runner.setup()
        try:
            site = aiohttp.web.TCPSite(runner, host="::1", port=ipv6_port)
            await site.start()
            wrong_port = 9999 if ipv6_port != 9999 else 9998
            same_origin_v6 = f"http://[::1]:{ipv6_port}"
            cross_origin_v6 = f"http://[::1]:{wrong_port}"
            async with aiohttp.ClientSession() as session:
                async with session.get(f"{same_origin_v6}/") as r_idx:
                    assert r_idx.status == 200
                    d_v6 = _parse_csp_directives(r_idx.headers["Content-Security-Policy"])
                    assert "'self'" in d_v6.get("connect-src", [])
                    assert "ws://[::1]:*" not in r_idx.headers["Content-Security-Policy"]

                async with session.ws_connect(
                    f"ws://[::1]:{ipv6_port}/ws",
                    headers={"Origin": same_origin_v6, "Sec-Fetch-Site": "same-origin"},
                ) as ws_v6:
                    frame = await ws_v6.receive_json(timeout=2.0)
                    assert frame["type"] == "telemetry"

                with pytest.raises(aiohttp.WSServerHandshakeError) as exc_v6:
                    async with session.ws_connect(
                        f"ws://[::1]:{ipv6_port}/ws",
                        headers={"Origin": cross_origin_v6},
                    ):
                        pass
                assert exc_v6.value.status == 403
        finally:
            await runner.cleanup()
            await engine.stop()

    asyncio.run(_run())


@pytest.mark.e2e
def test_csrf_rejects_wrong_empty_and_browser_missing_token_on_all_mutating_routes(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        async with _open_live_server(tmp_path) as (client, _app, _dsx):
            _ = await _get_csrf_token(client)
            same_origin = f"http://127.0.0.1:{client.port}"

            bad_header_sets: tuple[tuple[str, dict[str, str]], ...] = (
                ("wrong-token", {CSRF_TOKEN_HEADER: "definitely-wrong-token-value"}),
                ("empty-token", {CSRF_TOKEN_HEADER: ""}),
                ("origin-missing-csrf", {"Origin": same_origin}),
                ("sec-fetch-missing-csrf", {"Sec-Fetch-Site": "same-origin"}),
                ("referer-missing-csrf", {"Referer": f"{same_origin}/"}),
            )

            for route, payload in ALL_MUTATING_JSON_ROUTES:
                for label, hdrs in bad_header_sets:
                    resp = await client.post(route, json=payload, headers=hdrs)
                    assert resp.status == 403, (
                        f"CSRF bypass on {route} ({label}): got {resp.status}"
                    )
                    err = await resp.json()
                    assert err["ok"] is False and "csrf" in err["error"].lower()

            for label, hdrs in bad_header_sets:
                resp_up = await _send_multipart_upload(client, hdrs)
                assert resp_up.status == 403, (
                    f"CSRF bypass on /api/mods/upload-zip ({label}): got {resp_up.status}"
                )

    asyncio.run(_run())


@pytest.mark.e2e
def test_csrf_rejects_missing_header_unconditionally_on_all_mutating_routes(
    tmp_path: pathlib.Path,
) -> None:
    """Independent CSRF oracle: EVERY mutating route MUST reject 403 when X-CSRF-Token is absent,
    even if Origin/Sec-Fetch-Site/Referer headers are omitted."""

    async def _run() -> None:
        async with _open_live_server(tmp_path) as (client, _app, _dsx):
            _ = await _get_csrf_token(client)
            failures: list[str] = []

            for route, payload in ALL_MUTATING_JSON_ROUTES:
                resp = await client.post(route, json=payload)
                if resp.status != 403:
                    failures.append(f"{route} -> HTTP {resp.status}")

            resp_up = await _send_multipart_upload(client, {})
            if resp_up.status != 403:
                failures.append(f"/api/mods/upload-zip -> HTTP {resp_up.status}")

            assert not failures, (
                "Mutating routes allowed state changes without X-CSRF-Token header: "
                + ", ".join(failures)
            )

    asyncio.run(_run())


@pytest.mark.e2e
def test_csrf_rejects_query_string_only_token_on_all_mutating_routes(
    tmp_path: pathlib.Path,
) -> None:
    """Independent CSRF oracle: passing the valid token in query string ONLY (without X-CSRF-Token
    header) MUST be rejected with 403 on EVERY mutating route."""

    async def _run() -> None:
        async with _open_live_server(tmp_path) as (client, _app, _dsx):
            valid_token = await _get_csrf_token(client)
            failures: list[str] = []

            for route, payload in ALL_MUTATING_JSON_ROUTES:
                resp = await client.post(f"{route}?csrf_token={valid_token}", json=payload)
                if resp.status != 403:
                    failures.append(f"{route}?csrf_token=... -> HTTP {resp.status}")

            resp_up = await _send_multipart_upload(
                client, {}, query=f"?csrf_token={valid_token}"
            )
            if resp_up.status != 403:
                failures.append(f"/api/mods/upload-zip?csrf_token=... -> HTTP {resp_up.status}")

            assert not failures, (
                "Mutating routes accepted query-string-only CSRF token without header: "
                + ", ".join(failures)
            )

    asyncio.run(_run())


@pytest.mark.e2e
def test_origin_dns_rebinding_and_cswsh_blocked_on_http_and_ws(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_live_server(tmp_path) as (client, _app, _dsx):
            token = await _get_csrf_token(client)
            port = client.port
            wrong_port = 9999 if port != 9999 else 9998

            evil_origins = (
                "https://evil.com",
                "http://127.0.0.1.evil.com",
                f"http://127.0.0.1.evil.com:{port}",
                f"http://127.0.0.1:{wrong_port}",
                f"http://localhost:{wrong_port}",
                "null",
                "",
                f"http://127.0.0.1:{port}/path",
                f"http://127.0.0.1:{port}?q=1",
                f"http://127.0.0.1:{port}#frag",
                f"http://127.0.0.1:{port};param",
                f"http://127.0.0.1:00{port}",
                f"http://user:pass@127.0.0.1:{port}",
                "http://[bad",
                f"ftp://127.0.0.1:{port}",
            )

            for bad_origin in evil_origins:
                r_mut = await client.post(
                    "/api/output",
                    json={"lightbar_rgb": [255, 0, 0]},
                    headers={"Origin": bad_origin, CSRF_TOKEN_HEADER: token},
                )
                assert r_mut.status == 403, f"HTTP POST allowed Origin={bad_origin!r}"

                # Real WebSocket upgrade attempt (CSWSH) MUST reject 403
                with pytest.raises(aiohttp.WSServerHandshakeError) as exc_ws:
                    async with client.ws_connect("/ws", headers={"Origin": bad_origin}):
                        pass
                assert exc_ws.value.status == 403, f"CSWSH allowed Origin={bad_origin!r}"

            for bad_sfs in ("cross-site", "same-site"):
                r_sfs = await client.post(
                    "/api/output",
                    json={},
                    headers={"Sec-Fetch-Site": bad_sfs, CSRF_TOKEN_HEADER: token},
                )
                assert r_sfs.status == 403
                with pytest.raises(aiohttp.WSServerHandshakeError) as exc_sfs:
                    async with client.ws_connect("/ws", headers={"Sec-Fetch-Site": bad_sfs}):
                        pass
                assert exc_sfs.value.status == 403

            # DNS-rebinding Host headers blocked on GET, POST, and WS upgrade
            evil_hosts = (
                "evil.com:8765",
                "127.0.0.1.evil.com:8765",
                "localhost.evil.com:8765",
                "127.0.0.1:0",
                "127.0.0.1:99999",
                "127.0.0.1:008765",
                "127.0.0.1:abc",
                "127.0.0.1@evil.com",
                "127.0.0.1?evil.com",
                "127.0.0.1#evil.com",
                "[invalid",
            )
            for bad_host in evil_hosts:
                r_get = await client.get("/api/state", headers={"Host": bad_host})
                assert r_get.status == 403, f"GET allowed Host={bad_host!r}"
                r_post = await client.post(
                    "/api/output",
                    json={},
                    headers={"Host": bad_host, CSRF_TOKEN_HEADER: token},
                )
                assert r_post.status == 403, f"POST allowed Host={bad_host!r}"
                with pytest.raises(aiohttp.WSServerHandshakeError) as exc_h:
                    async with client.ws_connect("/ws", headers={"Host": bad_host}):
                        pass
                assert exc_h.value.status == 403, f"WS allowed Host={bad_host!r}"

    asyncio.run(_run())


@pytest.mark.e2e
def test_oversized_json_body_returns_413_payload_too_large(tmp_path: pathlib.Path) -> None:
    """Independent HTTP RFC 9110 oracle: bodies exceeding body size cap MUST return 413, not 400."""

    async def _chunked_big() -> AsyncIterator[bytes]:
        yield b'{"name":"'
        for _ in range(10):
            yield b"A" * 60_000
        yield b'"}'

    async def _run() -> None:
        async with _open_live_server(tmp_path) as (client, _app, _dsx):
            token = await _get_csrf_token(client)
            hdrs = {"Content-Type": "application/json", CSRF_TOKEN_HEADER: token}

            oversized = b'{"name":"' + (b"X" * (MAX_JSON_BODY_BYTES + 1024)) + b'"}'
            r_cl = await client.post("/api/recorder/import", data=oversized, headers=hdrs)
            r_chunked = await client.post("/api/output", data=_chunked_big(), headers=hdrs)
            failures: list[str] = []
            if r_cl.status != 413:
                failures.append(f"Content-Length > 512 KiB -> HTTP {r_cl.status} (expected 413)")
            if r_chunked.status != 413:
                failures.append(f"chunked > 512 KiB -> HTTP {r_chunked.status} (expected 413)")
            assert not failures, "; ".join(failures)

    asyncio.run(_run())


@pytest.mark.e2e
def test_body_parsing_torture_nested_json_invalid_utf8_and_non_object(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        async with _open_live_server(tmp_path) as (client, _app, _dsx):
            token = await _get_csrf_token(client)
            hdrs = {"Content-Type": "application/json", CSRF_TOKEN_HEADER: token}

            must_reject_400: tuple[tuple[str, bytes], ...] = (
                ("unclosed_braces_300", b"{" * 300),
                ("unclosed_brackets_300", b"[" * 300),
                ("nested_arrays_300", b"[" * 300 + b"]" * 300),
                ("recursion_arrays_3500", b"[" * 3500 + b"]" * 3500),
                ("recursion_objects_3500", b'{"a":' * 3500 + b"1" + b"}" * 3500),
                ("invalid_utf8_raw", b"\xff\xfe\xfd\x80"),
                ("invalid_utf8_in_json", b'{"a": "\xff\xfe"}'),
                ("non_object_array", b"[]"),
                ("non_object_int", b"123"),
                ("non_object_str", b'"hi"'),
                ("non_object_null", b"null"),
            )

            for route in (
                "/api/triggers",
                "/api/output",
                "/api/recorder/import",
                "/api/dsx/test",
                "/api/profiles/save",
            ):
                for label, raw in must_reject_400:
                    resp = await client.post(route, data=raw, headers=hdrs)
                    assert resp.status == 400, (
                        f"Expected clean 400 (never 500) on {route} for {label}, got {resp.status}"
                    )
                    body = await resp.json()
                    assert body["ok"] is False

            # Valid depth-300 nested JSON object (< Python recursion limit): must NEVER 500,
            # and must return 400 on routes with required schema fields.
            nested_obj_300 = b'{"a":' * 300 + b"1" + b"}" * 300
            for strict_route in ("/api/triggers", "/api/recorder/import", "/api/profiles/save"):
                r_strict = await client.post(strict_route, data=nested_obj_300, headers=hdrs)
                assert r_strict.status == 400
            for lenient_route in ("/api/output", "/api/dsx/test"):
                r_len = await client.post(lenient_route, data=nested_obj_300, headers=hdrs)
                assert r_len.status in (200, 400)

    asyncio.run(_run())


@pytest.mark.e2e
def test_chunked_multipart_upload_torture_never_500(tmp_path: pathlib.Path) -> None:
    async def _gen(chunks: list[bytes]) -> AsyncIterator[bytes]:
        for chunk in chunks:
            yield chunk

    @allow_mock("WAIVER-120")
    async def _run() -> None:
        async with _open_live_server(tmp_path) as (client, _app, _dsx):
            token = await _get_csrf_token(client)
            mp_hdrs = {
                "Content-Type": "multipart/form-data; boundary=redteambound",
                CSRF_TOKEN_HEADER: token,
            }

            # 1. Single >512 KiB line without newline -> aiohttp LineTooLong -> clean 400
            r_long = await client.post(
                "/api/mods/upload-zip",
                data=_gen([b"A" * 600_000, b"\r\n--redteambound--\r\n"]),
                headers=mp_hdrs,
            )
            assert r_long.status == 400
            assert (await r_long.json())["error"] == "Invalid multipart upload"

            # 2. Chunked huge preamble (>64 KiB short lines) -> overhead cap -> clean 413
            preamble = [b"junk-preamble-line\r\n" * 200 for _ in range(30)]
            preamble.append(b"--redteambound--\r\n")
            r_pre = await client.post("/api/mods/upload-zip", data=_gen(preamble), headers=mp_hdrs)
            assert r_pre.status == 413

            # 3. Chunked total stream cap exceeded -> clean 413
            with patch("dualsense_bridge.web.routes_mods._MAX_MULTIPART_STREAM_BYTES", 512):
                part_hdr = (
                    b"--redteambound\r\n"
                    b'Content-Disposition: form-data; name="file"; filename="a.zip"\r\n\r\n'
                )
                r_cap = await client.post(
                    "/api/mods/upload-zip",
                    data=_gen([part_hdr, b"Z" * 1024, b"\r\n--redteambound--\r\n"]),
                    headers=mp_hdrs,
                )
                assert r_cap.status == 413

            # 4. Missing boundary parameter -> clean 400 (never 500)
            r_nobnd = await client.post(
                "/api/mods/upload-zip",
                data=b"--abc--",
                headers={"Content-Type": "multipart/form-data", CSRF_TOKEN_HEADER: token},
            )
            assert r_nobnd.status == 400

            # 5. Non-multipart Content-Type -> clean 415
            r_json = await client.post(
                "/api/mods/upload-zip",
                json={"mod_id": "x"},
                headers={CSRF_TOKEN_HEADER: token},
            )
            assert r_json.status == 415

            # 6. Unexpected field, duplicate field, missing mod_id, oversized mod_id, corrupt zip
            f_unexp = aiohttp.FormData()
            f_unexp.add_field("evil_field", "val", content_type="text/plain")
            r_unexp = await client.post(
                "/api/mods/upload-zip", data=f_unexp, headers={CSRF_TOKEN_HEADER: token}
            )
            assert r_unexp.status == 400 and "Unexpected multipart" in (await r_unexp.text())

            f_dup = aiohttp.FormData()
            f_dup.add_field("mod_id", "a", content_type="text/plain")
            f_dup.add_field("mod_id", "b", content_type="text/plain")
            r_dup = await client.post(
                "/api/mods/upload-zip", data=f_dup, headers={CSRF_TOKEN_HEADER: token}
            )
            assert r_dup.status == 400 and "Duplicate multipart" in (await r_dup.text())

            f_noid = aiohttp.FormData()
            f_noid.add_field("file", _make_clean_zip(), filename="ok.zip")
            r_noid = await client.post(
                "/api/mods/upload-zip", data=f_noid, headers={CSRF_TOKEN_HEADER: token}
            )
            assert r_noid.status == 400 and "Missing mod_id" in (await r_noid.text())

            f_bigid = aiohttp.FormData()
            f_bigid.add_field("mod_id", "m" * 300, content_type="text/plain")
            r_bigid = await client.post(
                "/api/mods/upload-zip", data=f_bigid, headers={CSRF_TOKEN_HEADER: token}
            )
            assert r_bigid.status == 400 and "safety limit" in (await r_bigid.text())

            f_badzip = aiohttp.FormData()
            f_badzip.add_field("mod_id", "nexus_rdr2_ps_icons", content_type="text/plain")
            f_badzip.add_field("file", b"not-a-real-zip", filename="bad.zip")
            r_badzip = await client.post(
                "/api/mods/upload-zip", data=f_badzip, headers={CSRF_TOKEN_HEADER: token}
            )
            assert r_badzip.status == 400 and "ZIP" in (await r_badzip.text())

    asyncio.run(_run())


@pytest.mark.e2e
def test_static_asset_path_traversal_wire_oracle(tmp_path: pathlib.Path) -> None:
    """Send raw unnormalized HTTP/1.1 traversal probes over TCP so client URL normalization
    cannot mask server-side static traversal vulnerabilities."""

    async def _run() -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p_trav", os_build=19045)
        app = create_web_app(engine, dsx_server=None)
        runner = aiohttp.web.AppRunner(app)
        await runner.setup()
        port = _find_free_tcp_port()
        site = aiohttp.web.TCPSite(runner, host="127.0.0.1", port=port)
        await site.start()
        try:
            traversal_paths = (
                "/static/../server.py",
                "/static/%2e%2e/server.py",
                "/static/%2e%2e%2fserver.py",
                "/static/..%5cserver.py",
                "/static/",
                "/static/../../cli.py",
            )
            for raw_path in traversal_paths:
                req = (
                    f"GET {raw_path} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                status, _hdr, body = await _raw_http_request("127.0.0.1", port, req)
                assert status in (400, 403, 404), (
                    f"Traversal probe {raw_path!r} returned unexpected HTTP {status}"
                )
                assert b"create_web_app" not in body and b"def main" not in body
        finally:
            await runner.cleanup()
            await engine.stop()

    asyncio.run(_run())


@pytest.mark.e2e
def test_static_asset_null_byte_probe_returns_clean_4xx(tmp_path: pathlib.Path) -> None:
    """Independent security oracle: URL-encoded NUL bytes in /static/ paths MUST return a clean
    400/403/404 response and NEVER crash FileResponse.prepare() or drop the connection."""

    async def _run() -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p_nul", os_build=19045)
        app = create_web_app(engine, dsx_server=None)
        runner = aiohttp.web.AppRunner(app)
        await runner.setup()
        port = _find_free_tcp_port()
        site = aiohttp.web.TCPSite(runner, host="127.0.0.1", port=port)
        await site.start()
        try:
            failures: list[str] = []
            for raw_path in ("/static/app.js%00.png", "/static/%00"):
                req = (
                    f"GET {raw_path} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                status, _hdr, body = await _raw_http_request("127.0.0.1", port, req)
                if status not in (400, 403, 404):
                    failures.append(f"{raw_path!r} -> HTTP {status} (body={body[:80]!r})")
            assert not failures, (
                "Static NUL-byte probes crashed or failed to return 400/403/404: "
                + "; ".join(failures)
            )
        finally:
            await runner.cleanup()
            await engine.stop()

    asyncio.run(_run())


@pytest.mark.e2e
def test_websocket_10_clients_fanout_clean_shutdown_and_stale_csrf_recovery(
    tmp_path: pathlib.Path,
) -> None:
    @allow_mock("WAIVER-120")
    async def _run() -> None:
        # Phase 1: Stale CSRF token recovery across real server restart (zero deprecation warnings)
        mock1 = MockDualSenseTransport(wire_mode="usb")
        mock1.open()
        eng1 = DualSenseWorkbenchEngine(mock1, profile_dir=tmp_path / "p_ws10_a", os_build=19045)
        app1 = create_web_app(eng1, dsx_server=None)
        runner1 = aiohttp.web.AppRunner(app1)
        await runner1.setup()
        port = _find_free_tcp_port()
        await aiohttp.web.TCPSite(runner1, host="127.0.0.1", port=port).start()
        base = f"http://127.0.0.1:{port}"
        try:
            async with (
                aiohttp.ClientSession() as s1,
                s1.get(f"{base}/api/state") as r1,
            ):
                assert r1.status == 200 and r1.headers["Cache-Control"] == "no-store"
                stale_token = str((await r1.json())["data"]["csrf_token"])
        finally:
            await runner1.cleanup()
            await eng1.stop()

        # Phase 2: Fresh server instance on the same port -> stale token rejected, fresh succeeds,
        # then 10 simultaneous WS clients connect, receive fan-out, and shut down cleanly.
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p_ws10", os_build=19045)
        app = create_web_app(engine, dsx_server=None)
        runner = aiohttp.web.AppRunner(app)
        await runner.setup()
        await aiohttp.web.TCPSite(runner, host="127.0.0.1", port=port).start()
        same_origin = base
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    f"{base}/api/output",
                    json={"lightbar_rgb": [10, 20, 30]},
                    headers={"Origin": same_origin, CSRF_TOKEN_HEADER: stale_token},
                ) as r_stale:
                    assert r_stale.status == 403
                    assert "csrf" in (await r_stale.json())["error"].lower()

                async with session.get(f"{base}/api/state") as r2:
                    fresh_token = str((await r2.json())["data"]["csrf_token"])
                assert fresh_token != stale_token

                async with session.post(
                    f"{base}/api/output",
                    json={"lightbar_rgb": [10, 20, 30]},
                    headers={"Origin": same_origin, CSRF_TOKEN_HEADER: fresh_token},
                ) as r_ok:
                    assert r_ok.status == 200

                # Connect 10 simultaneous WS clients
                clients = [
                    await session.ws_connect(
                        f"{base}/ws",
                        headers={"Origin": same_origin, "Sec-Fetch-Site": "same-origin"},
                    )
                    for _ in range(10)
                ]
                initial_frames = await asyncio.gather(
                    *(ws.receive_json(timeout=2.0) for ws in clients)
                )
                assert all(f["type"] == "telemetry" for f in initial_frames)
                assert len(app[APP_WS_CLIENTS_KEY]) == 10
                assert len(engine._subscribers) == 1

                # Verify single-serialization telemetry broadcast to all 10 simultaneous clients
                orig_dumps = json.dumps
                dumps_calls = 0

                def _counting_dumps(*args: Any, **kwargs: Any) -> str:
                    nonlocal dumps_calls
                    dumps_calls += 1
                    return orig_dumps(*args, **kwargs)

                with patch("dualsense_bridge.web.server.json.dumps", side_effect=_counting_dumps):
                    engine.tick(poll_game=False, read_transport=False)
                    broadcast_frames = await asyncio.gather(
                        *(ws.receive_json(timeout=2.0) for ws in clients)
                    )
                assert dumps_calls == 1, (
                    f"Expected 1 json.dumps across 10 clients, got {dumps_calls}"
                )
                assert all(f["type"] == "telemetry" for f in broadcast_frames)
                assert all(f == broadcast_frames[0] for f in broadcast_frames)

                # Verify ping/pong + ignored text/binary frames on one live client
                await clients[0].send_str("ignored")
                await clients[0].send_bytes(b"\x00\x01")
                await clients[0].send_str("ping")
                assert await clients[0].receive_str(timeout=2.0) == "pong"

                # Add unprepared dummy WS to verify graceful skip branch during shutdown
                unprepared = aiohttp.web.WebSocketResponse()
                app[APP_WS_CLIENTS_KEY].add(unprepared)

                # Graceful shutdown MUST close all 10 WS clients promptly without hangs
                t0 = time.perf_counter()
                await asyncio.wait_for(runner.cleanup(), timeout=3.0)
                elapsed = time.perf_counter() - t0
                assert elapsed < 2.5, f"runner.cleanup() stalled for {elapsed:.2f}s"

                close_msgs = await asyncio.gather(*(ws.receive(timeout=2.0) for ws in clients))
                assert all(
                    m.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED)
                    for m in close_msgs
                )
                await asyncio.gather(*(ws.close() for ws in clients))
                app[APP_WS_CLIENTS_KEY].discard(unprepared)
                assert len(app[APP_WS_CLIENTS_KEY]) == 0
                assert len(engine._subscribers) == 0
                assert app[APP_WS_BROADCASTER_KEY]._queue is None
        finally:
            await engine.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. Full REST Route Functional & Error-Path Coverage (server + live + mods)
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-120")
async def _exercise_core_routes(
    client: TestClient[Any, Any], app: aiohttp.web.Application, auth: dict[str, str]
) -> None:
    # GET / & /favicon.ico & /api/doctor & /api/profiles
    r_idx = await client.get("/")
    assert r_idx.status == 200 and "DS5SenseLink" in (await r_idx.text())
    r_fav = await client.get("/favicon.ico")
    assert r_fav.status == 200 and "<svg" in (await r_fav.text())
    r_doc = await client.get("/api/doctor")
    assert r_doc.status == 200 and len((await r_doc.json())["data"]["items"]) >= 6

    r_prof = await client.get("/api/profiles")
    prof_data = (await r_prof.json())["data"]
    assert len(prof_data["profiles"]) >= 5 and "heavy_rifle" in prof_data["trigger_presets"]

    # Profile select/save + 404/400/503
    assert (
        await client.post("/api/profiles/select", json={"profile_id": "missing"}, headers=auth)
    ).status == 404
    assert (
        await client.post("/api/profiles/select", json={"profile_id": "racing_sim"}, headers=auth)
    ).status == 200
    assert (
        await client.post("/api/profiles/save", json={"id": "../bad", "name": "X"}, headers=auth)
    ).status == 400
    assert (
        await client.post(
            "/api/profiles/save",
            json={"id": "custom_redteam", "name": "RedTeam", "lightbar_rgb": [1, 2, 3]},
            headers=auth,
        )
    ).status == 200

    # Triggers: all 7 modes + 10-zone + invalid bounds
    assert (
        await client.post(
            "/api/triggers",
            json={
                "side": "right",
                "trigger": {"mode": "weapon", "position": 1, "end_position": 5, "strength": 5},
            },
            headers=auth,
        )
    ).status == 400
    for trig in (
        {"mode": "off"},
        {"mode": "feedback", "position": 2, "strength": 6},
        {"mode": "weapon", "position": 2, "end_position": 5, "strength": 7},
        {"mode": "vibration", "position": 1, "strength": 5, "frequency": 30},
        {"mode": "bow", "position": 1, "end_position": 5, "strength": 6, "snap_force": 5},
        {
            "mode": "galloping",
            "position": 1,
            "end_position": 6,
            "first_foot": 2,
            "second_foot": 5,
            "frequency": 15,
        },
        {
            "mode": "machine",
            "position": 1,
            "end_position": 7,
            "amplitude_a": 3,
            "amplitude_b": 7,
            "frequency": 20,
            "period": 3,
        },
        {"mode": "feedback", "zones": [0, 1, 2, 3, 4, 5, 6, 7, 8, 8]},
    ):
        r_t = await client.post(
            "/api/triggers", json={"side": "right", "trigger": trig}, headers=auth
        )
        assert r_t.status == 200 and len((await r_t.json())["data"]["curve"]) == 10

    # Output: RGB validation error, rumble + preserve_audio_haptics, RGB-only, clear_override
    assert (
        await client.post("/api/output", json={"lightbar_rgb": [999, -1, 300]}, headers=auth)
    ).status == 400
    assert (
        await client.post(
            "/api/output",
            json={"preserve_audio_haptics": False, "motor_left": 120, "motor_right": 60},
            headers=auth,
        )
    ).status == 200
    assert (
        await client.post(
            "/api/output",
            json={"lightbar_rgb": [12, 34, 56], "player_leds": 5, "mute_led": 1},
            headers=auth,
        )
    ).status == 200
    assert (
        await client.post("/api/output", json={"clear_override": True}, headers=auth)
    ).status == 200

    # Haptics & Mic DSP
    r_hb = await client.post(
        "/api/audio/haptics", json={"crossover_hz": 160.0, "run_test_burst": True}, headers=auth
    )
    burst = (await r_hb.json())["data"]["burst"]
    assert burst["pcm_4ch_bytes"] == 512 * 8 and len(burst["bt_tlv_0x12_hex"]) == 128
    r_hn = await client.post(
        "/api/audio/haptics", json={"crossover_hz": 150.0, "run_test_burst": False}, headers=auth
    )
    assert r_hn.status == 200 and "burst" not in (await r_hn.json())["data"]
    assert (
        await client.post("/api/audio/haptics", json={"crossover_hz": 5.0}, headers=auth)
    ).status == 400

    r_mn = await client.post(
        "/api/audio/mic-dsp", json={"run_test_signal": False}, headers=auth
    )
    assert r_mn.status == 200 and "test" not in (await r_mn.json())["data"]
    for mode in ("speech_plus_rumble", "quiet_noise"):
        r_m = await client.post(
            "/api/audio/mic-dsp",
            json={"run_test_signal": True, "signal_mode": mode},
            headers=auth,
        )
        assert r_m.status == 200 and (await r_m.json())["data"]["test"]["sample_count"] == 2880
    assert (
        await client.post(
            "/api/audio/mic-dsp",
            json={"open_threshold_db": -50.0, "close_threshold_db": -20.0},
            headers=auth,
        )
    ).status == 400

    # Recorder full lifecycle: export 404 -> start -> trigger -> stop -> export -> replay -> import
    assert (await client.get("/api/recorder/export")).status == 404
    assert (await client.post("/api/recorder/start", json={"name": ""}, headers=auth)).status == 400
    assert (
        await client.post("/api/recorder/start", json={"name": "lab_sess"}, headers=auth)
    ).status == 200
    await client.post(
        "/api/triggers", json={"side": "left", "trigger": {"mode": "off"}}, headers=auth
    )
    r_stop = await client.post("/api/recorder/stop", json={}, headers=auth)
    assert r_stop.status == 200 and len((await r_stop.json())["data"]["frames"]) >= 2
    exported = (await (await client.get("/api/recorder/export")).json())["data"]
    assert (
        await client.post("/api/recorder/replay", json={"speed": 0.0}, headers=auth)
    ).status == 400
    r_rep = await client.post("/api/recorder/replay", json={"speed": 10.0}, headers=auth)
    assert r_rep.status == 200 and (await r_rep.json())["data"]["frames_played"] >= 2
    r_imp = await client.post("/api/recorder/import", json=exported, headers=auth)
    assert r_imp.status == 200 and (await r_imp.json())["data"]["name"] == "lab_sess"

    # Mock input & DSX test (reply, no-reply, opcode firewall)
    assert (await client.post("/api/mock/input", json={"l2": 999}, headers=auth)).status == 400
    r_mi = await client.post("/api/mock/input", json={"l2": 200, "r2": 120}, headers=auth)
    assert r_mi.status == 200 and (await r_mi.json())["data"]["l2"] == 200

    r_dsx_st = await client.post(
        "/api/dsx/test", json={"instructions": [{"type": 11, "parameters": [0]}]}, headers=auth
    )
    dsx_st_data = (await r_dsx_st.json())["data"]
    assert r_dsx_st.status == 200 and dsx_st_data["reply"]["Status"] == "Connected"
    r_dsx_evil = await client.post(
        "/api/dsx/test",
        json={"instructions": [{"type": 1, "parameters": [0, 2, 12, 0xFE, 0, 0]}]},
        headers=auth,
    )
    evil_body = (await r_dsx_evil.json())["data"]
    assert r_dsx_evil.status == 200 and evil_body["stats"]["blocked_opcodes"] == 1
    assert evil_body["reply"] is None

    # 503 OSError branches on server routes (host path redacted!)
    engine = app[APP_ENGINE_KEY]
    for attr, route, body in (
        ("apply_manual_command", "/api/output", {"lightbar_rgb": [1, 2, 3]}),
        ("apply_trigger", "/api/triggers", {"side": "left", "trigger": {"mode": "off"}}),
        ("select_profile", "/api/profiles/select", {"profile_id": "default"}),
        ("replay_recording", "/api/recorder/replay", {"speed": 2.0}),
    ):
        with patch.object(engine, attr, side_effect=OSError(r"C:\SecretDir\hid.sys")):
            r_err = await client.post(route, json=body, headers=auth)
            assert r_err.status == 503 and "SecretDir" not in (await r_err.text())


@allow_mock("WAIVER-120")
async def _exercise_live_and_mod_routes(
    client: TestClient[Any, Any],
    app: aiohttp.web.Application,
    tmp_path: pathlib.Path,
    auth: dict[str, str],
) -> None:
    engine = app[APP_ENGINE_KEY]

    # Live haptics routes
    r_ls = await client.post("/api/audio/live/start", json={"sink_mode": "mock"}, headers=auth)
    assert r_ls.status == 200 and (await r_ls.json())["data"]["running"] is True
    r_lst = await client.get("/api/audio/live/status")
    assert r_lst.status == 200 and (await r_lst.json())["data"]["running"] is True
    r_lstop = await client.post("/api/audio/live/stop", json={}, headers=auth)
    assert r_lstop.status == 200 and (await r_lstop.json())["data"]["running"] is False
    assert (
        await client.post("/api/audio/live/start", json={"sink_mode": "invalid"}, headers=auth)
    ).status == 400
    assert (
        await client.post(
            "/api/audio/live/start",
            data=b"",
            headers={"Content-Type": "application/json", **auth},
        )
    ).status == 200
    await client.post("/api/audio/live/stop", json={}, headers=auth)
    with patch.object(engine, "start_live_haptics", side_effect=OSError(r"C:\wasapi\fail")):
        r_l503 = await client.post(
            "/api/audio/live/start", json={"sink_mode": "auto"}, headers=auth
        )
        assert r_l503.status == 503 and "wasapi" not in (await r_l503.text())

    # Telemetry routes
    with (
        patch.object(engine, "start_telemetry", new=AsyncMock(return_value={"running": True})),
        patch.object(engine, "stop_telemetry", new=AsyncMock(return_value={"running": False})),
    ):
        assert (await client.post("/api/telemetry/start", json={}, headers=auth)).status == 200
        assert (await client.get("/api/telemetry/status")).status == 200
        assert (await client.post("/api/telemetry/stop", json={}, headers=auth)).status == 200
    for route in ("/api/telemetry/start", "/api/telemetry/stop", "/api/audio/live/stop"):
        assert (
            await client.post(route, data=b"{}", headers={"Content-Type": "text/plain", **auth})
        ).status == 415
    assert (
        await client.post(
            "/api/telemetry/simulate",
            json={"source": "forza", "speed_kmh": 210.0, "abs_active": True},
            headers=auth,
        )
    ).status == 200
    assert (
        await client.post("/api/telemetry/simulate", json={"speed_kmh": -5.0}, headers=auth)
    ).status == 400
    with patch.object(engine, "simulate_telemetry", side_effect=OSError(r"C:\tel\err")):
        r_t503 = await client.post(
            "/api/telemetry/simulate", json={"source": "forza"}, headers=auth
        )
        assert r_t503.status == 503 and "tel" not in (await r_t503.text())

    # Connection policy routes (all branches + OSError 503)
    r_p1 = await client.post(
        "/api/connection/policy",
        json={
            "auto_profile_enabled": False,
            "force_override_native": True,
            "simulated_connection_mode": "bluetooth",
            "direct_hid_yield_games": ["rdr2"],
            "toggle_direct_hid_game": "rdr2",
            "toggle_direct_hid_enabled": True,
        },
        headers=auth,
    )
    assert r_p1.status == 200 and "rdr2" in (await r_p1.json())["data"]["direct_hid_yield_games"]
    with patch.object(engine, "toggle_direct_hid_yield_game", return_value={"plain": True}):
        r_p2 = await client.post(
            "/api/connection/policy",
            json={"toggle_direct_hid_game": "rdr2", "toggle_direct_hid_enabled": False},
            headers=auth,
        )
        assert r_p2.status == 200 and (await r_p2.json())["data"] == {"plain": True}
    assert (
        await client.post(
            "/api/connection/policy", json={"simulated_connection_mode": "bad"}, headers=auth
        )
    ).status == 400
    with patch.object(engine, "set_connection_policy", side_effect=OSError(r"C:\hid\busy")):
        assert (
            await client.post(
                "/api/connection/policy", json={"force_override_native": False}, headers=auth
            )
        ).status == 503

    # Mod Hub catalog, download (incl. secret redaction), upload -> install -> uninstall
    for qs in ("", "?tier=github_release", "?tier=nexusmods", "?tier=", "?game_id=rdr2"):
        r_cat = await client.get(f"/api/mods/catalog{qs}")
        assert r_cat.status == 200 and "mods" in (await r_cat.json())["data"]
    assert (await client.get("/api/mods/catalog?tier=unknown")).status == 400

    r_sec = await client.post(
        "/api/mods/download",
        json={"mod_ids": ["awalol_ds5dongle"], "nexus_api_key": "SECRET_KEY_" + "Z" * 280},
        headers=auth,
    )
    assert r_sec.status == 400 and "SECRET_KEY_" not in (await r_sec.text())

    downloader = app[APP_MOD_DOWNLOADER_KEY]
    with patch.object(
        downloader, "download_batch", new=AsyncMock(return_value={"staged": [], "errors": []})
    ) as m_dl:
        r_dl = await client.post(
            "/api/mods/download",
            json={"mod_ids": ["awalol_ds5dongle"], "nexus_api_key": "k_test"},
            headers=auth,
        )
        assert r_dl.status == 200
        m_dl.assert_awaited_once_with(["awalol_ds5dongle"], nexus_api_key="k_test")
    with patch.object(
        downloader, "download_batch", new=AsyncMock(side_effect=aiohttp.ClientError("upstream"))
    ):
        assert (
            await client.post(
                "/api/mods/download", json={"mod_ids": ["awalol_ds5dongle"]}, headers=auth
            )
        ).status == 502

    # Upload -> Install -> Uninstall -> 404 -> OSError 400
    assert (await _send_multipart_upload(client, auth)).status == 200
    game_dir = tmp_path / "SampleGameDir"
    game_dir.mkdir()
    r_miss = await client.post(
        "/api/mods/install",
        json={"mod_id": "nonexistent_mod", "target_dir": str(game_dir)},
        headers=auth,
    )
    assert r_miss.status == 404 and "SampleGameDir" not in (await r_miss.text())
    r_bad_dir = await client.post(
        "/api/mods/install",
        json={"mod_id": "nexus_rdr2_ps_icons", "target_dir": r"C:\Users\Nobody\PrivateGame"},
        headers=auth,
    )
    assert r_bad_dir.status == 400 and "PrivateGame" not in (await r_bad_dir.text())

    r_inst = await client.post(
        "/api/mods/install",
        json={"mod_id": "nexus_rdr2_ps_icons", "target_dir": str(game_dir)},
        headers=auth,
    )
    assert r_inst.status == 200 and (game_dir / "mod_readme.txt").exists()

    r_un = await client.post(
        "/api/mods/uninstall", json={"mod_id": "nexus_rdr2_ps_icons"}, headers=auth
    )
    assert r_un.status == 200 and not (game_dir / "mod_readme.txt").exists()
    assert (
        await client.post(
            "/api/mods/uninstall", json={"mod_id": "nexus_rdr2_ps_icons"}, headers=auth
        )
    ).status == 404
    installer = app[APP_MOD_INSTALLER_KEY]
    with patch.object(installer, "uninstall_mod", side_effect=OSError(r"C:\locked\file")):
        r_uerr = await client.post(
            "/api/mods/uninstall", json={"mod_id": "nexus_rdr2_ps_icons"}, headers=auth
        )
        assert r_uerr.status == 503 and "locked" not in (await r_uerr.text())

    # Games scan & Buyer's guide
    fake_games = [
        InstalledGame(
            game_id="rdr2", title="RDR2", launcher="steam", install_dir=str(game_dir)
        )
    ]
    with patch("dualsense_bridge.web.routes_mods.scan_installed_games", return_value=fake_games):
        r_scan = await client.get("/api/games/scan")
        assert r_scan.status == 200 and len((await r_scan.json())["data"]["installed_games"]) == 1

    r_guide = await client.get("/api/buyers-guide")
    assert r_guide.status == 200 and "revisions" in (await r_guide.json())["data"]


@pytest.mark.e2e
def test_all_rest_routes_dsx_disabled_non_mock_and_ws_cap(tmp_path: pathlib.Path) -> None:
    @allow_mock("WAIVER-120")
    async def _run() -> None:
        async with _open_live_server(tmp_path, enable_dsx=True) as (client, app, dsx):
            assert dsx is not None
            auth = {CSRF_TOKEN_HEADER: await _get_csrf_token(client)}
            await _exercise_core_routes(client, app, auth)
            await _exercise_live_and_mod_routes(client, app, tmp_path, auth)

            # DSX OSError -> 503 redacted
            with patch.object(dsx, "handle_datagram", side_effect=OSError(r"C:\Windows\hid.sys")):
                r_dos = await client.post(
                    "/api/dsx/test",
                    json={"instructions": [{"type": 11, "parameters": [0]}]},
                    headers=auth,
                )
                assert r_dos.status == 503 and "Windows" not in (await r_dos.text())

            # Plain HTTP GET /ws (non-upgrade) -> 400 with security headers & no client leak
            r_plain_ws = await client.get("/ws")
            assert r_plain_ws.status == 400
            _assert_baseline_security_headers(r_plain_ws.headers)
            assert len(app[APP_WS_CLIENTS_KEY]) == 0

            # MAX_WS_CLIENTS cap -> 503
            ws_set = app[APP_WS_CLIENTS_KEY]
            dummies = [aiohttp.web.WebSocketResponse() for _ in range(MAX_WS_CLIENTS)]
            ws_set.update(dummies)
            try:
                assert (await client.get("/ws")).status == 503
            finally:
                for dummy in dummies:
                    ws_set.discard(dummy)

        # Secondary live server with dsx_server=None and simulated non-mock engine
        async with _open_live_server(tmp_path / "no_dsx", enable_dsx=False) as (client2, app2, _):
            auth2 = {CSRF_TOKEN_HEADER: await _get_csrf_token(client2)}
            r_no_dsx = await client2.post(
                "/api/dsx/test", json={"instructions": []}, headers=auth2
            )
            assert r_no_dsx.status == 400 and "disabled" in (await r_no_dsx.text()).lower()

            engine2 = app2[APP_ENGINE_KEY]
            with patch.object(type(engine2), "is_mock", new=property(lambda _self: False)):
                assert (
                    await client2.post("/api/mock/input", json={"l2": 5}, headers=auth2)
                ).status == 400

            async with client2.ws_connect("/ws") as ws2:
                msg = await ws2.receive_json(timeout=2.0)
                assert msg["data"]["dsx_udp"] == {
                    "running": False,
                    "ttl_seconds": 5.0,
                    "sticky_ttl": False,
                }

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Unit Oracles for http_utils, origin/host helpers, WS broadcaster & multipart proxy
# ---------------------------------------------------------------------------


class _FakeBodyPart:
    def __init__(
        self, chunks: list[bytes], name: str = "file", filename: str | None = None
    ) -> None:
        self._chunks = list(chunks)
        self.name = name
        self.filename = filename

    async def read_chunk(self, size: int = 65_536) -> bytes:
        del size
        return self._chunks.pop(0) if self._chunks else b""


@pytest.mark.unit
def test_http_utils_sanitizer_redos_and_json_helpers() -> None:
    class _CheckModel(BaseModel):
        a: int = Field(ge=0)

        @model_validator(mode="after")
        def _reject(self) -> _CheckModel:
            if self.a == 99:
                raise ValueError(r"Root fail C:\Secret\nested\file.txt")
            return self

    with pytest.raises(ValidationError) as exc_field:
        _CheckModel(a=-1)
    assert "Validation error: a:" in sanitize_error_message(exc_field.value)

    with pytest.raises(ValidationError) as exc_root:
        _CheckModel(a=99)
    root_msg = sanitize_error_message(exc_root.value)
    assert "Validation error:" in root_msg and "Secret" not in root_msg and "<path>" in root_msg

    # Verify every exception mapping branch
    assert sanitize_error_message(FileNotFoundError(r"C:\x")) == "Requested resource not found"
    assert sanitize_error_message(PermissionError(r"C:\x")) == "Filesystem permission denied"
    assert sanitize_error_message(OSError(r"C:\x")) == "System I/O operation failed"
    assert (
        sanitize_error_message(json.JSONDecodeError("x", "y", 0)) == "Malformed JSON request body"
    )
    assert sanitize_error_message(RecursionError("deep")) == "Invalid JSON payload"
    assert (
        sanitize_error_message(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"))
        == "Request body must be valid UTF-8"
    )
    assert (
        sanitize_error_message(zipfile.BadZipFile("corrupt")) == "Invalid or corrupted ZIP archive"
    )
    assert sanitize_error_message(aiohttp.ClientError("net")) == "Upstream download request failed"
    assert sanitize_error_message(KeyError("hidden")) == "Requested item not found"
    assert sanitize_error_message(ValueError(""), default="Fallback") == "Fallback"
    assert len(sanitize_error_message(ValueError("X" * 400))) == 280

    # Windows drive / UNC / extended / multi-path redaction + HTTPS preservation + ReDoS budget
    for raw, forbidden in (
        (r"Open C:\Users\Tester\Secret File.txt failed", ("Users", "Tester", "Secret")),
        (r"Copy C:\a\x.txt to D:\Users\Other\y.txt", ("Users", "Other", "y.txt")),
        (r"UNC \\?\UNC\filesrv\share\my doc.txt", ("filesrv", "share", "doc.txt")),
        (r"Device \\.\PhysicalDrive0", ("PhysicalDrive0",)),
        (r"Share \\corp\private\archive.zip", ("corp", "private")),
        (r"Relative C:Users\Tester\a.txt", ("Users", "Tester")),
        (r"Slash C:/Users/Tester/a.txt", ("Users", "Tester")),
    ):
        cleaned = sanitize_error_message(ValueError(raw))
        assert "<path>" in cleaned
        for tok in forbidden:
            assert tok not in cleaned

    url = "Blocked URL https://github.com/example/repo"
    assert sanitize_error_message(ValueError(url)) == url

    for payload in ("C:\\" + " " * 4096, "a:b" * 1400, "\\\\" * 2048, "C:\\a " * 800):
        t0 = time.perf_counter()
        _ = sanitize_error_message(ValueError(payload))
        assert (time.perf_counter() - t0) < 0.05

    @allow_mock("WAIVER-120")
    async def _run_json_helpers() -> None:
        with pytest.raises(UnsupportedMediaTypeError):
            require_json_content_type(make_mocked_request("POST", "/api/x"))
        with pytest.raises(UnsupportedMediaTypeError):
            require_json_content_type(
                make_mocked_request("POST", "/api/x", headers={"Content-Type": "text/plain"})
            )
        require_json_content_type(
            make_mocked_request(
                "POST", "/api/x", headers={"Content-Type": "APPLICATION/JSON; charset=utf-8"}
            )
        )

        req_hdr = make_mocked_request(
            "POST",
            "/api/x",
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(MAX_JSON_BODY_BYTES + 1),
            },
        )
        with pytest.raises(ValueError, match="512 KiB"):
            await read_json_text(req_hdr)

        req_chunk = make_mocked_request(
            "POST", "/api/x", headers={"Content-Type": "application/json"}
        )
        req_chunk.read = AsyncMock(return_value=b"x" * (MAX_JSON_BODY_BYTES + 1))  # type: ignore[method-assign]
        with pytest.raises(ValueError, match="512 KiB"):
            await read_json_text(req_chunk)

        req_empty = make_mocked_request(
            "POST", "/api/x", headers={"Content-Type": "application/json"}
        )
        req_empty.read = AsyncMock(return_value=b"  ")  # type: ignore[method-assign]
        assert await parse_json_object(req_empty, allow_empty=True) == {}
        with pytest.raises(ValueError, match="Invalid JSON"):
            await parse_json_object(req_empty, allow_empty=False)

    asyncio.run(_run_json_helpers())


@allow_mock("WAIVER-120")
@pytest.mark.unit
def test_host_origin_broadcaster_and_multipart_proxy_edge_cases() -> None:
    for ok_host in ("127.0.0.1", "127.0.0.1:8765", "localhost:8765", "LOCALHOST", "[::1]:8765"):
        assert _is_local_host(ok_host) is True
    for bad_host in (
        None,
        "",
        "evil.com:8765",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "127.0.0.1:008765",
        "127.0.0.1\n",
    ):
        assert _is_local_host(bad_host) is False

    no_sock = MagicMock()
    no_sock.get_extra_info.return_value = None
    req_8765 = make_mocked_request(
        "POST", "/api/output", headers={"Host": "127.0.0.1:8765"}, transport=no_sock
    )
    assert _expected_server_port(req_8765) == 8765
    req_null_tx = make_mocked_request("POST", "/api/output", headers={"Host": "127.0.0.1:8765"})
    req_null_tx._protocol.transport = None
    assert _expected_server_port(req_null_tx) == 8765

    assert _is_local_origin(None, req_8765) is True
    assert _is_local_origin("http://127.0.0.1:8765", req_8765) is True
    assert _is_local_origin("http://[::1]:8765", req_8765) is False
    assert _is_local_origin("http://localhost:8765", req_8765) is False
    assert _is_local_origin("http://127.0.0.1", req_8765) is False
    assert _is_local_origin("https://localhost", req_8765) is False

    req_v6 = make_mocked_request(
        "POST", "/api/output", headers={"Host": "[::1]:8765"}, transport=no_sock
    )
    assert _is_local_origin("http://[::1]:8765", req_v6) is True
    assert _is_local_origin("http://127.0.0.1:8765", req_v6) is False

    req_80 = make_mocked_request(
        "POST", "/api/output", headers={"Host": "localhost:80"}, transport=no_sock
    )
    assert _is_local_origin("http://localhost", req_80) is True
    assert _is_local_origin("http://127.0.0.1", req_80) is False
    assert _is_local_origin("https://localhost", req_80) is False

    @allow_mock("WAIVER-120")
    async def _run_async_units() -> None:
        # _WsBroadcaster edge branches
        mock_tx = MockDualSenseTransport(wire_mode="usb")
        mock_tx.open()
        eng = DualSenseWorkbenchEngine(mock_tx, os_build=19045)
        broadcaster = _WsBroadcaster(eng, None)
        await broadcaster._fanout_loop()  # queue is None -> returns cleanly

        closed_ws = MagicMock(closed=True, prepared=True)
        broken_ws = MagicMock(closed=False, prepared=True)
        broken_ws.send_str = AsyncMock(side_effect=ConnectionResetError("gone"))
        ok_ws = MagicMock(closed=False, prepared=True)
        ok_ws.send_str = AsyncMock()

        broadcaster.register(closed_ws)
        broadcaster.register(broken_ws)
        broadcaster.register(ok_ws)
        eng.tick(poll_game=False, read_transport=False)
        await asyncio.sleep(0.02)
        broken_ws.send_str.assert_awaited_once()
        ok_ws.send_str.assert_awaited_once()
        assert broken_ws not in broadcaster._ready_clients

        broadcaster.unregister(ok_ws)
        eng.tick(poll_game=False, read_transport=False)
        await asyncio.sleep(0.02)
        broadcaster.unregister(closed_ws)
        await broadcaster.stop()
        await eng.stop()

        # _BoundedMultipartStream + multipart unit guards
        raw = MagicMock()
        raw.readline = AsyncMock(return_value=b"abc\r\n")
        raw.read = AsyncMock(return_value=b"1234")
        raw.readany = AsyncMock(return_value=b"56")
        raw.readexactly = AsyncMock(return_value=b"78")
        raw.readchunk = AsyncMock(return_value=(b"90", True))
        raw.at_eof.return_value = False
        raw.extra_attr = "ok"

        proxy = _BoundedMultipartStream(raw, max_total_bytes=20, max_overhead_bytes=12)
        assert await proxy.readline() == b"abc\r\n"
        proxy.unread_data(b"ab")
        assert proxy.total_bytes == 3 and proxy.overhead_bytes == 3
        proxy.in_part_body = True
        assert await proxy.read(4) == b"1234"
        assert await proxy.readany() == b"56"
        assert await proxy.readexactly(2) == b"78"
        assert await proxy.readchunk() == (b"90", True)
        assert proxy.at_eof() is False and proxy.extra_attr == "ok"
        proxy.unread_data(b"90")
        assert proxy.total_bytes == 11
        raw.read = AsyncMock(return_value=b"X" * 15)
        with pytest.raises(_MultipartSizeLimitError):
            await proxy.read(15)

        with pytest.raises(ValueError, match="safety limit"):
            await _read_bounded_part_text(_FakeBodyPart([b"a" * 300], "mod_id"), max_bytes=256)  # type: ignore[arg-type]
        with pytest.raises(_MultipartSizeLimitError):
            await _read_bounded_part_bytes(_FakeBodyPart([b"0" * 20, b"1" * 20]), max_bytes=32)  # type: ignore[arg-type]

        req_cl = make_mocked_request(
            "POST",
            "/api/mods/upload-zip",
            headers={
                "Content-Type": "multipart/form-data; boundary=abc",
                "Content-Length": str(MAX_ZIP_UPLOAD_BYTES + 100_000),
            },
        )
        with pytest.raises(_MultipartSizeLimitError):
            await _read_multipart_zip(req_cl)

        nested_reader = MagicMock()
        nested_reader.next = AsyncMock(side_effect=[object(), None])
        req_nested = make_mocked_request(
            "POST",
            "/api/mods/upload-zip",
            headers={"Content-Type": "multipart/form-data; boundary=abc"},
        )
        req_nested.multipart = AsyncMock(return_value=nested_reader)  # type: ignore[method-assign]
        with pytest.raises(ValueError, match="Nested multipart"):
            await _read_multipart_zip(req_nested)

        with patch("dualsense_bridge.web.routes_mods._MAX_MULTIPART_PARTS", 0):
            many_reader = MagicMock()
            many_reader.next = AsyncMock(side_effect=[object(), None])
            req_many = make_mocked_request(
                "POST",
                "/api/mods/upload-zip",
                headers={"Content-Type": "multipart/form-data; boundary=abc"},
            )
            req_many.multipart = AsyncMock(return_value=many_reader)  # type: ignore[method-assign]
            with pytest.raises(ValueError, match="Too many multipart"):
                await _read_multipart_zip(req_many)

    asyncio.run(_run_async_units())


# ---------------------------------------------------------------------------
# 4. CLI & Zero-Install Contract Oracles (cli.py, __main__.py, run.py)
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-120")
@pytest.mark.integration
def test_cli_version_doctor_probe_and_trigger_test(capsys: pytest.CaptureFixture[str]) -> None:
    # --version and -V
    for flag in ("--version", "-V"):
        with pytest.raises(SystemExit) as exc_v:
            cli_main([flag])
        assert exc_v.value.code == 0
        assert f"ds5-senselink {__version__}" in capsys.readouterr().out

    # doctor text & JSON (healthy + error exit code 1)
    assert cli_main(["doctor"]) in (0, 1)
    assert "DS5SenseLink Doctor" in capsys.readouterr().out

    assert cli_main(["doctor", "--json"]) in (0, 1)
    doc_json = json.loads(capsys.readouterr().out)
    assert doc_json["recommended_usbip_port"] == 3241
    assert isinstance(doc_json["items"], list) and len(doc_json["items"]) >= 6

    err_report = DiagnosticReport(
        os_build=19045,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem(
                code="ERR_PROBE",
                title="Fault",
                level="error",
                summary="Failed",
                recommendation=None,
            ),
            DiagnosticItem(
                code="WARN_PROBE",
                title="Warn",
                level="warn",
                summary="Check",
                recommendation="Apply fix",
            ),
        ),
    )
    with patch("dualsense_bridge.cli.run_diagnostics", return_value=err_report):
        assert cli_main(["doctor"]) == 1
        assert "Apply fix" in capsys.readouterr().out
        assert cli_main(["doctor", "--json"]) == 1
        capsys.readouterr()

    # probe-hid: rich HID metadata + WASAPI endpoints + winmm audio + WASAPI OSError fallback
    class _RichDev:
        path = r"\\?\hid#vid_054c"
        vid = 0x054C
        pid = 0x0CE6
        product_name = "DualSense Wireless Controller"
        connection_mode = "usb"
        serial = "TESTSERIAL01"
        mac_address = "11:22:33:44:55:66"
        firmware_version = "0x00010203"
        update_version = "0x0520"
        hardware_info = "0x00000400"
        build_date = "Jan 01 2025"

    plain_dev = DeviceInfo(
        path=r"\\?\hid#vid_054c_2",
        vid=0x054C,
        pid=0x0DF2,
        product_name="DualSense Edge",
        connection_mode="bluetooth",
        serial="",
    )
    fake_wasapi = [
        WasapiEndpointDescriptor(
            endpoint_id="{ep1}",
            friendly_name="DualSense Speaker",
            instance_id=r"USB\VID_054C&PID_0CE6&MI_00\1",
            is_dualsense=True,
        ),
        WasapiEndpointDescriptor(
            endpoint_id="{ep2}",
            friendly_name="Other Output",
            instance_id=r"HDAUDIO\FUNC_01",
            is_dualsense=False,
        ),
    ]
    fake_winmm = [
        AudioEndpointInfo(
            device_id=0,
            name="Wireless Controller",
            direction="output",
            channels=4,
            is_dualsense=True,
        )
    ]
    with (
        patch(
            "dualsense_bridge.cli.enumerate_dualsense_hid_devices",
            return_value=[_RichDev(), plain_dev],
        ),
        patch("dualsense_bridge.cli.enumerate_wasapi_render_endpoints", return_value=fake_wasapi),
        patch("dualsense_bridge.cli.enumerate_winmm_audio_devices", return_value=fake_winmm),
    ):
        assert cli_main(["probe-hid"]) == 0
    probe_out = capsys.readouterr().out
    assert "MAC=11:22:33:**:**:66" in probe_out and "VID_054C&PID_0CE6" in probe_out and "44:55:66" not in probe_out and "TESTSERIAL01" not in probe_out  # noqa: E501
    assert "Wireless Controller" in probe_out

    with (
        patch("dualsense_bridge.cli.enumerate_dualsense_hid_devices", return_value=[]),
        patch(
            "dualsense_bridge.cli.enumerate_wasapi_render_endpoints",
            side_effect=OSError("COM unavailable"),
        ),
        patch("dualsense_bridge.cli.enumerate_winmm_audio_devices", return_value=[]),
    ):
        assert cli_main(["probe-hid"]) == 0
    assert "falling back to winmm" in capsys.readouterr().err

    # trigger-test: valid right & left, invalid preset -> 2, invalid side -> 2, missing dep -> 1
    assert cli_main(["trigger-test", "--preset", "heavy_rifle", "--side", "right", "--mock"]) == 0
    assert "(48 bytes)" in capsys.readouterr().out
    assert cli_main(["trigger-test", "--preset", "racing_brake", "--side", "left", "--mock"]) == 0
    capsys.readouterr()

    assert cli_main(["trigger-test", "--preset", "does_not_exist", "--mock"]) == 2
    assert "Unknown preset" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc_side:
        cli_main(["trigger-test", "--side", "center", "--mock"])
    assert exc_side.value.code == 2

    with patch(
        "dualsense_bridge.cli._build_engine",
        side_effect=ModuleNotFoundError("pydantic", name="pydantic"),
    ):
        assert cli_main(["trigger-test", "--preset", "heavy_rifle", "--mock"]) == 1
        assert "py -m pip install -e ." in capsys.readouterr().err


@allow_mock("WAIVER-120")
@pytest.mark.integration
def test_cli_serve_security_port_busy_lifecycle_and_entrypoints(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Non-loopback host MUST fail with exit code 2
    for bad_host in ("0.0.0.0", "192.168.1.50"):
        assert cli_main(["serve", "--host", bad_host, "--no-browser", "--mock"]) == 2
        assert "loopback" in capsys.readouterr().err.lower()

    # Missing dependency handler in serve -> exit code 1 + install hint
    with patch(
        "dualsense_bridge.cli._run_serve",
        side_effect=ModuleNotFoundError("aiohttp", name="aiohttp"),
    ):
        assert cli_main(["serve", "--mock", "--no-browser"]) == 1
        assert "py -m pip install -e ." in capsys.readouterr().err

    # Port-in-use OSError -> exit code 1 + concise --port hint (and port=65535 fallback to 8766)
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    busy_port = int(blocker.getsockname()[1])
    try:
        rc = cli_main(
            [
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                str(busy_port),
                "--udp-port",
                "0",
                "--mock",
                "--no-browser",
            ]
        )
        assert rc == 1
        assert f"--port {busy_port + 1}" in capsys.readouterr().err
    finally:
        blocker.close()

    with patch("dualsense_bridge.cli._run_serve", side_effect=OSError("Address in use")):
        assert (
            cli_main(["serve", "--port", "65535", "--udp-port", "0", "--mock", "--no-browser"])
            == 1
        )
        assert "--port 8766" in capsys.readouterr().err

    # Normal return & KeyboardInterrupt return 0
    def _close_ok(coro: Any) -> None:
        coro.close()

    def _close_kb(coro: Any) -> None:
        coro.close()
        raise KeyboardInterrupt

    with patch("dualsense_bridge.cli.asyncio.run", side_effect=_close_ok):
        assert cli_main(["serve", "--mock", "--no-browser", "--udp-port", "0"]) == 0
    with patch("dualsense_bridge.cli.asyncio.run", side_effect=_close_kb):
        assert cli_main(["serve", "--mock", "--no-browser", "--udp-port", "0"]) == 0

    # Live _run_serve lifecycle: free UDP, busy UDP warning, udp_port=0 + open_browser, early error
    @allow_mock("WAIVER-120")
    async def _run_serve_matrix() -> None:
        tcp1 = _find_free_tcp_port()
        udp1 = _find_free_udp_port()
        t1 = asyncio.create_task(
            _run_serve(
                host="127.0.0.1",
                port=tcp1,
                udp_port=udp1,
                prefer_mock=True,
                wire_mode="bluetooth",
                open_browser=False,
            )
        )
        try:
            st1 = await _poll_state_ready("127.0.0.1", tcp1)
            assert st1["dsx_udp"]["running"] is True and st1["dsx_udp"]["port"] == udp1
        finally:
            t1.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await t1

        # Busy UDP port warns on stderr and keeps HTTP server healthy
        tcp2 = _find_free_tcp_port()
        udp_blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_blocker.bind(("127.0.0.1", 0))
        busy_udp = int(udp_blocker.getsockname()[1])
        t2 = asyncio.create_task(
            _run_serve(
                host="127.0.0.1",
                port=tcp2,
                udp_port=busy_udp,
                prefer_mock=True,
                wire_mode="usb",
                open_browser=False,
            )
        )
        try:
            st2 = await _poll_state_ready("127.0.0.1", tcp2)
            assert st2["dsx_udp"]["running"] is False
        finally:
            t2.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await t2
            udp_blocker.close()

        # udp_port=0 + open_browser=True
        tcp3 = _find_free_tcp_port()
        with (
            patch(
                "dualsense_bridge.web._client_discovery.launch_chromium_app_window",
                return_value=False,
            ),
            patch("dualsense_bridge.cli.webbrowser.open") as mock_open,
        ):
            t3 = asyncio.create_task(
                _run_serve(
                    host="127.0.0.1",
                    port=tcp3,
                    udp_port=0,
                    prefer_mock=True,
                    wire_mode="usb",
                    open_browser=True,
                )
            )
            try:
                _ = await _poll_state_ready("127.0.0.1", tcp3)
                mock_open.assert_called_once_with(f"http://127.0.0.1:{tcp3}")
            finally:
                t3.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await t3

        # Early failure before runner exists cleans up engine cleanly
        with (
            patch.object(
                DualSenseWorkbenchEngine,
                "start",
                new=AsyncMock(side_effect=RuntimeError("early_boom")),
            ),
            pytest.raises(RuntimeError, match="early_boom"),
        ):
            await _run_serve(
                host="127.0.0.1",
                port=_find_free_tcp_port(),
                udp_port=0,
                prefer_mock=True,
                wire_mode="usb",
                open_browser=False,
            )

    asyncio.run(_run_serve_matrix())
    captured = capsys.readouterr()
    assert "WARNING: Could not bind DSX UDP port" in captured.err

    # __main__.py in-process coverage
    monkeypatch.setattr(sys, "argv", ["dualsense_bridge", "--version"])
    with pytest.raises(SystemExit) as exc_main:
        runpy.run_module("dualsense_bridge", run_name="__main__")
    assert exc_main.value.code == 0
    assert __version__ in capsys.readouterr().out
    main_mod = importlib.reload(importlib.import_module("dualsense_bridge.__main__"))
    assert hasattr(main_mod, "main")


@pytest.mark.integration
def test_zero_install_run_py_and_module_subprocesses() -> None:
    repo_root = pathlib.Path(__file__).resolve().parents[1]

    # 1. `py run.py --version`
    res_ver = subprocess.run(  # noqa: S603
        [sys.executable, "run.py", "--version"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert res_ver.returncode == 0
    assert f"ds5-senselink {__version__}" in res_ver.stdout

    # 2. `py run.py doctor --json`
    res_doc = subprocess.run(  # noqa: S603
        [sys.executable, "run.py", "doctor", "--json"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert res_doc.returncode in (0, 1)
    parsed = json.loads(res_doc.stdout)
    assert parsed["recommended_usbip_port"] == 3241
    assert isinstance(parsed["items"], list) and len(parsed["items"]) >= 6

    # 3. `py -m dualsense_bridge --version`
    env_src = {**os.environ, "PYTHONPATH": str(repo_root / "src")}
    res_mod = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "dualsense_bridge", "--version"],
        cwd=repo_root,
        env=env_src,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert res_mod.returncode == 0 and __version__ in res_mod.stdout

    # 4. True zero-install stdlib-only isolation via sys.meta_path blocking aiohttp & pydantic
    zero_install_script = (
        "import json, runpy, sys\n"
        "class _BlockThirdParty:\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        root = name.split('.')[0]\n"
        "        if root in ('aiohttp', 'pydantic'):\n"
        "            raise ModuleNotFoundError(f'Blocked {name}', name=root)\n"
        "        return None\n"
        "sys.meta_path.insert(0, _BlockThirdParty())\n"
        "sys.argv = ['run.py', 'doctor', '--json']\n"
        "try:\n"
        "    runpy.run_path('run.py', run_name='__main__')\n"
        "except SystemExit as exc:\n"
        "    assert exc.code in (0, 1)\n"
        "from dualsense_bridge.cli import main\n"
        "assert main(['probe-hid']) == 0\n"
        "assert main(['serve', '--mock', '--no-browser']) == 1\n"
        "assert main(['trigger-test', '--mock']) == 1\n"
    )
    res_iso = subprocess.run(  # noqa: S603
        [sys.executable, "-c", zero_install_script],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert res_iso.returncode == 0, (
        f"Zero-install stdlib path failed:\nSTDOUT:\n{res_iso.stdout}\nSTDERR:\n{res_iso.stderr}"
    )
    assert "py -m pip install -e ." in res_iso.stderr
