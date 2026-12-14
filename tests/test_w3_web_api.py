"""Wave 3 Web API hard-oracle security, reliability, validation, and hygiene tests (W1-W18)."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import gzip
import io
import json
import pathlib
import socket
import time
import zipfile
from collections.abc import AsyncIterator
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
from aiohttp import WSCloseCode, WSMsgType, web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request
from multidict import CIMultiDict
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core.catalog_sync import CatalogManager
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.profiles import TriggerConfigModel
from dualsense_bridge.core.recipes import encode_triggers_recipe
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.mods.catalog import ModCatalog, ModCatalogEntry
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.http_utils import (
    CSRF_TOKEN_HEADER,
    UnsupportedMediaTypeError,
    _check_request_security,
    require_json_content_type,
    safe_static_file_response,
    sanitize_error_message,
)
from dualsense_bridge.web.routes_catalog import APP_CATALOG_MANAGER_KEY
from dualsense_bridge.web.routes_mods import APP_MOD_INSTALLER_KEY, _read_multipart_zip
from dualsense_bridge.web.server import (
    APP_WS_BROADCASTER_KEY,
    APP_WS_CLIENTS_KEY,
    _WsBroadcaster,
    create_web_app,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
WEB_DIR = REPO_ROOT / "src" / "dualsense_bridge" / "web"


def _make_clean_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("readme.txt", b"safe-mod-zip")
    return buf.getvalue()


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def _raw_http(port: int, raw: bytes) -> tuple[int, str, bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(raw)
        await writer.drain()
        data = await asyncio.wait_for(reader.read(65_536), timeout=3.0)
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
    head, _, body = data.partition(b"\r\n\r\n")
    head_text = head.decode("latin-1", errors="replace")
    status_line = head_text.splitlines()[0] if head_text else ""
    parts = status_line.split(" ", 2)
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return status, head_text, body


def _assert_full_security_headers(headers: Any, *, expect_no_store: bool = False) -> None:
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"
    assert headers.get("Referrer-Policy") == "no-referrer"
    assert headers.get("Cross-Origin-Resource-Policy") == "same-origin"
    assert "hid=()" in (headers.get("Permissions-Policy") or "")
    assert "usb=()" in (headers.get("Permissions-Policy") or "")
    csp = headers.get("Content-Security-Policy") or ""
    assert "default-src 'self'" in csp and "ws://[::1]:*" not in csp
    if expect_no_store:
        assert headers.get("Cache-Control") == "no-store"


@contextlib.asynccontextmanager
async def _open_app(
    tmp_path: pathlib.Path,
    *,
    enable_dsx: bool = True,
    catalog_fetcher: Any = None,
) -> AsyncIterator[
    tuple[TestClient[Any, Any], web.Application, DualSenseWorkbenchEngine, DsxUdpServer | None]
]:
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
    mgr = CatalogManager(catalogs_dir=tmp_path / "catalogs", fetcher=catalog_fetcher)
    app = create_web_app(
        engine,
        dsx,
        mod_catalog=cat,
        mod_downloader=dl,
        mod_installer=inst,
        catalog_manager=mgr,
    )
    async with TestClient(TestServer(app)) as client:
        try:
            yield client, app, engine, dsx
        finally:
            if dsx is not None:
                await dsx.stop()
            await engine.stop()


async def _auth_headers(client: TestClient[Any, Any]) -> dict[str, str]:
    resp = await client.get("/api/state")
    assert resp.status == 200
    token = str((await resp.json())["data"]["csrf_token"])
    return {CSRF_TOKEN_HEADER: token, "Content-Type": "application/json"}


# ---------------------------------------------------------------------------
# W1, W2, W10: Multipart _charset_, chunked boundary mod_id, hardening
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_w1_w2_w10_multipart_charset_chunked_boundary_and_hardening(
    tmp_path: pathlib.Path,
) -> None:
    async def _gen(chunks: list[bytes]) -> AsyncIterator[bytes]:
        for c in chunks:
            yield c

    @allow_mock("WAIVER-091")
    async def _run() -> None:
        async with _open_app(tmp_path) as (client, app, _eng, _dsx):
            csrf = (await _auth_headers(client))[CSRF_TOKEN_HEADER]
            base_hdr = {CSRF_TOKEN_HEADER: csrf}

            # W1: _charset_ part with bogus encoding or invalid multipart RuntimeError -> 400
            bad_charset_body = (
                b"--bnd1\r\n"
                b'Content-Disposition: form-data; name="_charset_"\r\n\r\n'
                b"nonexistent-codec-xyz\r\n"
                b"--bnd1\r\n"
                b'Content-Disposition: form-data; name="mod_id"\r\n\r\n'
                b"nexus_rdr2_ps_icons\r\n"
                b"--bnd1--\r\n"
            )
            r_cs = await client.post(
                "/api/mods/upload-zip",
                data=bad_charset_body,
                headers={**base_hdr, "Content-Type": "multipart/form-data; boundary=bnd1"},
            )
            assert r_cs.status == 400
            assert (await r_cs.json())["error"] == "Invalid multipart upload"

            with patch.object(
                aiohttp.MultipartReader, "next", new=AsyncMock(side_effect=RuntimeError("boom"))
            ):
                r_rt = await client.post(
                    "/api/mods/upload-zip",
                    data=b"--bnd1--\r\n",
                    headers={**base_hdr, "Content-Type": "multipart/form-data; boundary=bnd1"},
                )
                assert r_rt.status == 400
                assert (await r_rt.json())["error"] == "Invalid multipart upload"

            # W2: chunked 65-char-boundary mod_id upload succeeds with 200 (no AssertionError)
            mod_id_64 = "a" * 64
            zip_bytes = _make_clean_zip()
            chunks = [
                b'--bnd2\r\nContent-Disposition: form-data; name="mod_id"\r\n\r\n',
                mod_id_64[:32].encode("ascii"),
                mod_id_64[32:].encode("ascii"),
                b"\r\n--bnd2\r\n"
                b'Content-Disposition: form-data; name="file"; filename="ok.zip"\r\n\r\n',
                zip_bytes,
                b"\r\n--bnd2--\r\n",
            ]
            r_chunk_ok = await client.post(
                "/api/mods/upload-zip",
                data=_gen(chunks),
                headers={**base_hdr, "Content-Type": "multipart/form-data; boundary=bnd2"},
            )
            assert r_chunk_ok.status == 200
            assert (await r_chunk_ok.json())["data"]["mod_id"] == mod_id_64

            # W2: AssertionError never leaks raw assertion text
            with patch(
                "dualsense_bridge.web.routes_mods._read_multipart_zip",
                new=AsyncMock(side_effect=AssertionError("SECRET_INTERNAL_ASSERT_MSG")),
            ):
                r_assert = await client.post(
                    "/api/mods/upload-zip",
                    data=b"",
                    headers={**base_hdr, "Content-Type": "multipart/form-data; boundary=bnd2"},
                )
                assert r_assert.status == 400
                txt = await r_assert.text()
                assert "SECRET_INTERNAL_ASSERT_MSG" not in txt
                assert "Invalid multipart upload" in txt

            # W10: exact multipart/form-data (415), bad boundary (400), missing file, bad filename
            r_mixed = await client.post(
                "/api/mods/upload-zip",
                data=b"--abc--\r\n",
                headers={**base_hdr, "Content-Type": "multipart/mixed; boundary=abc"},
            )
            assert r_mixed.status == 415
            for ct in (
                "multipart/form-data; boundary=",
                'multipart/form-data; boundary=""',
                "multipart/form-data; boundary=a; boundary=b",
            ):
                r_ct = await client.post(
                    "/api/mods/upload-zip",
                    data=b"--abc--\r\n",
                    headers={**base_hdr, "Content-Type": ct},
                )
                assert r_ct.status == 400

            installer = app[APP_MOD_INSTALLER_KEY]
            with patch.object(installer, "stage_local_zip") as mock_stage:
                form_nofile = aiohttp.FormData()
                form_nofile.add_field("mod_id", "nexus_rdr2_ps_icons", content_type="text/plain")
                r_nf = await client.post(
                    "/api/mods/upload-zip", data=form_nofile, headers=base_hdr
                )
                assert r_nf.status == 400 and "file" in (await r_nf.text()).lower()
                mock_stage.assert_not_called()

            bad_disp = (
                'Content-Disposition: form-data; name="file"; filename="bad\u202e.zip"\r\n\r\n'
            ).encode()
            bad_fn_body = (
                b"--bnd3\r\n"
                b'Content-Disposition: form-data; name="mod_id"\r\n\r\n'
                b"nexus_rdr2_ps_icons\r\n"
                b"--bnd3\r\n"
                + bad_disp
                + zip_bytes
                + b"\r\n--bnd3--\r\n"
            )
            r_fn = await client.post(
                "/api/mods/upload-zip",
                data=bad_fn_body,
                headers={**base_hdr, "Content-Type": "multipart/form-data; boundary=bnd3"},
            )
            assert r_fn.status == 400

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# W3, W4, W14: WebSocket slow-consumer isolation, shutdown race, size/ping caps
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_w3_w4_w14_ws_slow_consumer_shutdown_race_and_limits(tmp_path: pathlib.Path) -> None:
    @allow_mock("WAIVER-091")
    async def _run() -> None:
        # W3 & W4 broadcaster oracles
        mock_tx = MockDualSenseTransport(wire_mode="usb")
        mock_tx.open()
        eng = DualSenseWorkbenchEngine(mock_tx, profile_dir=tmp_path / "p_ws", os_build=19045)
        broadcaster = _WsBroadcaster(eng, None)

        slow_ws = MagicMock(closed=False, prepared=True)

        async def _hang(_payload: str) -> None:
            await asyncio.sleep(5.0)

        slow_ws.send_str = AsyncMock(side_effect=_hang)
        slow_ws.close = AsyncMock()
        fast_ws = MagicMock(closed=False, prepared=True)
        fast_ws.send_str = AsyncMock()

        with patch("dualsense_bridge.web.server._WS_SEND_TIMEOUT_S", 0.08):
            broadcaster.register(slow_ws)
            broadcaster.register(fast_ws)
            eng.tick(poll_game=False, read_transport=False)
            await asyncio.sleep(0.18)
            assert fast_ws.send_str.await_count == 1
            assert slow_ws not in broadcaster._ready_clients
            slow_ws.close.assert_awaited_once_with(
                code=WSCloseCode.POLICY_VIOLATION, message=b"Slow consumer"
            )

            # Transient serialization fault must not kill broadcaster loop
            with patch(
                "dualsense_bridge.web.server._serialize_telemetry_frame",
                side_effect=[RuntimeError("transient"), '{"type":"telemetry","data":{}}'],
            ):
                eng.tick(poll_game=False, read_transport=False)
                eng.tick(poll_game=False, read_transport=False)
                await asyncio.sleep(0.05)
            assert fast_ws.send_str.await_count == 2

            # Last client failing in _send_one unsubscribes engine queue automatically
            fast_ws.send_str = AsyncMock(side_effect=ConnectionResetError("drop"))
            eng.tick(poll_game=False, read_transport=False)
            await asyncio.sleep(0.05)
            assert not broadcaster._ready_clients
            assert broadcaster._queue is None
            assert len(eng._subscribers) == 0

            await broadcaster.stop()
            assert broadcaster.is_closing is True
            assert broadcaster.register(fast_ws) is False
        await eng.stop()

        # W4 shutdown rejection + mid-prepare shutdown race + W14 limits
        async with _open_app(tmp_path / "live_ws") as (client, app, _engine, _dsx):
            async with client.ws_connect("/ws") as ws:
                assert "permessage-deflate" not in (
                    ws._response.headers.get("Sec-WebSocket-Extensions") or ""
                ).lower()
                init_frame = await ws.receive_json(timeout=2.0)
                assert init_frame["type"] == "telemetry"

                # Rapid-fire 5 pings -> throttled to 1 pong within <0.1s window
                for _ in range(5):
                    await ws.send_str("ping")
                assert await ws.receive_str(timeout=1.0) == "pong"
                with pytest.raises(TimeoutError):
                    await ws.receive_str(timeout=0.08)

                # After >=0.12s cooldown, next ping succeeds
                await asyncio.sleep(0.12)
                await ws.send_str("ping")
                assert await ws.receive_str(timeout=1.0) == "pong"

                # Oversized WS message (>4096 bytes) -> closed with MESSAGE_TOO_BIG (1009)
                await ws.send_str("X" * 5000)
                close_msg = await ws.receive(timeout=2.0)
                assert close_msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSED)
                if close_msg.type == WSMsgType.CLOSE:
                    assert close_msg.data == WSCloseCode.MESSAGE_TOO_BIG

            # W4: Shutdown racing right during ws.prepare(request) closes cleanly & never leaks
            orig_prepare = web.WebSocketResponse.prepare
            broadcaster_live = app[APP_WS_BROADCASTER_KEY]

            async def _race_prepare(
                self: web.WebSocketResponse, request: web.Request
            ) -> Any:
                res = await orig_prepare(self, request)
                await broadcaster_live.stop()
                return res

            with patch.object(web.WebSocketResponse, "prepare", new=_race_prepare):
                async with client.ws_connect("/ws") as ws_race:
                    msg = await ws_race.receive(timeout=2.0)
                    assert msg.type in (WSMsgType.CLOSE, WSMsgType.CLOSED)
            await asyncio.sleep(0.05)
            assert len(app[APP_WS_CLIENTS_KEY]) == 0
            assert broadcaster_live._queue is None

            # W4: Once closing, pre-upgrade /ws returns 503
            r_closing = await client.get("/ws")
            assert r_closing.status == 503
            assert len(app[APP_WS_CLIENTS_KEY]) == 0

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# W5, W6, W7 (middleware 500), W11, W15: Wire security & headers oracles
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_w5_w6_w11_w15_wire_headers_duplicate_smuggling_and_cors_guards(
    tmp_path: pathlib.Path,
) -> None:
    async def _chunked_2mb() -> AsyncIterator[bytes]:
        yield b'{"name":"'
        for _ in range(30):
            yield b"A" * 60_000
        yield b'"}'

    async def _run() -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p_wire", os_build=19045)
        app = create_web_app(engine)
        runner = web.AppRunner(app)
        await runner.setup()
        port = _find_free_port()
        await web.TCPSite(runner, host="127.0.0.1", port=port).start()
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(f"http://127.0.0.1:{port}/api/state") as r_st:
                    assert r_st.status == 200
                    _assert_full_security_headers(r_st.headers, expect_no_store=True)
                    csrf = str((await r_st.json())["data"]["csrf_token"])

                # W15: cross-site GET /api/* blocked 403, navigable pages allowed 200
                for bad_hdr in (
                    {"Sec-Fetch-Site": "cross-site"},
                    {"Sec-Fetch-Site": "same-site"},
                    {"Origin": "https://evil.com"},
                    {"Origin": f"https://127.0.0.1:{port}"},  # W11 scheme mismatch!
                ):
                    async with session.get(
                        f"http://127.0.0.1:{port}/api/state", headers=bad_hdr
                    ) as r_x:
                        assert r_x.status == 403, f"Expected 403 for {bad_hdr}"
                        _assert_full_security_headers(r_x.headers, expect_no_store=True)

                for nav_path in ("/", "/overlay", "/favicon.ico"):
                    async with session.get(
                        f"http://127.0.0.1:{port}{nav_path}",
                        headers={"Sec-Fetch-Site": "cross-site"},
                    ) as r_nav:
                        assert r_nav.status == 200
                        _assert_full_security_headers(r_nav.headers)

                # W6: Real gzip bomb (~2 KiB wire -> 1.5 MiB decompressed) -> JSON 413 + headers
                gz_bomb = gzip.compress(b'{"name":"' + (b"A" * 1_500_000) + b'"}')
                assert len(gz_bomb) < 10_000
                async with session.post(
                    f"http://127.0.0.1:{port}/api/output",
                    data=gz_bomb,
                    headers={
                        "Content-Type": "application/json",
                        "Content-Encoding": "gzip",
                        CSRF_TOKEN_HEADER: csrf,
                    },
                ) as r_gz:
                    assert r_gz.status == 413
                    _assert_full_security_headers(r_gz.headers, expect_no_store=True)
                    assert (await r_gz.json())["ok"] is False

                # W6: Chunked ~1.8 MiB (> aiohttp 1 MiB client_max_size) -> JSON 413 + headers
                async with session.post(
                    f"http://127.0.0.1:{port}/api/output",
                    data=_chunked_2mb(),
                    headers={"Content-Type": "application/json", CSRF_TOKEN_HEADER: csrf},
                ) as r_chk:
                    assert r_chk.status == 413
                    _assert_full_security_headers(r_chk.headers, expect_no_store=True)
                    assert (await r_chk.json())["ok"] is False

            # W5: Direct unit checks for duplicate Host (403) & duplicate Content-Type (415 / 400)
            dup_host_req = make_mocked_request(
                "GET",
                "/api/state",
                headers=CIMultiDict(
                    [("Host", f"127.0.0.1:{port}"), ("Host", f"evil.com:{port}")]
                ),
            )
            denied_host = _check_request_security(dup_host_req)
            assert denied_host is not None and denied_host.status == 403

            dup_ct_json_req = make_mocked_request(
                "POST",
                "/api/output",
                headers=CIMultiDict(
                    [("Content-Type", "application/json"), ("Content-Type", "text/plain")]
                ),
            )
            with pytest.raises(UnsupportedMediaTypeError):
                require_json_content_type(dup_ct_json_req)

            dup_ct_mp_req = make_mocked_request(
                "POST",
                "/api/mods/upload-zip",
                headers=CIMultiDict(
                    [
                        ("Content-Type", "multipart/form-data; boundary=a"),
                        ("Content-Type", "multipart/form-data; boundary=b"),
                    ]
                ),
            )
            with pytest.raises(UnsupportedMediaTypeError, match="multipart/form-data"):
                await _read_multipart_zip(dup_ct_mp_req)

            # W5 & W11: Duplicate headers & Host port mismatch over raw TCP
            wrong_port = 9999 if port != 9999 else 9998
            raw_cases: tuple[tuple[str, bytes, tuple[int, ...]], ...] = (
                (
                    "dup-host",
                    (
                        f"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"Host: evil.com:{port}\r\nConnection: close\r\n\r\n"
                    ).encode(),
                    (400, 403),
                ),
                (
                    "dup-origin",
                    (
                        f"POST /api/output HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"Origin: http://127.0.0.1:{port}\r\nOrigin: https://evil.com\r\n"
                        f"{CSRF_TOKEN_HEADER}: {csrf}\r\nContent-Type: application/json\r\n"
                        f"Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                    ).encode(),
                    (403,),
                ),
                (
                    "dup-sfs",
                    (
                        f"POST /api/output HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"Sec-Fetch-Site: same-origin\r\nSec-Fetch-Site: cross-site\r\n"
                        f"{CSRF_TOKEN_HEADER}: {csrf}\r\nContent-Type: application/json\r\n"
                        f"Content-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                    ).encode(),
                    (403,),
                ),
                (
                    "dup-csrf",
                    (
                        f"POST /api/output HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"{CSRF_TOKEN_HEADER}: {csrf}\r\n{CSRF_TOKEN_HEADER}: bogus\r\n"
                        f"Content-Type: application/json\r\nContent-Length: 2\r\n"
                        f"Connection: close\r\n\r\n{{}}"
                    ).encode(),
                    (403,),
                ),
                (
                    "dup-ct-json",
                    (
                        f"POST /api/output HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"{CSRF_TOKEN_HEADER}: {csrf}\r\nContent-Type: application/json\r\n"
                        f"Content-Type: text/plain\r\nContent-Length: 2\r\n"
                        f"Connection: close\r\n\r\n{{}}"
                    ).encode(),
                    (400, 415),
                ),
                (
                    "dup-ct-multipart",
                    (
                        f"POST /api/mods/upload-zip HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                        f"{CSRF_TOKEN_HEADER}: {csrf}\r\n"
                        f"Content-Type: multipart/form-data; boundary=a\r\n"
                        f"Content-Type: multipart/form-data; boundary=b\r\n"
                        f"Content-Length: 0\r\nConnection: close\r\n\r\n"
                    ).encode(),
                    (400,),
                ),
                (
                    "host-wrong-port",
                    (
                        f"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{wrong_port}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode(),
                    (403,),
                ),
                (
                    "host-implicit-80",
                    b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                    (403,),
                ),
            )
            for label, wire_req, expected in raw_cases:
                status, _head, _body = await _raw_http(port, wire_req)
                assert status in expected, f"{label}: got {status}, expected {expected}"
        finally:
            await runner.cleanup()
            await engine.stop()

    asyncio.run(_run())


@pytest.mark.e2e
def test_w6_w7_middleware_500_413_and_route_503_502_mapping(tmp_path: pathlib.Path) -> None:
    async def _bad_utf8_fetch(_url: str, _max: int) -> bytes:
        return b"\xff\xfe\xfd"

    @allow_mock("WAIVER-091")
    async def _run() -> None:
        async with _open_app(tmp_path, catalog_fetcher=_bad_utf8_fetch) as (
            client,
            app,
            engine,
            dsx,
        ):
            hdrs = await _auth_headers(client)
            assert dsx is not None

            # W7: Unhandled exception -> JSON 500 with full security headers and zero leaked paths
            with patch.object(
                engine, "get_snapshot", side_effect=ZeroDivisionError(r"C:\Secret\boom.py")
            ):
                r_500 = await client.get("/api/state")
                assert r_500.status == 500
                _assert_full_security_headers(r_500.headers, expect_no_store=True)
                assert (await r_500.json()) == {
                    "ok": False,
                    "error": "Internal server error",
                    "error_code": "INTERNAL_ERROR",
                }

            # W6: web.HTTPRequestEntityTooLarge caught by middleware -> JSON 413 + headers
            with patch.object(
                engine,
                "get_snapshot",
                side_effect=web.HTTPRequestEntityTooLarge(max_size=10, actual_size=20),
            ):
                r_413 = await client.get("/api/state")
                assert r_413.status == 413
                _assert_full_security_headers(r_413.headers, expect_no_store=True)
                assert (await r_413.json())["ok"] is False

            # W7: Catalog sync UnicodeDecodeError -> 502; OSError/RuntimeError -> 503
            assert (await client.post("/api/catalog/sync", json={}, headers=hdrs)).status == 502
            mgr = app[APP_CATALOG_MANAGER_KEY]
            with patch.object(mgr, "get_status", side_effect=OSError("disk")):
                assert (await client.get("/api/catalog/status")).status == 503
            with patch.object(mgr, "sync_from_github", new=AsyncMock(side_effect=OSError("disk"))):
                r_cs = await client.post("/api/catalog/sync", json={}, headers=hdrs)
                assert r_cs.status == 503
            with patch.object(mgr, "reset_synced", side_effect=OSError("disk")):
                r_cr = await client.post("/api/catalog/reset", json={}, headers=hdrs)
                assert r_cr.status == 503
            with patch.object(mgr, "upsert_user_game", side_effect=OSError("disk")):
                r_ug = await client.post(
                    "/api/catalog/games",
                    json={"title": "Ok", "exe_names": ["a.exe"]},
                    headers=hdrs,
                )
                assert r_ug.status == 503
            with patch.object(mgr, "delete_user_game", side_effect=OSError("disk")):
                assert (await client.delete("/api/catalog/games/g1", headers=hdrs)).status == 503
            with patch.object(mgr, "delete_user_mod", side_effect=OSError("disk")):
                assert (await client.delete("/api/catalog/mods/m1", headers=hdrs)).status == 503

            # W7: Route-level OSError/RuntimeError -> sanitized 503
            with patch("dualsense_bridge.web.server.run_diagnostics", side_effect=OSError("d")):
                assert (await client.get("/api/doctor")).status == 503
            with patch.object(engine, "update_haptics_config", side_effect=RuntimeError("boom")):
                r_h = await client.post("/api/audio/haptics", json={}, headers=hdrs)
                assert r_h.status == 503
            with patch.object(engine, "update_mic_dsp_config", side_effect=RuntimeError("boom")):
                r_m = await client.post("/api/audio/mic-dsp", json={}, headers=hdrs)
                assert r_m.status == 503
            with patch.object(engine, "start_recording", side_effect=OSError("io")):
                r = await client.post("/api/recorder/start", json={"name": "s"}, headers=hdrs)
                assert r.status == 503
            with patch.object(engine, "stop_recording", side_effect=RuntimeError("io")):
                r_rs = await client.post("/api/recorder/stop", json={}, headers=hdrs)
                assert r_rs.status == 503
            with patch.object(engine, "save_custom_profile", side_effect=OSError("disk")):
                r = await client.post(
                    "/api/profiles/save", json={"id": "p1", "name": "P1"}, headers=hdrs
                )
                assert r.status == 503
            with patch.object(engine, "stop_live_haptics", side_effect=OSError("io")):
                assert (
                    await client.post("/api/audio/live/stop", json={}, headers=hdrs)
                ).status == 503
            with patch.object(
                engine, "start_telemetry", new=AsyncMock(side_effect=OSError("udp"))
            ):
                assert (
                    await client.post("/api/telemetry/start", json={}, headers=hdrs)
                ).status == 503
            with patch.object(
                engine, "stop_telemetry", new=AsyncMock(side_effect=RuntimeError("udp"))
            ):
                assert (
                    await client.post("/api/telemetry/stop", json={}, headers=hdrs)
                ).status == 503
            with patch.object(engine, "update_audio_trigger_config", side_effect=OSError("io")):
                r_at = await client.post("/api/audio-trigger", json={}, headers=hdrs)
                assert r_at.status == 503
            with patch.object(
                engine, "evaluate_audio_trigger_sample", side_effect=RuntimeError("io")
            ):
                assert (
                    await client.post("/api/audio-trigger/test", json={}, headers=hdrs)
                ).status == 503
            with patch(
                "dualsense_bridge.web.routes_mods.scan_installed_games",
                side_effect=OSError("reg"),
            ):
                assert (await client.get("/api/games/scan")).status == 503

            def _raise_val(_self: Any) -> Any:
                raise ValueError("corrupt buyers guide")

            with patch.object(type(mgr), "buyers_guide", new=property(_raise_val)):
                assert (await client.get("/api/buyers-guide")).status == 503

            # W7 & W12: /api/dsx/test invalid reply -> 503, oversized >65535 -> 400
            with patch.object(dsx, "handle_datagram", return_value=b"{corrupt-reply"):
                r_rep = await client.post("/api/dsx/test", json={"instructions": []}, headers=hdrs)
                assert r_rep.status == 503
            big_dsx = {"instructions": [{"type": 11, "parameters": ["A" * 70_000]}]}
            assert (await client.post("/api/dsx/test", json=big_dsx, headers=hdrs)).status == 400

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# W8: Import-recipe partial failure rollback
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_w8_import_recipe_rollback_on_save_oserror(tmp_path: pathlib.Path) -> None:
    @allow_mock("WAIVER-091")
    async def _run() -> None:
        async with _open_app(tmp_path) as (client, _app, engine, _dsx):
            hdrs = await _auth_headers(client)
            code = encode_triggers_recipe(
                TriggerConfigModel(mode="feedback", position=2, strength=6),
                TriggerConfigModel(mode="off"),
                name="GreenRecipe",
                lightbar_rgb=(0, 255, 0),
            )

            # Case A: MANUAL_LAB was NOT active -> rolled back (cleared) on save OSError
            assert "MANUAL_LAB" not in engine.get_snapshot()["arbitration"]["active_layers"]
            with patch.object(engine, "save_custom_profile", side_effect=OSError("disk full")):
                r1 = await client.post(
                    "/api/profiles/import-recipe",
                    json={"code": code, "save_as_profile_id": "fail_a", "apply_now": True},
                    headers=hdrs,
                )
                assert r1.status == 503
            assert "MANUAL_LAB" not in engine.get_snapshot()["arbitration"]["active_layers"]

            # Case B: MANUAL_LAB WAS active with [250, 10, 20] -> restored on save OSError
            r_pre = await client.post(
                "/api/output", json={"lightbar_rgb": [250, 10, 20]}, headers=hdrs
            )
            assert r_pre.status == 200
            assert engine.get_snapshot()["output"]["lightbar_rgb"] == [250, 10, 20]

            with patch.object(engine, "save_custom_profile", side_effect=OSError("disk full")):
                r2 = await client.post(
                    "/api/profiles/import-recipe",
                    json={"code": code, "save_as_profile_id": "fail_b", "apply_now": True},
                    headers=hdrs,
                )
                assert r2.status == 503
            snap = engine.get_snapshot()
            assert "MANUAL_LAB" in snap["arbitration"]["active_layers"]
            assert snap["output"]["lightbar_rgb"] == [250, 10, 20]

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# W9: Empty-body POST routes
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_w9_empty_body_post_routes_enforce_json_and_empty_object(tmp_path: pathlib.Path) -> None:
    games_base = list(load_json_resource("games_catalog.json"))
    mods_base = list(load_json_resource("mods_catalog.json"))
    guide_base = dict(load_json_resource("buyers_guide.json"))

    async def _ok_fetch(url: str, _max: int) -> bytes:
        if url.endswith("games_catalog.json"):
            return json.dumps(games_base).encode()
        if url.endswith("mods_catalog.json"):
            return json.dumps(mods_base).encode()
        return json.dumps(guide_base).encode()

    @allow_mock("WAIVER-091")
    async def _run() -> None:
        async with _open_app(tmp_path, catalog_fetcher=_ok_fetch) as (client, _app, engine, _dsx):
            hdrs = await _auth_headers(client)
            csrf_only = {CSRF_TOKEN_HEADER: hdrs[CSRF_TOKEN_HEADER]}
            routes = (
                "/api/catalog/sync",
                "/api/catalog/reset",
                "/api/recorder/stop",
                "/api/audio/live/stop",
                "/api/telemetry/start",
                "/api/telemetry/stop",
            )
            with (
                patch.object(
                    engine, "start_telemetry", new=AsyncMock(return_value={"running": True})
                ),
                patch.object(
                    engine, "stop_telemetry", new=AsyncMock(return_value={"running": False})
                ),
            ):
                for route in routes:
                    r_415 = await client.post(
                        route, data=b"{}", headers={**csrf_only, "Content-Type": "text/plain"}
                    )
                    assert r_415.status == 415, f"{route} allowed non-JSON"
                    r_bad = await client.post(route, data=b"{garbage", headers=hdrs)
                    assert r_bad.status == 400, f"{route} allowed garbage JSON"
                    r_nonempty = await client.post(route, json={"unexpected": 1}, headers=hdrs)
                    assert r_nonempty.status == 400, f"{route} allowed non-empty object"
                    r_arr = await client.post(route, data=b"[]", headers=hdrs)
                    assert r_arr.status == 400, f"{route} allowed JSON array"
                    r_ok_empty = await client.post(route, data=b"", headers=hdrs)
                    assert r_ok_empty.status == 200, f"{route} rejected empty body"
                    r_ok_obj = await client.post(route, json={}, headers=hdrs)
                    assert r_ok_obj.status == 200, f"{route} rejected empty object"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# W12 & W13: Strict JSON parsing, strict Pydantic schemas, invariants, catalog IDs
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_w12_w13_strict_json_schemas_invariants_and_catalog_ids(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_app(tmp_path) as (client, _app, _eng, _dsx):
            hdrs = await _auth_headers(client)
            csrf = hdrs[CSRF_TOKEN_HEADER]

            # W12: Non-UTF-8 charset -> 415
            for bad_ct in (
                "application/json; charset=latin-1",
                "application/json; charset=utf-16",
                "application/json; charset=",
            ):
                r_ct = await client.post(
                    "/api/output",
                    data=b"{}",
                    headers={CSRF_TOKEN_HEADER: csrf, "Content-Type": bad_ct},
                )
                assert r_ct.status == 415

            # W12: NaN, Infinity, 1e500, depth > 64, lone surrogate, huge int -> 400
            bad_json_bodies: tuple[bytes, ...] = (
                b'{"crossover_hz": NaN}',
                b'{"crossover_hz": Infinity}',
                b'{"crossover_hz": -Infinity}',
                b'{"crossover_hz": 1e500}',
                (b'{"a":' * 65) + b"1" + (b"}" * 65),
                b'{"name": "\\ud800"}',
                b'{"\\ud800": 1}',
                b'{"l2": ' + (b"9" * 5000) + b"}",
            )
            for raw_body in bad_json_bodies:
                r = await client.post("/api/audio/haptics", data=raw_body, headers=hdrs)
                assert r.status == 400, f"Expected 400 for {raw_body[:40]!r}, got {r.status}"

            # W12: /api/recorder/import strict dict validation
            for bad_rec in (
                {"name": "ok", "frames": [], "unknown": 1},
                {"name": "bad\u202ename", "frames": []},
                {"name": "ok", "frames": [{"offset_ms": True}]},
                {"name": "ok", "frames": [{"offset_ms": 0, "motor_left": False}]},
                {"name": "ok", "frames": [{"offset_ms": 0, "note": "bad\x00note"}]},
                {"name": "ok", "frames": [{"offset_ms": 0, "extra_f": 1}]},
            ):
                assert (
                    await client.post("/api/recorder/import", json=bad_rec, headers=hdrs)
                ).status == 400

            # W13: extra="forbid", bool/str coercion, and cross-field invariants
            bad_route_payloads: tuple[tuple[str, dict[str, Any]], ...] = (
                ("/api/triggers", {"side": "left", "trigger": {"mode": "off"}, "extra": 1}),
                (
                    "/api/triggers",
                    {"side": "left", "trigger": {"mode": "feedback", "strength": True}},
                ),
                ("/api/output", {"clear_override": True, "lightbar_rgb": [1, 2, 3]}),
                ("/api/output", {"clear_override": "true"}),
                ("/api/output", {"motor_left": True}),
                ("/api/output", {"lightbar_rgb": [True, 0, 0]}),
                ("/api/output", {"unknown": 1}),
                ("/api/profiles/select", {"profile_id": "default", "extra": 1}),
                ("/api/profiles/select", {"profile_id": "bad\x00id"}),
                ("/api/profiles/save", {"id": "p1", "name": "Ok", "extra": 1}),
                ("/api/profiles/save", {"id": "p1", "name": "Ok", "player_leds": True}),
                (
                    "/api/profiles/save",
                    {"id": "p1", "name": "Ok", "preserve_audio_haptics": "true"},
                ),
                ("/api/profiles/save", {"id": "p1", "name": "bad\u202ename"}),
                ("/api/audio/haptics", {"crossover_hz": True}),
                ("/api/audio/haptics", {"run_test_burst": "false"}),
                ("/api/audio/haptics", {"extra": 1}),
                ("/api/audio/mic-dsp", {"open_threshold_db": -50.0, "close_threshold_db": -30.0}),
                ("/api/audio/mic-dsp", {"enabled": 1}),
                ("/api/audio/mic-dsp", {"extra": 1}),
                ("/api/mock/input", {"l2": True}),
                ("/api/mock/input", {"extra": 1}),
                ("/api/recorder/start", {"name": "bad\u202e"}),
                ("/api/recorder/start", {"name": "ok", "extra": 1}),
                ("/api/recorder/replay", {"speed": True}),
                ("/api/recorder/replay", {"extra": 1}),
                ("/api/audio/live/start", {"sink_mode": "mock", "extra": 1}),
                ("/api/telemetry/simulate", {"gear": True}),
                ("/api/telemetry/simulate", {"is_race_on": "true"}),
                ("/api/telemetry/simulate", {"extra": 1}),
                ("/api/connection/policy", {"toggle_direct_hid_game": "rdr2"}),
                ("/api/connection/policy", {"toggle_direct_hid_enabled": True}),
                ("/api/connection/policy", {"direct_hid_yield_games": ["bad\x00id"]}),
                ("/api/connection/policy", {"direct_hid_yield_games": ["   "]}),
                ("/api/connection/policy", {"auto_profile_enabled": "true"}),
                ("/api/connection/policy", {"extra": 1}),
                ("/api/mods/download", {"mod_ids": ["bad\r\nid"]}),
                ("/api/mods/download", {"mod_ids": ["awalol_ds5dongle"], "extra": 1}),
                ("/api/mods/install", {"mod_id": "bad\x00", "target_dir": "C:\\x"}),
                ("/api/mods/install", {"mod_id": "m", "target_dir": "C:\\x", "extra": 1}),
                ("/api/mods/uninstall", {"mod_id": "m", "extra": 1}),
                (
                    "/api/profiles/export-recipe",
                    {
                        "left_trigger": {"mode": "off"},
                        "right_trigger": {"mode": "off"},
                        "name": "bad\u202ename",
                    },
                ),
                (
                    "/api/profiles/export-recipe",
                    {
                        "left_trigger": {"mode": "off"},
                        "right_trigger": {"mode": "off"},
                        "name": "   ",
                    },
                ),
                ("/api/audio-trigger/test", {"rms": 0.9, "peak": 0.4}),
                (
                    "/api/catalog/games",
                    {"id": "CON", "title": "Bad", "exe_names": ["a.exe"]},
                ),
                (
                    "/api/catalog/games",
                    {"title": "Bad", "exe_names": ["a.exe"], "native_dualsense_usb": "true"},
                ),
                (
                    "/api/catalog/games",
                    {"title": "Bad", "exe_names": ["a.exe"], "steam_app_id": True},
                ),
                (
                    "/api/catalog/games",
                    {"title": "Bad\u202e", "exe_names": ["a.exe"]},
                ),
                (
                    "/api/catalog/games",
                    {"title": "Bad", "exe_names": ["a.exe"], "unknown": 1},
                ),
                (
                    "/api/catalog/mods",
                    {
                        "id": "CON",
                        "name": "M",
                        "tier": "github_release",
                        "category": "C",
                        "repo": "a/b",
                        "version": "v1",
                        "license": "MIT",
                        "stars": 0,
                        "trust": "community",
                        "bridge_mode": "dsx_udp",
                        "asset_type": "zip",
                        "release_api_url": "https://api.github.com/repos/a/b/releases/latest",
                        "page_url": "https://github.com/a/b",
                    },
                ),
            )
            for route, payload in bad_route_payloads:
                resp = await client.post(route, json=payload, headers=hdrs)
                assert resp.status == 400, (
                    f"Expected 400 on {route} for {payload!r}, got {resp.status}"
                )

            # W13: ModDownloadRequest nexus_api_key with CRLF -> 400 and NEVER echoed!
            r_key = await client.post(
                "/api/mods/download",
                json={"mod_ids": ["awalol_ds5dongle"], "nexus_api_key": "SUPER_SECRET_KEY\r\nX: 1"},
                headers=hdrs,
            )
            assert r_key.status == 400
            assert "SUPER_SECRET_KEY" not in (await r_key.text())

            # W13: DELETE /api/catalog/games/CON & /api/catalog/mods/CON -> 400 (not 404)
            for reserved in ("CON", "NUL", "COM1", "LPT9"):
                assert (
                    await client.delete(f"/api/catalog/games/{reserved}", headers=hdrs)
                ).status == 400
                assert (
                    await client.delete(f"/api/catalog/mods/{reserved}", headers=hdrs)
                ).status == 400

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# W16, W17, W18: Error sanitizer O(N), symlink confinement, wiring, AST hygiene
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_w16_error_sanitizer_paths_secrets_and_linear_redos_budget() -> None:
    cases: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("Read file:///etc/passwd failed", ("/etc/passwd", "passwd")),
        ("UNC //filesrv/private/doc.txt", ("filesrv", "private", "doc.txt")),
        ("POSIX /etc/passwd and /home/alice/.ssh/id_rsa", ("passwd", "alice", "id_rsa")),
        ("Mac /Users/bob/Documents/key.pem", ("bob", "Documents", "key.pem")),
        ("Drive-rel C:secret.txt", ("secret.txt",)),
        ("Auth Bearer eyJsecretToken123 failed", ("eyJsecretToken123",)),
        ("Bad csrf_token=tok_secret_123", ("tok_secret_123",)),
        ("Query api_key=my_api_key_999&x=1", ("my_api_key_999",)),
        ("Quoted api_key='quoted_secret_888'", ("quoted_secret_888",)),
        ("Legacy apikey=legacy_secret_777", ("legacy_secret_777",)),
        ("Header nexus_api_key=nx_secret_555", ("nx_secret_555",)),
    )
    for raw, forbidden in cases:
        cleaned = sanitize_error_message(ValueError(raw))
        for tok in forbidden:
            assert tok not in cleaned, f"{tok!r} leaked in {cleaned!r}"

    # HTTPS URL preserved verbatim
    url = "Blocked URL https://github.com/example/repo"
    assert sanitize_error_message(ValueError(url)) == url

    # UnicodeEncodeError mapped cleanly
    enc_err = UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed")
    assert sanitize_error_message(enc_err) == "Request contains unsupported characters"

    # Strict O(N) ReDoS budget: < 50 ms on 50,000-char adversarial payloads
    adversarial = (
        "C:\\" + " " * 50_000,
        "/" * 50_000,
        "/a" * 25_000,
        "Bearer " + " " * 50_000,
        "api_key=" + " " * 50_000,
        "C:\\a " * 10_000,
    )
    for payload in adversarial:
        t0 = time.perf_counter()
        _ = sanitize_error_message(ValueError(payload))
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.05, f"Sanitizer took {elapsed:.3f}s on 50k adversarial payload"


@allow_mock("WAIVER-091")
@pytest.mark.e2e
def test_w17_w18_symlink_confinement_method_norm_catalog_wiring_and_hygiene(
    tmp_path: pathlib.Path,
) -> None:
    # W18: Static file confinement rejects symlink & traversal -> 404 JSON
    static_root = tmp_path / "static_dir"
    static_root.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")
    real_idx = static_root / "index.html"
    real_idx.write_text("<html>ok</html>", encoding="utf-8")

    r_ok = safe_static_file_response(static_root, "index.html")
    assert isinstance(r_ok, web.FileResponse)
    r_trav = safe_static_file_response(static_root, "../secret.txt")
    assert r_trav.status == 404

    with patch.object(pathlib.Path, "is_symlink", return_value=True):
        r_sym = safe_static_file_response(static_root, "index.html")
        assert r_sym.status == 404

    # W17 + W18: Live offloaded routes, symlink denial, method norm, isolated mod_catalog
    @allow_mock("WAIVER-091")
    async def _run() -> None:
        async with _open_app(tmp_path / "sym_app") as (client, _app, _eng, _dsx):
            with (
                patch("dualsense_bridge.web.server.is_frozen", return_value=True),
                patch("dualsense_bridge.web.server.static_dir", return_value=static_root),
                patch.object(pathlib.Path, "is_symlink", return_value=True),
            ):
                for path in ("/", "/favicon.ico", "/overlay"):
                    r = await client.get(path)
                    assert r.status == 404
                    _assert_full_security_headers(r.headers, expect_no_store=True)
                    assert (await r.json())["ok"] is False

        # W17: Verify blocking disk/catalog handlers offload via asyncio.to_thread
        async with _open_app(tmp_path / "thread_app") as (client, _app, _eng, _dsx):
            hdrs = await _auth_headers(client)
            orig_to_thread = asyncio.to_thread
            offloaded_count = 0

            async def _counting_to_thread(fn: Any, /, *args: Any, **kwargs: Any) -> Any:
                nonlocal offloaded_count
                offloaded_count += 1
                return await orig_to_thread(fn, *args, **kwargs)

            with patch("asyncio.to_thread", side_effect=_counting_to_thread):
                assert (await client.get("/api/mods/catalog")).status == 200
                assert (await client.get("/api/profiles")).status == 200
                assert (await client.get("/api/catalog/status")).status == 200
                assert (await client.get("/api/buyers-guide")).status == 200
                assert (
                    await client.post("/api/recorder/start", json={"name": "t1"}, headers=hdrs)
                ).status == 200
                r_stp = await client.post("/api/recorder/stop", json={}, headers=hdrs)
                assert r_stp.status == 200
            assert offloaded_count >= 6

        # W18: Method normalization (lowercase 'post' still requires CSRF!)
        req_lower = make_mocked_request("post", "/api/output", headers={"Host": "127.0.0.1:8765"})
        req_lower.app[web.AppKey("csrf_token", str)] = "x"
        denied = _check_request_security(req_lower)
        assert denied is not None and denied.status == 403

        # W18: _wire_catalog_services must not overwrite isolated custom mod_catalog
        custom_entry = ModCatalogEntry(
            id="isolated_only_mod",
            name="Isolated Mod",
            tier="github_release",
            category="Test",
            games=("rdr2",),
            repo="owner/repo",
            version="v1.0.0",
            license="MIT",
            stars=1,
            trust="community",
            bridge_mode="dsx_udp",
            asset_type="zip",
            release_api_url="https://api.github.com/repos/owner/repo/releases/latest",
            page_url="https://github.com/owner/repo",
        )
        custom_cat = ModCatalog([custom_entry])
        mock_tx = MockDualSenseTransport(wire_mode="usb")
        mock_tx.open()
        eng = DualSenseWorkbenchEngine(mock_tx, profile_dir=tmp_path / "p_iso", os_build=19045)
        app_iso = create_web_app(eng, mod_catalog=custom_cat)
        mgr_iso = app_iso[APP_CATALOG_MANAGER_KEY]
        mgr_iso.reset_synced()
        assert [e.id for e in custom_cat.list_entries()] == ["isolated_only_mod"]
        await eng.stop()

    asyncio.run(_run())

    # W18: AST hygiene verification on ALL 7 web/*.py files
    for py_file in sorted(WEB_DIR.glob("*.py")):
        src = py_file.read_text(encoding="utf-8")
        lines = src.splitlines()
        assert len(lines) < 800, f"{py_file.name} exceeded 800L ({len(lines)}L)"
        if py_file.name == "server.py":
            assert len(lines) < 720, f"server.py exceeded 720L target ({len(lines)}L)"
        if py_file.name == "http_utils.py":
            assert len(lines) < 750, f"http_utils.py exceeded 750L headroom ({len(lines)}L)"
        assert "type: ignore" not in src, f"Forbidden type: ignore in {py_file.name}"
        tree = ast.parse(src)
        assert not any(isinstance(n, ast.Assert) for n in ast.walk(tree))


# ---------------------------------------------------------------------------
# Round 2 Hard-Oracle Regressions (R2-1 .. R2-8)
# ---------------------------------------------------------------------------


def _make_corrupt_deflate_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mod.txt", b"DualSense Bridge mod content " * 40)
    raw = bytearray(buf.getvalue())
    # Corrupt DEFLATE stream bytes right after local header + filename ("mod.txt")
    raw[37] ^= 0xFF
    raw[38] ^= 0xAA
    return bytes(raw)


def _make_unsupported_method_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("mod.txt", b"safe-content")
    raw = bytearray(buf.getvalue())
    # Patch compression method = 99 in both local file header (offset 8..10) and central dir
    raw[8] = 99
    raw[9] = 0
    cd_idx = raw.find(b"PK\x01\x02")
    assert cd_idx > 0
    raw[cd_idx + 10] = 99
    raw[cd_idx + 11] = 0
    return bytes(raw)


@pytest.mark.e2e
def test_r2_1_to_r2_8_regressions(
    tmp_path: pathlib.Path, caplog: pytest.LogCaptureFixture
) -> None:
    @allow_mock("WAIVER-091")
    async def _run() -> None:
        async with _open_app(tmp_path) as (client, app, engine, dsx):
            hdrs = await _auth_headers(client)
            csrf = hdrs[CSRF_TOKEN_HEADER]
            assert dsx is not None

            # R2-1: Corrupt Content-Encoding: gzip/deflate -> 400 (NEVER 500!) on JSON & multipart
            for enc in ("gzip", "deflate"):
                for route in ("/api/output", "/api/recorder/stop"):
                    r_bad_enc = await client.post(
                        route,
                        data=b"not-valid-compressed-bytes!",
                        headers={
                            "Content-Type": "application/json",
                            "Content-Encoding": enc,
                            CSRF_TOKEN_HEADER: csrf,
                        },
                    )
                    assert r_bad_enc.status == 400, f"{route} ({enc}) returned {r_bad_enc.status}"
                    _assert_full_security_headers(r_bad_enc.headers, expect_no_store=True)

                r_mp_enc = await client.post(
                    "/api/mods/upload-zip",
                    data=b"not-valid-gzip-multipart",
                    headers={
                        "Content-Type": "multipart/form-data; boundary=testbnd",
                        "Content-Encoding": enc,
                        CSRF_TOKEN_HEADER: csrf,
                    },
                )
                assert r_mp_enc.status == 400
                _assert_full_security_headers(r_mp_enc.headers, expect_no_store=True)

            # R2-1 defense-in-depth: RequestPayloadError raised directly in handler -> 400
            with patch.object(
                engine,
                "get_snapshot",
                side_effect=aiohttp.web_protocol.RequestPayloadError("bad encoding"),
            ):
                r_rpe = await client.get("/api/state")
                assert r_rpe.status == 400
                _assert_full_security_headers(r_rpe.headers, expect_no_store=True)

            # R2-2: Corrupt DEFLATE (zlib.error) & unsupported compression (NotImplementedError)
            game_dir = tmp_path / "GameInstallDir"
            game_dir.mkdir()
            for mod_id, zip_blob in (
                ("corrupt_deflate_mod", _make_corrupt_deflate_zip()),
                ("unsup_method_mod", _make_unsupported_method_zip()),
            ):
                form = aiohttp.FormData()
                form.add_field("mod_id", mod_id, content_type="text/plain")
                form.add_field("file", zip_blob, filename="bad.zip")
                r_up = await client.post(
                    "/api/mods/upload-zip",
                    data=form,
                    headers={CSRF_TOKEN_HEADER: csrf},
                )
                assert r_up.status in (200, 400)
                if r_up.status == 200:
                    r_in = await client.post(
                        "/api/mods/install",
                        json={"mod_id": mod_id, "target_dir": str(game_dir)},
                        headers=hdrs,
                    )
                    assert r_in.status == 400
                    assert "ZIP" in (await r_in.json())["error"]

            # R2-2: RuntimeError -> 503 on all 4 mod mutation endpoints (preserving OSError 400)
            installer = app[APP_MOD_INSTALLER_KEY]
            with patch.object(installer, "stage_local_zip", side_effect=RuntimeError("rt")):
                form_ok = aiohttp.FormData()
                form_ok.add_field("mod_id", "rt_mod", content_type="text/plain")
                form_ok.add_field("file", _make_clean_zip(), filename="ok.zip")
                r_u503 = await client.post(
                    "/api/mods/upload-zip", data=form_ok, headers={CSRF_TOKEN_HEADER: csrf}
                )
                assert r_u503.status == 503
            with patch.object(installer, "install_staged_zip", side_effect=RuntimeError("rt")):
                r_i503 = await client.post(
                    "/api/mods/install",
                    json={"mod_id": "rt_mod", "target_dir": str(game_dir)},
                    headers=hdrs,
                )
                assert r_i503.status == 503
            with patch.object(installer, "uninstall_mod", side_effect=RuntimeError("rt")):
                r_x503 = await client.post(
                    "/api/mods/uninstall", json={"mod_id": "rt_mod"}, headers=hdrs
                )
                assert r_x503.status == 503
            from dualsense_bridge.web.routes_mods import APP_MOD_DOWNLOADER_KEY

            dl = app[APP_MOD_DOWNLOADER_KEY]
            with patch.object(
                dl, "download_batch", new=AsyncMock(side_effect=RuntimeError("rt"))
            ):
                r_d503 = await client.post(
                    "/api/mods/download", json={"mod_ids": ["awalol_ds5dongle"]}, headers=hdrs
                )
                assert r_d503.status == 503

            # R2-3: Post-upgrade exception in _run_ws_session closes cleanly with INTERNAL_ERROR
            with patch.object(engine, "get_snapshot", side_effect=RuntimeError("snap_boom")):
                async with client.ws_connect("/ws") as ws_err:
                    msg = await ws_err.receive(timeout=2.0)
                    assert msg.type == WSMsgType.CLOSE
                    assert msg.data == WSCloseCode.INTERNAL_ERROR
            await asyncio.sleep(0.05)
            assert len(app[APP_WS_CLIENTS_KEY]) == 0

            # R2-5: Control chars in whitespace-only catalog id -> 400 (games & mods)
            r_tab_g = await client.post(
                "/api/catalog/games",
                json={"id": "\t\n", "title": "TabId", "exe_names": ["tabid.exe"]},
                headers=hdrs,
            )
            assert r_tab_g.status == 400
            r_tab_m = await client.post(
                "/api/catalog/mods",
                json={
                    "id": "\r\n",
                    "name": "TabMod",
                    "tier": "github_release",
                    "category": "C",
                    "repo": "a/b",
                    "version": "v1",
                    "license": "MIT",
                    "stars": 0,
                    "trust": "community",
                    "bridge_mode": "dsx_udp",
                    "asset_type": "zip",
                    "release_api_url": "https://api.github.com/repos/a/b/releases/latest",
                    "page_url": "https://github.com/a/b",
                },
                headers=hdrs,
            )
            assert r_tab_m.status == 400

            # R2-6: Whitespace-only, spaced, or >70-char multipart boundary -> 400 clean message
            for bad_bnd in ('"   "', '" bad "', '"a b"', "x" * 71):
                r_bnd = await client.post(
                    "/api/mods/upload-zip",
                    data=b"--x--\r\n",
                    headers={
                        CSRF_TOKEN_HEADER: csrf,
                        "Content-Type": f"multipart/form-data; boundary={bad_bnd}",
                    },
                )
                assert r_bnd.status == 400
                assert (await r_bnd.json())["error"] == "Invalid multipart upload"

            # R2-7: Malformed DSX UDP reply returns explicit "Malformed DSX UDP response" (503)
            with patch.object(dsx, "handle_datagram", return_value=b"{corrupt-dsx-reply"):
                r_dsx = await client.post("/api/dsx/test", json={"instructions": []}, headers=hdrs)
                assert r_dsx.status == 503
                assert (await r_dsx.json())["error"] == "Malformed DSX UDP response"

            # R2-8: Middleware warning log preserves route path (/api/state) rather than <path>
            caplog.clear()
            with (
                caplog.at_level("WARNING", logger="dualsense_bridge.web.http_utils"),
                patch.object(engine, "get_snapshot", side_effect=ZeroDivisionError("boom")),
            ):
                r_log = await client.get("/api/state")
                assert r_log.status == 500
            assert any("/api/state" in rec.getMessage() for rec in caplog.records)

    asyncio.run(_run())


@pytest.mark.unit
def test_r2_4_sanitizer_case_insensitive_file_spaced_unc_and_colon_secrets() -> None:
    cases: tuple[tuple[str, tuple[str, ...]], ...] = (
        (
            "URI file:///C:/Users/Alice/My Documents/secret.txt failed",
            ("Alice", "Documents", "secret.txt"),
        ),
        (
            "Error at //corp/share/my folder/secret.txt",
            ("corp", "share", "folder", "secret.txt"),
        ),
        ("URI FILE:///etc/passwd failed", ("FILE://", "etc", "passwd")),
        ("Auth failed apikey: NXS_SECRET_99999", ("NXS_SECRET_99999",)),
        ('{"nexus_api_key": "NXS_SECRET_99999"}', ("NXS_SECRET_99999",)),
        ("Header 'csrf_token': 'TOK_SECRET_777'", ("TOK_SECRET_777",)),
    )
    for raw, forbidden in cases:
        cleaned = sanitize_error_message(ValueError(raw))
        for tok in forbidden:
            assert tok not in cleaned, f"{tok!r} leaked in {cleaned!r}"

    # Verify HTTP/HTTPS URLs still preserved verbatim
    for url in (
        "Blocked URL https://github.com/example/repo",
        "Blocked URL http://127.0.0.1:8765/api/state",
    ):
        assert sanitize_error_message(ValueError(url)) == url

    # Linear O(N) budget on new patterns (50k adversarial inputs)
    for payload in (
        "file://" + " " * 50_000,
        "FILE:///a " * 10_000,
        "//corp/share " * 10_000,
        'api_key: "' + "A" * 50_000,
        "apikey: " + " " * 50_000,
    ):
        t0 = time.perf_counter()
        _ = sanitize_error_message(ValueError(payload))
        assert (time.perf_counter() - t0) < 0.05
