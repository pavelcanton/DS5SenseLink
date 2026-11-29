"""Round-2 adversarial security, concurrency & resilience tests for Web API (F1-F13)."""

from __future__ import annotations

import asyncio
import contextlib
import io
import pathlib
import socket
import ssl
import threading
import time
import zipfile
from collections.abc import AsyncIterator, Mapping
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
from aiohttp import WSCloseCode, web
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.profiles import ArbitrationSlot, TriggerConfigModel
from dualsense_bridge.core.recipes import decode_recipe, encode_triggers_recipe
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.http_utils import (
    CSRF_TOKEN_HEADER,
    _is_local_origin,
    _request_scheme,
    is_disallowed_text_char,
    safe_static_file_response,
    sanitize_error_message,
)
from dualsense_bridge.web.routes_features import (
    ImportRecipeRequest,
    _apply_and_save_recipe,
    _decoded_recipe_to_output,
    _rollback_manual_layer,
)
from dualsense_bridge.web.routes_fw3 import _strict_opt_float
from dualsense_bridge.web.server import (
    APP_WS_BROADCASTER_KEY,
    APP_WS_CLIENTS_KEY,
    _serialize_telemetry_frame,
    _WsBroadcaster,
    create_web_app,
)


def _find_free_port(*, udp: bool = False) -> int:
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _make_clean_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mod_readme.txt", b"safe-mod-payload")
    return buf.getvalue()


def _parse_raw_headers(head_text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in head_text.splitlines()[1:]:
        if ":" in line:
            key, val = line.split(":", 1)
            parsed[key.strip().lower()] = val.strip()
    return parsed


def _assert_security_headers(
    headers: Mapping[str, str], *, expected_cache: str | None = None
) -> None:
    lowered = {k.lower(): v for k, v in headers.items()}
    assert lowered.get("x-content-type-options") == "nosniff"
    assert lowered.get("x-frame-options") == "DENY"
    assert lowered.get("referrer-policy") == "no-referrer"
    assert lowered.get("cross-origin-resource-policy") == "same-origin"
    perm = lowered.get("permissions-policy", "")
    assert "hid=()" in perm and "usb=()" in perm
    csp = lowered.get("content-security-policy", "")
    assert "default-src 'self'" in csp and "ws://[::1]:*" not in csp
    if expected_cache is not None:
        assert lowered.get("cache-control") == expected_cache


async def _raw_http(
    port: int, raw: bytes, *, wait_eof: bool = True, read_timeout: float = 2.0
) -> tuple[int, dict[str, str], bytes, bool]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(raw)
        await writer.drain()
        chunks: list[bytes] = []
        eof_hit = False
        if wait_eof:
            while True:
                part = await asyncio.wait_for(reader.read(65_536), timeout=read_timeout)
                if not part:
                    eof_hit = True
                    break
                chunks.append(part)
        else:
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                part = await asyncio.wait_for(reader.read(65_536), timeout=read_timeout)
                if not part:
                    eof_hit = True
                    break
                buf.extend(part)
            chunks.append(bytes(buf))
            eof_hit = eof_hit or reader.at_eof()
        data = b"".join(chunks)
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()
    head, _, body = data.partition(b"\r\n\r\n")
    head_text = head.decode("latin-1", errors="replace")
    status_line = head_text.splitlines()[0] if head_text else ""
    parts = status_line.split(" ", 2)
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return status, _parse_raw_headers(head_text), body, eof_hit


@contextlib.asynccontextmanager
async def _open_client(
    tmp_path: pathlib.Path, *, explicit_mock: bool = True
) -> AsyncIterator[tuple[TestClient[Any, Any], web.Application, DualSenseWorkbenchEngine]]:
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    engine = DualSenseWorkbenchEngine(
        mock, profile_dir=tmp_path / "profiles", os_build=19045, explicit_mock=explicit_mock
    )
    cat = ModCatalog()
    dl = ModDownloader(cat, staging_root=tmp_path / "mods")
    inst = ModInstaller(staging_root=tmp_path / "mods", backup_root=tmp_path / "backups")
    app = create_web_app(engine, mod_catalog=cat, mod_downloader=dl, mod_installer=inst)
    server = TestServer(app, host="127.0.0.1")
    client: TestClient[Any, Any] = TestClient(server)
    await client.start_server()
    try:
        yield client, app, engine
    finally:
        await client.close()
        await engine.stop()


@contextlib.asynccontextmanager
async def _open_live_tcp(
    tmp_path: pathlib.Path, *, explicit_mock: bool = True
) -> AsyncIterator[tuple[int, web.Application, DualSenseWorkbenchEngine]]:
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    engine = DualSenseWorkbenchEngine(
        mock, profile_dir=tmp_path / "profiles", os_build=19045, explicit_mock=explicit_mock
    )
    app = create_web_app(engine)
    runner = web.AppRunner(app)
    await runner.setup()
    port = _find_free_port()
    await web.TCPSite(runner, host="127.0.0.1", port=port).start()
    try:
        yield port, app, engine
    finally:
        await runner.cleanup()
        await engine.stop()


async def _auth_headers(client: TestClient[Any, Any]) -> dict[str, str]:
    resp = await client.get("/api/state")
    assert resp.status == 200
    csrf = str((await resp.json())["data"]["csrf_token"])
    return {CSRF_TOKEN_HEADER: csrf, "Content-Type": "application/json"}


# ---------------------------------------------------------------------------
# Test 1 (F1): Absolute-Form URI Scheme & Authority Spoofing Blocked
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_r2_wapi_abs_uri_scheme_and_authority_spoofing_blocked(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_live_tcp(tmp_path) as (port, _app, _eng):
            spoof_requests: tuple[bytes, ...] = (
                (
                    f"GET https://127.0.0.1:{port}/api/state HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\nOrigin: https://127.0.0.1:{port}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii"),
                (
                    f"GET https://127.0.0.1:{port}/ws HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\nOrigin: https://127.0.0.1:{port}\r\n"
                    f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    f"Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode("ascii"),
                (
                    f"GET http://evil.com:9999/api/state HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
                ).encode("ascii"),
                (
                    f"GET http://127.0.0.1:{port}/api/state HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
                ).encode("ascii"),
            )
            for raw_req in spoof_requests:
                expect_eof = b"Connection: close" in raw_req
                status, hdrs, _body, _eof = await _raw_http(port, raw_req, wait_eof=expect_eof)
                assert status in (400, 403), f"Spoofed request returned {status}"
                _assert_security_headers(hdrs, expected_cache="no-store")

            ok_req = (
                f"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Origin: http://127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            ok_status, ok_hdrs, _ok_body, _eof = await _raw_http(port, ok_req)
            assert ok_status == 200
            _assert_security_headers(ok_hdrs, expected_cache="no-store")

        # Transport-grounded _request_scheme rejects spoofed https scheme on plain TCP
        plain_tx = MagicMock()
        plain_tx.get_extra_info.side_effect = lambda key: (
            ("127.0.0.1", 8765) if key == "sockname" else None
        )
        spoof_req = make_mocked_request(
            "GET",
            "/api/state",
            headers={"Host": "127.0.0.1:8765"},
            transport=plain_tx,
        )
        with patch.object(type(spoof_req), "scheme", new="https", create=True):
            assert _request_scheme(spoof_req) == "http"
            assert _is_local_origin("https://127.0.0.1:8765", spoof_req) is False
            assert _is_local_origin("http://127.0.0.1:8765", spoof_req) is True

        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls_tx = MagicMock()
        tls_tx.get_extra_info.side_effect = lambda key: (
            tls_ctx if key == "sslcontext" else ("127.0.0.1", 8765)
        )
        tls_req = make_mocked_request(
            "GET", "/api/state", headers={"Host": "127.0.0.1:8765"}, transport=tls_tx
        )
        assert _request_scheme(tls_req) == "https"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Test 2 (F2): Static Windows ADS, Trailing Dot/Space, DOS, Reparse & 304 Cache
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_r2_wapi_static_windows_ads_trailing_dot_dos_reparse_and_304_cache(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        async with _open_live_tcp(tmp_path) as (port, _app, _eng):
            host_hdr = f"Host: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            bad_static_paths = (
                "/static/app.js%3a%3a%24DATA",
                "/static/app.js.",
                "/static/app.js%20",
                "/static/CON",
                "/static/NUL",
                "/static/nope.js",
                "/static/APP.JS",
            )
            for path in bad_static_paths:
                raw = f"GET {path} HTTP/1.1\r\n{host_hdr}".encode("ascii")
                status, hdrs, body, _eof = await _raw_http(port, raw)
                assert status == 404, f"{path} returned {status}"
                _assert_security_headers(hdrs, expected_cache="no-store")
                assert b'"ok": false' in body.lower()

            s_dir, h_dir, _b_dir, _e_dir = await _raw_http(
                port, f"GET /static/ HTTP/1.1\r\n{host_hdr}".encode("ascii")
            )
            assert s_dir == 404
            _assert_security_headers(h_dir, expected_cache="no-store")

            s_get, h_get, b_get, _e = await _raw_http(
                port, f"GET /static/app.js HTTP/1.1\r\n{host_hdr}".encode("ascii")
            )
            assert s_get == 200 and len(b_get) > 100
            _assert_security_headers(h_get, expected_cache="no-cache")
            last_mod = h_get["last-modified"]

            s_head, h_head, b_head, _e = await _raw_http(
                port, f"HEAD /static/app.js HTTP/1.1\r\n{host_hdr}".encode("ascii")
            )
            assert s_head == 200 and b_head == b""
            _assert_security_headers(h_head, expected_cache="no-cache")

            ims_raw = (
                f"GET /static/app.js HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"If-Modified-Since: {last_mod}\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            s_304, h_304, b_304, _e = await _raw_http(port, ims_raw)
            assert s_304 == 304 and b_304 == b""
            _assert_security_headers(h_304, expected_cache="no-cache")

    asyncio.run(_run())

    # Real temp NTFS :Zone.Identifier ADS + mocked non-symlink reparse point (mount point)
    static_tmp = tmp_path / "static_probe"
    static_tmp.mkdir()
    probe = static_tmp / "probe.js"
    probe.write_text("console.log('ok');\n", encoding="utf-8")
    with contextlib.suppress(OSError):
        pathlib.Path(f"{probe}:Zone.Identifier").write_text(
            "[ZoneTransfer]\nZoneId=3\n", encoding="utf-8"
        )
    r_ok = safe_static_file_response(static_tmp, "probe.js")
    assert isinstance(r_ok, web.FileResponse)
    assert r_ok.headers.get("Cache-Control") == "no-cache"
    for ads_name in ("probe.js:Zone.Identifier", "probe.js::$DATA", "probe.js.", "probe.js "):
        r_ads = safe_static_file_response(static_tmp, ads_name)
        assert r_ads.status == 404
        assert r_ads.headers.get("Cache-Control") == "no-store"

    fake_reparse_stat = SimpleNamespace(st_reparse_tag=0xA0000003, st_file_attributes=0x0400)
    with (
        patch.object(pathlib.Path, "is_symlink", return_value=False),
        patch("os.path.isjunction", return_value=False, create=True),
        patch("os.lstat", return_value=fake_reparse_stat),
    ):
        r_rp = safe_static_file_response(static_tmp, "probe.js")
        assert r_rp.status == 404


# ---------------------------------------------------------------------------
# Test 3 (F3): Huge JSON Integer 10**400 Overflow Returns 400 (Never 500)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_r2_wapi_strict_float_int_overflow_10e400_returns_400_never_500(
    tmp_path: pathlib.Path,
) -> None:
    huge = "1" + ("0" * 400)
    with pytest.raises(ValueError, match="float range"):
        _strict_opt_float(10**400)

    async def _run() -> None:
        async with _open_client(tmp_path) as (client, _app, _eng):
            hdrs = await _auth_headers(client)
            cases: tuple[tuple[str, bytes], ...] = (
                ("/api/recorder/replay", f'{{"speed":{huge}}}'.encode()),
                (
                    "/api/audio/channel-test",
                    f'{{"target":"vcm_left","gain":{huge}}}'.encode(),
                ),
                (
                    "/api/audio/channel-test",
                    f'{{"target":"vcm_left","frequency_hz":{huge}}}'.encode(),
                ),
                ("/api/audio-trigger", f'{{"threshold":{huge}}}'.encode()),
                ("/api/audio-trigger", f'{{"transient_delta":{huge}}}'.encode()),
                ("/api/audio-trigger", f'{{"bt_max_hz":{huge}}}'.encode()),
                ("/api/audio-trigger/test", f'{{"rms":{huge},"peak":0.8}}'.encode()),
                ("/api/audio-trigger/test", f'{{"rms":0.5,"peak":{huge}}}'.encode()),
                ("/api/audio/haptics", f'{{"crossover_hz":{huge}}}'.encode()),
                ("/api/hardware-deck/config", f'{{"edge_fn_vol_step":{huge}}}'.encode()),
                ("/api/trigger-detents/config", f'{{"strength":{huge}}}'.encode()),
                ("/api/telemetry/simulate", f'{{"speed_kmh":{huge}}}'.encode()),
            )
            for route, raw_body in cases:
                resp = await client.post(route, data=raw_body, headers=hdrs)
                assert resp.status == 400, f"{route} returned {resp.status} for 10**400"
                _assert_security_headers(resp.headers, expected_cache="no-store")
                body = await resp.json()
                assert body["ok"] is False

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Test 4 (F4): Import Recipe ValueError->400, TTL Rollback, & CancelledError
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_r2_wapi_import_recipe_valueerror_ttl_and_cancel_rollback(tmp_path: pathlib.Path) -> None:
    recipe_code = encode_triggers_recipe(
        TriggerConfigModel(mode="feedback", position=2, strength=6),
        TriggerConfigModel(mode="weapon", position=2, end_position=5, strength=6),
        name="TestRecipe",
        lightbar_rgb=(11, 22, 33),
    )

    async def _run() -> None:
        async with _open_client(tmp_path) as (client, _app, engine):
            hdrs = await _auth_headers(client)

            # A: ValueError on built-in case-colliding profile IDs -> 400 + rollback
            r_pre = await client.post(
                "/api/output", json={"lightbar_rgb": [200, 100, 50]}, headers=hdrs
            )
            assert r_pre.status == 200
            for collide_id in ("DEFAULT", "FPS_SHOOTER"):
                r_col = await client.post(
                    "/api/profiles/import-recipe",
                    json={
                        "code": recipe_code,
                        "save_as_profile_id": collide_id,
                        "apply_now": True,
                    },
                    headers=hdrs,
                )
                assert r_col.status == 400, f"{collide_id} returned {r_col.status}"
                _assert_security_headers(r_col.headers, expected_cache="no-store")
                snap = engine.get_snapshot()
                assert "MANUAL_LAB" in snap["arbitration"]["active_layers"]
                assert snap["output"]["lightbar_rgb"] == [200, 100, 50]

            # B: Active actuator-bench 3s TTL preserved on OSError rollback
            r_bench = await client.post(
                "/api/health-lab/actuator-bench", json={"step": "rumble_left"}, headers=hdrs
            )
            assert r_bench.status == 200
            slot_before = engine._arbiter._slots["MANUAL_LAB"]
            assert slot_before.expires_at is not None

            with patch.object(engine, "save_custom_profile", side_effect=OSError("disk full")):
                r_err = await client.post(
                    "/api/profiles/import-recipe",
                    json={
                        "code": recipe_code,
                        "save_as_profile_id": "ttl_fail_profile",
                        "apply_now": True,
                    },
                    headers=hdrs,
                )
                assert r_err.status == 503

            slot_after = engine._arbiter._slots.get("MANUAL_LAB")
            assert slot_after is not None
            assert slot_after.label == slot_before.label
            assert slot_after.expires_at is not None
            remaining = slot_after.expires_at - time.monotonic()
            assert 0.0 < remaining <= 3.5

            # Expired prior slot clears MANUAL_LAB instead of reviving permanently
            expired = ArbitrationSlot(
                source="MANUAL_LAB",
                label="health_bench:expired",
                command=OutputCommand(lightbar_rgb=(9, 9, 9)),
                expires_at=time.monotonic() - 1.0,
            )
            _rollback_manual_layer(engine, True, expired)
            assert "MANUAL_LAB" not in engine.get_snapshot()["arbitration"]["active_layers"]

            # C: asyncio.CancelledError mid-save rolls back MANUAL_LAB (shielded from 2nd cancel)
            decoded = decode_recipe(recipe_code)
            cmd, explicit_led = _decoded_recipe_to_output(decoded)
            profile = decoded.to_profile("cancel_recipe_prof")
            req = ImportRecipeRequest(
                code=recipe_code, save_as_profile_id="cancel_recipe_prof", apply_now=True
            )
            loop = asyncio.get_running_loop()
            entered_save = asyncio.Event()
            release_save = threading.Event()

            def _slow_save(prof: Any) -> Any:
                loop.call_soon_threadsafe(entered_save.set)
                release_save.wait(timeout=1.0)
                return prof

            with patch.object(engine, "save_custom_profile", side_effect=_slow_save):
                task = asyncio.create_task(
                    _apply_and_save_recipe(engine, req, decoded, cmd, explicit_led, profile)
                )
                await asyncio.wait_for(entered_save.wait(), timeout=2.0)
                assert "MANUAL_LAB" in engine.get_snapshot()["arbitration"]["active_layers"]
                task.cancel()
                await asyncio.sleep(0)
                task.cancel()
                release_save.set()
                with pytest.raises(asyncio.CancelledError):
                    await task
            assert "MANUAL_LAB" not in engine.get_snapshot()["arbitration"]["active_layers"]

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Test 5 (F5): WS Broadcaster Survives WebSocketError with Zero Queue Leak
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_r2_wapi_ws_broadcaster_survives_websocket_error_no_queue_leak(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(
            mock, profile_dir=tmp_path / "p_ws_err", os_build=19045, explicit_mock=True
        )
        broadcaster = _WsBroadcaster(engine, None)
        try:
            bad_ws = MagicMock(closed=False, prepared=True)
            bad_ws.send_str = AsyncMock(
                side_effect=aiohttp.WebSocketError(WSCloseCode.PROTOCOL_ERROR, "corrupt frame")
            )
            good_ws = MagicMock(closed=False, prepared=True)
            good_ws.send_str = AsyncMock()

            assert broadcaster.register(bad_ws) is True
            assert broadcaster.register(good_ws) is True

            engine.tick(poll_game=False, read_transport=False)
            await asyncio.sleep(0.05)
            assert bad_ws not in broadcaster._ready_clients
            assert good_ws in broadcaster._ready_clients
            assert good_ws.send_str.await_count == 1
            assert broadcaster._task is not None and not broadcaster._task.done()

            engine.tick(poll_game=False, read_transport=False)
            await asyncio.sleep(0.05)
            assert good_ws.send_str.await_count == 2

            # Last client failing with WebSocketError drains & unsubscribes cleanly
            good_ws.send_str = AsyncMock(
                side_effect=aiohttp.WebSocketError(WSCloseCode.ABNORMAL_CLOSURE, "gone")
            )
            engine.tick(poll_game=False, read_transport=False)
            await asyncio.sleep(0.05)
            assert not broadcaster._ready_clients
            assert broadcaster._queue is None
            assert len(engine._subscribers) == 0

            # External task cancellation while client registered still unsubscribes in finally
            extra_ws = MagicMock(closed=False, prepared=True)
            extra_ws.send_str = AsyncMock()
            assert broadcaster.register(extra_ws) is True
            assert len(engine._subscribers) == 1
            await asyncio.sleep(0)
            task = broadcaster._task
            assert task is not None
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            assert broadcaster._queue is None
            assert len(engine._subscribers) == 0
        finally:
            await broadcaster.stop()
            await engine.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Test 6 (F6): Blackholed Slow WS Consumer Aborts Transport & Frees Slot
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_r2_wapi_ws_blackholed_slow_consumer_aborts_transport_no_slot_leak(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        async with _open_client(tmp_path) as (client, app, engine):
            orig_send = web.WebSocketResponse.send_str
            send_calls = 0

            async def _stalled_send(
                self: web.WebSocketResponse, data: str, compress: int | None = None
            ) -> None:
                nonlocal send_calls
                send_calls += 1
                if send_calls == 1:
                    await orig_send(self, data, compress=compress)
                    return
                await asyncio.sleep(5.0)

            async def _stalled_close(
                self: web.WebSocketResponse, *_args: Any, **_kwargs: Any
            ) -> bool:
                await asyncio.sleep(5.0)
                return True

            with (
                patch("dualsense_bridge.web.server._WS_SEND_TIMEOUT_S", 0.08),
                patch.object(web.WebSocketResponse, "send_str", new=_stalled_send),
                patch.object(web.WebSocketResponse, "close", new=_stalled_close),
            ):
                ws1 = await client.ws_connect("/ws")
                try:
                    init_msg = await ws1.receive_json(timeout=2.0)
                    assert init_msg["type"] == "telemetry"
                    assert len(app[APP_WS_CLIENTS_KEY]) == 1
                    assert len(engine._subscribers) == 1

                    engine.tick(poll_game=False, read_transport=False)
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline:
                        if not app[APP_WS_CLIENTS_KEY] and not engine._subscribers:
                            break
                        await asyncio.sleep(0.02)
                    assert len(app[APP_WS_CLIENTS_KEY]) == 0
                    assert len(engine._subscribers) == 0
                    assert app[APP_WS_BROADCASTER_KEY]._queue is None
                finally:
                    with contextlib.suppress(Exception):
                        await ws1.close()

            # Fresh WS connects cleanly after blackholed consumer eviction
            async with client.ws_connect("/ws") as ws2:
                frame = await ws2.receive_json(timeout=2.0)
                assert frame["type"] == "telemetry"
            await asyncio.sleep(0.05)
            assert len(app[APP_WS_CLIENTS_KEY]) == 0
            assert len(engine._subscribers) == 0

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Test 7 (F7): Event Loop Stays Non-Blocking Under engine._flush_lock Contention
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_r2_wapi_event_loop_nonblocking_under_flush_lock_contention(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        async with _open_client(tmp_path) as (client, _app, engine):
            hdrs = await _auth_headers(client)
            recipe_code = encode_triggers_recipe(
                TriggerConfigModel(mode="feedback", position=2, strength=5),
                TriggerConfigModel(mode="off"),
                name="ContentionRecipe",
            )
            acquired = threading.Event()

            def _hold_flush_lock() -> None:
                with engine._flush_lock:
                    acquired.set()
                    time.sleep(0.40)

            holder = threading.Thread(target=_hold_flush_lock, daemon=True)
            holder.start()
            assert acquired.wait(timeout=2.0)

            stop_tick = asyncio.Event()
            max_gap = 0.0

            async def _ticker() -> None:
                nonlocal max_gap
                prev = time.perf_counter()
                while not stop_tick.is_set():
                    await asyncio.sleep(0.02)
                    now = time.perf_counter()
                    max_gap = max(max_gap, now - prev)
                    prev = now

            async def _ws_probe() -> str:
                async with client.ws_connect("/ws") as ws:
                    msg = await ws.receive_json(timeout=3.0)
                    return str(msg["type"])

            tick_task = asyncio.create_task(_ticker())
            try:
                r_state, r_ctrl, r_imp, ws_type = await asyncio.gather(
                    client.get("/api/state"),
                    client.get("/api/controllers"),
                    client.post(
                        "/api/profiles/import-recipe",
                        json={
                            "code": recipe_code,
                            "save_as_profile_id": "contention_prof",
                            "apply_now": True,
                        },
                        headers=hdrs,
                    ),
                    _ws_probe(),
                )
                assert r_state.status == 200
                assert r_ctrl.status == 200
                assert r_imp.status == 200
                assert ws_type == "telemetry"
            finally:
                stop_tick.set()
                await tick_task
                holder.join(timeout=2.0)

            assert max_gap < 0.15, f"Event loop stalled for {max_gap:.3f}s under _flush_lock"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Test 8 (F8): Sanitizer PII/MAC/Serial/URL-Userinfo/Paths & Bounded Loc
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_r2_wapi_sanitizer_pii_mac_serial_urlcreds_spaced_paths_and_bounded_loc(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        async with _open_client(tmp_path) as (client, _app, _eng):
            hdrs = await _auth_headers(client)
            hostile_payload: dict[str, Any] = {
                r"C:\Users\TestUser\secret.txt": 1,
                "/Users/Test User/Documents/secret.pem": 2,
                "bad\u202e\r\n\x00key": 3,
                "X" * 500: 4,
            }
            resp = await client.post("/api/output", json=hostile_payload, headers=hdrs)
            assert resp.status == 400
            err = str((await resp.json())["error"])
            assert len(err) <= 280
            for forbidden in ("TestUser", "secret.txt", "secret.pem", "\r", "\n", "\x00", "\u202e"):
                assert forbidden not in err, f"Leaked {forbidden!r} in {err!r}"
            assert not any(is_disallowed_text_char(ch) for ch in err)

            # UnsupportedMediaTypeError goes through sanitize_error_message
            r_415 = await client.post(
                "/api/output",
                data=b"{}",
                headers={CSRF_TOKEN_HEADER: hdrs[CSRF_TOKEN_HEADER], "Content-Type": "text/plain"},
            )
            assert r_415.status == 415
            _assert_security_headers(r_415.headers, expected_cache="no-store")

    asyncio.run(_run())

    cases: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("Device AA:BB:CC:DD:EE:FF disconnected", ("AA:BB:CC:DD:EE:FF",)),
        ("Pad 12-34-56-78-9a-bc error", ("12-34-56-78-9a-bc",)),
        ("serial=MOCKBOARD-999111", ("MOCKBOARD-999111",)),
        ('serial_number: "MOCK-SN-777"', ("MOCK-SN-777",)),
        ("Header X-CSRF-Token: secret_csrf_val", ("secret_csrf_val",)),
        ("Header x-api-key=secret_key_val", ("secret_key_val",)),
        ("Auth Basic dGVzdHVzZXI6dGVzdHBhc3M= failed", ("dGVzdHVzZXI6dGVzdHBhc3M=",)),
        ("Fields token=tok_1 password='pw 2' secret=sec_3", ("tok_1", "pw 2", "sec_3")),
        ("Fetch https://mockuser:mockpass@github.com/example/repo", ("mockuser", "mockpass")),
        ("Fetch http://tok@127.0.0.1:8765/api/state", ("tok@",)),
        (r"Open C:\Users\Test's PC\secret.txt failed", ("Test's", "secret.txt")),
        ("Read /Users/Test User/Documents/secret.pem failed", ("Test", "User", "secret.pem")),
        ("Control\u202e\u200b\u061c\u200e\u200f\ufeff\x00char", ("\u202e", "\u200b", "\x00")),
    )
    for raw, forbidden_tokens in cases:
        cleaned = sanitize_error_message(ValueError(raw))
        for tok in forbidden_tokens:
            assert tok not in cleaned, f"{tok!r} leaked in {cleaned!r}"
        assert not any(is_disallowed_text_char(ch) for ch in cleaned)

    assert sanitize_error_message(ValueError(r"'C:\Users\TestUser\a.txt' failed")) == (
        "'<path>' failed"
    )
    assert sanitize_error_message(ValueError("POSIX /etc/passwd and /home/alice/.ssh/id_rsa")) == (
        "POSIX <path> and <path>"
    )
    assert sanitize_error_message(ValueError("Blocked URL https://github.com/example/repo")) == (
        "Blocked URL https://github.com/example/repo"
    )
    assert sanitize_error_message(ValueError("Blocked URL http://127.0.0.1:8765/api/state")) == (
        "Blocked URL http://127.0.0.1:8765/api/state"
    )
    assert sanitize_error_message(
        ValueError("Fetch https://mockuser:mockpass@github.com/example/repo")
    ) == "Fetch https://<redacted>@github.com/example/repo"

    adversarial_50k = (
        "C:\\" + "'" * 50_000,
        "C:\\" + "a'" * 25_000,
        "/" + "a " * 25_000,
        "/a b " * 10_000,
        "https://" + "a" * 50_000,
        "Basic " + " " * 50_000,
        "AA:" * 16_000,
    )
    for payload in adversarial_50k:
        t0 = time.perf_counter()
        _ = sanitize_error_message(ValueError(payload))
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.05, f"Sanitizer exceeded 50ms ({elapsed:.3f}s) on 50k input"


# ---------------------------------------------------------------------------
# Test 9 (F9): Live Haptics usb_4ch Blocked in --mock Mode (Zero WASAPI COM)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_r2_wapi_live_haptics_usb_4ch_blocked_in_explicit_mock_mode(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        async with _open_client(tmp_path, explicit_mock=True) as (client, _app, engine):
            hdrs = await _auth_headers(client)
            with patch.object(
                engine,
                "start_live_haptics",
                side_effect=AssertionError("WASAPI COM must never run for usb_4ch in --mock mode"),
            ) as spy:
                r1 = await client.post(
                    "/api/audio/live/start", json={"sink_mode": "usb_4ch"}, headers=hdrs
                )
                assert r1.status == 400
                assert "mock" in (await r1.json())["error"].lower()
                spy.assert_not_called()

                # Even after switching simulated_connection_mode to "usb", usb_4ch stays blocked
                r_pol = await client.post(
                    "/api/connection/policy",
                    json={"simulated_connection_mode": "usb"},
                    headers=hdrs,
                )
                assert r_pol.status == 200
                r2 = await client.post(
                    "/api/audio/live/start", json={"sink_mode": "usb_4ch"}, headers=hdrs
                )
                assert r2.status == 400
                spy.assert_not_called()

            # Positive control: mock sink still starts and stops cleanly
            r_ok = await client.post(
                "/api/audio/live/start", json={"sink_mode": "mock"}, headers=hdrs
            )
            assert r_ok.status == 200
            r_stop = await client.post("/api/audio/live/stop", json={}, headers=hdrs)
            assert r_stop.status == 200

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# Test 10 (F10-F13): Referer, force_close, DSU Host, Multipart Ctrl, Catalog, BiDi, WS NaN
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_r2_wapi_referer_force_close_dsu_host_multipart_ctrl_catalog_bidi_ws_nan(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        # F10: Referer guard + force_close on unread body over real TCP
        async with _open_live_tcp(tmp_path) as (port, _app, _eng):
            async with aiohttp.ClientSession() as session:
                base = f"http://127.0.0.1:{port}"
                r_st = await session.get(f"{base}/api/state")
                assert r_st.status == 200
                csrf = str((await r_st.json())["data"]["csrf_token"])

                for bad_ref in (
                    "https://evil.com/phish",
                    f"https://127.0.0.1:{port}/",
                    "http://127.0.0.1:9999/",
                    "/relative/path",
                    f"http://user:pass@127.0.0.1:{port}/",
                    f"http://127.0.0.1:{port}/bad path",
                ):
                    r_bad = await session.get(f"{base}/api/state", headers={"Referer": bad_ref})
                    assert r_bad.status == 403, f"Expected 403 for Referer={bad_ref!r}"
                    _assert_security_headers(r_bad.headers, expected_cache="no-store")

                # Same-origin Referer passes on /api/state & /ws; cross-origin passes on /,/overlay
                r_same = await session.get(
                    f"{base}/api/state", headers={"Referer": f"{base}/index.html?x=1"}
                )
                assert r_same.status == 200
                async with session.ws_connect(
                    f"{base}/ws", headers={"Referer": f"{base}/index.html"}
                ) as ws_ok:
                    init_ok = await ws_ok.receive_json(timeout=2.0)
                    assert init_ok["type"] == "telemetry"
                for nav in ("/", "/overlay"):
                    r_nav = await session.get(
                        f"{base}{nav}", headers={"Referer": "https://evil.com/"}
                    )
                    assert r_nav.status == 200

            # Raw TCP duplicate Referer -> 403 on /api/state and cross-origin Referer -> 403 on /ws
            dup_ref_raw = (
                f"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Referer: http://127.0.0.1:{port}/\r\nReferer: https://evil.com/\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            s_dup, h_dup, _b, _eof = await _raw_http(port, dup_ref_raw)
            assert s_dup == 403
            _assert_security_headers(h_dup, expected_cache="no-store")

            ws_bad_ref = (
                f"GET /ws HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Referer: https://evil.com/\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
            s_ws, h_ws, _b, _eof = await _raw_http(port, ws_bad_ref, wait_eof=False)
            assert s_ws == 403
            _assert_security_headers(h_ws, expected_cache="no-store")

            # Unread 64 KiB body on rejected 403 & 415 forces Connection: close + prompt EOF
            unread_403 = (
                f"POST /api/output HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Connection: keep-alive\r\nContent-Type: application/json\r\n"
                f"Content-Length: 65536\r\n\r\n"
            ).encode("ascii")
            s_u403, h_u403, _b, eof_403 = await _raw_http(port, unread_403, read_timeout=1.0)
            assert s_u403 == 403 and h_u403.get("connection", "").lower() == "close" and eof_403

            unread_415 = (
                f"POST /api/output HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"Connection: keep-alive\r\n{CSRF_TOKEN_HEADER}: {csrf}\r\n"
                f"Content-Type: text/plain\r\nContent-Length: 65536\r\n\r\n"
            ).encode("ascii")
            s_u415, h_u415, _b, eof_415 = await _raw_http(port, unread_415, read_timeout=1.0)
            assert s_u415 == 415 and h_u415.get("connection", "").lower() == "close" and eof_415

        # F11, F12, F10 catalog query checks
        async with _open_client(tmp_path / "c2") as (client, _app, _eng):
            hdrs = await _auth_headers(client)
            csrf = hdrs[CSRF_TOKEN_HEADER]

            # F11: Unbindable loopback DSU hosts rejected 400 without stopping running DSU
            udp_port = _find_free_port(udp=True)
            r_dsu = await client.post(
                "/api/dsu/start", json={"host": "127.0.0.1", "port": udp_port}, headers=hdrs
            )
            assert r_dsu.status == 200 and (await r_dsu.json())["dsu"]["running"] is True
            for bad_host in ("::1%lo", "::ffff:127.0.0.1"):
                r_bad_dsu = await client.post(
                    "/api/dsu/start", json={"host": bad_host, "port": udp_port}, headers=hdrs
                )
                assert r_bad_dsu.status == 400
            r_stat = await client.get("/api/dsu/status")
            assert r_stat.status == 200
            dsu_info = (await r_stat.json())["dsu"]
            assert dsu_info["running"] is True and dsu_info["port"] == udp_port
            assert (await client.post("/api/dsu/stop", json={}, headers=hdrs)).status == 200

            # F12: Multipart mod_id with leading/trailing CRLF/TAB rejected BEFORE .strip()
            zip_blob = _make_clean_zip()
            for raw_mod_id in (b"\r\n\tvalid_mod_id\r\n", b"\tvalid_mod_id"):
                mp_body = (
                    b"--bndctrl\r\n"
                    b'Content-Disposition: form-data; name="mod_id"\r\n\r\n'
                    + raw_mod_id
                    + b"\r\n--bndctrl\r\n"
                    b'Content-Disposition: form-data; name="file"; filename="ok.zip"\r\n\r\n'
                    + zip_blob
                    + b"\r\n--bndctrl--\r\n"
                )
                r_mp = await client.post(
                    "/api/mods/upload-zip",
                    data=mp_body,
                    headers={
                        CSRF_TOKEN_HEADER: csrf,
                        "Content-Type": "multipart/form-data; boundary=bndctrl",
                    },
                )
                assert r_mp.status == 400

            # F10: Catalog query validation (BiDi, oversized, duplicate) + ?tier=unknown -> 200
            for bad_qs in (
                "?game_id=bad%E2%80%AEid",
                "?game_id=bad%E2%80%8Bid",
                "?game_id=" + ("a" * 65),
                "?game_id=rdr2&game_id=cp2077",
                "?tier=github_release&tier=nexusmods",
            ):
                r_q = await client.get(f"/api/mods/catalog{bad_qs}")
                assert r_q.status == 400, f"Expected 400 for {bad_qs}"
            assert (await client.get("/api/mods/catalog?tier=unknown")).status == 200

    asyncio.run(_run())

    # F13: Strict RFC 8259 WS serialization rejects NaN / Infinity
    for bad_val in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            _serialize_telemetry_frame({"metric": bad_val}, None)

    # F10: Extra BiDi & zero-width marks rejected by is_disallowed_text_char
    for cp in (0x061C, 0x200B, 0x200E, 0x200F, ord("\ufeff")):
        assert is_disallowed_text_char(chr(cp)) is True
