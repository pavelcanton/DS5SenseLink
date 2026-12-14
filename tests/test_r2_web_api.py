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
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.profiles import TriggerConfigModel
from dualsense_bridge.core.recipes import decode_recipe, encode_triggers_recipe
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.http_utils import (
    CSRF_TOKEN_HEADER,
    _is_local_origin,
    _request_scheme,
    _security_middleware,
    compat_ok_json,
    is_disallowed_text_char,
    reject_null_fields,
    safe_static_file_response,
    sanitize_error_message,
)
from dualsense_bridge.web.routes_catalog import APP_CATALOG_MANAGER_KEY
from dualsense_bridge.web.routes_features import (
    ImportRecipeRequest,
    _apply_and_save_recipe,
    _decoded_recipe_to_output,
)
from dualsense_bridge.web.routes_fw3 import _strict_opt_float
from dualsense_bridge.web.routes_mods import APP_MOD_DOWNLOADER_KEY, APP_MOD_INSTALLER_KEY
from dualsense_bridge.web.server import (
    APP_WS_BROADCASTER_KEY,
    APP_WS_CLIENTS_KEY,
    APP_WS_TRANSPORTS_KEY,
    _close_active_websockets,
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
    @allow_mock("WAIVER-054")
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


@allow_mock("WAIVER-054")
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

    @allow_mock("WAIVER-054")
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
            assert slot_after.expires_at == slot_before.expires_at
            remaining = slot_after.expires_at - time.monotonic()
            assert 0.0 < remaining <= 3.5

            # Clear MANUAL_LAB, then verify CancelledError mid-save NEVER applies MANUAL_LAB
            engine.clear_manual_override()
            assert "MANUAL_LAB" not in engine.get_snapshot()["arbitration"]["active_layers"]

            # C: Save runs BEFORE apply -> CancelledError mid-save never mutates MANUAL_LAB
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
                assert "MANUAL_LAB" not in engine.get_snapshot()["arbitration"]["active_layers"]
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
    @allow_mock("WAIVER-054")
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
    @allow_mock("WAIVER-054")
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

            @allow_mock("WAIVER-053")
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
    @allow_mock("WAIVER-054")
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

            # F10/FIX-09: Catalog query checks (BiDi, oversized, dup, bad tier/param -> 400)
            for bad_qs in (
                "?game_id=bad%E2%80%AEid",
                "?game_id=bad%E2%80%8Bid",
                "?game_id=" + ("a" * 65),
                "?game_id=rdr2&game_id=cp2077",
                "?tier=github_release&tier=nexusmods",
                "?tier=unknown",
                "?extra=1",
            ):
                r_q = await client.get(f"/api/mods/catalog{bad_qs}")
                assert r_q.status == 400, f"Expected 400 for {bad_qs}"
            assert (await client.get("/api/mods/catalog?tier=")).status == 200

    asyncio.run(_run())

    # F13: Strict RFC 8259 WS serialization rejects NaN / Infinity
    for bad_val in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            _serialize_telemetry_frame({"metric": bad_val}, None)

    # F10: Extra BiDi & zero-width marks rejected by is_disallowed_text_char
    for cp in (0x061C, 0x200B, 0x200E, 0x200F, ord("\ufeff")):
        assert is_disallowed_text_char(chr(cp)) is True


# ---------------------------------------------------------------------------
# Wave 4 Regression Tests (FIX-01..FIX-11)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_wave4_fix01_fix02_fix03_fix08_fix09_security_and_pii_hardening(
    tmp_path: pathlib.Path,
) -> None:
    """Verify FIX-01 private-API removal, FIX-02 Zero-PII, FIX-03 CSP/Origin, FIX-08/09/10."""
    # FIX-01: Zero private cross-layer attribute leaks across src/dualsense_bridge/web/*.py
    web_dir = pathlib.Path(__file__).resolve().parents[1] / "src" / "dualsense_bridge" / "web"
    forbidden_leaks = (
        "_is_symlink_or_reparse_point",
        "_is_windows_reserved_filename",
        "._arbiter",
        '"_arbiter"',
        "._explicit_mock",
        '"_explicit_mock"',
        "'_explicit_mock'",
        '"_req"',
        "._req",
    )
    for py_file in sorted(web_dir.glob("*.py")):
        src = py_file.read_text(encoding="utf-8")
        for tok in forbidden_leaks:
            assert tok not in src, f"Forbidden private leak {tok!r} in {py_file.name}"

    # FIX-10: Shared compat_ok_json & reject_null_fields contract
    resp_compat = compat_ok_json(alpha=1, beta="ok")
    assert resp_compat.status == 200
    assert reject_null_fields({"a": 1}) == {"a": 1}
    with pytest.raises(ValueError, match="object"):
        reject_null_fields(["not-dict"])
    with pytest.raises(ValueError, match="must not be null"):
        reject_null_fields({"k": None})

    @allow_mock("WAIVER-054")
    async def _run() -> None:
        async with _open_client(tmp_path) as (client, app, engine):
            hdrs = await _auth_headers(client)
            port = client.server.port
            csrf = hdrs[CSRF_TOKEN_HEADER]

            # FIX-01: usb_4ch blocked via public engine.is_mock even without _explicit_mock
            assert engine.is_mock is True
            r_u4 = await client.post(
                "/api/audio/live/start", json={"sink_mode": "usb_4ch"}, headers=hdrs
            )
            assert r_u4.status == 400 and "usb_4ch" in (await r_u4.json())["error"]

            # FIX-03: Strict connect-src 'self' only + exact loopback host match on Origin
            r_idx = await client.get("/")
            csp = r_idx.headers["Content-Security-Policy"]
            assert "connect-src 'self';" in csp
            assert "ws://127.0.0.1:*" not in csp and "ws://localhost:*" not in csp
            for cross_origin in (f"http://localhost:{port}", f"http://[::1]:{port}"):
                r_co = await client.get("/api/state", headers={"Origin": cross_origin})
                assert r_co.status == 403
                r_ws = await client.get("/ws", headers={"Origin": cross_origin})
                assert r_ws.status == 403

            # FIX-08: /api/* HTTPException -> uniform JSON envelope preserving Allow / Retry-After
            r_404 = await client.get("/api/does-not-exist")
            assert r_404.status == 404
            _assert_security_headers(r_404.headers, expected_cache="no-store")
            assert (await r_404.json())["ok"] is False

            r_405 = await client.delete("/api/state", headers={CSRF_TOKEN_HEADER: csrf})
            assert r_405.status == 405
            assert "Allow" in r_405.headers and "GET" in r_405.headers["Allow"]
            _assert_security_headers(r_405.headers, expected_cache="no-store")
            assert (await r_405.json())["ok"] is False

            # Retry-After preserved when API handler raises HTTPTooManyRequests
            no_sock = MagicMock()
            no_sock.get_extra_info.return_value = None
            req_429 = make_mocked_request(
                "GET", "/api/rate-probe", headers={"Host": "127.0.0.1:8765"}, transport=no_sock
            )

            async def _raise_429(_r: web.Request) -> web.StreamResponse:
                raise web.HTTPTooManyRequests(headers={"Retry-After": "42"})

            r_429 = await _security_middleware(req_429, _raise_429)
            assert r_429.status == 429 and r_429.headers.get("Retry-After") == "42"

            # Non-API 404 still raises standard aiohttp HTTPNotFound (non-JSON)
            r_html404 = await client.get("/missing-non-api-page")
            assert r_html404.status == 404
            _assert_security_headers(r_html404.headers, expected_cache="no-store")

            # FIX-02: Zero host staged_path leaked in upload-zip, catalog, or download responses
            form = aiohttp.FormData()
            form.add_field("mod_id", "nexus_rdr2_ps_icons")
            form.add_field(
                "file", _make_clean_zip(), filename="ok.zip", content_type="application/zip"
            )
            r_up = await client.post(
                "/api/mods/upload-zip", data=form, headers={CSRF_TOKEN_HEADER: csrf}
            )
            assert r_up.status == 200
            up_body = await r_up.json()
            assert "staged_path" not in up_body["data"]
            assert str(tmp_path) not in await r_up.text()

            r_mcat = await client.get("/api/mods/catalog")
            assert r_mcat.status == 200
            staged_list = (await r_mcat.json())["data"]["staged"]
            assert len(staged_list) >= 1 and all("staged_path" not in s for s in staged_list)

            downloader = app[APP_MOD_DOWNLOADER_KEY]
            installer = app[APP_MOD_INSTALLER_KEY]
            fake_batch = {
                "staged": [{"mod_id": "m1", "staged_path": r"C:\Users\Alice\m1.zip", "ok": True}],
                "errors": [],
            }
            with patch.object(downloader, "download_batch", new=AsyncMock(return_value=fake_batch)):
                r_dl = await client.post(
                    "/api/mods/download", json={"mod_ids": ["m1"]}, headers=hdrs
                )
                assert r_dl.status == 200
                dl_data = (await r_dl.json())["data"]
                assert "staged_path" not in dl_data["staged"][0]
                assert "Alice" not in str(dl_data)

            # FIX-08: Mods/Catalog/Mock error status mapping (502/503/504/415)
            with patch.object(
                downloader, "download_batch", new=AsyncMock(side_effect=OSError("disk"))
            ):
                assert (
                    await client.post("/api/mods/download", json={"mod_ids": ["m1"]}, headers=hdrs)
                ).status == 503
            with patch.object(installer, "stage_local_zip", side_effect=OSError("disk")):
                f2 = aiohttp.FormData()
                f2.add_field("mod_id", "m1")
                f2.add_field("file", _make_clean_zip(), filename="ok.zip")
                assert (
                    await client.post(
                        "/api/mods/upload-zip", data=f2, headers={CSRF_TOKEN_HEADER: csrf}
                    )
                ).status == 503
            with patch.object(installer, "install_staged_zip", side_effect=OSError("perm")):
                assert (
                    await client.post(
                        "/api/mods/install",
                        json={"mod_id": "m1", "target_dir": str(tmp_path)},
                        headers=hdrs,
                    )
                ).status == 503
            with patch.object(engine, "set_mock_input", side_effect=RuntimeError("fault")):
                assert (
                    await client.post("/api/mock/input", json={"lx": 128}, headers=hdrs)
                ).status == 503

            mgr = app[APP_CATALOG_MANAGER_KEY]
            for exc_obj, expected_status in (
                (TimeoutError("slow"), 504),
                (aiohttp.ClientError("bad gw"), 502),
                (ValueError("bad schema"), 502),
                (OSError("cache io"), 503),
            ):
                with patch.object(mgr, "sync_from_github", new=AsyncMock(side_effect=exc_obj)):
                    r_sync = await client.post("/api/catalog/sync", json={}, headers=hdrs)
                    assert r_sync.status == expected_status

            # FIX-09: Tightened feature/catalog/mods validators
            valid_code = encode_triggers_recipe(
                TriggerConfigModel(mode="off"), TriggerConfigModel(mode="off"), name="Ok"
            )
            for route, payload in (
                ("/api/profiles/export-recipe", {"profile_id": "   "}),
                ("/api/profiles/export-recipe", {"profile_id": "x" * 49}),
                ("/api/profiles/import-recipe", {"code": valid_code, "save_as_profile_id": "   "}),
                (
                    "/api/profiles/import-recipe",
                    {"code": valid_code, "save_as_profile_id": "bad\x00id"},
                ),
                ("/api/audio/channel-test", {"target": 123}),
                ("/api/audio-trigger", {"target": 123}),
                ("/api/audio-trigger", {"effect_style": 123}),
                (
                    "/api/catalog/games",
                    {"id": " " * 50_000, "title": "Game", "exe_names": ["game.exe"]},
                ),
            ):
                r_bad = await client.post(route, json=payload, headers=hdrs)
                assert r_bad.status == 400, f"Expected 400 for {route} {payload!r}"

            # Catalog blank id ("   ") normalizes to "" (auto-slug) and padded id trims cleanly
            r_blank_id = await client.post(
                "/api/catalog/games",
                json={"id": "   ", "title": "Auto Slug Game", "exe_names": ["autoslug.exe"]},
                headers=hdrs,
            )
            assert r_blank_id.status == 200
            assert (await r_blank_id.json())["data"]["game"]["id"] == "user_game_auto_slug_game"

            r_ctrl_tier = await client.get("/api/mods/catalog?tier=bad%00tier")
            assert r_ctrl_tier.status == 400

    asyncio.run(_run())


@pytest.mark.integration
def test_wave4_fix04_fix06_fix07_ws_fanout_policy_atomicity_and_offloading(
    tmp_path: pathlib.Path,
) -> None:
    """Verify FIX-04 non-blocking WS fanout/eviction, FIX-06 policy rollback, FIX-07 offloading."""

    @allow_mock("WAIVER-054")
    async def _run() -> None:
        # FIX-04A: Non-blocking coalescing fanout + slow-consumer eviction + send-error close
        mock_tx = MockDualSenseTransport(wire_mode="usb")
        mock_tx.open()
        eng = DualSenseWorkbenchEngine(mock_tx, profile_dir=tmp_path / "p_ws", os_build=19045)
        broadcaster = _WsBroadcaster(eng, None)

        slow_started = asyncio.Event()
        slow_release = asyncio.Event()

        async def _slow_send(_payload: str) -> None:
            slow_started.set()
            await slow_release.wait()

        slow_ws = MagicMock(closed=False, prepared=True)
        slow_ws.send_str = AsyncMock(side_effect=_slow_send)
        slow_ws.close = AsyncMock()
        slow_tx = MagicMock(spec=asyncio.WriteTransport)

        fast_ws = MagicMock(closed=False, prepared=True)
        fast_ws.send_str = AsyncMock()
        fast_ws.close = AsyncMock()

        err_ws = MagicMock(closed=False, prepared=True)
        err_ws.send_str = AsyncMock(side_effect=ConnectionResetError("reset"))
        err_ws.close = AsyncMock()
        err_tx = MagicMock(spec=asyncio.BaseTransport)

        with patch("dualsense_bridge.web.server._WS_SEND_TIMEOUT_S", 0.12):
            assert broadcaster.register(slow_ws, transport=slow_tx) is True
            assert broadcaster.register(slow_ws, transport=slow_tx) is True  # idempotent
            assert broadcaster.register(fast_ws) is True
            assert broadcaster.register(err_ws, transport=err_tx) is True

            # Tick 1 + Tick 2 rapidly: fast_ws gets updates immediately even while slow_ws blocks!
            t0 = time.monotonic()
            eng.tick(poll_game=False, read_transport=False)
            await asyncio.wait_for(slow_started.wait(), timeout=1.0)
            eng.tick(poll_game=False, read_transport=False)
            await asyncio.sleep(0.03)
            elapsed = time.monotonic() - t0
            assert fast_ws.send_str.await_count >= 1
            assert elapsed < 0.10, f"Fast client was blocked by slow consumer ({elapsed:.3f}s)"

            # Send-error client was evicted AND scheduled for close (no zombie slot)
            assert err_ws not in broadcaster._ready_clients
            err_ws.close.assert_awaited_once_with(
                code=WSCloseCode.GOING_AWAY, message=b"Send failed"
            )

            # After timeout, slow_ws is evicted with POLICY_VIOLATION and transport aborted
            await asyncio.sleep(0.16)
            assert slow_ws not in broadcaster._ready_clients
            slow_ws.close.assert_awaited_once_with(
                code=WSCloseCode.POLICY_VIOLATION, message=b"Slow consumer"
            )
            slow_tx.abort.assert_called_once()
            slow_release.set()

        await broadcaster.stop()
        await eng.stop()

        # FIX-04B + FIX-06 + FIX-07 over live TestClient
        async with _open_client(tmp_path / "live") as (client, app, engine):
            hdrs = await _auth_headers(client)

            # FIX-04B: Initial serialize error skips bad initial frame without 1011 crash
            with patch(
                "dualsense_bridge.web.server._serialize_telemetry_frame",
                side_effect=ValueError("NaN in initial snap"),
            ):
                async with client.ws_connect("/ws") as ws_live:
                    assert len(app[APP_WS_TRANSPORTS_KEY]) == 1
                    await ws_live.send_str("ping")
                    assert await ws_live.receive_str(timeout=2.0) == "pong"
                    # Rapid 2nd ping hits throttle branch; unknown text ignored
                    await ws_live.send_str("ping")
                    await ws_live.send_str("ignored_msg")
                    await ws_live.close()
            for _ in range(40):
                if not app[APP_WS_CLIENTS_KEY] and not app[APP_WS_TRANSPORTS_KEY]:
                    break
                await asyncio.sleep(0.02)
            assert not app[APP_WS_TRANSPORTS_KEY]

            # _close_active_websockets passes recorded transport from APP_WS_TRANSPORTS_KEY
            fake_ws = MagicMock(closed=False, prepared=True)
            fake_ws.close = AsyncMock()
            fake_tx = MagicMock(spec=asyncio.BaseTransport)
            app[APP_WS_CLIENTS_KEY].add(fake_ws)
            app[APP_WS_TRANSPORTS_KEY][fake_ws] = fake_tx
            await _close_active_websockets(app)
            fake_ws.close.assert_awaited_once()
            fake_tx.close.assert_called_once()
            app[APP_WS_CLIENTS_KEY].discard(fake_ws)
            app[APP_WS_TRANSPORTS_KEY].pop(fake_ws, None)

            # FIX-06: Connection policy atomicity & rollback on toggle ValueError
            r_init = await client.post(
                "/api/connection/policy",
                json={
                    "auto_profile_enabled": True,
                    "force_override_native": False,
                    "direct_hid_yield_games": ["game_keep"],
                },
                headers=hdrs,
            )
            assert r_init.status == 200
            prior_mode = engine.get_snapshot()["arbitration"]["connection_mode"]
            assert prior_mode == "mock"
            with patch.object(
                engine, "toggle_direct_hid_yield_game", side_effect=ValueError("bad toggle")
            ):
                r_fail = await client.post(
                    "/api/connection/policy",
                    json={
                        "auto_profile_enabled": False,
                        "force_override_native": True,
                        "simulated_connection_mode": "bluetooth",
                        "direct_hid_yield_games": ["game_new"],
                        "toggle_direct_hid_game": "bad_id",
                        "toggle_direct_hid_enabled": True,
                    },
                    headers=hdrs,
                )
                assert r_fail.status == 400
            arb_after = engine.get_snapshot()["arbitration"]
            assert arb_after["auto_profile_enabled"] is True
            assert arb_after["force_override_native"] is False
            assert arb_after["connection_mode"] == prior_mode
            assert arb_after["direct_hid_yield_games"] == ["game_keep"]

            # Happy path with auto_profile_enabled=False reflects updated value in response
            r_ok = await client.post(
                "/api/connection/policy", json={"auto_profile_enabled": False}, headers=hdrs
            )
            assert r_ok.status == 200
            assert (await r_ok.json())["data"]["auto_profile_enabled"] is False

            # FIX-07: Verify asyncio.to_thread offloading on static, overlay, mock, haptics, mic
            offloaded: list[str] = []
            orig_to_thread = asyncio.to_thread

            async def _spy_to_thread(func: Any, /, *args: Any, **kwargs: Any) -> Any:
                offloaded.append(getattr(func, "__name__", repr(func)))
                return await orig_to_thread(func, *args, **kwargs)

            with patch("asyncio.to_thread", side_effect=_spy_to_thread):
                assert (await client.get("/")).status == 200
                assert (await client.get("/favicon.ico")).status == 200
                assert (await client.get("/static/app.js")).status == 200
                assert (await client.get("/overlay")).status == 200
                assert (
                    await client.post("/api/mock/input", json={"lx": 140}, headers=hdrs)
                ).status == 200
                assert (
                    await client.post(
                        "/api/audio/haptics", json={"crossover_hz": 160.0}, headers=hdrs
                    )
                ).status == 200
                assert (
                    await client.post(
                        "/api/audio/mic-dsp", json={"enabled": True}, headers=hdrs
                    )
                ).status == 200
            assert offloaded.count("safe_static_file_response") >= 4
            assert "_apply_mock_input_and_snapshot" in offloaded
            assert "configure_haptics" in offloaded
            assert "update_mic_dsp_config" in offloaded

    asyncio.run(_run())


@pytest.mark.e2e
def test_wave4_fw2_fw3_catalog_and_edge_branch_coverage(tmp_path: pathlib.Path) -> None:
    """Comprehensive API & branch coverage across routes_fw2, routes_fw3, routes_catalog, server."""
    from dualsense_bridge.audio.process_loopback import ProcessLoopbackUnsupportedError
    from dualsense_bridge.web.http_utils import (
        check_present_bools,
        validate_safe_text,
        validate_trigger_dict_strict,
    )
    from dualsense_bridge.web.routes_features import ExportRecipeRequest, _encode_inline_request
    from dualsense_bridge.web.server import (
        _build_profiles_payload,
        validate_profile_dict_strict,
        validate_recording_dict_strict,
    )

    # Direct edge-branch coverage for server/http_utils/features validators
    with pytest.raises(ValueError, match="at least"):
        validate_safe_text("a", field_name="f", min_len=3)
    with pytest.raises(ValueError, match="Unknown trigger field"):
        validate_trigger_dict_strict({"mode": "off", "unknown_field": 1})
    check_present_bools({}, ("missing_flag",))
    with pytest.raises(ValueError, match="must not be null"):
        validate_profile_dict_strict({"id": "p1", "name": "P", "left_trigger": None})
    with pytest.raises(ValueError, match="must not be null"):
        validate_profile_dict_strict({"id": "p1", "name": "P", "lightbar_rgb": None})
    with pytest.raises(ValueError, match="must be a JSON object"):
        validate_recording_dict_strict({"name": "r1", "frames": ["not-a-dict"]})
    with pytest.raises(ValueError, match="must be a list"):
        validate_recording_dict_strict({"name": "r1", "frames": "bad"})
    with pytest.raises(ValueError, match="Provide either"):
        _encode_inline_request(ExportRecipeRequest.model_construct(profile_id=None))

    @allow_mock("WAIVER-054")
    async def _run() -> None:
        async with _open_client(tmp_path) as (client, app, engine):
            hdrs = await _auth_headers(client)
            assert "catalog_status" not in _build_profiles_payload(engine, None)

            # --- FW2 routes: happy paths, validation errors, 503 error paths ---
            for get_path in (
                "/api/hardware-deck",
                "/api/power-guardian",
                "/api/health-lab/summary",
                "/api/health-lab/passport",
                "/api/dsu/status",
            ):
                r_g = await client.get(get_path)
                assert r_g.status == 200
                body = await r_g.json()
                assert body["ok"] is True and isinstance(body["data"], dict)

            assert (
                await client.post("/api/hardware-deck/config", json={"enabled": True}, headers=hdrs)
            ).status == 200
            assert (
                await client.post(
                    "/api/hardware-deck/config", json={"enabled": None}, headers=hdrs
                )
            ).status == 400
            for ok_act in (
                {"action": "toggle_mic_mute"},
                {"action": "volume_up", "level": 0.1},
                {"action": "set_volume", "level": 0.5},
            ):
                assert (
                    await client.post("/api/hardware-deck/action", json=ok_act, headers=hdrs)
                ).status == 200
            for bad_act in (
                {"action": "set_volume"},
                {"action": "toggle_mic_mute", "level": 0.5},
                {"action": "volume_up", "level": 0.0},
            ):
                assert (
                    await client.post("/api/hardware-deck/action", json=bad_act, headers=hdrs)
                ).status == 400

            assert (
                await client.post(
                    "/api/power-guardian/config",
                    json={"battery_fuel_bar_enabled": True, "auto_bt_disconnect_minutes": 0},
                    headers=hdrs,
                )
            ).status == 200
            assert (
                await client.post(
                    "/api/power-guardian/config",
                    json={"auto_bt_disconnect_minutes": 3},
                    headers=hdrs,
                )
            ).status == 400
            assert (
                await client.post("/api/power-guardian/disconnect-bt", json={}, headers=hdrs)
            ).status == 200
            assert (
                await client.post(
                    "/api/power-guardian/disconnect-bt", json={"extra": 1}, headers=hdrs
                )
            ).status == 400

            assert (
                await client.post(
                    "/api/led-effects/config", json={"mode": "battery", "brightness": 0.8},
                    headers=hdrs,
                )
            ).status == 200
            assert (
                await client.post("/api/led-effects/config", json={"mode": None}, headers=hdrs)
            ).status == 400

            assert (
                await client.post("/api/health-lab/reset", json={}, headers=hdrs)
            ).status == 200
            assert (
                await client.post("/api/health-lab/reset", json={"x": 1}, headers=hdrs)
            ).status == 400
            assert (
                await client.post(
                    "/api/health-lab/actuator-bench", json={"step": "rumble_left"}, headers=hdrs
                )
            ).status == 200
            assert (
                await client.post(
                    "/api/health-lab/actuator-bench", json={"step": "bad_step"}, headers=hdrs
                )
            ).status == 400

            dsu_port = _find_free_port(udp=True)
            assert (
                await client.post(
                    "/api/dsu/start", json={"host": "localhost", "port": dsu_port}, headers=hdrs
                )
            ).status == 200
            assert (await client.post("/api/dsu/stop", json={}, headers=hdrs)).status == 200
            assert (await client.post("/api/dsu/stop", json={"x": 1}, headers=hdrs)).status == 400
            for bad_dsu in (
                {"host": "::1%eth0", "port": dsu_port},
                {"host": "not_an_ip", "port": dsu_port},
                {"host": "8.8.8.8", "port": dsu_port},
                {"host": "127.0.0.1", "port": 3240},
            ):
                assert (
                    await client.post("/api/dsu/start", json=bad_dsu, headers=hdrs)
                ).status == 400

            # FW2 503 error paths
            fw2_503_cases: tuple[tuple[str, str, str, dict[str, Any]], ...] = (
                (
                    "POST", "/api/hardware-deck/config",
                    "update_hardware_deck_config", {"enabled": True},
                ),
                (
                    "POST", "/api/hardware-deck/action",
                    "execute_hardware_deck_action", {"action": "toggle_mic_mute"},
                ),
                (
                    "POST", "/api/power-guardian/config",
                    "update_power_guardian_config", {"enabled": True},
                ),
                ("POST", "/api/power-guardian/disconnect-bt", "disconnect_bluetooth", {}),
                (
                    "POST", "/api/led-effects/config",
                    "update_led_effects_config", {"mode": "battery"},
                ),
                ("POST", "/api/health-lab/reset", "reset_health_lab", {}),
                (
                    "POST", "/api/health-lab/actuator-bench",
                    "apply_actuator_bench", {"step": "rumble_left"},
                ),
                ("GET", "/api/health-lab/passport", "export_health_passport", {}),
            )
            for method, path, attr, body in fw2_503_cases:
                with patch.object(engine, attr, side_effect=OSError("hw err")):
                    if method == "GET":
                        assert (await client.get(path)).status == 503
                    else:
                        assert (await client.post(path, json=body, headers=hdrs)).status == 503
            with patch.object(engine, "start_dsu", new=AsyncMock(side_effect=OSError("bind"))):
                assert (
                    await client.post(
                        "/api/dsu/start", json={"host": "127.0.0.1", "port": dsu_port}, headers=hdrs
                    )
                ).status == 503
            with patch.object(engine, "stop_dsu", new=AsyncMock(side_effect=RuntimeError("dsu"))):
                assert (await client.post("/api/dsu/stop", json={}, headers=hdrs)).status == 503

            # --- FW3 routes: happy paths, validation errors, 404 & 503 error paths ---
            for get_path in (
                "/api/audio/processes",
                "/api/trigger-detents",
                "/api/wiretap/events",
                "/api/wiretap/events?channel=hid_diff&since_seq=0&limit=10",
                "/api/controllers",
            ):
                r_g = await client.get(get_path)
                assert r_g.status == 200 and (await r_g.json())["ok"] is True

            for bad_wt in (
                "?unknown=1",
                "?channel=hid_diff&channel=hid_diff",
                "?channel=bad_ch",
                "?since_seq=abc",
                "?limit=0",
                "?limit=999",
            ):
                assert (await client.get(f"/api/wiretap/events{bad_wt}")).status == 400

            assert (
                await client.post(
                    "/api/audio/process-loopback",
                    json={"target_pid": None, "include_tree": True},
                    headers=hdrs,
                )
            ).status == 200
            with patch.object(
                engine,
                "configure_process_loopback",
                side_effect=ProcessLoopbackUnsupportedError("win10"),
            ):
                assert (
                    await client.post(
                        "/api/audio/process-loopback",
                        json={"target_pid": 1234, "include_tree": False},
                        headers=hdrs,
                    )
                ).status == 400

            assert (
                await client.post(
                    "/api/trigger-detents/config",
                    json={"enabled": True, "detent_positions": [64, 128, 192]},
                    headers=hdrs,
                )
            ).status == 200
            bad_det_cases: tuple[dict[str, Any], ...] = (
                {"enabled": None},
                {"detent_positions": []},
                {"detent_positions": [5]},
                {"detent_positions": [64, 70]},
            )
            for bad_det in bad_det_cases:
                assert (
                    await client.post("/api/trigger-detents/config", json=bad_det, headers=hdrs)
                ).status == 400

            assert (
                await client.post("/api/wiretap/config", json={"enabled": True}, headers=hdrs)
            ).status == 200
            assert (
                await client.post("/api/wiretap/config", json={"enabled": "yes"}, headers=hdrs)
            ).status == 400
            assert (await client.post("/api/wiretap/clear", json={}, headers=hdrs)).status == 200
            assert (
                await client.post("/api/wiretap/clear", json={"x": 1}, headers=hdrs)
            ).status == 400

            assert (await client.post("/api/controllers/scan", json={}, headers=hdrs)).status == 200
            assert (
                await client.post("/api/controllers/scan", json={"x": 1}, headers=hdrs)
            ).status == 400
            assert (
                await client.post("/api/controllers/active-slot", json={"slot_id": 0}, headers=hdrs)
            ).status == 200
            assert (
                await client.post("/api/controllers/active-slot", json={"slot_id": 9}, headers=hdrs)
            ).status == 400
            assert (
                await client.post(
                    "/api/controllers/slot-profile",
                    json={"slot_id": 0, "profile_id": "default"},
                    headers=hdrs,
                )
            ).status == 200
            assert (
                await client.post(
                    "/api/controllers/slot-profile",
                    json={"slot_id": 0, "profile_id": "no_such_profile"},
                    headers=hdrs,
                )
            ).status == 404
            assert (
                await client.post(
                    "/api/controllers/slot-profile",
                    json={"slot_id": 0, "profile_id": "   "},
                    headers=hdrs,
                )
            ).status == 400

            fw3_503_cases: tuple[tuple[str, str, str, dict[str, Any]], ...] = (
                ("GET", "/api/audio/processes", "list_audio_processes", {}),
                (
                    "POST", "/api/audio/process-loopback",
                    "configure_process_loopback", {"target_pid": None},
                ),
                (
                    "POST", "/api/trigger-detents/config",
                    "update_trigger_detents_config", {"enabled": True},
                ),
                ("GET", "/api/wiretap/events", "get_wiretap_events", {}),
                ("POST", "/api/wiretap/config", "set_wiretap_enabled", {"enabled": False}),
                ("POST", "/api/wiretap/clear", "clear_wiretap", {}),
                ("GET", "/api/controllers", "get_multi_pad_status", {}),
                ("POST", "/api/controllers/scan", "scan_controllers", {}),
                (
                    "POST", "/api/controllers/active-slot",
                    "set_active_controller_slot", {"slot_id": 0},
                ),
                (
                    "POST", "/api/controllers/slot-profile",
                    "select_controller_slot_profile", {"slot_id": 0, "profile_id": "default"},
                ),
            )
            for method, path, attr, body in fw3_503_cases:
                with patch.object(engine, attr, side_effect=OSError("fw3 io")):
                    if method == "GET":
                        assert (await client.get(path)).status == 503
                    else:
                        assert (await client.post(path, json=body, headers=hdrs)).status == 503

            # --- Catalog routes: game & mod CRUD with all optional fields + error paths ---
            mgr = app[APP_CATALOG_MANAGER_KEY]
            assert (await client.get("/api/catalog/status")).status == 200
            with patch.object(mgr, "get_status", side_effect=OSError("io")):
                assert (await client.get("/api/catalog/status")).status == 503
            assert (await client.post("/api/catalog/reset", json={}, headers=hdrs)).status == 200
            assert (
                await client.post("/api/catalog/reset", json={"bad": 1}, headers=hdrs)
            ).status == 400
            with patch.object(mgr, "reset_synced", side_effect=OSError("io")):
                r_rst503 = await client.post("/api/catalog/reset", json={}, headers=hdrs)
                assert r_rst503.status == 503

            full_game = {
                "id": "custom_game_1",
                "title": "Custom Game One",
                "exe_names": ["custom1.exe"],
                "profile_id": "default",
                "category": "action",
                "native_dualsense_usb": True,
                "native_dualsense_bt": False,
                "passthrough_mode": "native_usb_yield",
                "telemetry_source": "forza",
                "recommended_mods": ["awalol_ds5dongle"],
                "steam_app_id": 12345,
                "notes": "Custom notes",
            }
            assert (
                await client.post("/api/catalog/games", json=full_game, headers=hdrs)
            ).status == 200
            with patch.object(mgr, "upsert_user_game", side_effect=OSError("io")):
                assert (
                    await client.post("/api/catalog/games", json=full_game, headers=hdrs)
                ).status == 503
            assert (
                await client.delete("/api/catalog/games/custom_game_1", headers=hdrs)
            ).status == 200
            assert (
                await client.delete("/api/catalog/games/custom_game_1", headers=hdrs)
            ).status == 404
            assert (
                await client.delete("/api/catalog/games/CON", headers=hdrs)
            ).status == 400
            with patch.object(mgr, "delete_user_game", side_effect=OSError("io")):
                assert (
                    await client.delete("/api/catalog/games/custom_game_1", headers=hdrs)
                ).status == 503

            full_mod = {
                "id": "custom_mod_1",
                "name": "Custom Mod One",
                "tier": "github_release",
                "category": "icons",
                "repo": "owner/repo",
                "version": "1.0.0",
                "license": "MIT",
                "trust": "community",
                "bridge_mode": "direct_hid_yield",
                "asset_type": "zip",
                "release_api_url": "https://api.github.com/repos/owner/repo/releases/latest",
                "page_url": "https://github.com/owner/repo",
                "stars": 42,
                "games": ["custom_game_1"],
                "sha256_asset_pattern": "SHA256SUMS",
                "pinned_sha256": "a" * 64,
                "requires_manual_exec": False,
                "notes": "Mod notes",
            }
            assert (
                await client.post("/api/catalog/mods", json=full_mod, headers=hdrs)
            ).status == 200
            assert (
                await client.post(
                    "/api/catalog/mods", json={**full_mod, "id": "bad\x00id"}, headers=hdrs
                )
            ).status == 400
            with patch.object(mgr, "upsert_user_mod", side_effect=OSError("io")):
                assert (
                    await client.post("/api/catalog/mods", json=full_mod, headers=hdrs)
                ).status == 503
            assert (
                await client.delete("/api/catalog/mods/custom_mod_1", headers=hdrs)
            ).status == 200
            assert (
                await client.delete("/api/catalog/mods/custom_mod_1", headers=hdrs)
            ).status == 404
            assert (
                await client.delete("/api/catalog/mods/CON", headers=hdrs)
            ).status == 400
            with patch.object(mgr, "delete_user_mod", side_effect=OSError("io")):
                assert (
                    await client.delete("/api/catalog/mods/custom_mod_1", headers=hdrs)
                ).status == 503

    asyncio.run(_run())
