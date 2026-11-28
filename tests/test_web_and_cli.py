"""Integration & E2E tests for Local Web Server (REST, WebSocket, CSP/CSRF) and CLI."""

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
    parse_json_object,
    read_json_text,
    require_json_content_type,
    sanitize_error_message,
)
from dualsense_bridge.web.routes_live import APP_ENGINE_KEY
from dualsense_bridge.web.routes_mods import (
    APP_MOD_DOWNLOADER_KEY,
    APP_MOD_INSTALLER_KEY,
    _read_bounded_part_bytes,
    _read_bounded_part_text,
    _read_multipart_zip,
)
from dualsense_bridge.web.server import (
    APP_WS_BROADCASTER_KEY,
    APP_WS_CLIENTS_KEY,
    MAX_WS_CLIENTS,
    _expected_server_port,
    _is_local_host,
    _is_local_origin,
    _WsBroadcaster,
    create_web_app,
)


def _find_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _make_valid_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("mod.txt", b"ok")
    return buf.getvalue()


def _assert_security_headers(headers: Any) -> None:
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"
    csp = headers["Content-Security-Policy"]
    assert "default-src 'self'" in csp
    assert "ws://127.0.0.1:*" in csp
    assert "ws://localhost:*" in csp
    assert "ws://[::1]:*" not in csp
    assert "base-uri 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "object-src 'none'" in csp
    assert "form-action 'self'" in csp


@contextlib.asynccontextmanager
async def _open_test_server(
    tmp_path: pathlib.Path,
) -> AsyncIterator[tuple[TestClient[Any, Any], aiohttp.web.Application, DsxUdpServer]]:
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "profiles", os_build=19045)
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
            await dsx.stop()
            await engine.stop()


async def _fetch_csrf_token(client: TestClient[Any, Any]) -> str:
    resp = await client.get("/api/state")
    assert resp.status == 200
    assert resp.headers["Cache-Control"] == "no-store"
    token = str((await resp.json())["data"]["csrf_token"])
    assert len(token) >= 32
    return token


@pytest.mark.unit
def test_local_host_validator_and_error_sanitizer() -> None:
    for good in ("127.0.0.1", "127.0.0.1:8765", "localhost:8765", "LOCALHOST", "[::1]:8765"):
        assert _is_local_host(good) is True, f"expected valid host: {good!r}"

    for bad in (
        None,
        "",
        "evil.example:8765",
        "[invalid",
        "127.0.0.1:abc",
        "127.0.0.1:0",
        "127.0.0.1:99999",
        "127.0.0.1@evil.example",
        "127.0.0.1?evil.com",
        "127.0.0.1#evil.com",
        "127.0.0.1\t",
        "127.0.0.1\n",
    ):
        assert _is_local_host(bad) is False, f"expected invalid host: {bad!r}"

    msg = sanitize_error_message(ValueError(r"Bad path C:\Users\Player\secret\file.txt"))
    assert "Users" not in msg and "<path>" in msg
    assert "C:\\" not in sanitize_error_message(OSError(r"C:\Windows\System32\nope"))

    spaced_msg = sanitize_error_message(
        ValueError(r"Failed opening C:\Program Files\RuDesktop\usbipd.exe")
    )
    assert spaced_msg == "Failed opening <path>"
    assert "Files" not in spaced_msg and "RuDesktop" not in spaced_msg

    spaced_user = sanitize_error_message(
        ValueError(r"Cannot read 'C:\Users\Player\My Games\RDR2', retry")
    )
    assert spaced_user == "Cannot read '<path>', retry"
    assert "My Games" not in spaced_user and "RDR2" not in spaced_user

    url_msg = sanitize_error_message(ValueError("Blocked URL https://github.com/awalol/DS5Dongle"))
    assert "https://github.com/awalol/DS5Dongle" in url_msg


async def _check_origin_host_sec_fetch(
    client: TestClient[Any, Any], token: str, same_origin: str
) -> None:
    cross_port = f"http://localhost:{3000 if client.port != 3000 else 3001}"
    for bad_origin in (
        "https://evil.example",
        cross_port,
        "null",
        "",
        f"{same_origin}/extra",
        f"{same_origin}?q=1",
        "http://[bad",
    ):
        r_post = await client.post(
            "/api/output",
            json={"lightbar_rgb": [255, 0, 0]},
            headers={"Origin": bad_origin, CSRF_TOKEN_HEADER: token},
        )
        assert r_post.status == 403, f"POST Origin={bad_origin!r}"
        assert (await client.get("/ws", headers={"Origin": bad_origin})).status == 403

    for bad_sfs in ("cross-site", "same-site"):
        r_sfs = await client.post(
            "/api/output",
            json={},
            headers={"Sec-Fetch-Site": bad_sfs, CSRF_TOKEN_HEADER: token},
        )
        assert r_sfs.status == 403
        assert (await client.get("/ws", headers={"Sec-Fetch-Site": bad_sfs})).status == 403

    for bad_host in (
        "evil.example:8765",
        "[invalid",
        "127.0.0.1:abc",
        "127.0.0.1@evil.example",
        "127.0.0.1?evil.com",
        "127.0.0.1#evil.com",
    ):
        r_h = await client.post("/api/output", json={}, headers={"Host": bad_host})
        assert r_h.status == 403, f"Host={bad_host!r}"


@pytest.mark.e2e
def test_security_headers_origin_host_and_sec_fetch(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_test_server(tmp_path) as (client, _app, _dsx):
            token = await _fetch_csrf_token(client)
            same_origin = f"http://127.0.0.1:{client.port}"
            _assert_security_headers((await client.get("/")).headers)
            r404 = await client.get("/does-not-exist")
            assert r404.status == 404
            _assert_security_headers(r404.headers)
            r405 = await client.delete("/api/state")
            assert r405.status == 405
            _assert_security_headers(r405.headers)
            await _check_origin_host_sec_fetch(client, token, same_origin)

    asyncio.run(_run())


async def _check_csrf_and_content_type(
    client: TestClient[Any, Any], token: str, same_origin: str, browser_auth: dict[str, str]
) -> None:
    assert (await client.post("/api/output", json={}, headers={"Origin": same_origin})).status == (
        403
    )
    assert (
        await client.post("/api/output", json={}, headers={"Sec-Fetch-Site": "same-origin"})
    ).status == 403
    assert (
        await client.post("/api/output", json={}, headers={CSRF_TOKEN_HEADER: "wrong-token"})
    ).status == 403
    assert (
        await client.post("/api/output", json={"lightbar_rgb": [1, 2, 3]}, headers=browser_auth)
    ).status == 200

    for route in (
        "/api/output",
        "/api/triggers",
        "/api/recorder/stop",
        "/api/recorder/import",
        "/api/audio/live/stop",
        "/api/mods/download",
    ):
        r_ct = await client.post(
            route,
            data=b"{}",
            headers={"Content-Type": "text/plain", CSRF_TOKEN_HEADER: token},
        )
        assert r_ct.status == 415, f"expected 415 for {route}"


async def _check_redaction_and_multipart(
    client: TestClient[Any, Any],
    tmp_path: pathlib.Path,
    token: str,
    same_origin: str,
    browser_auth: dict[str, str],
) -> None:
    r_sec = await client.post(
        "/api/mods/download",
        json={"mod_ids": ["awalol_ds5dongle"], "nexus_api_key": "SUPER_SECRET_NEXUS_" + "X" * 280},
        headers={CSRF_TOKEN_HEADER: token},
    )
    assert r_sec.status == 400 and "SUPER_SECRET_NEXUS_" not in (await r_sec.text())

    r_type = await client.post(
        "/api/mods/download",
        json={"mod_ids": ["awalol_ds5dongle"], "nexus_api_key": {"k": "LEAK_ME_99"}},
        headers={CSRF_TOKEN_HEADER: token},
    )
    assert r_type.status == 400 and "LEAK_ME_99" not in (await r_type.text())

    r_bad_dir = await client.post(
        "/api/mods/install",
        json={"mod_id": "missing_mod", "target_dir": r"C:\Users\Player\SecretGame"},
        headers={CSRF_TOKEN_HEADER: token},
    )
    assert r_bad_dir.status == 400 and "SecretGame" not in (await r_bad_dir.text())

    real_dir = tmp_path / "ExistingGame"
    real_dir.mkdir()
    r_missing = await client.post(
        "/api/mods/install",
        json={"mod_id": "missing_mod", "target_dir": str(real_dir)},
        headers={CSRF_TOKEN_HEADER: token},
    )
    assert r_missing.status == 404 and "ExistingGame" not in (await r_missing.text())

    bad_form = aiohttp.FormData()
    bad_form.add_field("unexpected", "junk", content_type="text/plain")
    r_unexp = await client.post(
        "/api/mods/upload-zip", data=bad_form, headers={CSRF_TOKEN_HEADER: token}
    )
    assert r_unexp.status == 400 and "Unexpected multipart field" in (await r_unexp.text())

    for headers, expected in (({"Origin": same_origin}, 403), (browser_auth, 200)):
        form = aiohttp.FormData()
        form.add_field("mod_id", "nexus_rdr2_ps_icons")
        form.add_field("file", _make_valid_zip(), filename="ok.zip")
        r_up = await client.post("/api/mods/upload-zip", data=form, headers=headers)
        assert r_up.status == expected


async def _check_dsx_oserror_and_ws_cap(
    client: TestClient[Any, Any],
    app: aiohttp.web.Application,
    dsx: DsxUdpServer,
    token: str,
    same_origin: str,
) -> None:
    orig_handle = dsx.handle_datagram

    def _raise_oserror(data: bytes, addr: tuple[str, int]) -> bytes | None:
        del data, addr
        raise OSError(r"HID failed at C:\Windows\hid.sys")

    dsx.handle_datagram = _raise_oserror  # type: ignore[method-assign]
    try:
        r_os = await client.post(
            "/api/dsx/test",
            json={"instructions": [{"type": 11, "parameters": [0]}]},
            headers={CSRF_TOKEN_HEADER: token},
        )
        assert r_os.status == 503 and "Windows" not in (await r_os.text())
    finally:
        dsx.handle_datagram = orig_handle  # type: ignore[method-assign]

    ws_set = app[APP_WS_CLIENTS_KEY]
    dummies = [aiohttp.web.WebSocketResponse() for _ in range(MAX_WS_CLIENTS)]
    ws_set.update(dummies)
    try:
        assert (await client.get("/ws", headers={"Origin": same_origin})).status == 503
    finally:
        for dummy in dummies:
            ws_set.discard(dummy)

    async with client.ws_connect(
        "/ws", headers={"Origin": same_origin, "Sec-Fetch-Site": "same-origin"}
    ) as ws:
        assert (await ws.receive_json(timeout=2.0))["type"] == "telemetry"


@pytest.mark.e2e
def test_csrf_content_type_redaction_multipart_and_ws_cap(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_test_server(tmp_path) as (client, app, dsx):
            token = await _fetch_csrf_token(client)
            same_origin = f"http://127.0.0.1:{client.port}"
            browser_auth = {
                "Origin": same_origin,
                "Sec-Fetch-Site": "same-origin",
                CSRF_TOKEN_HEADER: token,
            }
            await _check_csrf_and_content_type(client, token, same_origin, browser_auth)
            await _check_redaction_and_multipart(client, tmp_path, token, same_origin, browser_auth)
            await _check_dsx_oserror_and_ws_cap(client, app, dsx, token, same_origin)

    asyncio.run(_run())


async def _assert_profiles_and_error_paths(
    client: TestClient[Any, Any], auth: dict[str, str]
) -> None:
    assert (
        await client.post("/api/profiles/select", json={"profile_id": "missing"}, headers=auth)
    ).status == 404
    assert (await client.get("/api/recorder/export")).status == 404
    bad_trig = {
        "side": "right",
        "trigger": {"mode": "weapon", "position": 1, "end_position": 5, "strength": 5},
    }
    assert (await client.post("/api/triggers", json=bad_trig, headers=auth)).status == 400

    json_hdr = {"Content-Type": "application/json", **auth}
    assert (
        await client.post("/api/recorder/import", data=b"{not valid json", headers=json_hdr)
    ).status == 400
    assert (
        await client.post("/api/recorder/import", data=b" " * 600_000, headers=json_hdr)
    ).status == 400

    prof_data = (await (await client.get("/api/profiles")).json())["data"]
    assert len(prof_data["profiles"]) >= 5 and "heavy_rifle" in prof_data["trigger_presets"]
    assert (
        await client.post("/api/profiles/select", json={"profile_id": "racing_sim"}, headers=auth)
    ).status == 200
    bad_prof = {"id": "../escape", "name": "Bad"}
    assert (await client.post("/api/profiles/save", json=bad_prof, headers=auth)).status == 400
    good_prof = {"id": "custom_test", "name": "Custom Test", "lightbar_rgb": [10, 20, 30]}
    assert (await client.post("/api/profiles/save", json=good_prof, headers=auth)).status == 200


async def _assert_triggers_recorder_and_output(
    client: TestClient[Any, Any], auth: dict[str, str]
) -> None:
    await client.post("/api/recorder/start", json={"name": "e2e_rec"}, headers=auth)
    t_resp = await client.post(
        "/api/triggers",
        json={
            "side": "right",
            "trigger": {"mode": "weapon", "position": 2, "end_position": 5, "strength": 7},
        },
        headers=auth,
    )
    assert t_resp.status == 200 and len((await t_resp.json())["data"]["curve"]) == 10
    stop_resp = await client.post("/api/recorder/stop", json={}, headers=auth)
    assert stop_resp.status == 200 and len((await stop_resp.json())["data"]["frames"]) >= 2
    assert (await client.get("/api/recorder/export")).status == 200
    rep_resp = await client.post("/api/recorder/replay", json={"speed": 10.0}, headers=auth)
    assert rep_resp.status == 200 and (await rep_resp.json())["data"]["frames_played"] >= 2

    await client.post(
        "/api/output",
        json={"preserve_audio_haptics": False, "motor_left": 100, "motor_right": 50},
        headers=auth,
    )
    st_off = (await (await client.get("/api/state")).json())["data"]["output"]
    assert st_off["preserve_audio_haptics"] is False

    await client.post("/api/output", json={"motor_left": 0, "motor_right": 0}, headers=auth)
    st_stop = (await (await client.get("/api/state")).json())["data"]["output"]
    assert st_stop["preserve_audio_haptics"] is False

    await client.post(
        "/api/output",
        json={
            "lightbar_rgb": [12, 34, 56],
            "motor_left": 120,
            "motor_right": 60,
            "preserve_audio_haptics": True,
        },
        headers=auth,
    )
    st_on = (await (await client.get("/api/state")).json())["data"]["output"]
    assert st_on["preserve_audio_haptics"] is True


async def _assert_audio_policy_dsx_doctor_and_ws(
    client: TestClient[Any, Any], auth: dict[str, str]
) -> None:
    hap_resp = await client.post(
        "/api/audio/haptics", json={"crossover_hz": 160, "run_test_burst": True}, headers=auth
    )
    burst = (await hap_resp.json())["data"]["burst"]
    assert burst["pcm_4ch_bytes"] == 512 * 8 and len(burst["bt_tlv_0x12_hex"]) == 128

    mic = await client.post(
        "/api/audio/mic-dsp",
        json={"run_test_signal": True, "signal_mode": "speech_plus_rumble"},
        headers=auth,
    )
    assert mic.status == 200 and (await mic.json())["data"]["test"]["lookahead_samples"] == 1440

    mock_r = await client.post("/api/mock/input", json={"l2": 200, "r2": 150}, headers=auth)
    assert mock_r.status == 200 and (await mock_r.json())["data"]["l2"] == 200

    pol = await client.post(
        "/api/connection/policy",
        json={"toggle_direct_hid_game": "rdr2", "toggle_direct_hid_enabled": True},
        headers=auth,
    )
    assert pol.status == 200 and "rdr2" in (await pol.json())["data"]["direct_hid_yield_games"]

    dsx_ok = await client.post(
        "/api/dsx/test", json={"instructions": [{"type": 11, "parameters": [0]}]}, headers=auth
    )
    assert dsx_ok.status == 200 and (await dsx_ok.json())["data"]["reply"]["Status"] == "Connected"

    dsx_evil = await client.post(
        "/api/dsx/test",
        json={"instructions": [{"type": 1, "parameters": [0, 2, 12, 0xFE, 0, 0]}]},
        headers=auth,
    )
    evil_stats = (await dsx_evil.json())["data"]["stats"]
    assert dsx_evil.status == 200 and evil_stats["blocked_opcodes"] == 1

    doc = await client.get("/api/doctor")
    assert doc.status == 200 and len((await doc.json())["data"]["items"]) >= 6

    async with client.ws_connect("/ws") as ws:
        first = await ws.receive_json(timeout=2.0)
        assert first["type"] == "telemetry" and first["data"]["device"]["connection_mode"] == "mock"
        await ws.send_str("ping")
        assert (await ws.receive_str(timeout=2.0)) == "pong"


@pytest.mark.e2e
def test_web_rest_functional_and_websocket_e2e(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_test_server(tmp_path) as (client, _app, _dsx):
            resp = await client.get("/")
            assert resp.status == 200
            _assert_security_headers(resp.headers)
            body = await resp.text()
            assert "DualSense Bridge" in body
            assert 'role="tabpanel"' in body
            assert 'class="skip-link"' in body

            auth = {CSRF_TOKEN_HEADER: await _fetch_csrf_token(client)}
            await _assert_profiles_and_error_paths(client, auth)
            await _assert_triggers_recorder_and_output(client, auth)
            await _assert_audio_policy_dsx_doctor_and_ws(client, auth)

    asyncio.run(_run())


@pytest.mark.integration
class TestCliCommands:
    def test_cli_doctor_json_probe_and_trigger_test(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert cli_main(["doctor"]) == 0
        txt_out = capsys.readouterr().out
        assert "DualSense Bridge Doctor" in txt_out and "PORT_3240_CONFLICT" in txt_out

        assert cli_main(["doctor", "--json"]) == 0
        out_doc = json.loads(capsys.readouterr().out)
        assert out_doc["recommended_usbip_port"] == 3241
        assert len(out_doc["items"]) >= 6

        assert cli_main(["probe-hid"]) == 0
        assert "DualSense HID devices found" in capsys.readouterr().out

        rc_trig = cli_main(
            ["trigger-test", "--preset", "heavy_rifle", "--side", "right", "--mock"]
        )
        assert rc_trig == 0
        trig_out = capsys.readouterr().out
        assert "Wire HEX:" in trig_out and "(48 bytes)" in trig_out

        assert cli_main(["trigger-test", "--preset", "nonexistent", "--mock"]) == 2

        assert cli_main(["serve", "--host", "0.0.0.0", "--no-browser", "--mock"]) == 2
        assert "loopback" in capsys.readouterr().err.lower()

        with pytest.raises(ValueError, match="loopback"):
            asyncio.run(
                _run_serve(
                    host="0.0.0.0",
                    port=8765,
                    udp_port=0,
                    prefer_mock=True,
                    wire_mode="usb",
                    open_browser=False,
                )
            )

    def test_cli_run_serve_lifecycle_and_udp_bind_warning(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        async def _run() -> None:
            tcp_port = _find_free_tcp_port()
            udp_blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_blocker.bind(("127.0.0.1", 0))
            busy_udp_port = int(udp_blocker.getsockname()[1])
            task: asyncio.Task[None] | None = None
            try:
                task = asyncio.create_task(
                    _run_serve(
                        host="127.0.0.1",
                        port=tcp_port,
                        udp_port=busy_udp_port,
                        prefer_mock=True,
                        wire_mode="usb",
                        open_browser=False,
                    )
                )
                state_data = await _poll_state_until_ready(tcp_port)
                assert state_data["is_mock"] is True
                assert state_data["dsx_udp"]["running"] is False
            finally:
                if task is not None:
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task
                udp_blocker.close()

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as verify_sock:
                verify_sock.bind(("127.0.0.1", tcp_port))

        asyncio.run(_run())
        captured = capsys.readouterr()
        assert "DualSense Bridge Workbench running at http://127.0.0.1:" in captured.out
        assert "WARNING: Could not bind DSX UDP port" in captured.err


async def _poll_state_until_ready(port: int) -> dict[str, Any]:
    async with aiohttp.ClientSession() as session:
        for _ in range(30):
            try:
                async with session.get(f"http://127.0.0.1:{port}/api/state") as resp:
                    if resp.status == 200:
                        data: dict[str, Any] = (await resp.json())["data"]
                        return data
            except aiohttp.ClientError:
                await asyncio.sleep(0.05)
    raise AssertionError(f"Server on port {port} did not become ready in time")


def _find_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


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
def test_http_utils_sanitizer_and_json_helpers_torture() -> None:
    class _RootCheckModel(BaseModel):
        a: int = Field(ge=0)

        @model_validator(mode="after")
        def _reject(self) -> _RootCheckModel:
            if self.a == 99:
                raise ValueError(r"Bad root C:\Secret\path.txt")
            return self

    with pytest.raises(ValidationError) as exc_field:
        _RootCheckModel(a=-1)
    assert "Validation error: a:" in sanitize_error_message(exc_field.value)

    with pytest.raises(ValidationError) as exc_root:
        _RootCheckModel(a=99)
    root_msg = sanitize_error_message(exc_root.value)
    assert "Validation error:" in root_msg and "Secret" not in root_msg and "<path>" in root_msg

    assert sanitize_error_message(FileNotFoundError(r"C:\a")) == "Requested resource not found"
    assert sanitize_error_message(PermissionError(r"C:\b")) == "Filesystem permission denied"
    assert sanitize_error_message(OSError(r"C:\c")) == "System I/O operation failed"
    assert (
        sanitize_error_message(json.JSONDecodeError("x", "y", 0)) == "Malformed JSON request body"
    )
    assert (
        sanitize_error_message(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad"))
        == "Request body must be valid UTF-8"
    )
    assert (
        sanitize_error_message(zipfile.BadZipFile("corrupt")) == "Invalid or corrupted ZIP archive"
    )
    assert sanitize_error_message(aiohttp.ClientError("net")) == "Upstream download request failed"
    assert sanitize_error_message(KeyError("secret_id")) == "Requested item not found"
    assert sanitize_error_message(ValueError(""), default="Fallback") == "Fallback"

    long_msg = sanitize_error_message(ValueError("A" * 400))
    assert len(long_msg) == 280 and long_msg.endswith("...")

    # Multi-path Windows / UNC / extended-path redaction (regression: second drive path safe)
    multi = sanitize_error_message(
        ValueError(r"Copy C:\Users\Alice\foo.txt to D:\Users\Bob\secret.txt")
    )
    assert "Alice" not in multi and "Bob" not in multi and "secret.txt" not in multi

    unc_multi = sanitize_error_message(
        ValueError(r"Bad UNC \\?\UNC\fileserver\share\my file.txt and C:\Temp\a.txt")
    )
    assert "fileserver" not in unc_multi and "Temp" not in unc_multi and "a.txt" not in unc_multi

    ext_dev = sanitize_error_message(ValueError(r"Device \\.\PhysicalDrive0 failed"))
    assert "PhysicalDrive0" not in ext_dev and "<path>" in ext_dev

    unc_net = sanitize_error_message(ValueError(r"Share \\corp\private\file.zip denied"))
    assert "corp" not in unc_net and "private" not in unc_net

    # Linear-time regex guard against long whitespace runs
    t0 = time.perf_counter()
    _ = sanitize_error_message(ValueError("C:\\a" + " " * 5000 + "end"))
    assert time.perf_counter() - t0 < 0.25


@pytest.mark.unit
def test_http_utils_content_type_read_and_parse_torture() -> None:
    async def _run() -> None:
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

        # Oversized via Content-Length header
        req_hdr_big = make_mocked_request(
            "POST",
            "/api/x",
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(MAX_JSON_BODY_BYTES + 1),
            },
        )
        with pytest.raises(ValueError, match="512 KiB"):
            await read_json_text(req_hdr_big)

        # Oversized chunked body (content_length is None)
        req_chunk_big = make_mocked_request(
            "POST", "/api/x", headers={"Content-Type": "application/json"}
        )
        req_chunk_big.read = AsyncMock(return_value=b"x" * (MAX_JSON_BODY_BYTES + 1))  # type: ignore[method-assign]
        with pytest.raises(ValueError, match="512 KiB"):
            await read_json_text(req_chunk_big)

        # Invalid UTF-8 body
        req_utf8 = make_mocked_request(
            "POST", "/api/x", headers={"Content-Type": "application/json"}
        )
        req_utf8.read = AsyncMock(return_value=b"\xff\xfe")  # type: ignore[method-assign]
        with pytest.raises(UnicodeDecodeError):
            await read_json_text(req_utf8)

        # Empty body: allow_empty=True vs allow_empty=False
        req_empty = make_mocked_request(
            "POST", "/api/x", headers={"Content-Type": "application/json"}
        )
        req_empty.read = AsyncMock(return_value=b"   ")  # type: ignore[method-assign]
        assert await parse_json_object(req_empty, allow_empty=True) == {}
        with pytest.raises(ValueError, match="Invalid JSON payload"):
            await parse_json_object(req_empty, allow_empty=False)

        # Deeply nested JSON triggering RecursionError -> ValueError("Invalid JSON payload")
        req_deep = make_mocked_request(
            "POST", "/api/x", headers={"Content-Type": "application/json"}
        )
        req_deep.read = AsyncMock(return_value=b"[" * 3500 + b"]" * 3500)  # type: ignore[method-assign]
        with pytest.raises(ValueError, match="Invalid JSON payload"):
            await parse_json_object(req_deep)

        # Non-object JSON payloads (list, int, string, null)
        for raw in (b"[1,2,3]", b"42", b'"hello"', b"null"):
            req_non_obj = make_mocked_request(
                "POST", "/api/x", headers={"Content-Type": "application/json"}
            )
            req_non_obj.read = AsyncMock(return_value=raw)  # type: ignore[method-assign]
            with pytest.raises(ValueError, match="object"):
                await parse_json_object(req_non_obj)

        req_ok = make_mocked_request(
            "POST", "/api/x", headers={"Content-Type": "application/json"}
        )
        req_ok.read = AsyncMock(return_value=b'{"a": 1}')  # type: ignore[method-assign]
        assert await parse_json_object(req_ok) == {"a": 1}

    asyncio.run(_run())


@pytest.mark.unit
def test_origin_and_ws_sender_loop_edge_cases() -> None:
    no_sock_transport = MagicMock()
    no_sock_transport.get_extra_info.return_value = None
    req_no_transport = make_mocked_request(
        "POST",
        "/api/output",
        headers={"Host": "127.0.0.1:8765"},
        transport=no_sock_transport,
    )
    assert _expected_server_port(req_no_transport) == 8765
    req_null_transport = make_mocked_request(
        "POST", "/api/output", headers={"Host": "127.0.0.1:8765"}
    )
    req_null_transport._protocol.transport = None
    assert _expected_server_port(req_null_transport) == 8765
    assert _is_local_origin(None, req_no_transport) is True
    assert _is_local_origin("http://127.0.0.1:8765", req_no_transport) is True
    assert _is_local_origin("http://user:pw@127.0.0.1:8765", req_no_transport) is False
    assert _is_local_origin("http://127.0.0.1:", req_no_transport) is False
    assert _is_local_origin("http://127.0.0.1:8765\x00", req_no_transport) is False
    assert _is_local_origin("http://127.0.0.1", req_no_transport) is False
    assert _is_local_origin("https://localhost", req_no_transport) is False

    req_http80 = make_mocked_request(
        "POST",
        "/api/output",
        headers={"Host": "127.0.0.1:80"},
        transport=no_sock_transport,
    )
    assert _is_local_origin("http://localhost", req_http80) is True
    assert _is_local_origin("https://localhost", req_http80) is False

    async def _run_ws_broadcaster_cases() -> None:
        mock_tx = MockDualSenseTransport(wire_mode="usb")
        mock_tx.open()
        eng = DualSenseWorkbenchEngine(mock_tx, os_build=19045)
        broadcaster = _WsBroadcaster(eng, None)
        # Empty loop returns immediately if queue was not set
        await broadcaster._fanout_loop()

        closed_ws = MagicMock(closed=True, prepared=True)
        broken_ws = MagicMock(closed=False, prepared=True)
        broken_ws.send_str = AsyncMock(side_effect=ConnectionResetError("gone"))
        ok_ws = MagicMock(closed=False, prepared=True)
        ok_ws.send_str = AsyncMock()

        broadcaster.register(closed_ws)
        broadcaster.register(broken_ws)
        broadcaster.register(ok_ws)
        assert len(eng._subscribers) == 1

        eng.tick(poll_game=False, read_transport=False)
        await asyncio.sleep(0.02)
        broken_ws.send_str.assert_awaited_once()
        ok_ws.send_str.assert_awaited_once()
        assert broken_ws not in broadcaster._ready_clients

        # Tick with only closed client skips serialization cleanly
        broadcaster.unregister(ok_ws)
        eng.tick(poll_game=False, read_transport=False)
        await asyncio.sleep(0.02)

        broadcaster.unregister(closed_ws)
        assert len(eng._subscribers) == 0
        await broadcaster.stop()
        await eng.stop()

    asyncio.run(_run_ws_broadcaster_cases())


@pytest.mark.unit
def test_multipart_helpers_unit_torture() -> None:
    async def _run() -> None:
        # _read_bounded_part_text overflow
        big_txt = _FakeBodyPart([b"a" * 300], name="mod_id")
        with pytest.raises(ValueError, match="safety limit"):
            await _read_bounded_part_text(big_txt, max_bytes=256)  # type: ignore[arg-type]

        # _read_bounded_part_bytes overflow
        big_bin = _FakeBodyPart([b"0" * 20, b"1" * 20], name="file")
        with pytest.raises(ValueError, match="maximum safety cap"):
            await _read_bounded_part_bytes(big_bin, max_bytes=32)  # type: ignore[arg-type]

        # _read_multipart_zip non-multipart Content-Type
        req_ct = make_mocked_request(
            "POST", "/api/mods/upload-zip", headers={"Content-Type": "application/json"}
        )
        with pytest.raises(ValueError, match="multipart/form-data"):
            await _read_multipart_zip(req_ct)

        # _read_multipart_zip Content-Length exceeds cap
        req_cl = make_mocked_request(
            "POST",
            "/api/mods/upload-zip",
            headers={
                "Content-Type": "multipart/form-data; boundary=abc",
                "Content-Length": str(MAX_ZIP_UPLOAD_BYTES + 100_000),
            },
        )
        with pytest.raises(ValueError, match="maximum safety cap"):
            await _read_multipart_zip(req_cl)

        # Nested multipart part (not a BodyPartReader)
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

        # > _MAX_MULTIPART_PARTS safety guard
        with patch("dualsense_bridge.web.routes_mods._MAX_MULTIPART_PARTS", 0):
            many_reader = MagicMock()
            many_reader.next = AsyncMock(side_effect=[object(), None])
            req_many = make_mocked_request(
                "POST",
                "/api/mods/upload-zip",
                headers={"Content-Type": "multipart/form-data; boundary=abc"},
            )
            req_many.multipart = AsyncMock(return_value=many_reader)  # type: ignore[method-assign]
            with pytest.raises(ValueError, match="Too many multipart fields"):
                await _read_multipart_zip(req_many)

    asyncio.run(_run())


async def _torture_core_server_routes(
    client: TestClient[Any, Any], app: aiohttp.web.Application, auth: dict[str, str]
) -> None:
    # Favicon & Referer CSRF protection
    fav = await client.get("/favicon.ico")
    assert fav.status == 200 and "<svg" in (await fav.text())
    _assert_security_headers(fav.headers)
    r_ref = await client.post(
        "/api/output",
        json={},
        headers={"Referer": f"http://127.0.0.1:{client.port}/"},
    )
    assert r_ref.status == 403

    # Regression for Bug #2: out-of-range lightbar_rgb must fail 400 WITHOUT poisoning MANUAL_LAB
    r_bad_rgb = await client.post(
        "/api/output", json={"lightbar_rgb": [999, -5, 300]}, headers=auth
    )
    assert r_bad_rgb.status == 400
    r_after_bad_rgb = await client.post(
        "/api/triggers", json={"side": "left", "trigger": {"mode": "off"}}, headers=auth
    )
    assert r_after_bad_rgb.status == 200

    # Manual clear_override & all 7 trigger modes + 10-zone curve
    r_clr = await client.post("/api/output", json={"clear_override": True}, headers=auth)
    assert r_clr.status == 200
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
        resp = await client.post(
            "/api/triggers", json={"side": "right", "trigger": trig}, headers=auth
        )
        assert resp.status == 200, f"trigger failed: {trig}"

    # Haptics (no burst + invalid) and Mic DSP (no signal, quiet_noise, hysteresis error)
    r_hap_no_burst = await client.post(
        "/api/audio/haptics", json={"crossover_hz": 150.0, "run_test_burst": False}, headers=auth
    )
    assert r_hap_no_burst.status == 200 and "burst" not in (await r_hap_no_burst.json())["data"]
    assert (
        await client.post("/api/audio/haptics", json={"crossover_hz": 5.0}, headers=auth)
    ).status == 400

    r_mic_no_sig = await client.post(
        "/api/audio/mic-dsp", json={"run_test_signal": False}, headers=auth
    )
    assert r_mic_no_sig.status == 200 and "test" not in (await r_mic_no_sig.json())["data"]
    r_mic_quiet = await client.post(
        "/api/audio/mic-dsp",
        json={"run_test_signal": True, "signal_mode": "quiet_noise"},
        headers=auth,
    )
    assert r_mic_quiet.status == 200
    assert (await r_mic_quiet.json())["data"]["test"]["sample_count"] == 2880
    assert (
        await client.post(
            "/api/audio/mic-dsp",
            json={"open_threshold_db": -50.0, "close_threshold_db": -20.0},
            headers=auth,
        )
    ).status == 400

    # Recorder error paths + valid JSON import roundtrip
    assert (await client.post("/api/recorder/start", json={"name": ""}, headers=auth)).status == 400
    assert (
        await client.post("/api/recorder/replay", json={"speed": 0.0}, headers=auth)
    ).status == 400
    await client.post("/api/recorder/start", json={"name": "roundtrip"}, headers=auth)
    await client.post("/api/recorder/stop", json={}, headers=auth)
    exported = (await (await client.get("/api/recorder/export")).json())["data"]
    r_imp = await client.post("/api/recorder/import", json=exported, headers=auth)
    assert r_imp.status == 200 and (await r_imp.json())["data"]["name"] == "roundtrip"

    # Mock input validation error & DSX invalid JSON
    assert (await client.post("/api/mock/input", json={"l2": 999}, headers=auth)).status == 400
    assert (
        await client.post(
            "/api/dsx/test",
            data=b"[]",
            headers={"Content-Type": "application/json", **auth},
        )
    ).status == 400

    # OSError -> 503 on output, triggers, profile select, recorder replay
    engine = app[APP_ENGINE_KEY]
    with patch.object(engine, "apply_manual_command", side_effect=OSError(r"C:\hid\err")):
        r_os_out = await client.post("/api/output", json={"lightbar_rgb": [1, 2, 3]}, headers=auth)
        assert r_os_out.status == 503 and "hid" not in (await r_os_out.text())
    with patch.object(engine, "apply_trigger", side_effect=OSError(r"C:\hid\err")):
        r_os_trig = await client.post(
            "/api/triggers", json={"side": "left", "trigger": {"mode": "off"}}, headers=auth
        )
        assert r_os_trig.status == 503
    with patch.object(engine, "select_profile", side_effect=OSError(r"C:\hid\err")):
        assert (
            await client.post("/api/profiles/select", json={"profile_id": "default"}, headers=auth)
        ).status == 503
    with patch.object(engine, "replay_recording", side_effect=OSError(r"C:\hid\err")):
        assert (
            await client.post("/api/recorder/replay", json={"speed": 2.0}, headers=auth)
        ).status == 503


async def _torture_live_and_mod_routes(
    client: TestClient[Any, Any],
    app: aiohttp.web.Application,
    tmp_path: pathlib.Path,
    auth: dict[str, str],
) -> None:
    # Live haptics start/status/stop + errors + 415
    r_ls = await client.post("/api/audio/live/start", json={"sink_mode": "mock"}, headers=auth)
    assert r_ls.status == 200 and (await r_ls.json())["data"]["running"] is True
    r_lst = await client.get("/api/audio/live/status")
    assert r_lst.status == 200 and (await r_lst.json())["data"]["running"] is True
    r_lstop = await client.post("/api/audio/live/stop", json={}, headers=auth)
    assert r_lstop.status == 200 and (await r_lstop.json())["data"]["running"] is False
    assert (
        await client.post("/api/audio/live/start", json={"sink_mode": "bad"}, headers=auth)
    ).status == 400
    r_l_empty = await client.post(
        "/api/audio/live/start",
        data=b"",
        headers={"Content-Type": "application/json", **auth},
    )
    assert r_l_empty.status == 200
    await client.post("/api/audio/live/stop", json={}, headers=auth)

    # Telemetry start/status/simulate/stop + errors + 415
    engine = app[APP_ENGINE_KEY]
    with (
        patch.object(engine, "start_telemetry", new=AsyncMock(return_value={"running": True})),
        patch.object(engine, "stop_telemetry", new=AsyncMock(return_value={"running": False})),
    ):
        assert (await client.post("/api/telemetry/start", json={}, headers=auth)).status == 200
        assert (await client.get("/api/telemetry/status")).status == 200
        assert (await client.post("/api/telemetry/stop", json={}, headers=auth)).status == 200
    for route in ("/api/telemetry/start", "/api/telemetry/stop"):
        assert (
            await client.post(route, data=b"{}", headers={"Content-Type": "text/plain", **auth})
        ).status == 415
    for sim_body in (
        {"source": "forza", "speed_kmh": 210.0, "abs_active": True, "tc_active": True},
        {"source": "f1", "speed_kmh": 300.0, "handbrake": True},
        {"source": "ac_evo", "is_race_on": False},
    ):
        assert (
            await client.post("/api/telemetry/simulate", json=sim_body, headers=auth)
        ).status == 200
    assert (
        await client.post("/api/telemetry/simulate", json={"speed_kmh": -5.0}, headers=auth)
    ).status == 400

    # Connection policy branches
    r_pol1 = await client.post(
        "/api/connection/policy",
        json={
            "auto_profile_enabled": False,
            "force_override_native": True,
            "simulated_connection_mode": "bluetooth",
            "direct_hid_yield_games": ["rdr2"],
        },
        headers=auth,
    )
    assert r_pol1.status == 200 and (await r_pol1.json())["data"]["auto_profile_enabled"] is False
    with patch.object(engine, "toggle_direct_hid_yield_game", return_value={"custom": True}):
        r_pol2 = await client.post(
            "/api/connection/policy",
            json={"toggle_direct_hid_game": "rdr2", "toggle_direct_hid_enabled": False},
            headers=auth,
        )
        assert r_pol2.status == 200 and (await r_pol2.json())["data"] == {"custom": True}
    assert (
        await client.post(
            "/api/connection/policy", json={"simulated_connection_mode": "invalid"}, headers=auth
        )
    ).status == 400

    # Mod Hub catalog filters, download, upload-zip, install/uninstall, games scan, buyers guide
    for qs in ("", "?tier=github_release", "?tier=nexusmods", "?tier=other", "?game_id=rdr2"):
        r_cat = await client.get(f"/api/mods/catalog{qs}")
        assert r_cat.status == 200 and "mods" in (await r_cat.json())["data"]

    downloader = app[APP_MOD_DOWNLOADER_KEY]
    with patch.object(
        downloader, "download_batch", new=AsyncMock(return_value={"staged": [], "errors": []})
    ) as mock_dl:
        r_dl = await client.post(
            "/api/mods/download",
            json={"mod_ids": ["awalol_ds5dongle"], "nexus_api_key": "k123"},
            headers=auth,
        )
        assert r_dl.status == 200
        mock_dl.assert_awaited_once_with(["awalol_ds5dongle"], nexus_api_key="k123")
    with patch.object(
        downloader, "download_batch", new=AsyncMock(side_effect=aiohttp.ClientError("boom"))
    ):
        r_dl_err = await client.post(
            "/api/mods/download", json={"mod_ids": ["awalol_ds5dongle"]}, headers=auth
        )
        assert r_dl_err.status == 400 and "Upstream" in (await r_dl_err.text())

    # Multipart error cases: missing/dup/oversized mod_id, bad ZIP, non-multipart
    f_no_id = aiohttp.FormData()
    f_no_id.add_field("file", _make_valid_zip(), filename="ok.zip")
    r_no_id = await client.post("/api/mods/upload-zip", data=f_no_id, headers=auth)
    assert r_no_id.status == 400 and "Missing mod_id" in (await r_no_id.text())

    f_dup = aiohttp.FormData()
    f_dup.add_field("mod_id", "a", content_type="text/plain")
    f_dup.add_field("mod_id", "b", content_type="text/plain")
    r_dup = await client.post("/api/mods/upload-zip", data=f_dup, headers=auth)
    assert r_dup.status == 400 and "Duplicate multipart field" in (await r_dup.text())

    f_big_id = aiohttp.FormData()
    f_big_id.add_field("mod_id", "x" * 300, content_type="text/plain")
    r_big_id = await client.post("/api/mods/upload-zip", data=f_big_id, headers=auth)
    assert r_big_id.status == 400 and "safety limit" in (await r_big_id.text())

    f_bad_zip = aiohttp.FormData()
    f_bad_zip.add_field("mod_id", "nexus_rdr2_ps_icons")
    f_bad_zip.add_field("file", b"not-a-zip", filename="bad.zip")
    r_bad_zip = await client.post("/api/mods/upload-zip", data=f_bad_zip, headers=auth)
    assert r_bad_zip.status == 400 and "ZIP" in (await r_bad_zip.text())

    r_not_mp = await client.post("/api/mods/upload-zip", json={"mod_id": "x"}, headers=auth)
    assert r_not_mp.status == 400 and "multipart/form-data" in (await r_not_mp.text())

    # Full valid ZIP upload -> install -> uninstall -> uninstall 404 -> uninstall OSError 400
    f_ok = aiohttp.FormData()
    f_ok.add_field("mod_id", "nexus_rdr2_ps_icons")
    f_ok.add_field("file", _make_valid_zip(), filename="valid.zip")
    assert (await client.post("/api/mods/upload-zip", data=f_ok, headers=auth)).status == 200

    game_dir = tmp_path / "GameInstallDir"
    game_dir.mkdir()
    r_inst = await client.post(
        "/api/mods/install",
        json={"mod_id": "nexus_rdr2_ps_icons", "target_dir": str(game_dir)},
        headers=auth,
    )
    assert r_inst.status == 200 and (game_dir / "mod.txt").exists()

    r_uninst = await client.post(
        "/api/mods/uninstall", json={"mod_id": "nexus_rdr2_ps_icons"}, headers=auth
    )
    assert r_uninst.status == 200 and not (game_dir / "mod.txt").exists()
    assert (
        await client.post(
            "/api/mods/uninstall", json={"mod_id": "nexus_rdr2_ps_icons"}, headers=auth
        )
    ).status == 404
    installer = app[APP_MOD_INSTALLER_KEY]
    with patch.object(installer, "uninstall_mod", side_effect=OSError(r"C:\locked")):
        assert (
            await client.post(
                "/api/mods/uninstall", json={"mod_id": "nexus_rdr2_ps_icons"}, headers=auth
            )
        ).status == 400

    fake_games = [
        InstalledGame(
            game_id="rdr2", title="RDR2", launcher="steam", install_dir=str(game_dir)
        )
    ]
    with patch("dualsense_bridge.web.routes_mods.scan_installed_games", return_value=fake_games):
        r_scan = await client.get("/api/games/scan")
        assert r_scan.status == 200 and len((await r_scan.json())["data"]["installed_games"]) == 1

    r_guide = await client.get("/api/buyers-guide")
    guide_data = (await r_guide.json())["data"]
    assert r_guide.status == 200 and "revisions" in guide_data and "connection_plans" in guide_data


@pytest.mark.e2e
def test_all_rest_routes_ws_broadcast_and_disabled_modes_torture(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_test_server(tmp_path) as (client, app, _dsx):
            auth = {CSRF_TOKEN_HEADER: await _fetch_csrf_token(client)}
            await _torture_core_server_routes(client, app, auth)
            await _torture_live_and_mod_routes(client, app, tmp_path, auth)

            # Plain HTTP GET /ws (not an upgrade) must return 400 with security headers & clean up
            r_no_upg = await client.get("/ws")
            assert r_no_upg.status == 400
            _assert_security_headers(r_no_upg.headers)
            assert len(app[APP_WS_CLIENTS_KEY]) == 0

            # Live WebSocket telemetry broadcast + non-ping + binary messages
            engine = app[APP_ENGINE_KEY]
            async with client.ws_connect("/ws") as ws:
                first = await ws.receive_json(timeout=2.0)
                assert first["type"] == "telemetry"
                engine.tick(poll_game=False, read_transport=False)
                pushed = await ws.receive_json(timeout=2.0)
                assert pushed["type"] == "telemetry"
                await ws.send_str("ignored")
                await ws.send_bytes(b"\x01\x02")
                await ws.send_str("ping")
                assert (await ws.receive_str(timeout=2.0)) == "pong"
                await ws.close()

        # Secondary app with dsx_server=None and non-mock engine
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine2 = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p2", os_build=19045)
        app2 = create_web_app(engine2, dsx_server=None)
        async with TestClient(TestServer(app2)) as client2:
            try:
                tok2 = await _fetch_csrf_token(client2)
                r_no_dsx = await client2.post(
                    "/api/dsx/test", json={"instructions": []}, headers={CSRF_TOKEN_HEADER: tok2}
                )
                assert r_no_dsx.status == 400 and "disabled" in (await r_no_dsx.text()).lower()
                with patch.object(type(engine2), "is_mock", new=property(lambda _self: False)):
                    r_no_mock = await client2.post(
                        "/api/mock/input", json={"l2": 10}, headers={CSRF_TOKEN_HEADER: tok2}
                    )
                    assert r_no_mock.status == 400
                async with client2.ws_connect("/ws") as ws2:
                    msg2 = await ws2.receive_json(timeout=2.0)
                    assert msg2["data"]["dsx_udp"] == {"running": False}
            finally:
                await engine2.stop()

    asyncio.run(_run())


@pytest.mark.integration
def test_cli_full_branch_coverage_and_entrypoints(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Doctor with error level -> exit code 1 (text & JSON)
    err_report = DiagnosticReport(
        os_build=19045,
        recommended_usbip_port=3241,
        items=(
            DiagnosticItem(
                code="ERR_TEST", title="Broken", level="error", summary="Fail", recommendation=None
            ),
        ),
    )
    with patch("dualsense_bridge.cli.run_diagnostics", return_value=err_report):
        assert cli_main(["doctor"]) == 1
        assert cli_main(["doctor", "--json"]) == 1
    capsys.readouterr()

    # probe-hid with discovered HID + DualSense audio endpoints
    fake_hid = [
        DeviceInfo(
            path=r"\\?\hid#vid_054c",
            vid=0x054C,
            pid=0x0CE6,
            product_name="DualSense",
            connection_mode="usb",
            serial="G523TEST",
        )
    ]
    fake_audio = [
        AudioEndpointInfo(
            device_id=1,
            name="Wireless Controller",
            direction="output",
            channels=4,
            is_dualsense=True,
        )
    ]
    with (
        patch("dualsense_bridge.cli.enumerate_dualsense_hid_devices", return_value=fake_hid),
        patch("dualsense_bridge.cli.enumerate_winmm_audio_devices", return_value=fake_audio),
    ):
        assert cli_main(["probe-hid"]) == 0
    probe_out = capsys.readouterr().out
    assert "G523TEST" in probe_out and "Wireless Controller" in probe_out

    # trigger-test left side + invalid side rejected by argparse
    assert cli_main(["trigger-test", "--preset", "heavy_rifle", "--side", "left", "--mock"]) == 0
    with pytest.raises(SystemExit) as exc_side:
        cli_main(["trigger-test", "--side", "middle", "--mock"])
    assert exc_side.value.code == 2

    # _run_serve with free UDP port (DSX active) AND udp_port=0 + open_browser=True
    async def _run_serve_cases() -> None:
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
            st1 = await _poll_state_until_ready(tcp1)
            assert st1["dsx_udp"]["running"] is True and st1["dsx_udp"]["port"] == udp1
        finally:
            t1.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await t1

        tcp2 = _find_free_tcp_port()
        with patch("dualsense_bridge.cli.webbrowser.open") as mock_open:
            t2 = asyncio.create_task(
                _run_serve(
                    host="127.0.0.1",
                    port=tcp2,
                    udp_port=0,
                    prefer_mock=True,
                    wire_mode="usb",
                    open_browser=True,
                )
            )
            try:
                st2 = await _poll_state_until_ready(tcp2)
                assert st2["dsx_udp"]["running"] is False
                mock_open.assert_called_once_with(f"http://127.0.0.1:{tcp2}")
            finally:
                t2.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await t2

        # Early failure before runner is created
        with (
            patch.object(
                DualSenseWorkbenchEngine,
                "start",
                new=AsyncMock(side_effect=RuntimeError("boom")),
            ),
            pytest.raises(RuntimeError, match="boom"),
        ):
            await _run_serve(
                host="127.0.0.1",
                port=_find_free_tcp_port(),
                udp_port=0,
                prefer_mock=True,
                wire_mode="usb",
                open_browser=False,
            )

    asyncio.run(_run_serve_cases())

    # cli_main serve normal return & KeyboardInterrupt return 0
    def _close_ok(coro: Any) -> None:
        coro.close()

    def _close_kb(coro: Any) -> None:
        coro.close()
        raise KeyboardInterrupt

    with patch("dualsense_bridge.cli.asyncio.run", side_effect=_close_ok):
        assert cli_main(["serve", "--mock", "--no-browser", "--udp-port", "0"]) == 0
    with patch("dualsense_bridge.cli.asyncio.run", side_effect=_close_kb):
        assert cli_main(["serve", "--mock", "--no-browser", "--udp-port", "0"]) == 0

    # __main__.py in-process coverage (both branches, zero runpy RuntimeWarning)
    monkeypatch.setattr(sys, "argv", ["dualsense_bridge", "--help"])
    with pytest.raises(SystemExit) as exc_help:
        runpy.run_module("dualsense_bridge", run_name="__main__")
    assert exc_help.value.code == 0
    capsys.readouterr()
    main_mod = importlib.reload(importlib.import_module("dualsense_bridge.__main__"))
    assert hasattr(main_mod, "main")

    repo_root = pathlib.Path(__file__).resolve().parents[1]
    env_with_src = {**os.environ, "PYTHONPATH": str(repo_root / "src")}
    for cmd, env in (
        ([sys.executable, "-m", "dualsense_bridge", "--help"], env_with_src),
        ([sys.executable, "run.py", "--help"], None),
    ):
        res = subprocess.run(  # noqa: S603
            cmd, cwd=repo_root, env=env, capture_output=True, text=True, check=False, timeout=15
        )
        assert res.returncode == 0 and "dualsense-bridge" in res.stdout


@pytest.mark.unit
def test_win_path_scrubbing_hardening_and_redos_budget() -> None:
    cases = (
        (r"C:\aD:\Users\Player\secret.txt", ("Users", "Player", "secret.txt", "C:\\", "D:\\")),
        (r"path_C:\Users\Player\a.txt", ("Users", "Player", "a.txt", "C:\\")),
        (r"prefixC:\Users\Player\a.txt", ("Users", "Player", "a.txt", "C:\\")),
        (r"1C:\Users\Player\a.txt", ("Users", "Player", "a.txt", "C:\\")),
        (r"path_C:/Users/Player/a.txt", ("Users", "Player", "a.txt", "C:/")),
        (r"Open C:Users\Player\a.txt failed", ("Users", "Player", "a.txt", "C:")),
        (r"C:\aD:Users\Player\secret.txt", ("Users", "Player", "secret.txt", "C:", "D:")),
        (r"Bad C://Users/Player/a.txt", ("Users", "Player", "a.txt")),
    )
    for raw, forbidden in cases:
        msg = sanitize_error_message(ValueError(raw))
        assert "<path>" in msg, f"missing placeholder for {raw!r}: {msg!r}"
        for token in forbidden:
            assert token not in msg, f"leaked {token!r} from {raw!r}: {msg!r}"

    for url in (
        "Blocked URL https://github.com/awalol/DS5Dongle",
        "Allowed http://127.0.0.1:8765/api/state",
    ):
        assert sanitize_error_message(ValueError(url)) == url

    assert sanitize_error_message(RecursionError("depth")) == "Invalid JSON payload"

    redos_inputs = (
        "C:\\" + " " * 4096,
        "a:b" * 1400,
        "\\\\" * 2048,
        "C:\\a:" + "b" * 4096,
        "C:\\a " * 800,
    )
    for payload in redos_inputs:
        t0 = time.perf_counter()
        _ = sanitize_error_message(ValueError(payload))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 5.0, f"ReDoS regression ({elapsed_ms:.2f}ms)"


@pytest.mark.unit
def test_leading_zero_ports_and_trailing_origin_delimiters_rejected() -> None:
    for bad_host in (
        "localhost:00080",
        "127.0.0.1:008765",
        "127.0.0.1:080",
        "[::1]:008765",
    ):
        assert _is_local_host(bad_host) is False, f"expected reject: {bad_host!r}"

    req = make_mocked_request("POST", "/api/output", headers={"Host": "127.0.0.1:8765"})
    for bad_origin in (
        "http://127.0.0.1:008765",
        "http://localhost:00080",
        "http://127.0.0.1:8765?",
        "http://127.0.0.1:8765#",
        "http://127.0.0.1:8765;",
    ):
        assert _is_local_origin(bad_origin, req) is False, f"expected reject: {bad_origin!r}"


@pytest.mark.e2e
def test_nested_json_recursion_and_origin_delimiter_http_responses(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_test_server(tmp_path) as (client, _app, _dsx):
            token = await _fetch_csrf_token(client)
            hdrs = {"Content-Type": "application/json", CSRF_TOKEN_HEADER: token}
            nested_arr = b"[" * 3500 + b"]" * 3500
            nested_obj = b'{"a":' * 3500 + b"1" + b"}" * 3500

            for route in ("/api/triggers", "/api/output", "/api/recorder/import"):
                for body in (nested_arr, nested_obj):
                    resp = await client.post(route, data=body, headers=hdrs)
                    assert resp.status == 400, f"expected 400 on {route}, got {resp.status}"
                    data = await resp.json()
                    assert data["ok"] is False

            base = f"http://127.0.0.1:{client.port}"
            for bad_origin in (f"{base}?", f"{base}#", f"http://127.0.0.1:00{client.port}"):
                r_post = await client.post(
                    "/api/output",
                    json={},
                    headers={"Origin": bad_origin, CSRF_TOKEN_HEADER: token},
                )
                assert r_post.status == 403, f"expected 403 for Origin={bad_origin!r}"
                assert (await client.get("/ws", headers={"Origin": bad_origin})).status == 403

    asyncio.run(_run())


@pytest.mark.e2e
def test_chunked_multipart_line_too_long_and_preamble_cap(tmp_path: pathlib.Path) -> None:
    async def _gen_chunks(chunks: list[bytes]) -> AsyncIterator[bytes]:
        for chunk in chunks:
            yield chunk

    async def _run() -> None:
        async with _open_test_server(tmp_path) as (client, _app, _dsx):
            token = await _fetch_csrf_token(client)
            hdrs = {
                "Content-Type": "multipart/form-data; boundary=testbound",
                CSRF_TOKEN_HEADER: token,
            }

            # Single >512 KiB preamble line without newline -> aiohttp LineTooLong -> HTTP 400
            long_line = _gen_chunks([b"A" * 600_000, b"\r\n--testbound--\r\n"])
            r_long = await client.post("/api/mods/upload-zip", data=long_line, headers=hdrs)
            assert r_long.status == 400
            body_long = await r_long.json()
            assert body_long["error"] == "Invalid multipart upload"

            # Chunked unbounded short preamble lines (>64 KiB) -> overhead cap -> HTTP 413
            preamble_chunks = [b"preamble-junk-line\r\n" * 200 for _ in range(30)]
            preamble_chunks.append(b"--testbound--\r\n")
            r_pre = await client.post(
                "/api/mods/upload-zip", data=_gen_chunks(preamble_chunks), headers=hdrs
            )
            assert r_pre.status == 413

            # Chunked total stream cap check with reduced cap
            with patch("dualsense_bridge.web.routes_mods._MAX_MULTIPART_STREAM_BYTES", 512):
                big_part = _gen_chunks(
                    [
                        b"--testbound\r\n"
                        b'Content-Disposition: form-data; name="file"; filename="a.zip"\r\n\r\n',
                        b"Z" * 1024,
                        b"\r\n--testbound--\r\n",
                    ]
                )
                r_cap = await client.post("/api/mods/upload-zip", data=big_part, headers=hdrs)
                assert r_cap.status == 413

    asyncio.run(_run())


@pytest.mark.unit
def test_bounded_multipart_stream_proxy_methods() -> None:
    from dualsense_bridge.web.routes_mods import _BoundedMultipartStream, _MultipartSizeLimitError

    async def _run() -> None:
        raw = MagicMock()
        raw.readline = AsyncMock(return_value=b"abc\r\n")
        raw.read = AsyncMock(return_value=b"1234")
        raw.readany = AsyncMock(return_value=b"56")
        raw.readexactly = AsyncMock(return_value=b"78")
        raw.readchunk = AsyncMock(return_value=(b"90", True))
        raw.at_eof.return_value = False
        raw.custom_flag = 42

        proxy = _BoundedMultipartStream(raw, max_total_bytes=20, max_overhead_bytes=12)
        assert await proxy.readline() == b"abc\r\n"
        proxy.unread_data(b"ab")
        assert proxy.total_bytes == 3 and proxy.overhead_bytes == 3
        proxy.in_part_body = True
        assert await proxy.read(4) == b"1234"
        assert await proxy.readany() == b"56"
        assert await proxy.readexactly(2) == b"78"
        assert await proxy.readchunk() == (b"90", True)
        assert proxy.at_eof() is False and proxy.custom_flag == 42
        proxy.unread_data(b"90")
        assert proxy.total_bytes == 11

        raw.read = AsyncMock(return_value=b"X" * 15)
        with pytest.raises(_MultipartSizeLimitError, match="maximum safety cap"):
            await proxy.read(15)

    asyncio.run(_run())


@pytest.mark.e2e
def test_app_on_shutdown_closes_open_websockets_promptly(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p_ws", os_build=19045)
        app = create_web_app(engine, dsx_server=None)
        runner = aiohttp.web.AppRunner(app)
        await runner.setup()
        port = _find_free_tcp_port()
        site = aiohttp.web.TCPSite(runner, host="127.0.0.1", port=port)
        await site.start()
        try:
            async with aiohttp.ClientSession() as session:
                ws = await session.ws_connect(f"http://127.0.0.1:{port}/ws")
                first = await ws.receive_json(timeout=2.0)
                assert first["type"] == "telemetry"
                assert len(app[APP_WS_CLIENTS_KEY]) == 1

                # Include an unprepared dummy WS to verify graceful skip branch
                unprepared = aiohttp.web.WebSocketResponse()
                app[APP_WS_CLIENTS_KEY].add(unprepared)

                t0 = time.perf_counter()
                await asyncio.wait_for(runner.cleanup(), timeout=3.0)
                elapsed = time.perf_counter() - t0
                assert elapsed < 2.5, f"runner.cleanup() stalled for {elapsed:.2f}s"

                close_msg = await ws.receive(timeout=2.0)
                assert close_msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED)
                await ws.close()
                app[APP_WS_CLIENTS_KEY].discard(unprepared)
                assert len(app[APP_WS_CLIENTS_KEY]) == 0
        finally:
            await engine.stop()

    asyncio.run(_run())


@pytest.mark.integration
def test_cli_zero_install_version_port_busy_and_probe_wasapi(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. --version / -V exits 0 and prints package version
    for flag in ("--version", "-V"):
        with pytest.raises(SystemExit) as exc_ver:
            cli_main([flag])
        assert exc_ver.value.code == 0
        assert f"dualsense-bridge {__version__}" in capsys.readouterr().out

    # 2. Port-busy OSError in serve prints concise --port hint and exits 1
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
        err_out = capsys.readouterr().err
        assert f"--port {busy_port + 1}" in err_out
    finally:
        blocker.close()

    # 3. Missing dependency hints for trigger-test and serve
    with patch(
        "dualsense_bridge.cli._build_engine",
        side_effect=ModuleNotFoundError("pydantic", name="pydantic"),
    ):
        assert cli_main(["trigger-test", "--preset", "heavy_rifle", "--mock"]) == 1
        assert "py -m pip install -e ." in capsys.readouterr().err
    with patch(
        "dualsense_bridge.cli._run_serve",
        side_effect=ModuleNotFoundError("aiohttp", name="aiohttp"),
    ):
        assert cli_main(["serve", "--mock", "--no-browser"]) == 1
        assert "py -m pip install -e ." in capsys.readouterr().err

    # 4. probe-hid displays VID/PID-verified WASAPI render endpoints + optional firmware/MAC extras
    class _RichDevice:
        path = r"\\?\hid#vid_054c"
        vid = 0x054C
        pid = 0x0CE6
        product_name = "DualSense Wireless Controller"
        connection_mode = "usb"
        serial = "G600TEST"
        mac_address = "AA:BB:CC:DD:EE:FF"
        firmware_version = "0x00010203"
        update_version = "0x0520"
        hardware_info = "0x00000400"
        build_date = "Jan 01 2025"

    fake_wasapi = [
        WasapiEndpointDescriptor(
            endpoint_id="{ep1}",
            friendly_name="Динамики (Wireless Controller)",
            instance_id=r"USB\VID_054C&PID_0CE6&MI_00\1234",
            is_dualsense=True,
        ),
        WasapiEndpointDescriptor(
            endpoint_id="{ep2}",
            friendly_name="Realtek Speakers",
            instance_id=r"HDAUDIO\FUNC_01",
            is_dualsense=False,
        ),
    ]
    with (
        patch("dualsense_bridge.cli.enumerate_dualsense_hid_devices", return_value=[_RichDevice()]),
        patch("dualsense_bridge.cli.enumerate_wasapi_render_endpoints", return_value=fake_wasapi),
        patch("dualsense_bridge.cli.enumerate_winmm_audio_devices", return_value=[]),
    ):
        assert cli_main(["probe-hid"]) == 0
    out_rich = capsys.readouterr().out
    assert "MAC=AA:BB:CC:DD:EE:FF" in out_rich
    assert "FW=0x00010203" in out_rich
    assert "VID/PID verified): 1 (total render: 2)" in out_rich
    assert "VID_054C&PID_0CE6" in out_rich

    # 5. probe-hid falls back cleanly when WASAPI COM enumeration raises OSError
    with (
        patch("dualsense_bridge.cli.enumerate_dualsense_hid_devices", return_value=[]),
        patch(
            "dualsense_bridge.cli.enumerate_wasapi_render_endpoints",
            side_effect=OSError("no COM"),
        ),
        patch("dualsense_bridge.cli.enumerate_winmm_audio_devices", return_value=[]),
    ):
        assert cli_main(["probe-hid"]) == 0
    captured = capsys.readouterr()
    assert "falling back to winmm" in captured.err
    assert "DualSense Audio endpoints found: 0" in captured.out

    # 6. True zero-install subprocess test blocking aiohttp & pydantic via sys.meta_path
    repo_root = pathlib.Path(__file__).resolve().parents[1]
    script = (
        "import sys\n"
        "class _Block:\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        root = name.split('.')[0]\n"
        "        if root in ('aiohttp', 'pydantic'):\n"
        "            raise ModuleNotFoundError(f'Blocked {name}', name=root)\n"
        "        return None\n"
        "sys.meta_path.insert(0, _Block())\n"
        "sys.path.insert(0, 'src')\n"
        "from dualsense_bridge.cli import main\n"
        "assert main(['doctor', '--json']) in (0, 1)\n"
        "assert main(['probe-hid']) == 0\n"
        "assert main(['serve', '--mock', '--no-browser']) == 1\n"
        "assert main(['trigger-test', '--mock']) == 1\n"
    )
    res = subprocess.run(  # noqa: S603
        [sys.executable, "-c", script],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert res.returncode == 0, (
        f"zero-install check failed:\nSTDOUT:{res.stdout}\nSTDERR:{res.stderr}"
    )
    assert "py -m pip install -e ." in res.stderr


@pytest.mark.e2e
def test_ws_shared_single_serialization_and_routes_live_503_on_oserror(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        async with _open_test_server(tmp_path) as (client, app, _dsx):
            engine = app[APP_ENGINE_KEY]
            broadcaster = app[APP_WS_BROADCASTER_KEY]
            auth = {CSRF_TOKEN_HEADER: await _fetch_csrf_token(client)}

            # 1. Shared single-serialization WS fan-out across 3 clients
            async with (
                client.ws_connect("/ws") as ws1,
                client.ws_connect("/ws") as ws2,
                client.ws_connect("/ws") as ws3,
            ):
                for ws in (ws1, ws2, ws3):
                    assert (await ws.receive_json(timeout=2.0))["type"] == "telemetry"
                assert len(engine._subscribers) == 1

                orig_dumps = json.dumps
                dumps_calls = 0

                def _counting_dumps(*args: Any, **kwargs: Any) -> str:
                    nonlocal dumps_calls
                    dumps_calls += 1
                    return orig_dumps(*args, **kwargs)

                with patch("dualsense_bridge.web.server.json.dumps", side_effect=_counting_dumps):
                    engine.tick(poll_game=False, read_transport=False)
                    frames = await asyncio.gather(
                        ws1.receive_json(timeout=2.0),
                        ws2.receive_json(timeout=2.0),
                        ws3.receive_json(timeout=2.0),
                    )
                assert dumps_calls == 1, (
                    f"expected 1 json.dumps across 3 clients, got {dumps_calls}"
                )
                assert all(f["type"] == "telemetry" for f in frames)
                assert frames[0] == frames[1] == frames[2]

            await asyncio.sleep(0.02)
            assert len(engine._subscribers) == 0
            assert broadcaster._queue is None

            # 2. routes_live HTTP 503 on OSError (sanitized, no host paths leaked)
            with patch.object(
                engine, "set_auto_profile_enabled", side_effect=OSError(r"C:\hid\disconnected")
            ):
                r_pol_auto = await client.post(
                    "/api/connection/policy",
                    json={"auto_profile_enabled": False},
                    headers=auth,
                )
                assert r_pol_auto.status == 503 and "hid" not in (await r_pol_auto.text())

            with patch.object(
                engine, "set_connection_policy", side_effect=OSError(r"C:\hid\busy")
            ):
                r_pol = await client.post(
                    "/api/connection/policy",
                    json={"force_override_native": True},
                    headers=auth,
                )
                assert r_pol.status == 503 and "busy" not in (await r_pol.text())

            with patch.object(
                engine, "start_live_haptics", side_effect=OSError(r"C:\wasapi\invalid")
            ):
                r_live = await client.post(
                    "/api/audio/live/start", json={"sink_mode": "usb_4ch"}, headers=auth
                )
                assert r_live.status == 503 and "wasapi" not in (await r_live.text())

            with patch.object(
                engine, "simulate_telemetry", side_effect=OSError(r"C:\hid\write_err")
            ):
                r_tel = await client.post(
                    "/api/telemetry/simulate", json={"source": "forza"}, headers=auth
                )
                assert r_tel.status == 503 and "write_err" not in (await r_tel.text())

    asyncio.run(_run())

