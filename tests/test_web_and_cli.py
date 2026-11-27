"""Integration & E2E tests for Local Web Server (REST, WebSocket, CSP/CSRF) and CLI."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import pathlib
import socket
import zipfile
from collections.abc import AsyncIterator
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer

from dualsense_bridge.cli import _run_serve
from dualsense_bridge.cli import main as cli_main
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.http_utils import CSRF_TOKEN_HEADER, sanitize_error_message
from dualsense_bridge.web.server import (
    APP_WS_CLIENTS_KEY,
    MAX_WS_CLIENTS,
    _is_local_host,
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
    bad_form.add_field("unexpected", "junk")
    assert (
        await client.post("/api/mods/upload-zip", data=bad_form, headers={CSRF_TOKEN_HEADER: token})
    ).status == 400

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

        with pytest.raises(ValueError, match="loopback"):
            cli_main(["serve", "--host", "0.0.0.0", "--no-browser", "--mock"])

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
