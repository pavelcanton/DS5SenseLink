"""Comprehensive Feature Wave 2 end-to-end integration, REST API, fast HID & CLI test suite."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import getpass
import json
import pathlib
import re
import socket
import struct
import threading
import time
import zlib
from collections.abc import AsyncIterator, Callable
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

from dualsense_bridge import cli
from dualsense_bridge.audio.endpoint_volume import MockAudioEndpointController
from dualsense_bridge.audio.live_stream import LiveHapticsStatus
from dualsense_bridge.core._runtime._fw2_runtime import (
    Fw2RuntimeCoordinator,
    _coerce_mute_led,
    _validate_level_opt,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.win32_tray import NullTrayBackend, TrayCallbacks, TrayState
from dualsense_bridge.protocol.calibration import build_feature_calibration_report
from dualsense_bridge.protocol.constants import (
    DUALSENSE_EDGE_PID,
    DUALSENSE_PID,
    SONY_VID,
    LedBrightness,
    MuteLedMode,
)
from dualsense_bridge.protocol.edge import (
    DS_BUTTONS2_MUTE,
    EDGE_BUTTONS2_FN_L,
    EDGE_BUTTONS2_PADDLE_LEFT,
    EDGE_BUTTONS2_PADDLE_RIGHT,
)
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.telemetry.dsu_server import (
    DSU_MSG_PAD_DATA,
    DSU_MSG_PORTS_INFO,
    DSU_MSG_VERSION,
    DSU_PAD_DATA_PACKET_SIZE,
    DSU_PROTOCOL_VERSION,
)
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.http_utils import CSRF_TOKEN_HEADER
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]

FW2_MUTATING_ROUTES: tuple[tuple[str, dict[str, Any]], ...] = (
    ("/api/hardware-deck/config", {"enabled": True}),
    ("/api/hardware-deck/action", {"action": "toggle_mic_mute"}),
    ("/api/power-guardian/config", {"battery_fuel_bar_enabled": True}),
    ("/api/power-guardian/disconnect-bt", {}),
    ("/api/led-effects/config", {"mode": "battery"}),
    ("/api/health-lab/reset", {}),
    ("/api/health-lab/actuator-bench", {"step": "off"}),
    ("/api/dsu/start", {"host": "127.0.0.1", "port": 26761}),
    ("/api/dsu/stop", {}),
)


def _find_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _find_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _build_dsuc_packet(msg_type: int, payload: bytes = b"", client_id: int = 0x11223344) -> bytes:
    body_len = 4 + len(payload)
    buf = bytearray(20 + len(payload))
    struct.pack_into(
        "<4sHHIII", buf, 0, b"DSUC", DSU_PROTOCOL_VERSION, body_len, 0, client_id, msg_type
    )
    buf[20:] = payload
    struct.pack_into("<I", buf, 8, zlib.crc32(buf) & 0xFFFFFFFF)
    return bytes(buf)


class _BurstPhysicalTransport:
    """Thread-safe simulated physical HID transport for >=250 Hz FastHidInputPump & DSU tests."""

    def __init__(
        self,
        info: DeviceInfo,
        *,
        connected: bool = True,
        raw_imu_calibration: bytes | None = None,
    ) -> None:
        self._info = info
        self._connected = connected
        self._raw_imu_calibration = raw_imu_calibration
        self._lock = threading.Lock()
        self.input_queue: list[InputState] = []
        self.sent_commands: list[OutputCommand] = []
        self.read_calls = 0
        self.read_error_once: Exception | None = None

    @property
    def device_info(self) -> DeviceInfo:
        return self._info

    @property
    def is_connected(self) -> bool:
        with self._lock:
            return self._connected

    @property
    def raw_imu_calibration(self) -> bytes | None:
        return self._raw_imu_calibration

    def open(self) -> None:
        with self._lock:
            self._connected = True

    def close(self) -> None:
        with self._lock:
            self._connected = False

    def enqueue(self, states: list[InputState]) -> None:
        with self._lock:
            self.input_queue.extend(states)

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        del timeout_ms
        with self._lock:
            self.read_calls += 1
            if self.read_error_once is not None:
                err = self.read_error_once
                self.read_error_once = None
                raise err
            if not self._connected or not self.input_queue:
                return None
            return self.input_queue.pop(0)

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        del max_drain
        return self.read_input(timeout_ms=timeout_ms)

    def send_output(self, command: OutputCommand) -> bytes:
        with self._lock:
            if not self._connected:
                raise OSError("HID closed")
            self.sent_commands.append(command)
            if self._info.connection_mode == "bluetooth":
                return build_bt_output_report(command)
            return build_usb_output_report(command)


class _FakeBtDisconnectOps:
    """Deterministic fake Win32 BT radio ops for ACL disconnect verification."""

    def __init__(self, *, succeed: bool = True, raise_err: bool = False) -> None:
        self.succeed = succeed
        self.raise_err = raise_err
        self.disconnected_addrs: list[int] = []
        self.closed_handles: list[int] = []

    def find_first_radio(self) -> tuple[int | None, int | None, int]:
        if self.raise_err:
            raise RuntimeError("bt radio fault")
        return 101, 201, 0

    def find_next_radio(self, find_handle: int) -> tuple[int | None, int]:
        del find_handle
        return None, 259

    def find_radio_close(self, find_handle: int) -> None:
        self.closed_handles.append(find_handle)

    def disconnect_acl(self, radio_handle: int, bth_addr: int) -> tuple[bool, int]:
        del radio_handle
        self.disconnected_addrs.append(bth_addr)
        return (True, 0) if self.succeed else (False, 5)

    def close_handle(self, handle: int) -> None:
        self.closed_handles.append(handle)


class _SpyTrayBackend(NullTrayBackend):
    """Injectable tray backend exposing captured TrayCallbacks to tests."""

    def __init__(self, *, init_ok: bool = True) -> None:
        super().__init__()
        self._init_ok = init_ok
        self.callbacks: TrayCallbacks | None = None

    def initialize(
        self,
        state: TrayState,
        callbacks: TrayCallbacks,
        state_getter: Callable[[], TrayState],
    ) -> bool:
        self.callbacks = callbacks
        if not self._init_ok:
            return False
        return super().initialize(state, callbacks, state_getter)


@contextlib.asynccontextmanager
async def _open_fw2_server(
    tmp_path: pathlib.Path, *, wire_mode: ConnectionMode = "usb"
) -> AsyncIterator[tuple[TestClient[Any, Any], DualSenseWorkbenchEngine, dict[str, str]]]:
    mock = MockDualSenseTransport(wire_mode=wire_mode)
    mock.open()
    engine = DualSenseWorkbenchEngine(
        mock, profile_dir=tmp_path / "profiles", os_build=22631, explicit_mock=True
    )
    app = create_web_app(engine)
    async with TestClient(TestServer(app)) as client:
        try:
            st_resp = await client.get("/api/state")
            assert st_resp.status == 200
            st_json = await st_resp.json()
            token = str(st_json["data"]["csrf_token"])
            yield client, engine, {CSRF_TOKEN_HEADER: token}
        finally:
            await engine.stop()


# ---------------------------------------------------------------------------
# 1. All 14 FW2 REST Endpoints (Happy Path, Envelope, CSRF, Validation, 503)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_fw2_all_14_rest_routes_happy_path_and_dual_envelope(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        async with _open_fw2_server(tmp_path) as (client, engine, auth):
            # Initial /api/state contains all 5 FW2 snapshot blocks
            st = (await (await client.get("/api/state")).json())["data"]
            for key in ("hardware_deck", "power_guardian", "led_effects", "health_lab", "dsu"):
                assert key in st

            # 1. GET /api/hardware-deck
            r = await client.get("/api/hardware-deck")
            assert r.status == 200
            body = await r.json()
            assert body["ok"] is True
            assert body["hardware_deck"] == body["data"]["hardware_deck"]
            assert body["hardware_deck"]["config"]["enabled"] is False

            # 2. POST /api/hardware-deck/config
            r = await client.post(
                "/api/hardware-deck/config",
                json={"enabled": True, "mute_long_press_ms": 900, "edge_fn_vol_step": 0.1},
                headers=auth,
            )
            assert r.status == 200
            body = await r.json()
            assert body["hardware_deck"] == body["data"]["hardware_deck"]
            assert body["hardware_deck"]["config"]["enabled"] is True
            assert body["hardware_deck"]["config"]["mute_long_press_ms"] == 900

            # 3. POST /api/hardware-deck/action (all 5 direct actions)
            for payload in (
                {"action": "set_volume", "level": 0.4},
                {"action": "volume_up"},
                {"action": "volume_down", "level": 0.05},
                {"action": "toggle_mic_mute"},
                {"action": "toggle_master_mute"},
            ):
                r = await client.post("/api/hardware-deck/action", json=payload, headers=auth)
                assert r.status == 200
                body = await r.json()
                assert body["hardware_deck"] == body["data"]["hardware_deck"]
            assert body["hardware_deck"]["mic_muted"] is True
            assert body["hardware_deck"]["master_muted"] is True
            assert body["hardware_deck"]["master_volume"] == pytest.approx(0.45, abs=1e-4)

            # 4. GET /api/power-guardian
            r = await client.get("/api/power-guardian")
            assert r.status == 200
            body = await r.json()
            assert body["power_guardian"] == body["data"]["power_guardian"]
            assert body["led_effects"] == body["data"]["led_effects"]

            # 5. POST /api/power-guardian/config
            r = await client.post(
                "/api/power-guardian/config",
                json={
                    "idle_disarm_seconds": 120.0,
                    "battery_fuel_bar_enabled": True,
                    "auto_bt_disconnect_minutes": 15,
                },
                headers=auth,
            )
            assert r.status == 200
            body = await r.json()
            assert body["power_guardian"] == body["data"]["power_guardian"]
            assert body["power_guardian"]["config"]["battery_fuel_bar_enabled"] is True
            assert body["power_guardian"]["config"]["auto_bt_disconnect_minutes"] == 15

            # 6. POST /api/power-guardian/disconnect-bt
            r = await client.post("/api/power-guardian/disconnect-bt", json={}, headers=auth)
            assert r.status == 200
            body = await r.json()
            assert body["result"] == body["data"]["result"]
            assert body["result"]["ok"] is False

            # 7. POST /api/led-effects/config
            r = await client.post(
                "/api/led-effects/config",
                json={"mode": "battery", "brightness": 0.8, "bt_max_hz": 5.0},
                headers=auth,
            )
            assert r.status == 200
            body = await r.json()
            assert body["led_effects"] == body["data"]["led_effects"]
            assert body["led_effects"]["config"]["mode"] == "battery"

            # Feed a few mock ticks so Health Lab has samples
            for _ in range(4):
                engine.tick(poll_game=False)

            # 8. GET /api/health-lab/summary
            r = await client.get("/api/health-lab/summary")
            assert r.status == 200
            body = await r.json()
            assert body["health_lab"] == body["data"]["health_lab"]
            assert body["health_lab"]["sample_count"] >= 4
            assert body["health_lab"]["imu_calibrated"] is True
            assert len(body["health_lab"]["imu_sample"]["gyro_dps"]) == 3

            # 9. POST /api/health-lab/reset
            r = await client.post("/api/health-lab/reset", json={}, headers=auth)
            assert r.status == 200
            body = await r.json()
            assert body["health_lab"] == body["data"]["health_lab"]
            assert body["health_lab"]["sample_count"] == 0

            # 10. POST /api/health-lab/actuator-bench
            for step in ("l2_soft", "r2_soft", "both_medium", "rumble_left", "rumble_right", "off"):
                r = await client.post(
                    "/api/health-lab/actuator-bench", json={"step": step}, headers=auth
                )
                assert r.status == 200
                body = await r.json()
                assert body["step"] == step and body["data"]["step"] == step

            # 11. GET /api/health-lab/passport
            r = await client.get("/api/health-lab/passport")
            assert r.status == 200
            body = await r.json()
            assert body["passport"] == body["data"]["passport"]
            assert body["markdown"] == body["data"]["markdown"]
            assert body["passport"]["read_only"] is True
            assert "# DualSense Health Lab Passport" in body["markdown"]

            # 12. GET /api/dsu/status
            r = await client.get("/api/dsu/status")
            assert r.status == 200
            body = await r.json()
            assert body["dsu"] == body["data"]["dsu"]
            assert body["dsu"]["running"] is False

            # 13. POST /api/dsu/start (free UDP port, idempotent + restart on new port)
            udp_port_1 = _find_free_udp_port()
            r = await client.post(
                "/api/dsu/start", json={"host": "127.0.0.1", "port": udp_port_1}, headers=auth
            )
            assert r.status == 200
            body = await r.json()
            assert body["dsu"] == body["data"]["dsu"]
            assert body["dsu"]["running"] is True and body["dsu"]["port"] == udp_port_1

            # Idempotent start on same port
            r_same = await client.post(
                "/api/dsu/start", json={"host": "127.0.0.1", "port": udp_port_1}, headers=auth
            )
            assert r_same.status == 200 and (await r_same.json())["dsu"]["port"] == udp_port_1

            # Rebind to second port cleanly
            udp_port_2 = _find_free_udp_port()
            r_swap = await client.post(
                "/api/dsu/start", json={"host": "127.0.0.1", "port": udp_port_2}, headers=auth
            )
            assert r_swap.status == 200 and (await r_swap.json())["dsu"]["port"] == udp_port_2

            # 14. POST /api/dsu/stop
            r = await client.post("/api/dsu/stop", json={}, headers=auth)
            assert r.status == 200
            body = await r.json()
            assert body["dsu"] == body["data"]["dsu"]
            assert body["dsu"]["running"] is False

    asyncio.run(_run())


@pytest.mark.e2e
def test_fw2_rest_csrf_validation_port_3240_and_error_sanitization(tmp_path: pathlib.Path) -> None:
    @allow_mock("WAIVER-020")
    async def _run() -> None:
        async with _open_fw2_server(tmp_path) as (client, engine, auth):
            # CSRF 403 on all 9 mutating routes when token missing or wrong
            for route, payload in FW2_MUTATING_ROUTES:
                r_no = await client.post(route, json=payload)
                assert r_no.status == 403, f"Missing CSRF allowed on {route}"
                r_bad = await client.post(
                    route, json=payload, headers={CSRF_TOKEN_HEADER: "wrong-token"}
                )
                assert r_bad.status == 403, f"Wrong CSRF allowed on {route}"

            # Validation 400 matrix (extra fields, nulls, types, ranges, port 3240, non-loopback)
            bad_cases: tuple[tuple[str, Any], ...] = (
                ("/api/hardware-deck/config", {"unknown_key": 1}),
                ("/api/hardware-deck/config", {"enabled": None}),
                ("/api/hardware-deck/config", {"enabled": "true"}),
                ("/api/hardware-deck/config", {"mute_long_press_ms": True}),
                ("/api/hardware-deck/config", {"mute_long_press_ms": 50}),
                ("/api/hardware-deck/config", {"edge_fn_vol_step": 0.9}),
                ("/api/hardware-deck/config", {"mute_short_action": "invalid"}),
                ("/api/hardware-deck/action", {"action": "set_volume"}),
                ("/api/hardware-deck/action", {"action": "toggle_mic_mute", "level": 0.5}),
                ("/api/hardware-deck/action", {"action": "volume_up", "level": 0.0}),
                ("/api/hardware-deck/action", {"action": "volume_down", "level": 1.5}),
                ("/api/hardware-deck/action", {"action": "evil"}),
                ("/api/power-guardian/config", {"extra": 1}),
                ("/api/power-guardian/config", {"enabled": None}),
                ("/api/power-guardian/config", {"idle_disarm_seconds": 1.0}),
                ("/api/power-guardian/config", {"auto_bt_disconnect_minutes": 3}),
                ("/api/power-guardian/config", {"eco_battery_threshold_pct": True}),
                ("/api/power-guardian/disconnect-bt", {"mac": "AA:BB:CC:DD:EE:FF"}),
                ("/api/led-effects/config", {"mode": None}),
                ("/api/led-effects/config", {"mode": "rainbow_hack"}),
                ("/api/led-effects/config", {"bt_max_hz": 25.0}),
                ("/api/led-effects/config", {"min_channel_delta": 0}),
                ("/api/health-lab/reset", {"force": True}),
                ("/api/health-lab/actuator-bench", {"step": "custom_0xFE"}),
                ("/api/health-lab/actuator-bench", {"step": "off", "extra": 1}),
                ("/api/dsu/start", {"host": "127.0.0.1", "port": 3240}),
                ("/api/dsu/start", {"host": "0.0.0.0", "port": 26761}),
                ("/api/dsu/start", {"host": "127.0.0.1", "port": 0}),
                ("/api/dsu/start", {"host": "127.0.0.1", "port": True}),
                ("/api/dsu/start", {"host": "   ", "port": 26761}),
                ("/api/dsu/stop", {"force": True}),
            )
            for route, payload in bad_cases:
                resp = await client.post(route, json=payload, headers=auth)
                assert resp.status == 400, (
                    f"Expected 400 on {route} with {payload!r}, got {resp.status}"
                )
                err = await resp.json()
                assert err["ok"] is False

            # Explicit port 3240 message mentions 3240
            r_3240 = await client.post("/api/dsu/start", json={"port": 3240}, headers=auth)
            assert r_3240.status == 400
            assert "3240" in (await r_3240.json())["error"]

            # Non-dict JSON body on patch endpoints -> 400
            r_list = await client.post(
                "/api/hardware-deck/config",
                data=b"[]",
                headers={"Content-Type": "application/json", **auth},
            )
            assert r_list.status == 400

            # 503 error sanitization (zero host path/username leak) across FW2 handlers
            secret_err = RuntimeError(r"Fault at C:\Users\AliceSecret\private.bin")
            fault_targets: tuple[tuple[str, str, str, dict[str, Any] | None], ...] = (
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
                ("POST", "/api/health-lab/actuator-bench", "apply_actuator_bench", {"step": "off"}),
                ("GET", "/api/health-lab/passport", "export_health_passport", None),
                ("POST", "/api/dsu/start", "start_dsu", {"port": 26761}),
                ("POST", "/api/dsu/stop", "stop_dsu", {}),
            )
            for method, route, attr, body in fault_targets:
                is_async = attr in ("start_dsu", "stop_dsu")
                mock_fn = (
                    AsyncMock(side_effect=secret_err)
                    if is_async
                    else MagicMock(side_effect=secret_err)
                )
                with patch.object(engine, attr, new=mock_fn):
                    resp = (
                        await client.get(route)
                        if method == "GET"
                        else await client.post(route, json=body, headers=auth)
                    )
                assert resp.status == 503, f"Expected 503 on {method} {route}, got {resp.status}"
                txt = await resp.text()
                assert "AliceSecret" not in txt and "private.bin" not in txt

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. Fast Decoupled HID Input Pump (>=250 Hz), Health Lab, DSU & Auto-Yield
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_fast_hid_pump_burst_health_lab_live_dsu_and_yield_safety(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        calib = build_feature_calibration_report(
            gyro_bias=(10, -10, 5), sign_bt_crc=True
        )
        info = DeviceInfo(
            path="usb://ds5-fast",
            vid=SONY_VID,
            pid=DUALSENSE_PID,
            product_name="DualSense Wireless Controller",
            connection_mode="usb",
        )
        tx = _BurstPhysicalTransport(info, raw_imu_calibration=calib)
        ep = MockAudioEndpointController()
        engine = DualSenseWorkbenchEngine(
            tx,
            profile_dir=tmp_path / "fast_p",
            os_build=22631,
            audio_endpoint_controller=ep,
        )

        # Start engine (low 10 Hz UI loop) -> FastHidInputPump runs independently at >=250 Hz!
        await engine.start(poll_hz=10.0)
        try:
            # Start DSU on ephemeral loopback UDP port
            udp_port = _find_free_udp_port()
            dsu_st = await engine.start_dsu(host="127.0.0.1", port=udp_port)
            assert dsu_st["running"] is True and dsu_st["port"] == udp_port

            # Connect real loopback UDP client & subscribe to slot 0 (off-loop recv!)
            client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client_sock.settimeout(2.0)
            try:
                client_sock.sendto(_build_dsuc_packet(DSU_MSG_VERSION), ("127.0.0.1", udp_port))
                ver_pkt, _ = await asyncio.to_thread(client_sock.recvfrom, 1024)
                assert ver_pkt[:4] == b"DSUS"

                client_sock.sendto(
                    _build_dsuc_packet(DSU_MSG_PORTS_INFO, struct.pack("<i4B", 1, 0, 0, 0, 0)),
                    ("127.0.0.1", udp_port),
                )
                port_pkt, _ = await asyncio.to_thread(client_sock.recvfrom, 1024)
                assert port_pkt[:4] == b"DSUS"

                client_sock.sendto(
                    _build_dsuc_packet(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 1, 0, b"\x00" * 6)),
                    ("127.0.0.1", udp_port),
                )
                await asyncio.sleep(0.03)

                # Trigger transient read OSError once -> pump recovers cleanly
                tx.read_error_once = OSError("transient usb hiccup")

                # Enqueue 220 packets spaced at 4 ms (12,000 sensor ticks = 250 Hz)
                burst = [
                    InputState(
                        lx=128 + (i % 3) - 1,
                        ly=128,
                        rx=128,
                        ry=128,
                        gyro=(170, -170, 5),
                        accel=(0, 8192, 0),
                        sensor_timestamp=12_000 * (i + 1),
                        battery_percent=80,
                        battery_status="charging",
                    )
                    for i in range(220)
                ]
                t_start = time.monotonic()
                tx.enqueue(burst)
                deadline = time.monotonic() + 3.0
                while engine.get_health_lab_summary()["sample_count"] < 220:
                    assert time.monotonic() < deadline, "FastHidInputPump did not drain 220 frames"
                    await asyncio.sleep(0.01)
                elapsed_s = max(0.001, time.monotonic() - t_start)
                assert (220 / elapsed_s) >= 125.0

                summary = engine.get_health_lab_summary()
                assert summary["sample_count"] >= 220
                assert summary["polling"]["effective_hz"] == pytest.approx(250.0, abs=5.0)
                assert summary["imu_calibrated"] is True
                assert summary["imu_sample"]["calibrated"] is True

                # Receive live DSUS 100-byte motion datagram pushed by FastHidInputPump
                pad_pkt, _ = await asyncio.to_thread(client_sock.recvfrom, 1024)
                assert len(pad_pkt) == DSU_PAD_DATA_PACKET_SIZE and pad_pkt[:4] == b"DSUS"
                assert engine.get_dsu_status()["packets_sent"] >= 1
            finally:
                client_sock.close()

            # Auto-Yield Safety: pump pauses and does NOT read HID or push outputs while yielded
            engine._yield_active = True
            await asyncio.sleep(0.05)
            reads_before = tx.read_calls
            cmds_before = len(tx.sent_commands)
            tx.enqueue([InputState(lx=255, r2=255, sensor_timestamp=9_999_000)])
            await asyncio.sleep(0.06)
            assert tx.read_calls == reads_before
            assert len(tx.sent_commands) == cmds_before
            engine._yield_active = False

            # After clearing yield, queued packet is processed
            deadline = time.monotonic() + 1.5
            while len(tx.input_queue) > 0:
                assert time.monotonic() < deadline
                await asyncio.sleep(0.01)
        finally:
            await engine.stop()

        # Zero orphan fast-HID threads after stop()
        assert not engine._fast_hid_pump.is_running
        assert not any(
            th.name == "dualsense-fast-hid" and th.is_alive() for th in threading.enumerate()
        )
        assert engine.get_dsu_status()["running"] is False

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. FW2 Runtime Overlays, Deck, Power Guardian, LED, BT Disconnect & Calibration
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_fw2_runtime_overlays_deck_power_led_bt_and_edge_cases(tmp_path: pathlib.Path) -> None:
    # Helper validators
    assert _coerce_mute_led(MuteLedMode.ON) == MuteLedMode.ON
    assert _coerce_mute_led(2) == MuteLedMode.PULSE
    assert _coerce_mute_led(True) is None
    assert _coerce_mute_led(None) is None
    assert _validate_level_opt(None) is None
    with pytest.raises(ValueError, match="required"):
        _validate_level_opt(None, require=True)
    for bad in (True, "0.5", float("nan"), -0.1, 1.5):
        with pytest.raises(ValueError):
            _validate_level_opt(bad)  # type: ignore[arg-type]

    ep = MockAudioEndpointController(master_volume=0.5)
    bt_ops = _FakeBtDisconnectOps(succeed=True)
    cycled: list[int] = []
    haptics_toggled: list[int] = []
    fw2 = Fw2RuntimeCoordinator(
        ep,
        on_cycle_profile=lambda: cycled.append(1),
        on_toggle_live_haptics=lambda: haptics_toggled.append(1),
        bt_disconnect_ops=bt_ops,
    )

    # 1. Out-of-the-box defaults return OutputCommand UNCHANGED (identity!)
    base_cmd = OutputCommand(
        left_trigger=TriggerEffect(mode="feedback", position=2, strength=6),
        right_trigger=TriggerEffect(mode="weapon", position=2, end_position=5, strength=7),
        lightbar_rgb=(10, 20, 30),
        player_leds=0x04,
    )
    assert fw2.apply_output_overlays(base_cmd) is base_cmd

    # 2. Corrupt Feature 0x05 calibration falls back cleanly to DEFAULT_IMU_CALIBRATION
    eff_bad_cal = fw2.on_input_sample(
        InputState(battery_percent=80, battery_status="discharging"),
        raw_imu_calibration=b"\x05\x00\x01",
        pid=DUALSENSE_PID,
        connection_mode="bluetooth",
        connected=True,
        now=100.0,
    )
    assert eff_bad_cal.needs_flush is False
    assert fw2.get_health_lab_summary()["imu_calibrated"] is False

    # 3. Enable Power Guardian fuel bar, eco-throttle, idle trigger disarm, & BT auto-disconnect
    _, changed = fw2.update_power_guardian_config(
        {
            "idle_disarm_seconds": 10.0,
            "battery_fuel_bar_enabled": True,
            "eco_battery_threshold_pct": 25,
            "auto_bt_disconnect_minutes": 5,
        }
    )
    assert changed is True  # fuel bar immediately applied from last_decision!

    # Low battery (15%, discharging, BT) + 12s idle -> disarm + eco + fuel bar active!
    eff_eco = fw2.on_input_sample(
        InputState(battery_percent=15, battery_status="discharging"),
        pid=DUALSENSE_PID,
        connection_mode="bluetooth",
        connected=True,
        mac_address="AA:BB:CC:DD:EE:FF",
        now=112.0,
    )
    assert eff_eco.needs_flush is True and eff_eco.overlay_changed is True
    overlaid = fw2.apply_output_overlays(base_cmd)
    assert overlaid.left_trigger == TriggerEffect(mode="off")
    assert overlaid.right_trigger == TriggerEffect(mode="off")
    assert overlaid.motor_power_reduction == 0x44
    assert overlaid.led_brightness == LedBrightness.LOW
    assert overlaid.player_leds == 0x04  # 15% fuel bar band

    # Explicit cmd.motor_power_reduction is preserved during eco
    explicit_mpr_cmd = OutputCommand(motor_power_reduction=0x22)
    assert fw2.apply_output_overlays(explicit_mpr_cmd).motor_power_reduction == 0x22

    # 4. Auto-BT-disconnect after 5 min idle: blocked during yield_active & mock, fires on real BT
    eff_yield = fw2.on_input_sample(
        InputState(battery_percent=15, battery_status="discharging"),
        pid=DUALSENSE_PID,
        connection_mode="bluetooth",
        connected=True,
        yield_active=True,
        mac_address="AA:BB:CC:DD:EE:FF",
        now=500.0,
    )
    assert eff_yield.needs_flush is False and eff_yield.bt_disconnect_triggered is False
    assert bt_ops.disconnected_addrs == []

    # Re-arm idle via stick movement, then wait 305s without yield -> background BT disconnect!
    fw2.on_input_sample(
        InputState(lx=250, battery_percent=15, battery_status="discharging"),
        pid=DUALSENSE_PID,
        connection_mode="bluetooth",
        connected=True,
        mac_address="AA:BB:CC:DD:EE:FF",
        now=501.0,
    )
    eff_disc = fw2.on_input_sample(
        InputState(lx=250, battery_percent=15, battery_status="discharging"),
        pid=DUALSENSE_PID,
        connection_mode="bluetooth",
        connected=True,
        mac_address="AA:BB:CC:DD:EE:FF",
        now=810.0,
    )
    assert eff_disc.bt_disconnect_triggered is True
    # Concurrent second trigger while in-flight returns False safely
    asyncio.run(fw2.stop())
    assert len(bt_ops.disconnected_addrs) == 1
    pg_st = fw2.get_power_guardian_status()
    assert pg_st["last_bt_disconnect"]["ok"] is True
    assert pg_st["last_bt_disconnect"]["masked_mac"] == "AA:BB:CC:**:**:**"

    # Background BT disconnect exception path handled without crashing
    fault_fw2 = Fw2RuntimeCoordinator(ep, bt_disconnect_ops=_FakeBtDisconnectOps(raise_err=True))
    assert fault_fw2._trigger_bt_disconnect_async("AA:BB:CC:DD:EE:FF") is True
    asyncio.run(fault_fw2.stop())
    assert fault_fw2.get_power_guardian_status()["last_bt_disconnect"]["ok"] is False

    # Disabling Power Guardian queues one-shot Eco unlatch (motor_power_reduction=0), then clears
    _, pg_off_changed = fw2.update_power_guardian_config({"enabled": False})
    assert pg_off_changed is True
    unlatched = fw2.apply_output_overlays(base_cmd)
    assert unlatched.motor_power_reduction == 0
    fw2.on_output_flushed(unlatched)
    assert fw2.apply_output_overlays(base_cmd) is base_cmd

    # 5. Hardware Control Deck: mute button, Edge paddles, Fn+Dpad, direct actions & mute LED
    _, deck_ch = fw2.update_hardware_deck_config(
        {
            "enabled": True,
            "sync_mute_led": True,
            "edge_paddle_left_action": "cycle_profile",
            "edge_paddle_right_action": "toggle_live_haptics",
        }
    )
    assert deck_ch is True  # MuteLedMode.OFF synced
    # Press Mute button & release -> short press toggles mic mute -> MuteLedMode.ON
    b2_combo = DS_BUTTONS2_MUTE | EDGE_BUTTONS2_PADDLE_LEFT | EDGE_BUTTONS2_FN_L
    fw2.on_input_sample(
        InputState(buttons_2=b2_combo, dpad=0),
        pid=DUALSENSE_EDGE_PID,
        connection_mode="usb",
        connected=True,
        now=1000.0,
    )
    eff_rel = fw2.on_input_sample(
        InputState(buttons_2=EDGE_BUTTONS2_PADDLE_RIGHT),
        pid=DUALSENSE_EDGE_PID,
        connection_mode="usb",
        connected=True,
        now=1000.1,
    )
    assert eff_rel.needs_flush is True
    assert len(cycled) == 1 and len(haptics_toggled) == 1
    assert fw2.apply_output_overlays(base_cmd).mute_led == MuteLedMode.ON

    # Invalid direct action & zero volume step rejected
    with pytest.raises(ValueError, match="Unknown hardware deck action"):
        fw2.execute_hardware_deck_action("bad_action")
    with pytest.raises(ValueError, match="> 0.0"):
        fw2.execute_hardware_deck_action("volume_up", level=0.0)

    # 6. Dynamic Lightbar: battery + audio_reactive + BT rate limit + reset on static
    fw2.update_led_effects_config({"mode": "audio_reactive", "bt_max_hz": 5.0})
    eff_lb1 = fw2.on_input_sample(
        InputState(battery_percent=50, battery_status="discharging"),
        pid=DUALSENSE_PID,
        connection_mode="bluetooth",
        connected=True,
        audio_rms=0.7,
        audio_peak=0.95,
        now=2000.0,
    )
    assert eff_lb1.lightbar_emitted is True and eff_lb1.needs_flush is True
    assert fw2.apply_output_overlays(base_cmd).lightbar_rgb is not None
    # Immediately after (10ms < 200ms BT period) -> rate-limited
    eff_lb2 = fw2.on_input_sample(
        InputState(battery_percent=50, battery_status="discharging"),
        pid=DUALSENSE_PID,
        connection_mode="bluetooth",
        connected=True,
        audio_rms=0.1,
        audio_peak=0.1,
        now=2000.01,
    )
    assert eff_lb2.lightbar_emitted is False
    # Switch back to static clears cached lightbar overlay
    _, static_ch = fw2.update_led_effects_config({"mode": "static"})
    assert static_ch is True

    # 7. Manual disconnect_bluetooth error cases + success case
    mac = "AA:BB:CC:DD:EE:FF"
    assert fw2.disconnect_bluetooth(mac, connection_mode="usb", connected=True)["ok"] is False
    assert (
        fw2.disconnect_bluetooth(mac, connection_mode="bluetooth", connected=False)["ok"] is False
    )
    assert fw2.disconnect_bluetooth("", connection_mode="bluetooth", connected=True)["ok"] is False
    ok_disc = fw2.disconnect_bluetooth(mac, connection_mode="bluetooth", connected=True)
    assert ok_disc["ok"] is True

    # 8. Direct start_dsu rejects port 3240
    with pytest.raises(ValueError, match="3240"):
        asyncio.run(fw2.start_dsu(host="127.0.0.1", port=3240))


@pytest.mark.unit
def test_engine_passport_zero_pii_actuator_bench_and_callbacks(tmp_path: pathlib.Path) -> None:
    user = getpass.getuser()
    leaky_info = DeviceInfo(
        path=rf"C:\Users\{user}\secret_hid",
        vid=SONY_VID,
        pid=DUALSENSE_PID,
        product_name=f"DualSense AA:BB:CC:DD:EE:FF {user}",
        connection_mode="usb",
        serial="SN-PRIVATE-998877",
        mac_address="AA:BB:CC:DD:EE:FF",
        firmware_version="0x00010520",
    )
    tx = _BurstPhysicalTransport(leaky_info)
    engine = DualSenseWorkbenchEngine(
        tx,
        profile_dir=tmp_path / "pass_p",
        audio_endpoint_controller=MockAudioEndpointController(),
    )

    # Zero-PII Passport (JSON + Markdown)
    passport, md = engine.export_health_passport()
    dumped = json.dumps(passport) + "\n" + md
    for forbidden in ("AA:BB:CC:DD:EE:FF", "DD:EE:FF", "SN-PRIVATE-998877", "secret_hid"):
        assert forbidden not in dumped
    if len(user) >= 4:
        assert user.lower() not in dumped.lower()
    assert passport["read_only"] is True

    # Safe Actuator Bench (sets MANUAL_LAB with 3s TTL, clears cleanly on "off", respects yield)
    wire = engine.apply_actuator_bench("both_medium")
    assert len(wire) == 48
    assert "MANUAL_LAB" in engine.get_snapshot()["arbitration"]["active_layers"]
    assert engine.get_snapshot()["output"]["left_trigger"]["mode"] == "feedback"
    engine.apply_actuator_bench("off")
    assert "MANUAL_LAB" not in engine.get_snapshot()["arbitration"]["active_layers"]

    # Yield blocks actuator bench HID writes
    tx_before = len(tx.sent_commands)
    engine._yield_active = True
    assert engine.apply_actuator_bench("rumble_left") == b""
    assert len(tx.sent_commands) == tx_before
    engine._yield_active = False

    # Profile cycle and live haptics toggle callbacks
    engine._cycle_profile_cb()
    engine._toggle_live_haptics_cb()
    assert isinstance(engine.get_live_haptics_status(), LiveHapticsStatus)
    engine.stop_live_haptics()

    # Mock mode defaults to MockAudioEndpointController (never Windows COM!)
    mock = MockDualSenseTransport()
    mock.open()
    mock_eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "m_p", explicit_mock=True)
    assert isinstance(mock_eng._fw2._audio_endpoint, MockAudioEndpointController)
    asyncio.run(mock_eng.stop())
    asyncio.run(engine.stop())


# ---------------------------------------------------------------------------
# 4. CLI --tray, --minimized, --dsu-port & Isolated Teardown
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-020")
@pytest.mark.integration
def test_cli_fw2_flags_port_3240_minimized_tray_dsu_and_teardown(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. --dsu-port 3240 and out-of-range values exit rc=2 BEFORE open_transport
    for bad_dsu in ("3240", "-1", "70000"):
        with patch("dualsense_bridge.cli.open_transport") as mock_open:
            rc = cli.main(["serve", "--dsu-port", bad_dsu, "--mock", "--no-browser"])
        assert rc == 2
        mock_open.assert_not_called()
        assert "3240" in capsys.readouterr().err

    # 2. --minimized implies enable_tray=True and open_browser=False
    captured: dict[str, Any] = {}

    async def _fake_serve(**kwargs: Any) -> None:
        captured.update(kwargs)

    with patch("dualsense_bridge.cli._run_serve", side_effect=_fake_serve):
        assert cli.main(["serve", "--mock", "--minimized", "--dsu-port", "26761"]) == 0
    assert captured["enable_tray"] is True
    assert captured["open_browser"] is False
    assert captured["dsu_port"] == 26761

    # 3. --tray enables tray while respecting open_browser
    captured.clear()
    with patch("dualsense_bridge.cli._run_serve", side_effect=_fake_serve):
        assert cli.main(["serve", "--mock", "--tray", "--no-browser"]) == 0
    assert captured["enable_tray"] is True and captured["open_browser"] is False

    # 4. Live _run_serve with DSU + injectable spy tray backend + callbacks + on_quit teardown
    @allow_mock("WAIVER-020")
    async def _live_tray_and_dsu() -> None:
        tcp_port = _find_free_tcp_port()
        dsu_port = _find_free_udp_port()
        spy_tray = _SpyTrayBackend(init_ok=True)
        with (
            patch(
                "dualsense_bridge.web._client_discovery.launch_chromium_app_window",
                return_value=False,
            ),
            patch("dualsense_bridge.cli.webbrowser.open") as mock_browser,
        ):
            serve_task = asyncio.create_task(
                cli._run_serve(
                    host="127.0.0.1",
                    port=tcp_port,
                    udp_port=0,
                    prefer_mock=True,
                    wire_mode="usb",
                    open_browser=False,
                    dsu_port=dsu_port,
                    enable_tray=True,
                    tray_backend=spy_tray,
                )
            )
            async with aiohttp.ClientSession() as session:
                ready = False
                for _ in range(50):
                    try:
                        async with session.get(f"http://127.0.0.1:{tcp_port}/api/dsu/status") as r:
                            if r.status == 200:
                                data = await r.json()
                                assert data["dsu"]["running"] is True
                                assert data["dsu"]["port"] == dsu_port
                                ready = True
                                break
                    except aiohttp.ClientError:
                        await asyncio.sleep(0.05)
                assert ready, "Live serve with DSU + tray did not become ready"
                assert spy_tray.initialized is True and spy_tray.callbacks is not None

                # Trigger every tray menu callback safely from non-loop thread
                cbs = spy_tray.callbacks
                assert cbs.on_open_ui and cbs.on_toggle_eco and cbs.on_toggle_live_haptics
                assert cbs.on_disconnect_bt and cbs.on_quit
                cbs.on_open_ui()
                cbs.on_toggle_eco()
                cbs.on_toggle_live_haptics()
                cbs.on_disconnect_bt()
                await asyncio.sleep(0.1)
                mock_browser.assert_called_once()
                cbs.on_toggle_live_haptics()
                await asyncio.sleep(0.05)

                # Trigger clean shutdown via tray Quit
                cbs.on_quit()
            await asyncio.wait_for(serve_task, timeout=5.0)
        assert spy_tray.cleaned_up is True

        # 5. Busy DSU port + failing tray backend warn cleanly and keep HTTP healthy
        tcp2 = _find_free_tcp_port()
        udp_blocker = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_blocker.bind(("127.0.0.1", 0))
        busy_dsu = int(udp_blocker.getsockname()[1])
        bad_tray = _SpyTrayBackend(init_ok=False)
        t2 = asyncio.create_task(
            cli._run_serve(
                host="127.0.0.1",
                port=tcp2,
                udp_port=0,
                prefer_mock=True,
                wire_mode="usb",
                open_browser=False,
                dsu_port=busy_dsu,
                enable_tray=True,
                tray_backend=bad_tray,
            )
        )
        try:
            async with aiohttp.ClientSession() as session:
                for _ in range(40):
                    try:
                        async with session.get(f"http://127.0.0.1:{tcp2}/api/dsu/status") as r:
                            if r.status == 200:
                                assert (await r.json())["dsu"]["running"] is False
                                break
                    except aiohttp.ClientError:
                        await asyncio.sleep(0.05)
        finally:
            t2.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await t2
            udp_blocker.close()

        # 6. Isolated teardown with failing tray_task + failing tray.stop() still cleans everything
        tray_mock = MagicMock()
        tray_mock.stop = MagicMock(side_effect=RuntimeError("tray_stop_boom"))
        runner = MagicMock()
        runner.cleanup = AsyncMock()
        dsx = MagicMock()
        dsx.stop = AsyncMock()
        eng = MagicMock()
        eng.stop = AsyncMock()
        tx = MagicMock()
        dummy_task = asyncio.create_task(asyncio.sleep(10))
        await cli._teardown_serve(runner, dsx, eng, tx, tray_task=dummy_task, tray=tray_mock)
        assert dummy_task.cancelled()
        tray_mock.stop.assert_called_once()
        runner.cleanup.assert_awaited_once()
        dsx.stop.assert_awaited_once()
        eng.stop.assert_awaited_once()

    asyncio.run(_live_tray_and_dsu())
    err_out = capsys.readouterr().err
    assert "Could not bind DSU UDP port" in err_out
    assert "System tray icon could not start" in err_out


# ---------------------------------------------------------------------------
# 5. AST, ECC Quality Bars, Zero-Forbidden APIs & Layer DAG Static Oracles
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_fw2_ecc_ast_loc_security_and_layer_dag_invariants() -> None:
    targets: tuple[tuple[str, int], ...] = (
        ("src/dualsense_bridge/core/_runtime/_fw2_runtime.py", 420),
        ("src/dualsense_bridge/core/engine.py", 680),
        ("src/dualsense_bridge/core/_runtime/_hid_async.py", 620),
        ("src/dualsense_bridge/core/_runtime/_snapshot.py", 420),
        ("src/dualsense_bridge/cli.py", 700),
        ("src/dualsense_bridge/web/routes_fw2.py", 520),
        ("src/dualsense_bridge/web/server.py", 730),
    )

    def _max_nesting(node: ast.AST, depth: int = 0) -> int:
        best = depth
        for child in ast.iter_child_nodes(node):
            inc = isinstance(
                child,
                (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try),
            )
            best = max(best, _max_nesting(child, depth + (1 if inc else 0)))
        return best

    forbidden_re = re.compile(r"\b(?:SendInput|BluetoothRemoveDevice|0xF[CDE])\b", re.IGNORECASE)

    for rel, loc_cap in targets:
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        lines = text.splitlines()
        assert len(lines) < loc_cap, f"{rel} has {len(lines)}L >= {loc_cap}L"
        assert forbidden_re.search(text) is None, f"Forbidden token found in {rel}"
        tree = ast.parse(text)
        assert not any(isinstance(n, ast.Assert) for n in ast.walk(tree)), f"assert in {rel}"
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                flen = (node.end_lineno or node.lineno) - node.lineno + 1
                assert flen < 50, f"{rel}:{node.name} is {flen}L (>= 50L)"
                nest = _max_nesting(node)
                assert nest <= 4, f"{rel}:{node.name} nesting {nest} > 4"

    # Layer DAG & cli.py zero-install top-level import verification
    def _top_level_imports(rel: str) -> set[str]:
        tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"))
        mods: set[str] = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                mods.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module)
        return mods

    fw2_imps = _top_level_imports("src/dualsense_bridge/core/_runtime/_fw2_runtime.py")
    assert not any(
        m.endswith((".engine", "._hid_async", "._snapshot")) for m in fw2_imps
    )
    hid_imps = _top_level_imports("src/dualsense_bridge/core/_runtime/_hid_async.py")
    assert not any(m.endswith((".engine", "._fw2_runtime")) for m in hid_imps)
    snap_imps = _top_level_imports("src/dualsense_bridge/core/_runtime/_snapshot.py")
    assert not any(m.endswith((".engine", "._fw2_runtime")) for m in snap_imps)
    cli_imps = _top_level_imports("src/dualsense_bridge/cli.py")
    assert not any(
        m.startswith(("aiohttp", "pydantic")) or m.endswith(".win32_tray") for m in cli_imps
    )


# ---------------------------------------------------------------------------
# 6. Round 1 Audit Regression Suite (Items #1-#13)
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_fw2_audit_round1_regressions_pump_yield_reset_eco_cli_and_routes(
    tmp_path: pathlib.Path,
) -> None:
    import argparse

    from dualsense_bridge.core._runtime._snapshot import SnapshotOutputCache, build_engine_snapshot

    # --- Item #1: FastHidInputPump rapid stop/start -> per-thread stop_evt, 0 duplicates ---
    @allow_mock("WAIVER-020")
    async def _test_pump_and_lifecycle() -> None:
        info = DeviceInfo("usb://r1", SONY_VID, DUALSENSE_PID, "DS5", "usb")
        tx = _BurstPhysicalTransport(info, raw_imu_calibration=build_feature_calibration_report())
        eng = DualSenseWorkbenchEngine(
            tx,
            profile_dir=tmp_path / "r1_p",
            audio_endpoint_controller=MockAudioEndpointController(),
        )
        eng.set_auto_profile_enabled(False)
        await eng.start(poll_hz=20.0)
        pump = eng._fast_hid_pump
        for _ in range(5):
            pump.stop()
            pump.start()
        alive_pumps = [
            t for t in threading.enumerate() if t.name == "dualsense-fast-hid" and t.is_alive()
        ]
        assert len(alive_pumps) == 1

        # --- Item #4: Auto-Yield read firewall in poll_physical_input & _sync_arbiter_step_ex ---
        eng._yield_active = True
        await asyncio.sleep(0.03)
        tx.enqueue([InputState(lx=250)])
        reads_before = tx.read_calls
        await eng._poll_physical_input()
        eng._sync_arbiter_step_ex(poll_game=False, read_transport=True)
        assert tx.read_calls == reads_before
        eng._yield_active = False

        # --- Item #5: _hid_read_lock NOT held inside _on_fw2_input_sample / _flush_output_safe ---
        lock_held_in_cb: list[bool] = []
        orig_on_sample = eng._fw2.on_input_sample

        def _spy_sample(*args: Any, **kwargs: Any) -> Any:
            acquired = eng._hid_read_lock.acquire(blocking=False)
            lock_held_in_cb.append(not acquired)
            if acquired:
                eng._hid_read_lock.release()
            return orig_on_sample(*args, **kwargs)

        with patch.object(eng._fw2, "on_input_sample", side_effect=_spy_sample):
            tx.enqueue([InputState(lx=140, sensor_timestamp=24_000)])
            await eng._poll_physical_input()
        assert lock_held_in_cb and all(not held for held in lock_held_in_cb)

        # --- Item #3: on_transport_reset on _swap_transport & hotplug disconnect ---
        udp_port = _find_free_udp_port()
        await eng.start_dsu(host="127.0.0.1", port=udp_port)
        eng.update_power_guardian_config({"battery_fuel_bar_enabled": True})
        eng._on_fw2_input_sample(
            tx, InputState(battery_percent=50, battery_status="discharging"), now=1.0
        )
        assert eng.get_health_lab_summary()["imu_calibrated"] is True
        tx_no_cal = _BurstPhysicalTransport(
            DeviceInfo("usb://r2", SONY_VID, DUALSENSE_PID, "DS5-2", "usb"),
            raw_imu_calibration=None,
        )
        eng._swap_transport(tx_no_cal)
        assert eng.get_health_lab_summary()["imu_calibrated"] is False
        assert eng._fw2.apply_output_overlays(OutputCommand()) == OutputCommand()
        tx_no_cal.close()
        eng._was_connected = True
        await eng._maybe_handle_hotplug()
        assert eng._fw2._dsu._connected is False

        # --- Item #2: stop() order (producers before consumers) & stopping guards ---
        eng._stopping = True
        eng._fw2.begin_stop()
        eng._cycle_profile_cb()
        eng._toggle_live_haptics_cb()
        assert eng._fw2._trigger_bt_disconnect_async("AA:BB:CC:DD:EE:FF") is False
        assert eng.get_live_haptics_status().running is False
        eng._stopping = False
        await eng.stop()

    asyncio.run(_test_pump_and_lifecycle())

    # --- Item #7: Eco ON -> Eco OFF one-shot firmware motor_power_reduction=0x00 unlatch ---
    from dualsense_bridge.protocol.constants import ValidFlag1

    mpr_flag = int(ValidFlag1.MOTOR_POWER_REDUCTION)
    mock_bt = MockDualSenseTransport(wire_mode="bluetooth")
    mock_bt.open()
    eng_eco = DualSenseWorkbenchEngine(
        mock_bt, profile_dir=tmp_path / "eco_p", explicit_mock=True
    )
    eng_eco.set_connection_policy(simulated_connection_mode="bluetooth")
    eng_eco.update_power_guardian_config(
        {"eco_battery_threshold_pct": 20, "eco_hysteresis_pct": 10}
    )
    eng_eco.set_mock_input(battery_percent=15)
    eng_eco.tick(poll_game=False, now=10.0)
    rec_on = mock_bt.sent_reports[-1]
    assert rec_on.command.motor_power_reduction == 0x44
    # BT 0x31 unsized layout: [0]=0x31, [1]=seq, [2]=0x10 tag, [3]=flag0, [4]=flag1, [39]=mpr
    assert (rec_on.raw_bytes[4] & mpr_flag) != 0 and rec_on.raw_bytes[39] == 0x44

    # Recover battery above threshold+hysteresis -> one-shot 0x00 unlatch!
    eng_eco.set_mock_input(battery_percent=50)
    eng_eco.tick(poll_game=False, now=11.0)
    rec_off = mock_bt.sent_reports[-1]
    assert rec_off.command.motor_power_reduction == 0
    assert (rec_off.raw_bytes[4] & mpr_flag) != 0 and rec_off.raw_bytes[39] == 0x00

    # Subsequent flush clears the ValidFlag1 motor_power_reduction bit (strictly one-shot!)
    eng_eco.flush_output(now=12.0, note="post_unlatch")
    rec_next = mock_bt.sent_reports[-1]
    assert rec_next.command.motor_power_reduction is None
    assert (rec_next.raw_bytes[4] & mpr_flag) == 0

    # Also test Eco OFF via update_power_guardian_config({"auto_eco_throttle_enabled": False})
    eng_eco.set_mock_input(battery_percent=15)
    eng_eco.tick(poll_game=False, now=13.0)
    assert mock_bt.sent_reports[-1].command.motor_power_reduction == 0x44
    eng_eco.update_power_guardian_config({"auto_eco_throttle_enabled": False})
    assert mock_bt.sent_reports[-1].command.motor_power_reduction == 0

    # --- Item #8: TOCTOU race in _commit_tick_overlays cannot re-enable disabled features ---
    from dualsense_bridge.core.power_guardian import PowerGuardianDecision

    eng_eco.update_power_guardian_config({"enabled": False})
    eng_eco.update_hardware_deck_config({"enabled": False})
    eng_eco.update_led_effects_config({"mode": "static"})
    stale_dec = PowerGuardianDecision(
        500.0, False, True, True, 0x44, LedBrightness.LOW, 0x1F, False, 10, "discharging"
    )
    eng_eco._fw2._commit_tick_overlays(stale_dec, MuteLedMode.ON, "battery", (255, 0, 0))
    base = OutputCommand()
    assert eng_eco._fw2.apply_output_overlays(base) is base

    # --- Item #9: MockDualSenseTransport in simulated BT mode never calls real BT disconnect ---
    bt_ops = _FakeBtDisconnectOps(succeed=True)
    eng_eco._fw2._bt_disconnect_ops = bt_ops
    mock_bt._info = DeviceInfo(
        path="mock://bt", vid=SONY_VID, pid=DUALSENSE_PID, product_name="Mock",
        connection_mode="mock", mac_address="AA:BB:CC:DD:EE:FF",
    )
    res_mock_bt = eng_eco.disconnect_bluetooth()
    assert res_mock_bt["ok"] is False and bt_ops.disconnected_addrs == []

    # --- Item #10: _cycle_profile_cb advances even when MANUAL_LAB is active ---
    eng_eco.apply_manual_command(OutputCommand(lightbar_rgb=(1, 2, 3)), label="manual_override")
    first_id = eng_eco._default_profile_id
    eng_eco._cycle_profile_cb()
    second_id = eng_eco._default_profile_id
    eng_eco._cycle_profile_cb()
    third_id = eng_eco._default_profile_id
    assert len({first_id, second_id, third_id}) >= 2

    # --- Item #13: build_engine_snapshot backwards-compat + NaN sanitization in FW2 blocks ---
    cache = SnapshotOutputCache()
    compat_snap = build_engine_snapshot(
        timestamp=1.0, cache=cache, device_info=mock_bt.device_info, connected=True, is_mock=True,
        latest_input=InputState(), resolved=eng_eco._arbiter.resolve(),
        arbitration_meta=eng_eco._policy.snapshot_meta(connection_mode="mock"),
        tx_count=0, last_raw_tx=b"", audio_snapshot={}, audio_trigger={}, telemetry={},
        recorder=eng_eco._recorder,
    )
    for key in ("hardware_deck", "power_guardian", "led_effects", "health_lab", "dsu"):
        assert key not in compat_snap
    nan_snap = build_engine_snapshot(
        timestamp=1.0, cache=cache, device_info=mock_bt.device_info, connected=True, is_mock=True,
        latest_input=InputState(), resolved=eng_eco._arbiter.resolve(),
        arbitration_meta=eng_eco._policy.snapshot_meta(connection_mode="mock"),
        tx_count=0, last_raw_tx=b"", audio_snapshot={}, audio_trigger={}, telemetry={},
        recorder=eng_eco._recorder,
        health_lab={"val": float("nan")}, dsu={"inf": float("inf")},
    )
    dumped = json.dumps(nan_snap, allow_nan=False)
    assert "NaN" not in dumped and "Infinity" not in dumped
    asyncio.run(eng_eco.stop())

    # --- Item #11: Synthetic Namespace(dsu_port=True) rejected with rc=2 ---
    bad_ns = argparse.Namespace(
        host="127.0.0.1", port=8765, udp_port=0, dsu_port=True,
        mock=True, wire_mode="usb", no_browser=True, tray=False, minimized=False,
    )
    assert cli._run_serve_cli(bad_ns) == 2

    # --- Item #6: _teardown_serve defers CancelledError & cancels tray_bg_tasks ---
    @allow_mock("WAIVER-020")
    async def _test_teardown_cancel() -> None:
        order: list[str] = []

        async def _cancel_runner() -> None:
            order.append("runner")
            raise asyncio.CancelledError

        runner = MagicMock()
        runner.cleanup = AsyncMock(side_effect=_cancel_runner)
        dsx = MagicMock()
        dsx.stop = AsyncMock(side_effect=lambda: order.append("dsx"))
        eng_m = MagicMock()
        eng_m.stop = AsyncMock(side_effect=lambda: order.append("engine"))
        tx_m = MagicMock()
        bg_task = asyncio.create_task(asyncio.sleep(10))
        with pytest.raises(asyncio.CancelledError):
            await cli._teardown_serve(
                runner, dsx, eng_m, tx_m, tray_bg_tasks={bg_task}
            )
        assert bg_task.cancelled()
        assert order == ["runner", "dsx", "engine"]

    asyncio.run(_test_teardown_cancel())

    # --- Items #12 & #13 REST edge cases: 10**400, NaN/Inf, bool-for-float, {}, level=null ---
    @allow_mock("WAIVER-020")
    async def _test_rest_edges() -> None:
        async with _open_fw2_server(tmp_path) as (client, engine, auth):
            # Overflow 10**400 -> HTTP 400 (not 500)
            r_ovf = await client.post(
                "/api/power-guardian/config",
                data=f'{{"idle_disarm_seconds": {10**400}}}'.encode(),
                headers={"Content-Type": "application/json", **auth},
            )
            assert r_ovf.status == 400
            # NaN / Inf / bool-for-float -> HTTP 400
            for raw in (
                b'{"brightness": NaN}',
                b'{"brightness": Infinity}',
                b'{"brightness": true}',
                b'{"action": "set_volume", "level": false}',
            ):
                route = (
                    "/api/hardware-deck/action" if b"action" in raw else "/api/led-effects/config"
                )
                r_bad = await client.post(
                    route, data=raw, headers={"Content-Type": "application/json", **auth}
                )
                assert r_bad.status == 400
            # Non-loopback host rejected inside Pydantic _validate_dsu_host -> 400
            r_host = await client.post(
                "/api/dsu/start", json={"host": "192.168.1.99", "port": 26761}, headers=auth
            )
            assert r_host.status == 400
            # toggle_mic_mute with explicit level=null -> 200
            r_null = await client.post(
                "/api/hardware-deck/action",
                json={"action": "toggle_mic_mute", "level": None},
                headers=auth,
            )
            assert r_null.status == 200
            # Empty {} DSU start uses defaults (mocked so we don't touch port 26760)
            with patch.object(
                engine, "start_dsu",
                new=AsyncMock(return_value={"running": True, "host": "127.0.0.1", "port": 26760}),
            ) as mock_dsu:
                r_def = await client.post("/api/dsu/start", json={}, headers=auth)
                assert r_def.status == 200
                mock_dsu.assert_awaited_once_with(host="127.0.0.1", port=26760)

    asyncio.run(_test_rest_edges())

    # FIX-07: huge int 10**400 must raise ValueError (never raw OverflowError)
    with pytest.raises(ValueError, match="float range"):
        _validate_level_opt(10**400)
    fw2_ovf = Fw2RuntimeCoordinator(MockAudioEndpointController())
    with pytest.raises(ValueError, match="float range"):
        fw2_ovf.execute_hardware_deck_action("set_volume", level=10**400)
