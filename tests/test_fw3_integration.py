"""Comprehensive Feature Wave 3 end-to-end integration, REST API, audio & AST test suite."""

from __future__ import annotations

import ast
import asyncio
import contextlib
import json
import pathlib
import re
import threading
import time
from collections.abc import AsyncIterator, Callable, Sequence
from typing import Any, cast
from unittest.mock import MagicMock, patch

import pytest
from aiohttp.test_utils import TestClient, TestServer
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.audio.live_stream import LiveAudioHapticsWorker
from dualsense_bridge.audio.process_loopback import (
    MIN_PROCESS_LOOPBACK_BUILD,
    ProcessCandidate,
    ProcessLoopbackUnsupportedError,
    Win32ProcessLoopbackCapture,
)
from dualsense_bridge.core._runtime._fw3_runtime import (
    Fw3RuntimeCoordinator,
    _MockProcessLoopbackCapture,
    _require_bool,
    _require_int_range,
    _resolve_os_build,
    _TrackedProcessCapture,
)
from dualsense_bridge.core._runtime._snapshot import SnapshotOutputCache, build_engine_snapshot
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameDetector, GameMetadata
from dualsense_bridge.mods.dsx_udp import DsxUdpServer
from dualsense_bridge.protocol.constants import DUALSENSE_EDGE_PID, DUALSENSE_PID, SONY_VID
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web.http_utils import CSRF_TOKEN_HEADER
from dualsense_bridge.web.routes_fw3 import (
    _reject_null_patch_fields,
    _strict_opt_float,
    _validate_detent_positions_opt,
)
from dualsense_bridge.web.server import create_web_app

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]

FW3_MUTATING_ROUTES: tuple[tuple[str, dict[str, Any]], ...] = (
    ("/api/audio/process-loopback", {"target_pid": None, "include_tree": True}),
    ("/api/trigger-detents/config", {"enabled": True}),
    ("/api/wiretap/config", {"enabled": True}),
    ("/api/wiretap/clear", {}),
    ("/api/controllers/scan", {}),
    ("/api/controllers/active-slot", {"slot_id": 0}),
    ("/api/controllers/slot-profile", {"slot_id": 0, "profile_id": "default"}),
    ("/api/audio/haptics", {"haptics_mode": "standard"}),
)


class _SilentCaptureSource:
    """Deterministic zero-amplitude stereo capture source for testing T4 VCM click injection."""

    def __init__(self, label: str = "Silent Test Capture", *, chunk: int = 256) -> None:
        self._label = label
        self._chunk = chunk
        self.opened = False
        self.closed = False
        self.reads = 0

    @property
    def endpoint_name(self) -> str:
        return self._label

    def open(self) -> None:
        self.opened = True

    @allow_mock("WAIVER-024")
    def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
        del timeout_ms
        if not self.opened:
            return []
        self.reads += 1
        time.sleep(0.003)
        return [(0.0, 0.0)] * self._chunk

    def close(self) -> None:
        self.opened = False
        self.closed = True


class _FakeSecondaryTransport:
    """Deterministic fake physical HID transport for T3 multi-pad integration tests."""

    def __init__(self, info: DeviceInfo) -> None:
        self._info = info
        self._connected = False
        self.open_count = 0
        self.close_count = 0
        self.sent_commands: list[OutputCommand] = []

    @property
    def device_info(self) -> DeviceInfo:
        return self._info

    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def raw_imu_calibration(self) -> bytes | None:
        return None

    def open(self) -> None:
        self._connected = True
        self.open_count += 1

    def close(self) -> None:
        self._connected = False
        self.close_count += 1

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        del timeout_ms
        return InputState(battery_percent=75, battery_status="discharging")

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        del max_drain
        return self.read_input(timeout_ms)

    def send_output(self, command: OutputCommand) -> bytes:
        if not self._connected:
            raise OSError("Secondary transport closed")
        self.sent_commands.append(command)
        if self._info.connection_mode == "bluetooth":
            return build_bt_output_report(command)
        return build_usb_output_report(command)


class _StaticProcessProbe:
    """Deterministic foreground exe probe for auto-yield tests."""

    def __init__(self, exe: str | None = None) -> None:
        self.exe = exe

    def get_foreground_exe(self) -> str | None:
        return self.exe


@contextlib.asynccontextmanager
async def _open_fw3_server(
    tmp_path: pathlib.Path,
    *,
    os_build: int = 22631,
    wire_mode: ConnectionMode = "usb",
    with_dsx: bool = True,
    multi_pad_enumerator: Callable[[], Sequence[DeviceInfo]] | None = None,
    multi_pad_transport_factory: Callable[[DeviceInfo], Any] | None = None,
    process_enumerator: Callable[..., Sequence[ProcessCandidate]] | None = None,
    process_capture_factory: Callable[..., Any] | None = None,
    platform_override: str | None = "win32",
) -> AsyncIterator[
    tuple[TestClient[Any, Any], DualSenseWorkbenchEngine, DsxUdpServer | None, dict[str, str]]
]:
    mock = MockDualSenseTransport(wire_mode=wire_mode)
    mock.open()
    engine = DualSenseWorkbenchEngine(
        mock,
        profile_dir=tmp_path / "profiles",
        os_build=os_build,
        explicit_mock=True,
        multi_pad_enumerator=multi_pad_enumerator,
        multi_pad_transport_factory=multi_pad_transport_factory,
    )
    if platform_override is not None or process_enumerator or process_capture_factory:
        engine._fw3 = Fw3RuntimeCoordinator(
            os_build=os_build,
            transport_factory=multi_pad_transport_factory,
            profile_lookup=lambda pid: engine._profiles.get(pid).to_output_command(),
            device_enumerator=multi_pad_enumerator,
            _platform=platform_override,
            _process_enumerator=process_enumerator,
            _process_capture_factory=process_capture_factory,
        )
        engine._live_haptics.set_vcm_post_mixer(engine._fw3.mix_detents_into_vcm)
        engine._sync_fw3_primary_slot(mock, engine._latest_input)
    dsx = DsxUdpServer(engine, port=0) if with_dsx else None
    app = create_web_app(engine, dsx_server=dsx)
    async with TestClient(TestServer(app)) as client:
        try:
            st_resp = await client.get("/api/state")
            assert st_resp.status == 200
            st_json = await st_resp.json()
            token = str(st_json["data"]["csrf_token"])
            yield client, engine, dsx, {CSRF_TOKEN_HEADER: token}
        finally:
            if dsx is not None:
                await dsx.stop()
            await engine.stop()


# ---------------------------------------------------------------------------
# 1. All 11 FW3 REST Endpoints + Extended /api/audio/haptics (Happy Path, Envelope)
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_fw3_all_11_rest_routes_and_t2_haptics_happy_path(tmp_path: pathlib.Path) -> None:
    fake_procs = [
        ProcessCandidate(pid=4242, exe_name="Cyberpunk2077.exe"),
        ProcessCandidate(pid=9001, exe_name="helldivers2.exe"),
    ]
    sec_dev = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#pad2",
        vid=SONY_VID,
        pid=DUALSENSE_PID,
        product_name="DualSense Secondary",
        connection_mode="usb",
        serial="SN-SEC-0001",
        mac_address="AA:BB:CC:DD:EE:02",
    )
    created_sec: list[_FakeSecondaryTransport] = []

    def _sec_factory(info: DeviceInfo) -> _FakeSecondaryTransport:
        tx = _FakeSecondaryTransport(info)
        created_sec.append(tx)
        return tx

    async def _run() -> None:
        async with _open_fw3_server(
            tmp_path,
            os_build=22631,
            multi_pad_enumerator=lambda: [sec_dev],
            multi_pad_transport_factory=_sec_factory,
            process_enumerator=lambda limit=128: fake_procs[:limit],
            process_capture_factory=lambda pid, include_tree=True, os_build=22631: (
                _SilentCaptureSource(f"PID {pid} tree={include_tree}")
            ),
        ) as (client, engine, _dsx, auth):
            # Initial /api/state contains all 4 FW3 snapshot blocks + safe defaults
            st = (await (await client.get("/api/state")).json())["data"]
            for key in ("process_loopback", "trigger_detents", "wiretap", "multi_pad"):
                assert key in st
            assert st["wiretap"]["enabled"] is False
            assert st["trigger_detents"]["enabled"] is False
            assert st["process_loopback"]["target_pid"] is None
            assert st["process_loopback"]["supported"] is True
            assert st["audio"]["haptics_config"]["haptics_mode"] == "standard"
            assert st["multi_pad"]["active_slot"] == 0

            # 1. GET /api/audio/processes
            r = await client.get("/api/audio/processes")
            assert r.status == 200
            body = await r.json()
            assert body["ok"] is True
            assert body["process_loopback"] == body["data"]["process_loopback"]
            assert body["processes"] == body["data"]["processes"]
            assert body["processes"] == [
                {"pid": 4242, "exe_name": "Cyberpunk2077.exe"},
                {"pid": 9001, "exe_name": "helldivers2.exe"},
            ]

            # 2. POST /api/audio/process-loopback (activate PID, then reset to None)
            r = await client.post(
                "/api/audio/process-loopback",
                json={"target_pid": 4242, "include_tree": False},
                headers=auth,
            )
            assert r.status == 200
            body = await r.json()
            assert body["process_loopback"] == body["data"]["process_loopback"]
            assert body["process_loopback"]["active"] is True
            assert body["process_loopback"]["target_pid"] == 4242
            assert body["process_loopback"]["target_exe"] == "Cyberpunk2077.exe"
            assert body["process_loopback"]["include_tree"] is False

            r_rst = await client.post(
                "/api/audio/process-loopback",
                json={"target_pid": None, "include_tree": True},
                headers=auth,
            )
            assert r_rst.status == 200
            pl = (await r_rst.json())["process_loopback"]
            assert pl["active"] is False and pl["target_pid"] is None and pl["target_exe"] == ""

            # 3. GET /api/trigger-detents
            r = await client.get("/api/trigger-detents")
            assert r.status == 200
            body = await r.json()
            assert body["trigger_detents"] == body["data"]["trigger_detents"]
            assert body["trigger_detents"]["enabled"] is False

            # 4. POST /api/trigger-detents/config
            r = await client.post(
                "/api/trigger-detents/config",
                json={
                    "enabled": True,
                    "detent_positions": [64, 144, 210],
                    "hysteresis": 10,
                    "strength": 0.8,
                    "pulse_ms": 14.0,
                    "pulse_hz": 200.0,
                    "fire_on_release": True,
                    "cooldown_ms": 20.0,
                },
                headers=auth,
            )
            assert r.status == 200
            body = await r.json()
            assert body["trigger_detents"] == body["data"]["trigger_detents"]
            assert body["trigger_detents"]["config"]["detent_positions"] == [64, 144, 210]
            assert body["trigger_detents"]["enabled"] is True

            # 5. POST /api/wiretap/config (enable)
            r = await client.post("/api/wiretap/config", json={"enabled": True}, headers=auth)
            assert r.status == 200
            body = await r.json()
            assert body["wiretap"] == body["data"]["wiretap"]
            assert body["wiretap"]["enabled"] is True

            # Trigger an output + DSX test packet so all 3 channels populate
            r_trig = await client.post(
                "/api/triggers",
                json={
                    "side": "right",
                    "trigger": {"mode": "weapon", "position": 2, "end_position": 5, "strength": 6},
                },
                headers=auth,
            )
            assert r_trig.status == 200
            r_dsx = await client.post(
                "/api/dsx/test",
                json={"instructions": [{"type": 2, "parameters": [0, 255, 64, 16]}]},
                headers=auth,
            )
            assert r_dsx.status == 200

            # 6. GET /api/wiretap/events (unfiltered + filtered)
            r = await client.get("/api/wiretap/events")
            assert r.status == 200
            body = await r.json()
            assert body["wiretap"] == body["data"]["wiretap"]
            assert body["events"] == body["data"]["events"]
            channels_seen = {ev["channel"] for ev in body["events"]}
            assert {"arbitration", "hid_diff", "dsx_packet"}.issubset(channels_seen)

            r_filt = await client.get("/api/wiretap/events?channel=dsx_packet&since_seq=0&limit=5")
            assert r_filt.status == 200
            filt_events = (await r_filt.json())["events"]
            assert len(filt_events) >= 1 and all(e["channel"] == "dsx_packet" for e in filt_events)

            # 7. POST /api/wiretap/clear
            seq_before_clear = body["wiretap"]["latest_seq"]
            r = await client.post("/api/wiretap/clear", json={}, headers=auth)
            assert r.status == 200
            body = await r.json()
            assert body["wiretap"] == body["data"]["wiretap"]
            assert body["wiretap"]["buffered_count"] == 0
            assert body["wiretap"]["latest_seq"] == seq_before_clear

            # 8. GET /api/controllers
            r = await client.get("/api/controllers")
            assert r.status == 200
            body = await r.json()
            assert body["multi_pad"] == body["data"]["multi_pad"]
            assert body["multi_pad"]["connected_count"] == 1

            # 9. POST /api/controllers/scan
            r = await client.post("/api/controllers/scan", json={}, headers=auth)
            assert r.status == 200
            body = await r.json()
            assert body["multi_pad"] == body["data"]["multi_pad"]
            assert body["multi_pad"]["connected_count"] == 2
            assert len(created_sec) == 1 and created_sec[0].is_connected

            # 10. POST /api/controllers/active-slot
            r = await client.post("/api/controllers/active-slot", json={"slot_id": 1}, headers=auth)
            assert r.status == 200
            body = await r.json()
            assert body["multi_pad"] == body["data"]["multi_pad"]
            assert body["multi_pad"]["active_slot"] == 1

            # 11. POST /api/controllers/slot-profile (Slot 0 and Slot 1)
            r0 = await client.post(
                "/api/controllers/slot-profile",
                json={"slot_id": 0, "profile_id": "fps_shooter"},
                headers=auth,
            )
            assert r0.status == 200
            b0 = await r0.json()
            assert b0["multi_pad"] == b0["data"]["multi_pad"]
            assert b0["slot"] == b0["data"]["slot"]
            assert b0["slot"]["slot_id"] == 0 and b0["slot"]["profile_id"] == "fps_shooter"

            r1 = await client.post(
                "/api/controllers/slot-profile",
                json={"slot_id": 1, "profile_id": "racing_sim"},
                headers=auth,
            )
            assert r1.status == 200
            b1 = await r1.json()
            assert b1["slot"]["slot_id"] == 1 and b1["slot"]["profile_id"] == "racing_sim"
            assert len(created_sec[0].sent_commands) >= 2

            # Extended POST /api/audio/haptics (T2 mode switch + omission preservation + burst)
            r_t2 = await client.post(
                "/api/audio/haptics",
                json={
                    "crossover_hz": 175.0,
                    "haptics_mode": "transient_center_duck",
                    "center_duck_strength": 0.85,
                    "transient_boost": 1.35,
                    "run_test_burst": True,
                },
                headers=auth,
            )
            assert r_t2.status == 200
            assert "burst" in (await r_t2.json())["data"]
            hc = (await (await client.get("/api/state")).json())["data"]["audio"]["haptics_config"]
            assert hc["haptics_mode"] == "transient_center_duck"
            assert hc["center_duck_strength"] == pytest.approx(0.85)
            assert hc["transient_boost"] == pytest.approx(1.35)

            # Subsequent call omitting T2 fields preserves T2 settings!
            r_t2_keep = await client.post(
                "/api/audio/haptics", json={"crossover_hz": 150.0}, headers=auth
            )
            assert r_t2_keep.status == 200
            hc2 = engine.get_snapshot()["audio"]["haptics_config"]
            assert hc2["crossover_hz"] == pytest.approx(150.0)
            assert hc2["haptics_mode"] == "transient_center_duck"
            assert hc2["center_duck_strength"] == pytest.approx(0.85)
            assert hc2["transient_boost"] == pytest.approx(1.35)

            # Zero-PII check across controllers & state
            dumped_mp = json.dumps(b1["multi_pad"])
            for secret in ("SN-SEC-0001", "AA:BB:CC:DD:EE:02", r"\\?\hid#vid_054c"):
                assert secret not in dumped_mp

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. Strict Validation, CSRF 403, Content-Type 415, 404, Query Params & 503
# ---------------------------------------------------------------------------


@pytest.mark.e2e
def test_fw3_rest_security_validation_query_404_and_503_matrix(tmp_path: pathlib.Path) -> None:
    @allow_mock("WAIVER-025")
    async def _run() -> None:
        async with _open_fw3_server(tmp_path, os_build=22631) as (client, engine, _dsx, auth):
            # CSRF 403 (missing + wrong) & Content-Type 415 on all mutating routes
            for route, payload in FW3_MUTATING_ROUTES:
                assert (await client.post(route, json=payload)).status == 403
                assert (
                    await client.post(
                        route, json=payload, headers={CSRF_TOKEN_HEADER: "wrong-csrf"}
                    )
                ).status == 403
                r_415 = await client.post(
                    route,
                    data=b"{}",
                    headers={"Content-Type": "text/plain", **auth},
                )
                assert r_415.status == 415, f"Expected 415 on {route}, got {r_415.status}"

            # 400 validation matrix (extra keys, nulls, bool-for-int/float, ranges, positions)
            bad_json_cases: tuple[tuple[str, Any], ...] = (
                ("/api/audio/process-loopback", {"target_pid": 0}),
                ("/api/audio/process-loopback", {"target_pid": True}),
                ("/api/audio/process-loopback", {"target_pid": 0x1_0000_0000}),
                ("/api/audio/process-loopback", {"include_tree": None}),
                ("/api/audio/process-loopback", {"include_tree": "yes"}),
                ("/api/audio/process-loopback", {"unknown": 1}),
                ("/api/trigger-detents/config", {"unknown": 1}),
                ("/api/trigger-detents/config", {"enabled": None}),
                ("/api/trigger-detents/config", {"enabled": 1}),
                ("/api/trigger-detents/config", {"detent_positions": None}),
                ("/api/trigger-detents/config", {"detent_positions": []}),
                ("/api/trigger-detents/config", {"detent_positions": [10]}),
                ("/api/trigger-detents/config", {"detent_positions": [250]}),
                ("/api/trigger-detents/config", {"detent_positions": [100, 105]}),
                ("/api/trigger-detents/config", {"detent_positions": [150, 90]}),
                ("/api/trigger-detents/config", {"detent_positions": [True, 150]}),
                ("/api/trigger-detents/config", {"detent_positions": "96,176"}),
                (
                    "/api/trigger-detents/config",
                    {"detent_positions": [20, 35, 50, 65, 80, 95, 110, 125, 140]},
                ),
                ("/api/trigger-detents/config", {"hysteresis": True}),
                ("/api/trigger-detents/config", {"hysteresis": 1}),
                ("/api/trigger-detents/config", {"strength": False}),
                ("/api/trigger-detents/config", {"strength": 2.0}),
                ("/api/trigger-detents/config", {"pulse_ms": "12"}),
                ("/api/trigger-detents/config", {"pulse_hz": 500.0}),
                ("/api/trigger-detents/config", {"cooldown_ms": 5.0}),
                ("/api/wiretap/config", {}),
                ("/api/wiretap/config", {"enabled": None}),
                ("/api/wiretap/config", {"enabled": "true"}),
                ("/api/wiretap/config", {"enabled": True, "extra": 1}),
                ("/api/wiretap/clear", {"force": True}),
                ("/api/controllers/scan", {"extra": True}),
                ("/api/controllers/active-slot", {"slot_id": True}),
                ("/api/controllers/active-slot", {"slot_id": -1}),
                ("/api/controllers/active-slot", {"slot_id": 4}),
                ("/api/controllers/active-slot", {"slot_id": 0, "extra": 1}),
                ("/api/controllers/slot-profile", {"slot_id": True, "profile_id": "default"}),
                ("/api/controllers/slot-profile", {"slot_id": 4, "profile_id": "default"}),
                ("/api/controllers/slot-profile", {"slot_id": 0, "profile_id": "   "}),
                ("/api/controllers/slot-profile", {"slot_id": 0, "profile_id": "bad\x00id"}),
                ("/api/controllers/slot-profile", {"slot_id": 0, "profile_id": "default", "x": 1}),
                ("/api/audio/haptics", {"haptics_mode": None}),
                ("/api/audio/haptics", {"center_duck_strength": None}),
                ("/api/audio/haptics", {"transient_boost": None}),
                ("/api/audio/haptics", {"haptics_mode": "turbo_bogus"}),
                ("/api/audio/haptics", {"center_duck_strength": True}),
                ("/api/audio/haptics", {"center_duck_strength": 1.5}),
                ("/api/audio/haptics", {"transient_boost": False}),
                ("/api/audio/haptics", {"transient_boost": 2.5}),
                ("/api/audio/haptics", {"transient_boost": "0.5"}),
            )
            for route, payload in bad_json_cases:
                r = await client.post(route, json=payload, headers=auth)
                assert r.status == 400, f"Expected 400 on {route} with {payload!r}, got {r.status}"
                assert (await r.json())["ok"] is False

            # OverflowError (10**400), non-dict JSON body [], and non-finite NaN -> 400
            big = 10**400
            raw_400_cases: tuple[tuple[str, bytes], ...] = (
                ("/api/trigger-detents/config", f'{{"strength": {big}}}'.encode()),
                ("/api/trigger-detents/config", f'{{"pulse_ms": {big}}}'.encode()),
                ("/api/trigger-detents/config", f'{{"pulse_hz": {big}}}'.encode()),
                ("/api/trigger-detents/config", f'{{"cooldown_ms": {big}}}'.encode()),
                ("/api/trigger-detents/config", f'{{"detent_positions": [{big}]}}'.encode()),
                ("/api/trigger-detents/config", b"[]"),
                ("/api/trigger-detents/config", b'{"strength": NaN}'),
                ("/api/audio/haptics", f'{{"crossover_hz": {big}}}'.encode()),
                ("/api/audio/haptics", f'{{"haptics_gain": {big}}}'.encode()),
                ("/api/audio/haptics", f'{{"rumble_vcm_gain": {big}}}'.encode()),
                ("/api/audio/haptics", f'{{"center_duck_strength": {big}}}'.encode()),
                ("/api/audio/haptics", f'{{"transient_boost": {big}}}'.encode()),
                ("/api/audio/mic-dsp", f'{{"hpf_cutoff_hz": {big}}}'.encode()),
                ("/api/audio/mic-dsp", f'{{"open_threshold_db": {big}}}'.encode()),
                ("/api/audio/mic-dsp", f'{{"close_threshold_db": {big}}}'.encode()),
                ("/api/audio/mic-dsp", f'{{"closed_floor_db": {big}}}'.encode()),
                ("/api/audio/mic-dsp", f'{{"boost_db": {big}}}'.encode()),
                ("/api/telemetry/simulate", f'{{"speed_kmh": {big}}}'.encode()),
                ("/api/audio/process-loopback", f'{{"target_pid": {big}}}'.encode()),
                ("/api/controllers/active-slot", f'{{"slot_id": {big}}}'.encode()),
                (
                    "/api/controllers/slot-profile",
                    f'{{"slot_id": {big}, "profile_id": "default"}}'.encode(),
                ),
            )
            for route, raw in raw_400_cases:
                r = await client.post(
                    route, data=raw, headers={"Content-Type": "application/json", **auth}
                )
                assert r.status == 400, f"Expected 400 on {route} raw={raw[:40]!r}"

            # Extra slot-profile adversarial inputs (-1, "0", bidi, path traversal, CON) -> 400
            for bad_sp in (
                {"slot_id": -1, "profile_id": "default"},
                {"slot_id": "0", "profile_id": "default"},
                {"slot_id": 0, "profile_id": "\u202eevil"},
                {"slot_id": 0, "profile_id": "../evil"},
                {"slot_id": 0, "profile_id": "CON"},
            ):
                r_sp = await client.post("/api/controllers/slot-profile", json=bad_sp, headers=auth)
                assert r_sp.status == 400, f"Expected 400 for slot-profile {bad_sp!r}"

            # HTTP 413 Payload Too Large on FW3 routes (> 512 KiB)
            oversized = b'{"enabled":true,"pad":"' + (b"a" * 520_000) + b'"}'
            for route_413 in ("/api/trigger-detents/config", "/api/controllers/slot-profile"):
                r_413 = await client.post(
                    route_413, data=oversized, headers={"Content-Type": "application/json", **auth}
                )
                assert r_413.status == 413, f"Expected 413 on {route_413}, got {r_413.status}"

            # Strict query parameter validation on GET /api/wiretap/events
            bad_queries = (
                "?foo=bar",
                "?channel=hid_diff&channel=arbitration",
                "?limit=5&limit=10",
                "?channel=invalid",
                "?channel=",
                "?since_seq=-1",
                "?since_seq=+1",
                "?since_seq=abc",
                "?since_seq=",
                "?since_seq=%D9%A5",
                "?since_seq=%200%20",
                f"?since_seq={'9' * 5000}",
                "?limit=0",
                "?limit=201",
                "?limit=abc",
                "?limit=-5",
                "?limit=%D9%A1%D9%A2",
                "?limit=%C2%B2",
                "?limit=%2010%20",
                f"?limit={'9' * 5000}",
            )
            for qs in bad_queries:
                r_q = await client.get(f"/api/wiretap/events{qs}")
                assert r_q.status == 400, f"Expected 400 for query {qs[:32]!r}, got {r_q.status}"

            # Positive since_seq > 0 cursor pagination on GET /api/wiretap/events
            r_wt_on = await client.post("/api/wiretap/config", json={"enabled": True}, headers=auth)
            assert r_wt_on.status == 200
            for idx in range(3):
                engine.apply_manual_command(
                    OutputCommand(lightbar_rgb=(idx, 10, 20)), label=f"page_{idx}"
                )
            ev_all = (await (await client.get("/api/wiretap/events?limit=100")).json())["events"]
            assert len(ev_all) >= 3
            cursor_seq = ev_all[0]["seq"]
            ev_page = (
                await (
                    await client.get(f"/api/wiretap/events?since_seq={cursor_seq}&limit=2")
                ).json()
            )["events"]
            assert 1 <= len(ev_page) <= 2
            assert all(ev["seq"] > cursor_seq for ev in ev_page)
            r_wt_off = await client.post(
                "/api/wiretap/config", json={"enabled": False}, headers=auth
            )
            assert r_wt_off.status == 200

            # Unknown profile -> 404 on both slot 0 and secondary slot 1
            for sid in (0, 1):
                r_404 = await client.post(
                    "/api/controllers/slot-profile",
                    json={"slot_id": sid, "profile_id": "nonexistent_profile_xyz"},
                    headers=auth,
                )
                assert r_404.status == 404

            # 503 error mapping & host-path sanitization across all FW3 + haptics handlers
            secret_err = RuntimeError(r"Device fault in C:\Users\AliceSecret\hidden.dat")
            fault_targets: tuple[tuple[str, str, str, dict[str, Any] | None], ...] = (
                ("GET", "/api/audio/processes", "list_audio_processes", None),
                (
                    "POST", "/api/audio/process-loopback",
                    "configure_process_loopback", {"target_pid": None},
                ),
                (
                    "POST", "/api/trigger-detents/config",
                    "update_trigger_detents_config", {"enabled": True},
                ),
                ("GET", "/api/wiretap/events", "get_wiretap_events", None),
                ("POST", "/api/wiretap/config", "set_wiretap_enabled", {"enabled": True}),
                ("POST", "/api/wiretap/clear", "clear_wiretap", {}),
                ("POST", "/api/controllers/scan", "scan_controllers", {}),
                (
                    "POST", "/api/controllers/active-slot",
                    "set_active_controller_slot", {"slot_id": 0},
                ),
                (
                    "POST", "/api/controllers/slot-profile",
                    "select_controller_slot_profile", {"slot_id": 0, "profile_id": "default"},
                ),
                (
                    "POST", "/api/audio/haptics",
                    "update_haptics_config", {"haptics_mode": "standard"},
                ),
            )
            for method, route, attr, body in fault_targets:
                with patch.object(engine, attr, new=MagicMock(side_effect=secret_err)):
                    resp = (
                        await client.get(route)
                        if method == "GET"
                        else await client.post(route, json=body, headers=auth)
                    )
                assert resp.status == 503, f"Expected 503 on {method} {route}, got {resp.status}"
                txt = await resp.text()
                assert "AliceSecret" not in txt and "hidden.dat" not in txt

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. F7 Process Loopback: Win10 Rejection, Win11 Live Hot-Switch & Unit Edges
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_f7_win10_rejection_and_win11_live_capture_hot_switch(tmp_path: pathlib.Path) -> None:
    async def _run() -> None:
        # 1. Win10 build 19045 (< 20348) rejects target_pid with HTTP 400 & preserves state
        async with _open_fw3_server(
            tmp_path / "win10", os_build=19045, platform_override="win32"
        ) as (client, engine, _dsx, auth):
            st = engine.get_process_loopback_status()
            assert st["supported"] is False and st["os_build"] == 19045
            assert st["min_build"] == MIN_PROCESS_LOOPBACK_BUILD and st["active"] is False

            r_bad = await client.post(
                "/api/audio/process-loopback",
                json={"target_pid": 1234, "include_tree": True},
                headers=auth,
            )
            assert r_bad.status == 400
            assert "20348" in (await r_bad.json())["error"]
            assert engine.get_process_loopback_status()["target_pid"] is None

            # Resetting target_pid=None still succeeds cleanly on Win10!
            r_ok = await client.post(
                "/api/audio/process-loopback",
                json={"target_pid": None, "include_tree": False},
                headers=auth,
            )
            assert r_ok.status == 200
            assert (await r_ok.json())["process_loopback"]["include_tree"] is False

        # 2. Non-Windows platform rejects target_pid with 400
        async with _open_fw3_server(
            tmp_path / "linux", os_build=22631, platform_override="linux"
        ) as (client, _engine, _dsx, auth):
            r_lin = await client.post(
                "/api/audio/process-loopback", json={"target_pid": 555}, headers=auth
            )
            assert r_lin.status == 400

        # 3. Win11 >=20348 live worker capture factory hot-switch + reset
        caps_opened: list[str] = []

        def _make_proc_cap(pid: int, include_tree: bool = True, os_build: int = 22631) -> Any:
            del os_build
            label = f"ProcessCap PID={pid} tree={include_tree}"
            caps_opened.append(label)
            return _SilentCaptureSource(label)

        async with _open_fw3_server(
            tmp_path / "win11",
            os_build=22631,
            platform_override="win32",
            process_enumerator=lambda limit=128: [ProcessCandidate(pid=7777, exe_name="game.exe")],
            process_capture_factory=_make_proc_cap,
        ) as (client, engine, _dsx, auth):
            engine.start_live_haptics("mock")
            deadline = time.monotonic() + 2.0
            while not engine.get_live_haptics_status().capture_endpoint:
                assert time.monotonic() < deadline
                await asyncio.sleep(0.01)
            assert "Mock System Loopback" in engine.get_live_haptics_status().capture_endpoint

            # Hot-switch capture factory to PID 7777 while worker is running
            r = await client.post(
                "/api/audio/process-loopback",
                json={"target_pid": 7777, "include_tree": True},
                headers=auth,
            )
            assert r.status == 200
            deadline = time.monotonic() + 2.0
            while "ProcessCap PID=7777" not in engine.get_live_haptics_status().capture_endpoint:
                assert time.monotonic() < deadline
                await asyncio.sleep(0.01)
            assert caps_opened and "ProcessCap PID=7777 tree=True" in caps_opened[0]

            # Reset to None -> switches back to Mock System Loopback
            r_back = await client.post(
                "/api/audio/process-loopback", json={"target_pid": None}, headers=auth
            )
            assert r_back.status == 200
            deadline = time.monotonic() + 2.0
            while "Mock System Loopback" not in engine.get_live_haptics_status().capture_endpoint:
                assert time.monotonic() < deadline
                await asyncio.sleep(0.01)
            engine.stop_live_haptics()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. F8 Wiretap End-to-End (Arbitration, HID Diff, DSX UDP, Yield & Zero-PII)
# ---------------------------------------------------------------------------


@pytest.mark.integration
def test_f8_wiretap_disabled_noop_dsx_yield_and_zero_pii(tmp_path: pathlib.Path) -> None:
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    probe = _StaticProcessProbe(None)
    native_game = GameMetadata(
        exe_names=("nativegame.exe",),
        title="Native USB Title",
        profile_id="fps_shooter",
        native_dualsense_usb=True,
        native_dualsense_bt=False,
        notes="test",
        game_id="native_usb_title",
        passthrough_mode="native_usb_yield",
    )
    detector = GameDetector(catalog=(native_game,), probe=probe)
    engine = DualSenseWorkbenchEngine(
        mock,
        profile_dir=tmp_path / "wt_p",
        game_detector=detector,
        os_build=22631,
        explicit_mock=True,
    )
    dsx = DsxUdpServer(engine, port=0, max_packets_per_sec=10.0, burst_capacity=4)
    dsx.set_wiretap_callback(engine.record_dsx_wiretap_packet)

    # Disabled by default -> O(1) no-op everywhere
    engine.apply_trigger("left", TriggerEffect(mode="feedback", position=2, strength=4))
    assert (
        engine._fw3.record_arbitration_state(
            engine._arbiter.resolve(), OutputCommand(), yield_active=False
        )
        is None
    )
    engine._record_yield_wiretap()
    dsx.handle_datagram(
        json.dumps({"instructions": [{"type": 2, "parameters": [0, 10, 20, 30]}]}).encode(),
        ("127.0.0.1", 50000),
    )
    assert engine.get_wiretap_status()["buffered_count"] == 0
    assert engine.get_wiretap_events() == []

    # Enable wiretap -> capture arbitration + hid_diff + DSX valid/blocked/malformed/non-loopback/RL
    assert engine.set_wiretap_enabled(True)["enabled"] is True
    engine.apply_manual_command(OutputCommand(lightbar_rgb=(12, 34, 56)), label="wt_manual")
    engine.set_connection_policy(simulated_connection_mode="usb")

    # DSX valid + blocked dangerous opcode 0xFC + invalid JSON + non-loopback + rate-limited
    dsx.handle_datagram(
        json.dumps({"instructions": [{"type": 2, "parameters": [0, 99, 88, 77]}]}).encode(),
        ("127.0.0.1", 50001),
    )
    dsx.handle_datagram(
        json.dumps(
            {"instructions": [{"type": 1, "parameters": [0, 2, 12, 0xFE]}]}
        ).encode(),
        ("127.0.0.1", 50002),
    )
    dsx.handle_datagram(b"{not valid json", ("127.0.0.1", 50003))
    dsx.handle_datagram(b'{"instructions":[]}', ("192.168.1.55", 9999))
    # Burst cap 3 is exhausted now -> next loopback datagram is rate-limited
    dsx.handle_datagram(b'{"instructions":[]}', ("127.0.0.1", 50004))

    # Enter yield via foreground game detection -> wiretap captures yield_active=True!
    probe.exe = "nativegame.exe"
    engine.tick(poll_game=True, now=50.0)
    assert engine.is_yielding_hid is True

    # Also test yield wiretap via toggle_direct_hid_yield_game & set_connection_policy
    engine.set_connection_policy(simulated_connection_mode="bluetooth", now=51.0)
    assert engine.is_yielding_hid is False
    engine.toggle_direct_hid_yield_game("native_usb_title", True)
    assert engine.is_yielding_hid is True
    engine.toggle_direct_hid_yield_game("native_usb_title", False)
    assert engine.is_yielding_hid is False
    engine.set_connection_policy(simulated_connection_mode="usb", now=52.0)
    assert engine.is_yielding_hid is True

    all_events = engine.get_wiretap_events(limit=100)
    seqs = [ev["seq"] for ev in all_events]
    assert seqs == sorted(seqs) and len(seqs) == len(set(seqs))
    arb_events = engine.get_wiretap_events(channel="arbitration")
    hid_events = engine.get_wiretap_events(channel="hid_diff")
    dsx_events = engine.get_wiretap_events(channel="dsx_packet")
    assert any(ev["details"]["yield_active"] is True for ev in arb_events)
    assert len(hid_events) >= 1
    dsx_notes = [ev["details"]["note"] for ev in dsx_events]
    assert "non_loopback_rejected" in dsx_notes
    assert "rate_limited" in dsx_notes
    assert any("blocked_opcodes=" in n for n in dsx_notes)
    assert "packet_errors" in dsx_notes

    # Zero-PII verification across ALL wiretap events
    dumped = json.dumps(all_events)
    for forbidden in ("192.168.1.55", "127.0.0.1", "not valid json"):
        assert forbidden not in dumped

    # Callback exception suppression & invalid callback validation
    with pytest.raises(TypeError):
        DsxUdpServer(engine, on_packet_recorded=cast(Any, "bad"))
    with pytest.raises(TypeError):
        DsxUdpServer(engine, is_enabled=cast(Any, "bad"))
    with pytest.raises(TypeError):
        dsx.set_wiretap_callback(cast(Any, 123))
    with pytest.raises(TypeError):
        dsx.set_wiretap_callback(None, is_enabled=cast(Any, 456))
    dsx.set_wiretap_callback(lambda **_kw: (_ for _ in ()).throw(RuntimeError("cb boom")))
    dsx.handle_datagram(b'{"instructions":[]}', ("192.168.1.55", 9999))  # must not raise

    # Clear & disable
    cleared = engine.clear_wiretap()
    assert cleared["buffered_count"] == 0 and cleared["latest_seq"] >= seqs[-1]
    assert engine.set_wiretap_enabled(False)["enabled"] is False
    asyncio.run(engine.stop())


# ---------------------------------------------------------------------------
# 5. T4 Trigger VCM Micro-Detents End-to-End (VCM Injection, Yield & Reset)
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-024")
@pytest.mark.integration
def test_t4_trigger_detents_live_vcm_injection_yield_and_transport_reset(
    tmp_path: pathlib.Path,
) -> None:
    silent_cap = _SilentCaptureSource("Silent Detent Cap", chunk=256)
    worker = LiveAudioHapticsWorker(capture_factory=lambda: silent_cap)
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    engine = DualSenseWorkbenchEngine(
        mock, profile_dir=tmp_path / "t4_p", live_haptics=worker, explicit_mock=True
    )

    # Validate worker setter type checks
    with pytest.raises(TypeError):
        LiveAudioHapticsWorker(vcm_post_mixer=cast(Any, "bad"))
    with pytest.raises(TypeError):
        worker.set_vcm_post_mixer(cast(Any, 123))
    with pytest.raises(TypeError):
        worker.set_capture_factory(cast(Any, 456))

    # Enable detents & start silent live worker
    engine.update_trigger_detents_config(
        {"enabled": True, "detent_positions": [96, 176], "strength": 0.9, "pulse_ms": 25.0}
    )
    engine.start_live_haptics("mock")
    try:
        # Baseline with triggers at 0 -> silent VCM
        engine.set_mock_input(l2=0, r2=0)
        engine.tick(poll_game=False, now=10.0)
        time.sleep(0.03)
        st0 = engine.get_live_haptics_status()
        assert st0.running is True and st0.peak_left == 0.0 and st0.peak_right == 0.0

        # Pull L2 across detent 96 -> left VCM click injected into live stream!
        engine.set_mock_input(l2=120, r2=0)
        engine.tick(poll_game=False, now=10.05)
        assert engine.get_trigger_detents_status()["left_clicks"] >= 1
        deadline = time.monotonic() + 1.5
        seen_left_peak = 0.0
        while time.monotonic() < deadline:
            seen_left_peak = max(seen_left_peak, engine.get_live_haptics_status().peak_left)
            if seen_left_peak > 0.05:
                break
            time.sleep(0.004)
        assert seen_left_peak > 0.05

        # Pull R2 across 176 while firing pulse -> auto-yield immediately clears active pulses!
        engine.set_mock_input(l2=120, r2=200)
        engine.tick(poll_game=False, now=10.10)
        assert engine.get_trigger_detents_status()["right_clicks"] >= 1
        engine._yield_active = True
        st_yield = engine.get_trigger_detents_status()
        assert st_yield["active_left_pulses"] == 0 and st_yield["active_right_pulses"] == 0
        # Ingest during yield stays reset and returns None
        assert engine._fw3.ingest_trigger_input(InputState(l2=255), yield_active=True) is None
        engine._yield_active = False

        # Transport swap resets detent pulses cleanly
        engine.set_mock_input(l2=200, r2=0)
        engine.tick(poll_game=False, now=10.20)
        new_mock = MockDualSenseTransport(wire_mode="usb")
        new_mock.open()
        engine._swap_transport(new_mock)
        st_swap = engine.get_trigger_detents_status()
        assert st_swap["active_left_pulses"] == 0 and st_swap["left_clicks"] == 0
    finally:
        engine.stop_live_haptics()
        asyncio.run(engine.stop())


# ---------------------------------------------------------------------------
# 6. T3 Multi-Controller Hub: BT Warning, Yield Release, Mid-Scan Race & Stop
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-025")
@pytest.mark.integration
def test_t3_multi_pad_bt_warning_yield_race_and_stop_cleanup(tmp_path: pathlib.Path) -> None:
    # 1. Mock mode WITHOUT custom enumerator never touches OS HID handles
    mock0 = MockDualSenseTransport(wire_mode="usb")
    mock0.open()
    eng_mock = DualSenseWorkbenchEngine(mock0, profile_dir=tmp_path / "mp_mock", explicit_mock=True)
    with patch(
        "dualsense_bridge.core._runtime._fw3_runtime.enumerate_dualsense_hid_devices"
    ) as mock_enum:
        st_m = eng_mock.scan_controllers()
        mock_enum.assert_not_called()
    assert st_m["connected_count"] == 1
    asyncio.run(eng_mock.stop())

    # 2. Multiple BT controllers -> BT bandwidth warning + yield + stop() & CancelledError cleanup
    bt_primary = _FakeSecondaryTransport(
        DeviceInfo(
            path=r"\\?\hid#vid_054c&pid_0ce6#bt_p0",
            vid=SONY_VID, pid=DUALSENSE_PID, product_name="DualSense BT 0",
            connection_mode="bluetooth", mac_address="11:22:33:44:55:00",
        )
    )
    bt_primary.open()
    bt_sec1 = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0df2#bt_p1",
        vid=SONY_VID, pid=DUALSENSE_EDGE_PID, product_name="DualSense Edge BT 1",
        connection_mode="bluetooth", serial="SN-BT-1", mac_address="11:22:33:44:55:01",
    )
    opened_sec: list[_FakeSecondaryTransport] = []

    def _mk_tx(info: DeviceInfo) -> _FakeSecondaryTransport:
        tx = _FakeSecondaryTransport(info)
        opened_sec.append(tx)
        return tx

    eng = DualSenseWorkbenchEngine(
        bt_primary,
        profile_dir=tmp_path / "mp_bt",
        multi_pad_enumerator=lambda: [bt_primary.device_info, bt_sec1],
        multi_pad_transport_factory=_mk_tx,
    )
    st = eng.scan_controllers()
    assert st["connected_count"] == 2 and st["bt_connected_count"] == 2
    assert st["bt_bandwidth_warning"] is True and "Bluetooth" in st["bt_bandwidth_advisory"]
    assert len(opened_sec) == 1 and opened_sec[0].is_connected

    # Auto-yield immediately releases secondary HID handles
    eng._yield_active = True
    assert opened_sec[0].is_connected is False and opened_sec[0].close_count == 1
    # Scanning while yielded returns only Slot 0 connected
    st_y = eng.scan_controllers()
    assert st_y["connected_count"] == 1
    eng._yield_active = False

    # Mid-scan yield race: if yield flips True during enumeration, ZERO open/send calls happen!
    def _racing_enum() -> list[DeviceInfo]:
        eng._policy.force_set_yield_active(True)
        return [bt_primary.device_info, bt_sec1]

    opened_before = len(opened_sec)
    opens_before = sum(tx.open_count for tx in opened_sec)
    sends_before = sum(len(tx.sent_commands) for tx in opened_sec)
    eng._fw3._device_enumerator = _racing_enum
    st_race = eng.scan_controllers()
    assert st_race["connected_count"] == 1
    assert len(opened_sec) == opened_before
    assert sum(tx.open_count for tx in opened_sec) == opens_before
    assert sum(len(tx.sent_commands) for tx in opened_sec) == sends_before
    assert all(not tx.is_connected for tx in opened_sec)
    eng._policy.force_set_yield_active(False)

    # Disconnected primary transport still scans cleanly with empty primary_device_path
    eng._fw3._device_enumerator = lambda: [bt_primary.device_info, bt_sec1]
    bt_primary.close()
    assert eng.scan_controllers()["connected_count"] >= 1
    bt_primary.open()

    # Re-scan cleanly, then verify stop() closes secondary handles even under CancelledError!
    eng._fw3._device_enumerator = lambda: [bt_primary.device_info, bt_sec1]
    assert eng.scan_controllers()["connected_count"] == 2
    active_sec = [tx for tx in opened_sec if tx.is_connected]
    assert len(active_sec) == 1 and active_sec[0].device_info.path == bt_sec1.path

    @allow_mock("WAIVER-025")
    async def _stop_with_cancel() -> None:
        with patch(
            "dualsense_bridge.core._runtime._hid_async.stop_engine_lifecycle",
            side_effect=asyncio.CancelledError,
        ), pytest.raises(asyncio.CancelledError):
            await eng.stop()

    asyncio.run(_stop_with_cancel())
    assert all(not tx.is_connected for tx in opened_sec)

    # FIX-04: Hot-plug primary promotion of an existing secondary pad immediately evicts Slot 1!
    bt_primary.open()
    eng._fw3._device_enumerator = lambda: [bt_primary.device_info, bt_sec1]
    assert eng.scan_controllers()["connected_count"] == 2
    sec_handles = [
        tx for tx in opened_sec if tx.is_connected and tx.device_info.path == bt_sec1.path
    ]
    assert len(sec_handles) == 1

    promoted_primary = _FakeSecondaryTransport(bt_sec1)
    promoted_primary.open()
    eng._swap_transport(promoted_primary)
    assert sec_handles[0].is_connected is False
    st_promoted = eng.get_multi_pad_status()
    assert st_promoted["connected_count"] == 1
    assert st_promoted["slots"][0]["connected"] is True
    assert st_promoted["slots"][1]["connected"] is False
    assert st_promoted["slots"][1]["device_key"] == ""
    asyncio.run(eng.stop())


# ---------------------------------------------------------------------------
# 7. Round 1 Audit Regressions: F7 Errors/Mock/Concurrency, Live Audio, DSX, Yield & Slot 0
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-024", "WAIVER-025")
@pytest.mark.integration
def test_fw3_round1_f7_errors_mock_zero_com_and_concurrency(tmp_path: pathlib.Path) -> None:
    # 1. --mock mode on Win11 uses _MockProcessLoopbackCapture with ZERO Win32 COM calls
    mock0 = MockDualSenseTransport(wire_mode="usb")
    mock0.open()
    eng_mock = DualSenseWorkbenchEngine(
        mock0, profile_dir=tmp_path / "f7_mock", os_build=22631, explicit_mock=True
    )
    eng_mock._fw3._platform = "win32"
    eng_mock._fw3._process_loopback_supported = True
    try:
        with patch(
            "dualsense_bridge.audio.process_loopback.Win32ProcessLoopbackCapture",
            side_effect=AssertionError("Win32 COM must never be instantiated in --mock mode"),
        ):
            st_pl = eng_mock.configure_process_loopback(4242, include_tree=True)
            assert st_pl["active"] is True and st_pl["target_pid"] == 4242
            eng_mock.start_live_haptics("mock")
            deadline = time.monotonic() + 2.0
            while (
                eng_mock.get_live_haptics_status().capture_endpoint
                != "Mock Process Loopback (PID 4242)"
            ):
                assert time.monotonic() < deadline
                time.sleep(0.01)
    finally:
        eng_mock.stop_live_haptics()
        asyncio.run(eng_mock.stop())

    # 2. F7 open() failure -> scrubbed last_error & active=False; recovery -> cleared & active=True
    open_attempts = 0
    read_should_fail = False

    class _FlakyProcessCap:
        @property
        def endpoint_name(self) -> str:
            return "Flaky Process Cap"

        def open(self) -> None:
            nonlocal open_attempts
            open_attempts += 1
            if open_attempts == 1:
                raise OSError(
                    r"AUDCLNT_E_DEVICE_INVALIDATED C:\Users\AliceSecret\x.dll MAC AA:BB:CC:DD:EE:FF"
                )

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            del timeout_ms
            if read_should_fail:
                raise RuntimeError(r"read fault C:\Users\BobSecret\priv.dat")
            return [(0.0, 0.0)] * 64

        def close(self) -> None:
            return None

    fw3_err = Fw3RuntimeCoordinator(
        os_build=22631,
        _platform="win32",
        _process_capture_factory=lambda pid, include_tree=True, os_build=22631: _FlakyProcessCap(),
    )
    _, fac1 = fw3_err.configure_process_loopback(5555)
    assert fac1 is not None
    cap1 = fac1()
    with pytest.raises(OSError):
        cap1.open()
    st_fail = fw3_err.get_process_loopback_status()
    assert st_fail["active"] is False and st_fail["last_error"] is not None
    assert "AliceSecret" not in st_fail["last_error"]
    assert "AA:BB:CC:DD:EE:FF" not in st_fail["last_error"]

    # Recovery: second open() succeeds -> clears last_error & active becomes True
    cap1.open()
    st_rec = fw3_err.get_process_loopback_status()
    assert st_rec["active"] is True and st_rec["last_error"] is None

    # read_stereo_frames() error -> records scrubbed last_error & active=False
    read_should_fail = True
    with pytest.raises(RuntimeError):
        cap1.read_stereo_frames()
    st_rf = fw3_err.get_process_loopback_status()
    assert st_rf["active"] is False and st_rf["last_error"] is not None
    assert "BobSecret" not in st_rf["last_error"]

    # Stale-generation guard: after reset (gen increments), old capture error is ignored!
    fw3_err.configure_process_loopback(None)
    assert fw3_err.get_process_loopback_status()["last_error"] is None
    with pytest.raises(RuntimeError):
        cap1.read_stereo_frames()
    assert fw3_err.get_process_loopback_status()["last_error"] is None

    # Constructor failure inside custom factory records scrubbed last_error
    fw3_ctor = Fw3RuntimeCoordinator(
        os_build=22631,
        _platform="win32",
        _process_capture_factory=lambda *a, **k: (_ for _ in ()).throw(
            RuntimeError(r"ctor err C:\Users\EveSecret\bad.bin")
        ),
    )
    _, fac_ctor = fw3_ctor.configure_process_loopback(8888)
    assert fac_ctor is not None
    with pytest.raises(RuntimeError):
        fac_ctor()
    st_ctor = fw3_ctor.get_process_loopback_status()
    assert st_ctor["active"] is False and st_ctor["last_error"] is not None
    assert "EveSecret" not in st_ctor["last_error"]

    # Direct _MockProcessLoopbackCapture label check
    mp = _MockProcessLoopbackCapture(9009)
    assert mp.endpoint_name == "Mock Process Loopback (PID 9009)"

    # 3. Concurrent configure_process_loopback serialization (zero state/factory desync)
    applied_fac: list[Callable[[], Any] | None] = [None]
    fw3_conc = Fw3RuntimeCoordinator(
        os_build=22631,
        _platform="win32",
        _process_capture_factory=lambda pid, include_tree=True, os_build=22631: (
            _SilentCaptureSource(f"PID {pid}")
        ),
    )

    @allow_mock("WAIVER-024")
    def _slow_apply(fac: Callable[[], Any] | None) -> None:
        time.sleep(0.002)
        applied_fac[0] = fac

    errors: list[BaseException] = []

    def _worker(pid_val: int | None) -> None:
        try:
            for _ in range(10):
                fw3_conc.configure_process_loopback(pid_val, apply_factory_cb=_slow_apply)
        except BaseException as exc:
            errors.append(exc)

    t1 = threading.Thread(target=_worker, args=(1234,))
    t2 = threading.Thread(target=_worker, args=(None,))
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)
    assert not errors
    final_st = fw3_conc.get_process_loopback_status()
    assert (final_st["target_pid"] is None) == (applied_fac[0] is None)


@allow_mock("WAIVER-024")
@pytest.mark.integration
def test_fw3_round1_live_stream_factory_restore_mixer_and_empty_silence(
    tmp_path: pathlib.Path,
) -> None:
    # 1. set_capture_factory(None) restores originally-injected capture_factory
    worker_f = LiveAudioHapticsWorker(
        capture_factory=lambda: _SilentCaptureSource("Injected Custom Default")
    )
    worker_f.start(sink_mode="mock")
    try:
        deadline = time.monotonic() + 2.0
        while worker_f.get_status().capture_endpoint != "Injected Custom Default":
            assert time.monotonic() < deadline
            time.sleep(0.01)
        worker_f.set_capture_factory(lambda: _SilentCaptureSource("Temporary Process Cap"))
        deadline = time.monotonic() + 2.0
        while worker_f.get_status().capture_endpoint != "Temporary Process Cap":
            assert time.monotonic() < deadline
            time.sleep(0.01)
        worker_f.set_capture_factory(None)
        deadline = time.monotonic() + 2.0
        while worker_f.get_status().capture_endpoint != "Injected Custom Default":
            assert time.monotonic() < deadline
            time.sleep(0.01)

        # 2. vcm_post_mixer exception & malformed-return resilience (worker stays alive & runs)
        for bad_mixer in (
            lambda vcm: (_ for _ in ()).throw(RuntimeError("mixer boom")),
            lambda vcm: cast(Any, None),
            lambda vcm: [(0.1, 0.1)],  # wrong length
        ):
            worker_f.set_vcm_post_mixer(bad_mixer)
            before = worker_f.get_status().frames_processed
            deadline = time.monotonic() + 1.5
            while worker_f.get_status().frames_processed <= before:
                assert time.monotonic() < deadline
                time.sleep(0.005)
            assert worker_f.get_status().running is True
    finally:
        worker_f.stop()

    # 3. Empty [] WASAPI silence renders T4 detents while idle silence keeps frames==0 & meters==0
    class _EmptySilenceCapture:
        @property
        def endpoint_name(self) -> str:
            return "Empty WASAPI Silence"

        def open(self) -> None:
            return None

        @allow_mock("WAIVER-024")
        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            del timeout_ms
            time.sleep(0.008)
            return []

        def close(self) -> None:
            return None

    worker_e = LiveAudioHapticsWorker(capture_factory=lambda: _EmptySilenceCapture())
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    eng = DualSenseWorkbenchEngine(
        mock, profile_dir=tmp_path / "empty_sil", live_haptics=worker_e, explicit_mock=True
    )
    eng.update_trigger_detents_config(
        {"enabled": True, "detent_positions": [96], "strength": 0.9, "pulse_ms": 30.0}
    )
    eng.start_live_haptics("mock")
    try:
        # Phase A: idle silence -> frames_processed stays 0, meters 0.0
        time.sleep(0.04)
        st_idle = eng.get_live_haptics_status()
        assert st_idle.running is True and st_idle.frames_processed == 0
        assert st_idle.peak_left == 0.0 and st_idle.peak_right == 0.0

        # Phase B: trigger detent fires -> renders non-zero VCM pulse despite empty [] capture!
        eng.set_mock_input(l2=140, r2=0)
        eng.tick(poll_game=False, now=20.0)
        deadline = time.monotonic() + 1.5
        peak_seen = 0.0
        while time.monotonic() < deadline:
            st_now = eng.get_live_haptics_status()
            peak_seen = max(peak_seen, st_now.peak_left)
            if peak_seen > 0.05 and st_now.frames_processed >= 512:
                break
            time.sleep(0.001)
        assert peak_seen > 0.05 and eng.get_live_haptics_status().frames_processed >= 512

        # Phase C: pulse finishes -> silence meters reset back to 0.0
        deadline = time.monotonic() + 1.5
        while eng.get_live_haptics_status().peak_left > 0.0:
            assert time.monotonic() < deadline
            time.sleep(0.005)
        assert eng.get_live_haptics_status().peak_left == 0.0
    finally:
        eng.stop_live_haptics()
        asyncio.run(eng.stop())

    # 4. bt_0x32 + empty [] silence + short pulse_ms=8.0 emits >= 1 full 64B TLV (0 stranded!)
    class _BtStubSink:
        def __init__(self) -> None:
            self.primed = 0
            self.packets: list[bytes] = []

        def prime_bt_audio(self) -> bytes:
            self.primed += 1
            return b"\x32"

        def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
            self.packets.append(tlv_64b)
            return tlv_64b

    bt_sink = _BtStubSink()
    worker_bt = LiveAudioHapticsWorker(capture_factory=lambda: _EmptySilenceCapture())
    mock_bt = MockDualSenseTransport(wire_mode="bluetooth")
    mock_bt.open()
    eng_bt = DualSenseWorkbenchEngine(
        mock_bt, profile_dir=tmp_path / "empty_bt", live_haptics=worker_bt, explicit_mock=True
    )
    eng_bt.update_trigger_detents_config(
        {"enabled": True, "detent_positions": [96], "strength": 0.9, "pulse_ms": 8.0}
    )
    worker_bt.start(sink_mode="bt_0x32", connection_mode="bluetooth", bt_sink=bt_sink)
    try:
        # Wait for BT worker to become active & primed; idle silence emits 0 packets
        deadline = time.monotonic() + 1.5
        while bt_sink.primed < 1:
            assert time.monotonic() < deadline
            time.sleep(0.005)
        time.sleep(0.03)
        assert worker_bt.get_status().bt_packets_sent == 0 and bt_sink.packets == []

        # Single short 8.0 ms detent click must emit >= 1 full 64-byte BT 0x32 packet (0 pending!)
        eng_bt.set_mock_input(l2=140, r2=0)
        eng_bt.tick(poll_game=False, now=30.0)
        deadline = time.monotonic() + 1.5
        while worker_bt.get_status().bt_packets_sent < 1:
            assert time.monotonic() < deadline
            time.sleep(0.005)
        st_bt = worker_bt.get_status()
        assert st_bt.bt_packets_sent >= 1 and len(bt_sink.packets) >= 1
        assert all(len(pkt) == 64 for pkt in bt_sink.packets)
        assert len(worker_bt._bt_pending) == 0
    finally:
        worker_bt.stop()
        asyncio.run(eng_bt.stop())


@allow_mock("WAIVER-025")
@pytest.mark.integration
def test_fw3_round1_dsx_o1_wiretap_yield_mutations_and_fresh_controllers_get(
    tmp_path: pathlib.Path,
) -> None:
    # 1. DSX O(1) disabled wiretap + huge int filtering + predicate exception suppression
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "r1_dsx", explicit_mock=True)
    dsx = DsxUdpServer(eng, port=0)
    cb_calls: list[dict[str, Any]] = []

    def _spy_record(**kw: Any) -> Any:
        cb_calls.append(kw)
        return eng.record_dsx_wiretap_packet(**kw)

    dsx.set_wiretap_callback(_spy_record, is_enabled=eng.is_wiretap_enabled)

    pkt = json.dumps({"instructions": [{"type": 2, "parameters": [0, 10, 20, 30]}]}).encode()
    orig_loads = json.loads
    loads_calls = 0

    def _spy_loads(s: Any, *args: Any, **kwargs: Any) -> Any:
        nonlocal loads_calls
        loads_calls += 1
        return orig_loads(s, *args, **kwargs)

    with patch("json.loads", side_effect=_spy_loads):
        dsx.handle_datagram(pkt, ("127.0.0.1", 51000))
        assert loads_calls == 1
        assert cb_calls == []
        assert eng.get_wiretap_events(channel="dsx_packet") == []

        # Enabled: still single json.loads (reuses DsxProcessResult) + invalid huge/neg rejected
        loads_calls = 0
        eng.set_wiretap_enabled(True)
        dsx.handle_datagram(pkt, ("127.0.0.1", 51001))
        assert loads_calls == 1
        assert len(cb_calls) == 1
        dsx_evs = eng.get_wiretap_events(channel="dsx_packet")
        assert len(dsx_evs) >= 1 and dsx_evs[-1]["details"]["instruction_types"] == [2]
        assert dsx_evs[-1]["details"]["instruction_count"] == 1

        loads_calls = 0
        huge_pkt = (
            f'{{"instructions": [{{"type": 2, "parameters": [0, 1, 2, 3]}}, '
            f'{{"type": 999999}}, {{"type": -5}}, {{"type": {10**400}}}]}}'
        ).encode()
        dsx.handle_datagram(huge_pkt, ("127.0.0.1", 51001))
        assert loads_calls == 1
    dsx_evs = eng.get_wiretap_events(channel="dsx_packet")
    assert len(dsx_evs) >= 2 and dsx_evs[-1]["details"]["instruction_types"] == []
    assert dsx_evs[-1]["details"]["errors"] >= 1

    # Failing is_enabled predicate is safely suppressed
    called_cb: list[int] = []
    dsx.set_wiretap_callback(
        lambda **_kw: called_cb.append(1),
        is_enabled=lambda: (_ for _ in ()).throw(RuntimeError("pred fail")),
    )
    dsx.handle_datagram(pkt, ("127.0.0.1", 51002))
    assert called_cb == []

    # 2. Yielded arbitration mutations (apply_trigger, apply_manual_command, flush_output_async)
    eng._arbiter.clear_layer("MOD_UDP")
    eng.clear_wiretap()
    eng._policy.force_set_yield_active(True)
    eng.apply_trigger("left", TriggerEffect(mode="feedback", position=2, strength=5))
    eng.apply_manual_command(OutputCommand(lightbar_rgb=(1, 2, 3)), label="yield_manual")
    eng._arbiter.set_layer("MANUAL_LAB", OutputCommand(lightbar_rgb=(4, 5, 6)), label="yield_async")
    asyncio.run(eng.flush_output_async(note="yield_async"))
    arb_y = eng.get_wiretap_events(channel="arbitration")
    hid_y = eng.get_wiretap_events(channel="hid_diff")
    assert len(arb_y) >= 3 and all(ev["details"]["yield_active"] is True for ev in arb_y)
    assert hid_y == []
    eng._policy.force_set_yield_active(False)
    asyncio.run(eng.stop())

    # 3. GET /api/controllers returns fresh synced Slot 0 WITHOUT prior /api/state or /scan!
    async def _run_fresh_get() -> None:
        mock_g = MockDualSenseTransport(wire_mode="usb")
        mock_g.open()
        eng_g = DualSenseWorkbenchEngine(
            mock_g, profile_dir=tmp_path / "r1_ctrl", explicit_mock=True
        )
        eng_g._latest_input = InputState(battery_percent=63, battery_status="charging")
        app = create_web_app(eng_g)
        async with TestClient(TestServer(app)) as client:
            try:
                r = await client.get("/api/controllers")
                assert r.status == 200
                mp = (await r.json())["multi_pad"]
                assert mp["connected_count"] == 1
                assert mp["slots"][0]["connected"] is True
                assert mp["slots"][0]["battery_percent"] == 63
            finally:
                await eng_g.stop()

    asyncio.run(_run_fresh_get())


# ---------------------------------------------------------------------------
# 8. Unit Coverage for _fw3_runtime, routes_fw3 Helpers, _engine_audio & Snapshot
# ---------------------------------------------------------------------------


@allow_mock("WAIVER-025")
@pytest.mark.unit
def test_fw3_unit_helpers_runtime_branches_and_snapshot_compat(tmp_path: pathlib.Path) -> None:
    # _fw3_runtime validators & _resolve_os_build branches
    assert _require_bool("flag", True) is True
    with pytest.raises(ValueError):
        _require_bool("flag", 1)
    assert _require_int_range("n", 5, 1, 10) == 5
    with pytest.raises(ValueError):
        _require_int_range("n", True, 1)
    with pytest.raises(ValueError):
        _require_int_range("n", 0, 1)
    with pytest.raises(ValueError):
        _require_int_range("n", 11, 1, 10)
    assert _resolve_os_build(None, "linux") == 0
    assert _resolve_os_build(22631, "win32") == 22631
    assert isinstance(_resolve_os_build(None, "win32"), int)
    with patch("dualsense_bridge.core._runtime._fw3_runtime.sys") as fake_sys:
        fake_sys.getwindowsversion = None
        assert _resolve_os_build(None, "win32") == 0

    # Fw3RuntimeCoordinator invalid callable guards
    with pytest.raises(TypeError):
        Fw3RuntimeCoordinator(device_enumerator=cast(Any, "bad"))
    with pytest.raises(TypeError):
        Fw3RuntimeCoordinator(_process_enumerator=cast(Any, 123))
    with pytest.raises(TypeError):
        Fw3RuntimeCoordinator(_process_capture_factory=cast(Any, 456))

    # Default Win32ProcessLoopbackCapture factory + enumerator miss & exception -> target_exe=""
    fw3_miss = Fw3RuntimeCoordinator(
        os_build=22631,
        _platform="win32",
        _process_enumerator=lambda limit=128: [ProcessCandidate(pid=1111, exe_name="other.exe")],
    )
    st_miss, _ = fw3_miss.configure_process_loopback(9999, include_tree=True)
    assert st_miss["target_exe"] == ""

    fw3 = Fw3RuntimeCoordinator(
        os_build=22631,
        _platform="win32",
        _process_enumerator=lambda limit=128: (_ for _ in ()).throw(OSError("enum err")),
    )
    st, fac = fw3.configure_process_loopback(4321, include_tree=True)
    assert st["target_exe"] == "" and fac is not None
    cap_obj = fac()
    assert isinstance(cap_obj, _TrackedProcessCapture)
    assert isinstance(cap_obj._inner, Win32ProcessLoopbackCapture)
    assert "4321" in cap_obj.endpoint_name
    cap_obj.close()

    # Default process enumerator on non-win32 returns []
    fw3_lin = Fw3RuntimeCoordinator(os_build=0, _platform="linux")
    assert fw3_lin.list_audio_processes(limit=10) == []
    with pytest.raises(ProcessLoopbackUnsupportedError):
        fw3_lin.configure_process_loopback(100)

    # Direct Fw3RuntimeCoordinator helpers: reset_trigger_detents, empty HID report, scan with list
    fw3.reset_trigger_detents()
    fw3.set_wiretap_enabled(True)
    assert fw3.record_hid_output(b"", wire_mode="usb") is None
    st_empty = fw3.scan_controllers([], primary_device_path="", yield_active=False)
    assert st_empty["connected_count"] == 0
    with patch(
        "dualsense_bridge.core._runtime._fw3_runtime.enumerate_dualsense_hid_devices",
        return_value=[],
    ) as mock_def_enum:
        fw3.scan_controllers(None, is_mock=False)
        mock_def_enum.assert_called_once()
    with pytest.raises(ValueError):
        fw3.select_secondary_slot_profile(0, "default")

    # routes_fw3 helper edge branches
    assert _strict_opt_float(None) is None
    assert _strict_opt_float(1.5) == 1.5
    with pytest.raises(ValueError):
        _strict_opt_float(float("inf"))
    with pytest.raises(ValueError):
        _reject_null_patch_fields([])
    assert _validate_detent_positions_opt(None) is None

    # EngineAudioCoordinator direct configure_haptics & apply_capture_factory (with/without setter)
    mock = MockDualSenseTransport()
    mock.open()
    eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "u_p", explicit_mock=True)
    cfg = eng._audio.configure_haptics(
        haptics_mode="transient_center_duck", center_duck_strength=0.7, transient_boost=1.1
    )
    assert isinstance(cfg, HapticsConfig) and cfg.haptics_mode == "transient_center_duck"
    eng._audio.apply_capture_factory(cast(Any, object()), None)
    with pytest.raises(ValueError):
        eng.select_controller_slot_profile(cast(Any, True), "default")

    # build_engine_snapshot backwards-compat (omitting FW3 kwargs omits FW3 keys)
    cache = SnapshotOutputCache()
    compat_snap = build_engine_snapshot(
        timestamp=1.0, cache=cache, device_info=mock.device_info, connected=True, is_mock=True,
        latest_input=InputState(), resolved=eng._arbiter.resolve(),
        arbitration_meta=eng._policy.snapshot_meta(connection_mode="mock"),
        tx_count=0, last_raw_tx=b"", audio_snapshot={}, audio_trigger={}, telemetry={},
        recorder=eng._recorder,
    )
    for k in ("process_loopback", "trigger_detents", "wiretap", "multi_pad"):
        assert k not in compat_snap
    asyncio.run(eng.stop())


# ---------------------------------------------------------------------------
# 8. AST, LOC Caps, Nesting, Zero-Assert, Forbidden APIs & Layer DAG Guards
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_fw3_ecc_ast_loc_security_and_layer_dag_invariants() -> None:
    targets: tuple[tuple[str, int], ...] = (
        ("src/dualsense_bridge/core/_runtime/_fw3_runtime.py", 420),
        ("src/dualsense_bridge/audio/live_stream.py", 791),
        ("src/dualsense_bridge/core/_runtime/_engine_audio.py", 795),
        ("src/dualsense_bridge/core/engine.py", 680),
        ("src/dualsense_bridge/core/_runtime/_snapshot.py", 420),
        ("src/dualsense_bridge/mods/dsx_udp.py", 520),
        ("src/dualsense_bridge/web/routes_live.py", 450),
        ("src/dualsense_bridge/web/routes_fw3.py", 480),
        ("src/dualsense_bridge/web/server.py", 720),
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
        if rel.startswith("src/dualsense_bridge/web/"):
            assert "type: ignore" not in text, f"Forbidden type: ignore in {rel}"
        tree = ast.parse(text)
        assert not any(isinstance(n, ast.Assert) for n in ast.walk(tree)), f"assert in {rel}"
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                flen = (node.end_lineno or node.lineno) - node.lineno + 1
                assert flen < 50, f"{rel}:{node.name} is {flen}L (>= 50L)"
                nest = _max_nesting(node)
                assert nest <= 4, f"{rel}:{node.name} nesting {nest} > 4"

    def _all_imports(rel: str) -> set[str]:
        tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"))
        mods: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                mods.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods.add(node.module)
        return mods

    fw3_imps = _all_imports("src/dualsense_bridge/core/_runtime/_fw3_runtime.py")
    assert not any(
        m.startswith("dualsense_bridge.web")
        or m.endswith((".engine", "._hid_async", "._snapshot", "._fw2_runtime"))
        for m in fw3_imps
    )
    snap_imps = _all_imports("src/dualsense_bridge/core/_runtime/_snapshot.py")
    assert not any(m.endswith((".engine", "._fw2_runtime", "._fw3_runtime")) for m in snap_imps)
    live_imps = _all_imports("src/dualsense_bridge/audio/live_stream.py")
    bad_live = ("dualsense_bridge.core", "dualsense_bridge.web", "dualsense_bridge.transport")
    assert not any(m.startswith(bad_live) for m in live_imps)
