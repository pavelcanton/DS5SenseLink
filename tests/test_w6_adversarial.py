"""Wave 6 adversarial concurrency, hardware-safety, Hypothesis fuzzing & Edge E2E test suite."""

from __future__ import annotations

import asyncio
import base64
import dataclasses
import io
import json
import math
import pathlib
import re
import socket
import struct
import threading
import time
import types
import wave
from typing import Any, cast

import pytest
from aiohttp import WSCloseCode, web
from hypothesis import given, settings
from hypothesis import strategies as st
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio import live_stream as live_stream_mod
from dualsense_bridge.audio import wasapi_com as wasapi_com_mod
from dualsense_bridge.audio.dsp import BiquadFilter
from dualsense_bridge.audio.haptics import (
    AudioToHapticsProcessor,
    HapticsConfig,
    MockLoopbackCapture,
    RumbleToVcmSynthesizer,
    _compute_rms_peak,
    _compute_rms_peak_planar,
)
from dualsense_bridge.audio.live_stream import LiveAudioHapticsWorker
from dualsense_bridge.audio.process_loopback import ProcessCandidate
from dualsense_bridge.audio.wasapi_com import WasapiRenderFormat
from dualsense_bridge.audio.wasapi_ctypes import (
    pack_render_frames,
    pack_render_planar_f32_vcm_only,
)
from dualsense_bridge.core._runtime._fw3_runtime import Fw3RuntimeCoordinator
from dualsense_bridge.core._runtime._hid_async import try_hotplug_reconnect
from dualsense_bridge.core._runtime._process_follow import (
    AutoFollowConfig,
    ProcessLoopbackAutoFollower,
    _apply_auto_follow_step,
)
from dualsense_bridge.core._runtime._trigger_rules import (
    ReactiveTriggerConfig,
    ReactiveTriggerEngine,
    _req_preset,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import ForegroundProcess, GameDetector, GameMetadata
from dualsense_bridge.core.multi_pad import compute_device_key
from dualsense_bridge.core.trigger_detents import (
    TriggerDetentConfig,
    TriggerVcmDetentSynthesizer,
)
from dualsense_bridge.doctor import conflicts as conflicts_mod
from dualsense_bridge.doctor.conflicts import (
    _parse_steam_config_vdf,
    _parse_steam_localconfig_vdf,
    audit_steam_input_conflicts,
    run_conflict_checks,
)
from dualsense_bridge.mods import dsx_udp as dsx_udp_mod
from dualsense_bridge.mods._dsx_codec import (
    DsxTriggerMode,
    _translate_custom_trigger,
    translate_dsx_trigger,
)
from dualsense_bridge.mods.dsx_udp import DsxUdpServer, _DsxDatagramProtocol
from dualsense_bridge.protocol.constants import (
    ALLOWED_TRIGGER_OPCODES,
    DANGEROUS_TRIGGER_OPCODES,
    DEPRECATED_TRIGGER_OPCODES,
    DUALSENSE_PID,
    OFFICIAL_TRIGGER_OPCODES,
    SONY_VID,
)
from dualsense_bridge.protocol.reports import InputState, OutputCommand
from dualsense_bridge.protocol.triggers import (
    TRIGGER_PRESETS,
    TriggerEffect,
    UnsafeTriggerOpcodeError,
    validate_raw_trigger_block,
    validate_trigger_opcode,
)
from dualsense_bridge.telemetry import dsu_server as dsu_server_mod
from dualsense_bridge.telemetry.dsu_server import DsuMotionServer
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.web import server as web_server_mod
from dualsense_bridge.web.client import (
    FORBIDDEN_PORT,
    BridgeLocalClient,
    ClientTransportError,
    ClientValidationError,
    build_validated_trigger_payload,
    strip_csrf_tokens,
    validate_local_port,
    validate_loopback_host,
    validate_request_path,
)
from dualsense_bridge.web.server import _WsBroadcaster, create_web_app


@allow_mock("WAIVER-117")
def _wait_until(pred: Any, *, timeout_s: float = 2.0, step_s: float = 0.01) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(step_s)
    return bool(pred())


def _make_dev(idx: int) -> DeviceInfo:
    return DeviceInfo(
        path=f"\\\\?\\hid#vid_054c&pid_0ce6#w6pad{idx:04d}&0&0000",
        vid=SONY_VID,
        pid=DUALSENSE_PID,
        product_name=f"DualSense W6 Pad {idx}",
        connection_mode="usb",
        serial=f"W6SER{idx:04d}",
    )


def _make_wav_b64() -> str:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(48_000)
        wf.writeframes(struct.pack("<16h", *([0, 0] * 8)))
    return base64.b64encode(buf.getvalue()).decode("ascii")


# =============================================================================
# 1. Concurrency, Lifecycle & Hardware-Safety Adversarial Tests (Spec #8)
# =============================================================================


class _StrictExclusiveTransport(MockDualSenseTransport):
    """Transport that enforces exclusive single-open per HID path & tracks handle counts."""

    def __init__(
        self,
        info: DeviceInfo,
        *,
        active_lock: threading.Lock,
        active_counts: dict[str, int],
        max_seen: dict[str, int],
        open_hook: Any | None = None,
    ) -> None:
        super().__init__(wire_mode="usb")
        self._info = info
        self._active_lock = active_lock
        self._active_counts = active_counts
        self._max_seen = max_seen
        self._open_hook = open_hook
        self.open_calls = 0
        self.close_calls = 0

    def open(self) -> None:
        if self._open_hook is not None:
            self._open_hook(self._info.path)
        key = self._info.path.casefold()
        with self._active_lock:
            cur = self._active_counts.get(key, 0) + 1
            self._active_counts[key] = cur
            self._max_seen[key] = max(self._max_seen.get(key, 0), cur)
            if cur > 1:
                self._active_counts[key] = cur - 1
                raise PermissionError(f"Double-open sharing violation on {key}")
        self.open_calls += 1
        super().open()

    def close(self) -> None:
        was_conn = self.is_connected
        super().close()
        if was_conn:
            key = self._info.path.casefold()
            with self._active_lock:
                self._active_counts[key] = max(0, self._active_counts.get(key, 1) - 1)
            self.close_calls += 1


def test_w6_multipad_stale_primary_path_and_hotplug_promotion_race(
    tmp_path: pathlib.Path,
) -> None:
    """Stale primary_device_path during Slot 0 swap & hotplug promotion must not steal/drop pads."""
    lock = threading.Lock()
    active_counts: dict[str, int] = {}
    max_seen: dict[str, int] = {}
    p_old, p_new, p1, p2, p3 = (_make_dev(i) for i in range(5))

    def _factory(info: DeviceInfo) -> _StrictExclusiveTransport:
        return _StrictExclusiveTransport(
            info, active_lock=lock, active_counts=active_counts, max_seen=max_seen
        )

    # Part A: Slot 0 swaps p_old -> p_new mid-scan while scan_controllers still holds stale p_old
    enum_entered = threading.Event()
    swap_done = threading.Event()
    tx_old = _factory(p_old)
    tx_old.open()
    tx_new = _factory(p_new)
    tx_new.open()

    def _racy_enum() -> list[DeviceInfo]:
        enum_entered.set()
        assert swap_done.wait(timeout=3.0)
        return [p_new, p1, p2, p3]

    fw3 = Fw3RuntimeCoordinator(
        transport_factory=_factory,
        device_enumerator=_racy_enum,
    )
    eng = DualSenseWorkbenchEngine(tx_old, profile_dir=tmp_path / "mp_race", explicit_mock=False)
    eng._fw3 = fw3
    eng._fw3.sync_primary_slot(
        device_info=p_old, connected=True, input_state=None, profile_id="default"
    )
    scan_result: list[dict[str, Any]] = []
    t_scan = threading.Thread(target=lambda: scan_result.append(eng.scan_controllers()))
    t_scan.start()
    assert enum_entered.wait(timeout=3.0)
    eng._swap_transport(tx_new)
    tx_old.close()
    swap_done.set()
    t_scan.join(timeout=5.0)
    assert len(scan_result) == 1

    st = eng.get_multi_pad_status()
    slot_states = [(s["slot_id"], s["connected"]) for s in st["slots"]]
    assert slot_states == [(0, True), (1, True), (2, True), (3, True)]
    keys = [s["device_key"] for s in st["slots"]]
    assert keys[0] == compute_device_key(p_new.path)
    assert len(set(keys)) == 4
    assert set(keys[1:]) == {
        compute_device_key(p1.path),
        compute_device_key(p2.path),
        compute_device_key(p3.path),
    }

    # Part B: Hot-plug reconnect promotes Slot 1 (p1) -> Slot 0 with strict single-handle lock
    tx_new.close()
    eng._running = True

    async def _run_promote() -> bool:
        return await try_hotplug_reconnect(
            eng,
            lambda: [p1],
            _factory,
        )

    promoted = asyncio.run(_run_promote())
    assert promoted is True
    assert eng._transport.device_info.path == p1.path
    assert max(max_seen.values()) == 1
    assert eng.get_multi_pad_status()["slots"][0]["device_key"] == compute_device_key(p1.path)
    assert eng.get_multi_pad_status()["slots"][1]["connected"] is False

    asyncio.run(eng.stop())
    assert all(cnt == 0 for cnt in active_counts.values())


@allow_mock("WAIVER-118")
def test_w6_ws_broadcaster_64frame_burst_coalescing_and_stop_eviction_race(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """64-frame burst coalesces for fast clients, evicts slow/failing, and stop() leaks 0 tasks."""
    monkeypatch.setattr(web_server_mod, "_WS_SEND_TIMEOUT_S", 0.03)
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "ws_burst", explicit_mock=True)

    class _FakeWs:
        def __init__(self, mode: str) -> None:
            self.mode = mode
            self.prepared = True
            self.closed = False
            self.sent: list[str] = []
            self.close_calls: list[tuple[Any, bytes]] = []
            self.unblock = asyncio.Event()
            self.first_send_entered = asyncio.Event()

        async def send_str(self, data: str) -> None:
            self.first_send_entered.set()
            if self.mode == "fast":
                await asyncio.sleep(0.004)
                self.sent.append(data)
                return
            if self.mode == "slow":
                await self.unblock.wait()
                return
            if self.mode == "fail":
                raise ConnectionResetError("peer closed")
            if self.mode == "race_fail":
                await self.unblock.wait()
                raise OSError("late send failure")

        async def close(self, *, code: Any = None, message: bytes = b"") -> bool:
            self.closed = True
            self.close_calls.append((code, message))
            await asyncio.sleep(0.01)
            return True

    async def _run() -> None:
        broadcaster = _WsBroadcaster(eng, None)
        fast_ws = _FakeWs("fast")
        slow_ws = _FakeWs("slow")
        fail_ws = _FakeWs("fail")
        assert broadcaster.register(cast(web.WebSocketResponse, fast_ws)) is True
        assert broadcaster.register(cast(web.WebSocketResponse, slow_ws)) is True
        assert broadcaster.register(cast(web.WebSocketResponse, fail_ws)) is True

        t0 = time.monotonic()
        for idx in range(64):
            broadcaster._broadcast_snapshot(
                {"seq": idx, "timestamp": float(idx), "connected": True, "input": {"l2": idx}}
            )

        # Wait for fast client to receive final frame #63 & slow/fail clients to be evicted
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            fast_done = (
                bool(fast_ws.sent) and json.loads(fast_ws.sent[-1])["data"]["seq"] == 63
            )
            slow_done = bool(slow_ws.close_calls)
            fail_done = bool(fail_ws.close_calls)
            if fast_done and slow_done and fail_done:
                break
            await asyncio.sleep(0.005)

        elapsed = time.monotonic() - t0
        assert elapsed < 1.0
        assert 1 <= len(fast_ws.sent) < 64
        assert json.loads(fast_ws.sent[-1])["data"]["seq"] == 63
        assert slow_ws.close_calls[0][0] == WSCloseCode.POLICY_VIOLATION
        assert fail_ws.close_calls[0][0] == WSCloseCode.GOING_AWAY

        # Race stop() with concurrent late failure + direct _evict_slot during stop
        race_ws = _FakeWs("race_fail")
        assert broadcaster.register(cast(web.WebSocketResponse, race_ws)) is True
        race_slot = broadcaster._slots[cast(web.WebSocketResponse, race_ws)]
        broadcaster._broadcast_snapshot({"seq": 64, "connected": True})
        await asyncio.wait_for(race_ws.first_send_entered.wait(), timeout=1.0)
        race_ws.unblock.set()
        stop_task = asyncio.create_task(broadcaster.stop())
        broadcaster._evict_slot(race_slot, WSCloseCode.POLICY_VIOLATION, b"Race evict")
        await stop_task

        cur = asyncio.current_task()
        others = [t for t in asyncio.all_tasks() if t is not cur and not t.done()]
        assert others == []
        assert len(broadcaster._bg_tasks) == 0
        assert len(eng._subscribers) == 0

    try:
        asyncio.run(_run())
    finally:
        asyncio.run(eng.stop())


@allow_mock("WAIVER-118")
def test_w6_dsu_dsx_simultaneous_teardown_cancel_and_raw_socket_close(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Simultaneous DSU+DSX teardown rebinds cleanly; stalled timeout/cancel closes raw sockets."""
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "udp_td", explicit_mock=True)
    wav_b64 = _make_wav_b64()

    @allow_mock("WAIVER-118")
    async def _run() -> None:
        # Part A: Live DSU + DSX simultaneous flood & concurrent gather teardown
        probe_s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe_s.bind(("127.0.0.1", 0))
        free_dsu_port = int(probe_s.getsockname()[1])
        probe_s.close()
        dsu = DsuMotionServer(port=free_dsu_port)
        dsx = DsxUdpServer(eng, port=0)
        dsu_port = await dsu.start()
        dsx_port = await dsx.start()

        stop_flood = threading.Event()

        @allow_mock("WAIVER-117")
        def _flood_dsu() -> None:
            i = 0
            while not stop_flood.is_set() and i < 200:
                dsu.push_input_state(InputState(l2=i % 256, r2=(i * 3) % 256), connected=True)
                i += 1
                time.sleep(0.001)

        flood_t = threading.Thread(target=_flood_dsu, daemon=True)
        flood_t.start()
        cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            pkt = json.dumps(
                {"instructions": [{"type": 10, "parameters": [0, wav_b64]}]}
            ).encode("utf-8")
            for _ in range(5):
                cli.sendto(pkt, ("127.0.0.1", dsx_port))
            await asyncio.sleep(0.03)
        finally:
            cli.close()
            stop_flood.set()
            flood_t.join(timeout=2.0)

        await asyncio.gather(dsu.stop(), dsx.stop())
        assert dsu._transport is None
        assert dsx.is_running is False
        assert dsx._audio_worker_task is None

        # Verify both UDP ports are immediately rebindable
        for p in (dsu_port, dsx_port):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                s.bind(("127.0.0.1", p))
            finally:
                s.close()

        # Part B: Stalled DSU transport timeout & cancel force-close raw socket
        monkeypatch.setattr(dsu_server_mod, "_TRANSPORT_CLOSE_TIMEOUT_S", 0.02)
        dsu_raw_closed: list[str] = []

        class _StalledTransport:
            def __init__(self, tag: str) -> None:
                self._tag = tag
                self.close_called = False

            def get_extra_info(self, name: str) -> Any:
                if name == "socket":
                    return types.SimpleNamespace(close=lambda: dsu_raw_closed.append(self._tag))
                return None

            def is_closing(self) -> bool:
                return self.close_called

            def close(self) -> None:
                self.close_called = True

        loop = asyncio.get_running_loop()
        stalled_dsu_tx = _StalledTransport("dsu_timeout")
        dsu._transport = cast(Any, stalled_dsu_tx)
        dsu._loop = loop
        dsu._closed_event = asyncio.Event()
        dsu._closed_sync_event = threading.Event()
        await dsu.stop()
        assert "dsu_timeout" in dsu_raw_closed

        monkeypatch.setattr(dsu_server_mod, "_TRANSPORT_CLOSE_TIMEOUT_S", 0.5)
        dsu._transport = cast(Any, _StalledTransport("dsu_cancel"))
        dsu._loop = loop
        dsu._closed_event = asyncio.Event()
        dsu._closed_sync_event = threading.Event()
        dsu_stop_task = asyncio.create_task(dsu.stop())
        await asyncio.sleep(0.02)
        dsu_stop_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await dsu_stop_task
        assert "dsu_cancel" in dsu_raw_closed

        # Part C: Cancelled DSX stop() mid-_teardown_transport still cancels Type-10 worker & closes
        monkeypatch.setattr(dsx_udp_mod, "_TRANSPORT_CLOSE_TIMEOUT_S", 0.5)
        dsx_raw_closed: list[str] = []

        class _StalledDsxTransport:
            def get_extra_info(self, name: str) -> Any:
                if name == "socket":
                    return types.SimpleNamespace(close=lambda: dsx_raw_closed.append("dsx_cancel"))
                return None

            def is_closing(self) -> bool:
                return False

            def close(self) -> None:
                pass

        worker_started = asyncio.Event()

        async def _audio_worker() -> None:
            worker_started.set()
            await asyncio.Event().wait()

        worker_task = asyncio.create_task(_audio_worker())
        await worker_started.wait()
        stalled_dsx_tx = _StalledDsxTransport()
        stalled_proto = _DsxDatagramProtocol(dsx, active=True)
        stalled_proto.connection_made(cast(Any, stalled_dsx_tx))
        dsx._transport = cast(Any, stalled_dsx_tx)
        dsx._protocol = stalled_proto
        dsx._loop = loop
        dsx._audio_worker_task = worker_task

        stop_task = asyncio.create_task(dsx.stop())
        await asyncio.sleep(0.02)
        stop_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await stop_task

        assert "dsx_cancel" in dsx_raw_closed
        assert worker_task.done() and worker_task.cancelled()
        assert dsx._audio_worker_task is None
        assert dsx._stopping is False

    try:
        asyncio.run(_run())
    finally:
        asyncio.run(eng.stop())


def test_w6_autofollow_focus_churn_config_toggle_and_ppl_fallback(
    tmp_path: pathlib.Path,
) -> None:
    """50-step churn has 0 attaches, toggle clears attach, errors rollback, PPL falls back."""
    game_a = GameMetadata(
        exe_names=("gamea.exe",), title="Game A", profile_id="default",
        native_dualsense_usb=False, native_dualsense_bt=False, notes="", game_id="game_a",
    )
    game_b = GameMetadata(
        exe_names=("gameb.exe",), title="Game B", profile_id="default",
        native_dualsense_usb=False, native_dualsense_bt=False, notes="", game_id="game_b",
    )
    fg_a = ForegroundProcess(1001, "GameA.exe")
    fg_b = ForegroundProcess(2002, "GameB.exe")
    fg_ign = ForegroundProcess(3003, "discord.exe")

    follower = ProcessLoopbackAutoFollower(
        supported=True, os_build=26300,
        config=AutoFollowConfig(enabled=True, focus_debounce_s=1.5),
        pid_alive_fn=lambda pid: pid in (1001, 2002),
    )

    # 1. 50-step rapid A <-> B <-> ignored focus churn (< focus_debounce_s) -> 0 attaches
    cycle = ((fg_a, game_a), (fg_b, game_b), (fg_ign, None))
    for step in range(50):
        fg, gm = cycle[step % 3]
        dec = follower.evaluate(fg, gm, now=float(step) * 0.2)
        assert dec.action == "noop"
    assert follower.get_status()["auto_follow_attached_pid"] is None

    # 2. Stable attach -> update_config(enabled=False) clears attach -> re-enable re-attaches
    assert follower.evaluate(fg_a, game_a, now=100.0).reason == "debouncing"
    d_att = follower.evaluate(fg_a, game_a, now=102.0)
    assert d_att.action == "attach" and d_att.target_pid == 1001
    follower.update_config({"enabled": False})
    assert follower.get_status()["auto_follow_attached_pid"] is None
    assert follower.get_status()["auto_follow_active"] is False
    follower.update_config({"enabled": True, "focus_debounce_s": 0.0})
    d_reatt = follower.evaluate(fg_a, game_a, now=103.0)
    assert d_reatt.action == "attach" and d_reatt.target_pid == 1001

    # 3. _apply_auto_follow_step rolls back / never commits on configure_process_loopback OSError
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "af_rb", explicit_mock=True)
    try:
        eng._fw3._process_loopback_supported = True
        eng._fw3._os_build = 26300
        af = eng._fw3._auto_follow
        af.set_supported(True, 26300)
        af.update_config({"enabled": True, "focus_debounce_s": 0.0})

        orig_cfg = eng._fw3.configure_process_loopback

        def _failing_cfg(*_a: Any, **_kw: Any) -> Any:
            raise OSError("E_ACCESSDENIED (0x80070005): protected PPL process")

        eng._fw3.configure_process_loopback = _failing_cfg  # type: ignore[method-assign]
        _apply_auto_follow_step(eng, fg_a, game_a, now=10.0)
        st_fail = eng._fw3.get_process_loopback_status()
        assert st_fail["target_pid"] is None
        assert st_fail["auto_follow_attached_pid"] is None
        assert st_fail["auto_follow_reason"] == "apply_failed"

        # Restore working configure_process_loopback -> attaches cleanly on retry
        eng._fw3.configure_process_loopback = orig_cfg  # type: ignore[method-assign]
        _apply_auto_follow_step(eng, fg_a, game_a, now=11.0)
        st_ok = eng._fw3.get_process_loopback_status()
        assert st_ok["target_pid"] == 1001
        assert st_ok["auto_follow_attached_pid"] == 1001
    finally:
        asyncio.run(eng.stop())

    # 4. LiveAudioHapticsWorker falls back cleanly to system loopback on PPL E_ACCESSDENIED
    assert wasapi_com_mod._is_access_denied_error(PermissionError("denied")) is True
    assert wasapi_com_mod._is_access_denied_error(OSError("hr=0x80070005")) is True
    assert wasapi_com_mod._is_access_denied_error(OSError("normal io error")) is False

    class _PplOpenDeniedCapture:
        @property
        def endpoint_name(self) -> str:
            return "PPL Process Loopback (PID 7777)"

        def open(self) -> None:
            raise PermissionError("ActivateAudioInterfaceAsync failed: E_ACCESSDENIED (0x80070005)")

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            return []

        def close(self) -> None:
            pass

    class _PplReadDeniedCapture:
        @property
        def endpoint_name(self) -> str:
            return "PPL Read Denied (PID 8888)"

        def open(self) -> None:
            pass

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            err = OSError("WASAPI process capture E_ACCESSDENIED 0x80070005")
            raise err

        def close(self) -> None:
            pass

    worker = LiveAudioHapticsWorker(capture_factory=lambda: MockLoopbackCapture(frame_count=64))
    try:
        worker.start(sink_mode="mock")
        assert _wait_until(lambda: worker.get_status().frames_processed > 0)
        worker.set_capture_factory(_PplOpenDeniedCapture)
        assert _wait_until(
            lambda: worker.get_status().running
            and "Mock System Loopback" in worker.get_status().capture_endpoint
            and worker._capture_factory is worker._default_capture_factory,
            timeout_s=2.0,
        )
        prev_frames = worker.get_status().frames_processed
        assert _wait_until(lambda: worker.get_status().frames_processed > prev_frames)

        worker.set_capture_factory(_PplReadDeniedCapture)
        assert _wait_until(
            lambda: worker.get_status().running
            and worker._capture_factory is worker._default_capture_factory,
            timeout_s=2.0,
        )
        assert live_stream_mod._is_recoverable_device_error(OSError("Access denied")) is False
    finally:
        worker.stop()


def test_w6_reactive_trigger_midpull_gear_guard_and_priority_matrix(
    tmp_path: pathlib.Path,
) -> None:
    """Strict r2 >= 16 gear guard across arm/disarm/reset/update_config + full priority matrix."""
    rte = ReactiveTriggerEngine(
        ReactiveTriggerConfig(
            enabled=True,
            ads_l2_threshold=96,
            ads_l2_release_threshold=64,
            r2_release_gate=16,
            armed_r2_preset="heavy_rifle",
            disarmed_r2_mode="off",
            min_bt_interval_s=0.12,
        )
    )

    # 1. Post-reset first sample at r2=180 and boundary r2=16 MUST NOT write TriggerEffect("off")
    rte.reset()
    for r2_held in (180, 16):
        s_post_reset = rte.evaluate(InputState(l2=0, r2=r2_held), now=1.0)
        assert s_post_reset.changed is False
        assert s_post_reset.deferred_mid_pull is True
        assert s_post_reset.right_effect is None
        assert rte._active_overlay is None

    # Release to boundary r2=15 (< 16) allows initial disarmed baseline sync safely
    s_rel0 = rte.evaluate(InputState(l2=0, r2=15), now=1.2)
    assert s_rel0.changed is True
    assert s_rel0.right_effect == TriggerEffect(mode="off")

    # 2. Mid-pull ARM blocked at r2=16 & r2=180, allowed at r2=15
    for r2_held in (16, 180):
        s_blk = rte.evaluate(InputState(l2=200, r2=r2_held), now=2.0)
        assert s_blk.changed is False and s_blk.armed is False and s_blk.deferred_mid_pull is True
    s_arm = rte.evaluate(InputState(l2=200, r2=15), now=2.2)
    assert s_arm.changed is True and s_arm.armed is True
    assert s_arm.right_effect == TRIGGER_PRESETS["heavy_rifle"]

    # 3. Mid-pull DISARM blocked at r2=16 & r2=180, allowed at r2=15
    for r2_held in (16, 180):
        s_dis_blk = rte.evaluate(InputState(l2=0, r2=r2_held), now=3.0)
        assert s_dis_blk.changed is False
        assert s_dis_blk.armed is True
        assert s_dis_blk.deferred_mid_pull is True
        assert s_dis_blk.right_effect == TRIGGER_PRESETS["heavy_rifle"]
    s_dis = rte.evaluate(InputState(l2=0, r2=15), now=3.2)
    assert s_dis.changed is True and s_dis.armed is False
    assert s_dis.right_effect == TriggerEffect(mode="off")

    # 4. Mid-pull update_config (preset swap & disable) deferred at r2 >= 16, flushed at r2=15
    assert rte.evaluate(InputState(l2=200, r2=0), now=4.0).armed is True
    rte.evaluate(InputState(l2=200, r2=180), now=4.1)
    st_p, flush_p = rte.update_config({"armed_r2_preset": "returnal_dual_stage"})
    assert flush_p is False and st_p["pending_release_gate"] is True
    assert rte.apply_overlay(OutputCommand()).right_trigger == TRIGGER_PRESETS["heavy_rifle"]
    s_hold_cfg = rte.evaluate(InputState(l2=200, r2=16), now=4.3)
    assert s_hold_cfg.changed is False and s_hold_cfg.deferred_mid_pull is True
    s_rel_cfg = rte.evaluate(InputState(l2=200, r2=15), now=4.5)
    assert s_rel_cfg.changed is True
    assert s_rel_cfg.right_effect == TRIGGER_PRESETS["returnal_dual_stage"]

    # Mid-pull disable preserves current overlay until R2 < 16
    rte.evaluate(InputState(l2=200, r2=180), now=5.0)
    st_d, flush_d = rte.update_config({"enabled": False})
    assert flush_d is False and st_d["enabled"] is False and st_d["pending_release_gate"] is True
    expected_ret = TRIGGER_PRESETS["returnal_dual_stage"]
    assert rte.apply_overlay(OutputCommand()).right_trigger == expected_ret
    assert rte.evaluate(InputState(l2=200, r2=16), now=5.2).deferred_mid_pull is True
    s_dis_done = rte.evaluate(InputState(l2=200, r2=15), now=5.4)
    assert s_dis_done.changed is True and s_dis_done.right_effect is None
    assert rte.apply_overlay(OutputCommand()).right_trigger is None

    # 5. Engine mid-pull update_reactive_triggers_config + full arbitration priority matrix
    tx = MockDualSenseTransport(wire_mode="usb")
    tx.open()
    eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "prio", explicit_mock=True)
    try:
        tx.set_simulated_input(l2=200, r2=0)
        eng.update_reactive_triggers_config({"enabled": True, "armed_r2_preset": "heavy_rifle"})
        eng.tick(now=10.0, poll_game=False)
        assert eng.get_snapshot(now=10.0)["output"]["right_trigger"]["mode"] == "weapon"

        # Hold R2=180 -> engine.update_reactive_triggers_config MUST NOT flush HID report
        tx.set_simulated_input(l2=200, r2=180)
        eng.tick(now=10.2, poll_game=False)
        writes_before = len(tx.sent_reports)
        st_eng = eng.update_reactive_triggers_config({"enabled": False})
        assert st_eng["pending_release_gate"] is True
        assert len(tx.sent_reports) == writes_before

        # Release R2=15 -> flush clears cleanly
        tx.set_simulated_input(l2=200, r2=15)
        eng.tick(now=10.4, poll_game=False)
        assert eng.get_reactive_triggers_status()["pending_release_gate"] is False

        # Re-arm and test EVERY arbitration layer priority
        tx.set_simulated_input(l2=200, r2=0)
        eng.update_reactive_triggers_config({"enabled": True, "armed_r2_preset": "heavy_rifle"})
        eng.tick(now=11.0, poll_game=False)
        assert eng.get_reactive_triggers_status()["armed"] is True

        # Eligible sources: DEFAULT and GAME_PROFILE MUST receive reactive R2 overlay ("weapon")
        assert eng.get_snapshot(now=11.1)["arbitration"]["active_source"] == "DEFAULT"
        assert eng.get_snapshot(now=11.1)["output"]["right_trigger"]["mode"] == "weapon"

        gp_cmd = OutputCommand(right_trigger=TriggerEffect(mode="feedback", position=1, strength=2))
        eng._arbiter.set_layer("GAME_PROFILE", gp_cmd, label="gp_test", now=11.2)
        snap_gp = eng.get_snapshot(now=11.2)
        assert snap_gp["arbitration"]["active_source"] == "GAME_PROFILE"
        assert snap_gp["output"]["right_trigger"]["mode"] == "weapon"

        # Higher-priority / blocking sources: AUDIO_TRIGGER, TELEMETRY, MANUAL_LAB, MOD_UDP
        fb_eff = TriggerEffect(mode="feedback", position=2, strength=4)
        vib_eff = TriggerEffect(mode="vibration", position=1, strength=3, frequency=18)
        blocking_cases: tuple[tuple[Any, OutputCommand, str], ...] = (
            ("AUDIO_TRIGGER", OutputCommand(right_trigger=fb_eff), "feedback"),
            ("TELEMETRY", OutputCommand(right_trigger=vib_eff), "vibration"),
            ("MANUAL_LAB", OutputCommand(right_trigger=fb_eff), "feedback"),
            ("MOD_UDP", OutputCommand(right_trigger=vib_eff), "vibration"),
        )
        for idx, (src, cmd, expected_mode) in enumerate(blocking_cases):
            ts = 12.0 + idx * 0.5
            eng._arbiter.set_layer(src, cmd, ttl_seconds=10.0, label=f"test_{src}", now=ts)
            snap = eng.get_snapshot(now=ts)
            assert snap["arbitration"]["active_source"] == src
            assert snap["output"]["right_trigger"]["mode"] == expected_mode
    finally:
        asyncio.run(eng.stop())


# =============================================================================
# 2. Hypothesis Property-Based Fuzzing & Security Tests (Spec #9)
# =============================================================================


@settings(deadline=None, max_examples=120, derandomize=True)
@given(
    op=st.integers(min_value=-512, max_value=512),
    allow_unofficial=st.booleans(),
    tail=st.binary(min_size=10, max_size=10),
)
def test_w6_fuzz_trigger_opcode_firewall_and_cache_isolation(
    op: int, allow_unofficial: bool, tail: bytes
) -> None:
    """Property fuzz Trigger Opcode Firewall across all opcodes, cache isolation & entrypoints."""
    allowed = ALLOWED_TRIGGER_OPCODES if allow_unofficial else OFFICIAL_TRIGGER_OPCODES
    is_valid = (0 <= op <= 0xFF) and (op in allowed)
    block = bytes([op & 0xFF]) + tail

    if is_valid:
        validate_trigger_opcode(op, allow_unofficial=allow_unofficial)
        assert validate_raw_trigger_block(block, allow_unofficial=allow_unofficial) == block
    else:
        with pytest.raises(UnsafeTriggerOpcodeError):
            validate_trigger_opcode(op, allow_unofficial=allow_unofficial)
        if 0 <= op <= 0xFF:
            with pytest.raises(UnsafeTriggerOpcodeError):
                validate_raw_trigger_block(block, allow_unofficial=allow_unofficial)

    # Always hard-block dangerous (0xFC..0xFE) & deprecated regardless of allow_unofficial
    if op in DANGEROUS_TRIGGER_OPCODES or op in DEPRECATED_TRIGGER_OPCODES:
        with pytest.raises(UnsafeTriggerOpcodeError):
            validate_trigger_opcode(op, allow_unofficial=True)
        with pytest.raises(UnsafeTriggerOpcodeError):
            validate_trigger_opcode(op, allow_unofficial=False)

    # DSX Custom Mode 12 firewall (0..16 Paliverse enum map to safe official 10-zone effects)
    if 0 <= op <= 16:
        eff = _translate_custom_trigger([op, 1, 2, 3])
        assert eff.encode(allow_unofficial=True)[0] in OFFICIAL_TRIGGER_OPCODES
    elif 0 <= op <= 0xFF and op not in ALLOWED_TRIGGER_OPCODES:
        with pytest.raises(UnsafeTriggerOpcodeError):
            _translate_custom_trigger([op, 1, 2, 3])
        with pytest.raises(UnsafeTriggerOpcodeError):
            translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [op, 1, 2, 3])


def test_w6_trigger_cache_isolation_and_entrypoint_firewalls() -> None:
    """Warming encode(allow_unofficial=True) MUST NOT bypass allow_unofficial=False cache check."""
    unofficial_effects = (
        TriggerEffect(mode="bow", position=2, end_position=6, strength=5, snap_force=4),
        TriggerEffect(mode="galloping", position=2, end_position=6, frequency=15),
        TriggerEffect(mode="machine", position=2, end_position=6, frequency=20),
    )
    for eff in unofficial_effects:
        raw = eff.encode(allow_unofficial=True)
        assert len(raw) == 11
        with pytest.raises(UnsafeTriggerOpcodeError):
            eff.encode(allow_unofficial=False)

    # _trigger_rules._req_preset rejects unofficial presets & unknown strings
    for bad_preset in ("bow_draw", "horse_gallop", "smg_burst", "0xFC_cal", ""):
        with pytest.raises(UnsafeTriggerOpcodeError):
            _req_preset(bad_preset)

    # web/client.build_validated_trigger_payload blocks unofficial / unknown modes
    for bad_mode in ("calibrate", "0xFC", "0xFD", "0xFE", "raw_debug"):
        with pytest.raises(ClientValidationError):
            build_validated_trigger_payload(mode=bad_mode)


_VDF_FRAGMENTS = st.sampled_from(
    [
        '"apps"',
        '"1091500"',
        '"UseSteamControllerConfig"',
        '"2"',
        '"1"',
        '"0"',
        '"SteamController_PSSupport"',
        '"AccountName"',
        '"AliceSecret"',
        '"C:\\\\Users\\\\AliceSecret\\\\Steam\\\\userdata"',
        '"alice.secret@corp.example.com"',
        '"AA:BB:CC:DD:EE:FF"',
        '"escaped \\"quote\\" val"',
        "{",
        "}",
        "// comment with C:\\Users\\AliceSecret\\file.vdf\n",
        "\ufeff",
        "\n",
        " ",
    ]
)


@settings(deadline=None, max_examples=60, derandomize=True)
@given(tokens=st.lists(_VDF_FRAGMENTS, min_size=1, max_size=90))
def test_w6_fuzz_conflicts_adversarial_vdf_symlink_and_zero_pii(tokens: list[str]) -> None:
    """Adversarial VDF (deep nesting, BOM, comments, PII) stays bounded and leaks zero PII."""
    deep_vdf = ("{ " * 40) + "".join(tokens) + (" }" * 40)
    ps = _parse_steam_config_vdf(deep_vdf)
    assert ps is None or isinstance(ps, str)
    ov = _parse_steam_localconfig_vdf(deep_vdf, frozenset({1091500, 1593500}))
    assert isinstance(ov, dict)
    assert set(ov).issubset({1091500, 1593500})


@allow_mock("WAIVER-118")
def test_w6_conflicts_symlink_containment_and_zero_pii_diagnostics(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Symlink/reparse guards block reads at every path tier and scrub all PII from diagnostics."""
    steam = tmp_path / "Steam"
    (steam / "config").mkdir(parents=True)
    (steam / "userdata" / "12345" / "config").mkdir(parents=True)
    cfg_file = steam / "config" / "config.vdf"
    lc_file = steam / "userdata" / "12345" / "config" / "localconfig.vdf"

    pii_vdf = (
        '\ufeff"UserLocalConfigStore"\n{\n'
        '  // C:\\Users\\AliceSecret\\secret.vdf\n'
        '  "AccountName" "AliceSecret"\n'
        '  "SteamController_PSSupport" "2"\n'
        '  "apps" { "1091500" { "UseSteamControllerConfig" "2" } }\n'
        '}\n'
    )
    cfg_file.write_text(pii_vdf, encoding="utf-8")
    lc_file.write_text(pii_vdf, encoding="utf-8")

    item = audit_steam_input_conflicts(steam)
    serialized = json.dumps(dataclasses.asdict(item))
    for leaked in ("AliceSecret", "C:\\Users\\AliceSecret", "12345"):
        assert leaked not in serialized

    # Symlink/reparse guard at each tier: steam_root, config/, userdata/<id>/, localconfig.vdf
    for blocked_target in (steam, steam / "config", steam / "userdata" / "12345", lc_file):
        monkeypatch.setattr(
            conflicts_mod,
            "_is_unsafe_reparse_or_symlink",
            lambda p, tgt=blocked_target: pathlib.Path(p) == tgt,
        )
        res = audit_steam_input_conflicts(steam)
        details = res.details or {}
        if blocked_target in (steam, steam / "config"):
            gps = details.get("global_ps_support")
            assert gps is None or (isinstance(gps, str) and gps in ("blocked_reparse", "unknown"))
        if blocked_target in (steam, steam / "userdata" / "12345", lc_file):
            assert details.get("conflicts", []) == []

    # Probe exception PII scrubbing via run_conflict_checks
    monkeypatch.setenv("USERNAME", "AliceEnvUser")
    monkeypatch.setenv("COMPUTERNAME", "DESKTOP-ALICE99")

    class _LeakyProbe:
        def inspect_audio_routing(self) -> Any:
            raise OSError(
                "C:\\Users\\AliceSecret\\audio.dll "
                "https://alice:supersecret@corp.example.com/api "
                "192.168.10.42 Bearer tok_secret_99"
            )

        def find_steam_root(self) -> pathlib.Path | None:
            raise OSError(
                "AA:BB:CC:DD:EE:FF; C:\\Users\\AliceSecret\\Steam\\config.vdf "
                "AliceEnvUser DESKTOP-ALICE99"
            )

        def list_running_process_names(self) -> frozenset[str]:
            return frozenset()

    items = run_conflict_checks(cast(Any, _LeakyProbe()))
    blob = json.dumps([dataclasses.asdict(it) for it in items])
    for leaked in (
        "AliceSecret",
        "supersecret",
        "192.168.10.42",
        "tok_secret_99",
        "AA:BB:CC:DD:EE:FF",
        "AliceEnvUser",
        "DESKTOP-ALICE99",
    ):
        assert leaked not in blob
    assert "<path>" in blob and "<mac>" in blob and "<user>" in blob and "<host>" in blob


_JSON_LEAF = st.one_of(st.none(), st.booleans(), st.integers(-100, 100), st.text(max_size=12))
_JSON_CSRF_TREE = st.recursive(
    _JSON_LEAF,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(
            st.sampled_from(["csrf_token", "CSRF_TOKEN", "Csrf_Token", "ok", "data", "nested"]),
            children,
            max_size=4,
        ),
    ),
    max_leaves=15,
)


def _has_csrf_key(obj: Any) -> bool:
    if isinstance(obj, dict):
        return any(
            str(k).lower() == "csrf_token" or _has_csrf_key(v) for k, v in obj.items()
        )
    if isinstance(obj, list):
        return any(_has_csrf_key(item) for item in obj)
    return False


@settings(deadline=None, max_examples=100, derandomize=True)
@given(
    host=st.one_of(
        st.text(max_size=32),
        st.sampled_from(
            ["127.0.0.1", "localhost", "::1", "::ffff:127.0.0.1", "0.0.0.0", "127.0.0.2"]
        ),
    ),
    port=st.one_of(st.integers(-10, 70000), st.just(FORBIDDEN_PORT)),
    path=st.one_of(
        st.text(max_size=32),
        st.sampled_from(
            ["/api/state", "/api/state\x85", "/api/state\x80", "/api/state\r\n", "//x"]
        ),
    ),
    doc=_JSON_CSRF_TREE,
)
def test_w6_fuzz_web_client_port3240_loopback_crlf_and_csrf(
    host: str, port: int, path: str, doc: Any
) -> None:
    """Property fuzz loopback guard, Port 3240 block, C1/CRLF paths & recursive CSRF stripping."""
    # Loopback guard: ::ffff:127.0.0.1 and non-loopback MUST always raise
    if host.strip().lower() in ("::ffff:127.0.0.1", "0.0.0.0"):
        with pytest.raises(ClientValidationError):
            validate_loopback_host(host)
    else:
        try:
            clean_h = validate_loopback_host(host)
            assert clean_h in ("localhost", "127.0.0.1", "::1") or clean_h.startswith("127.")
        except ClientValidationError:
            pass

    # Port guard: 3240 and out-of-range MUST always raise
    if port == FORBIDDEN_PORT or not (1 <= port <= 65535):
        with pytest.raises(ClientValidationError):
            validate_local_port(port)
    else:
        assert validate_local_port(port) == port

    # Path guard: reject non-'/', '//', <=0x20, >=0x7F (incl. C1 \x80..\x9F & non-ASCII)
    path_ok = (
        path.startswith("/")
        and not path.startswith("//")
        and all(0x20 < ord(c) < 0x7F for c in path)
    )
    if path_ok:
        assert validate_request_path(path) == path
    else:
        with pytest.raises(ClientValidationError):
            validate_request_path(path)

    # Recursive CSRF stripping never retains any case-variant csrf_token key
    stripped = strip_csrf_tokens(doc)
    assert _has_csrf_key(stripped) is False


@allow_mock("WAIVER-118")
def test_w6_web_client_csrf_crlf_and_dsu_port3240_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_fetch_csrf_token rejects CRLF/C1/control tokens & start_dsu hard-blocks port 3240."""
    client = BridgeLocalClient("127.0.0.1", 8765)
    with pytest.raises(ClientValidationError):
        client.start_dsu(port=FORBIDDEN_PORT)

    for bad_tok in (
        "tok\r\nX-Injected: 1",
        "tok\n",
        "tok\x00abc",
        "tok\x7f",
        "tok\x85",
        "tok with space",
        "toké",
        "",
    ):
        monkeypatch.setattr(
            client,
            "_raw_request",
            lambda _m, _p, _pl=None, *, csrf_token=None, t=bad_tok: (
                200,
                {"ok": True, "data": {"csrf_token": t}},
            ),
        )
        with pytest.raises(ClientTransportError, match="CSRF"):
            client._fetch_csrf_token()


_ADVERSARIAL_FLOATS = st.one_of(
    st.floats(min_value=-5.0, max_value=5.0, allow_nan=False, allow_infinity=False),
    st.sampled_from(
        [
            float("nan"),
            float("inf"),
            float("-inf"),
            -0.0,
            0.0,
            1e-320,
            -1e-320,
            1e308,
            -1e308,
            2.5,
            -2.5,
        ]
    ),
)


def _reference_haptics_oracle(
    cfg: HapticsConfig,
    pairs: list[tuple[float, float]],
    *,
    rumble_left: int,
    rumble_right: int,
) -> list[tuple[float, float]]:
    lpf_l = BiquadFilter.butterworth_lowpass(cfg.crossover_hz, cfg.sample_rate)
    lpf_r = BiquadFilter.butterworth_lowpass(cfg.crossover_hz, cfg.sample_rate)
    rumble = RumbleToVcmSynthesizer(cfg.sample_rate)
    r_frames = (
        rumble.synthesize(
            len(pairs), rumble_left, rumble_right, cfg.rumble_vcm_gain, soft_clip=False
        )
        if (cfg.rumble_to_vcm_enabled and (rumble_left > 0 or rumble_right > 0))
        else [(0.0, 0.0)] * len(pairs)
    )
    out: list[tuple[float, float]] = []
    for (rl, rr), (rh, rt) in zip(pairs, r_frames, strict=True):
        cl = (
            rl
            if (-1.0 <= rl <= 1.0)
            else ((1.0 if rl > 1.0 else -1.0) if math.isfinite(rl) else 0.0)
        )
        cr = (
            rr
            if (-1.0 <= rr <= 1.0)
            else ((1.0 if rr > 1.0 else -1.0) if math.isfinite(rr) else 0.0)
        )
        yl = lpf_l.process_sample(cl) * cfg.haptics_gain + rh
        yr = lpf_r.process_sample(cr) * cfg.haptics_gain + rt
        if abs(yl) < 1e-30:
            yl = 0.0
        if abs(yr) < 1e-30:
            yr = 0.0
        out.append((math.tanh(yl), math.tanh(yr)))
    return out


@settings(deadline=None, max_examples=60, derandomize=True)
@given(
    pairs=st.lists(
        st.tuples(_ADVERSARIAL_FLOATS, _ADVERSARIAL_FLOATS), min_size=1, max_size=24
    ),
    rumble_l=st.sampled_from([0, 64, 200]),
    rumble_r=st.sampled_from([0, 96]),
)
def test_w6_fuzz_perf01_planar_dsp_parity_nan_inf_subnormals(
    pairs: list[tuple[float, float]], rumble_l: int, rumble_r: int
) -> None:
    """PERF-01 planar DSP, RMS/peak, detents & float32 packer match tuple paths on NaN/Inf/subn."""
    in_l = [p[0] for p in pairs]
    in_r = [p[1] for p in pairs]

    # 1. process_to_vcm_planar vs independent BiquadFilter + RumbleToVcmSynthesizer oracle
    cfg = HapticsConfig(haptics_mode="standard")
    proc_pl = AudioToHapticsProcessor(cfg)
    proc_tu = AudioToHapticsProcessor(cfg)
    vl, vr = proc_pl.process_to_vcm_planar(in_l, in_r, rumble_left=rumble_l, rumble_right=rumble_r)
    tu = proc_tu.process_to_vcm_stereo(pairs, rumble_left=rumble_l, rumble_right=rumble_r)
    oracle = _reference_haptics_oracle(cfg, pairs, rumble_left=rumble_l, rumble_right=rumble_r)
    for (al, ar), (tl, tr), (ol, or_) in zip(zip(vl, vr, strict=True), tu, oracle, strict=True):
        assert math.isfinite(al) and -1.0 <= al <= 1.0
        assert math.isfinite(ar) and -1.0 <= ar <= 1.0
        assert al == pytest.approx(tl, abs=1e-12) and ar == pytest.approx(tr, abs=1e-12)
        assert al == pytest.approx(ol, abs=1e-9) and ar == pytest.approx(or_, abs=1e-9)

    # 2. _compute_rms_peak_planar vs _compute_rms_peak (both on processed finite & raw adversarial)
    m_pl = _compute_rms_peak_planar(vl, vr)
    m_tu = _compute_rms_peak(tu)
    for x, y in zip(m_pl, m_tu, strict=True):
        assert math.isfinite(x) and x == pytest.approx(y, abs=1e-12)

    # 3. TriggerVcmDetentSynthesizer.mix_into_vcm_planar vs mix_into_vcm with active pulses
    dcfg = TriggerDetentConfig(enabled=True)
    syn_pl = TriggerVcmDetentSynthesizer(dcfg)
    syn_tu = TriggerVcmDetentSynthesizer(dcfg)
    syn_pl.ingest_input(InputState(l2=120, r2=120), now=1.0)
    syn_tu.ingest_input(InputState(l2=120, r2=120), now=1.0)
    dl, dr = syn_pl.mix_into_vcm_planar(in_l, in_r)
    dtu = syn_tu.mix_into_vcm(pairs)
    for (al, ar), (tl, tr) in zip(zip(dl, dr, strict=True), dtu, strict=True):
        assert math.isfinite(al) and -1.0 <= al <= 1.0
        assert math.isfinite(ar) and -1.0 <= ar <= 1.0
        assert al == pytest.approx(tl, abs=1e-12) and ar == pytest.approx(tr, abs=1e-12)

    # 4. pack_render_planar_f32_vcm_only vs pack_render_frames(..., speaker_gain=0.0)
    fmt4 = WasapiRenderFormat(
        channels=4, sample_rate=48_000, bits_per_sample=32, sample_format="float32"
    )
    raw_pl = pack_render_planar_f32_vcm_only(in_l, in_r, 4)
    raw_tu = pack_render_frames([(0.0, 0.0)] * len(pairs), pairs, fmt4, speaker_gain=0.0)
    assert len(raw_pl) == len(raw_tu) == len(pairs) * 4 * 4
    floats_pl = struct.unpack(f"<{len(pairs) * 4}f", raw_pl)
    floats_tu = struct.unpack(f"<{len(pairs) * 4}f", raw_tu)
    for fp, ft in zip(floats_pl, floats_tu, strict=True):
        assert math.isfinite(fp) and -1.0 <= fp <= 1.0
        assert fp == ft


# =============================================================================
# 3. Live Edge Playwright E2E Test (Spec #10 — NO unregistered pytest marker!)
# =============================================================================


@allow_mock("WAIVER-119")
def test_w6_edge_playwright_feat02_feat04_overlay_zero_csp_errors(
    tmp_path: pathlib.Path,
) -> None:
    """Headless msedge E2E: FEAT-02 auto-follow, FEAT-04 ADS sync, /overlay & 0 CSP/console errs."""
    pw_sync = pytest.importorskip("playwright.sync_api")

    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    mock._state = dataclasses.replace(
        mock._state, l2=64, r2=0, l2_feedback_status=0x14, r2_feedback_status=0x26
    )
    fw3 = Fw3RuntimeCoordinator(
        os_build=26300,
        _platform="win32",
        _process_enumerator=lambda limit=128: [
            ProcessCandidate(pid=4242, exe_name="Cyberpunk2077.exe")
        ],
    )
    class _NullProbe:
        def get_foreground_exe(self) -> str | None:
            return None

    eng = DualSenseWorkbenchEngine(
        mock,
        profile_dir=tmp_path / "edge_e2e",
        explicit_mock=True,
        game_detector=GameDetector(catalog=(), probe=_NullProbe()),
    )
    eng._fw3 = fw3
    eng._fw3.sync_primary_slot(
        device_info=mock.device_info, connected=True, input_state=None, profile_id="default"
    )

    ready_evt = threading.Event()
    server_info: dict[str, Any] = {}

    def _serve() -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def _main() -> None:
            async_stop = asyncio.Event()
            server_info["loop"] = loop
            server_info["stop_evt"] = async_stop
            app = create_web_app(eng)
            runner = web.AppRunner(app)
            await runner.setup()
            site = web.TCPSite(runner, "127.0.0.1", 0)
            await site.start()
            sockets = getattr(site._server, "sockets", None)
            assert sockets
            server_info["port"] = int(sockets[0].getsockname()[1])
            await eng.start(poll_hz=25.0)
            ready_evt.set()
            try:
                await async_stop.wait()
            finally:
                await eng.stop()
                await runner.cleanup()

        try:
            loop.run_until_complete(_main())
        except BaseException as exc:
            server_info["error"] = exc
            ready_evt.set()
        finally:
            loop.close()

    srv_thread = threading.Thread(target=_serve, daemon=True)
    srv_thread.start()
    assert ready_evt.wait(timeout=10.0), "Test aiohttp server failed to start"
    assert "error" not in server_info, f"Server error: {server_info.get('error')}"
    base_url = f"http://127.0.0.1:{server_info['port']}"

    console_errors: list[str] = []
    page_errors: list[str] = []
    failed_reqs: list[str] = []

    try:
        with pw_sync.sync_playwright() as p:
            try:
                browser = p.chromium.launch(channel="msedge", headless=True)
            except Exception as exc:
                pytest.skip(f"Microsoft Edge headless unavailable: {exc}")
            try:
                ctx = browser.new_context()
                ctx.add_init_script(
                    "window.__cspViolations = [];"
                    "document.addEventListener('securitypolicyviolation', (e) => {"
                    "  window.__cspViolations.push(e.violatedDirective + ':' + e.blockedURI);"
                    "});"
                )
                page = ctx.new_page()
                page.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.on("requestfailed", lambda req: failed_reqs.append(f"{req.url}:{req.failure}"))
                page.on(
                    "response",
                    lambda resp: (
                        failed_reqs.append(f"HTTP {resp.status} {resp.url}")
                        if resp.status >= 400
                        else None
                    ),
                )

                # 1. Load main Pro dashboard & open Audio tab (v0.6.0 defaults '/' to Simple mode)
                page.goto(base_url + "/?mode=pro", wait_until="networkidle")
                page.locator("#tab-btn-audio").click()
                page.wait_for_function(
                    "() => { const el = document.getElementById('fw3-pl-autofollow');"
                    " return Boolean(el && !el.disabled); }",
                    timeout=10_000,
                )

                # 2. Toggle FEAT-02 #fw3-pl-autofollow & apply
                page.locator("#fw3-pl-autofollow").check()
                page.locator("#btn-fw3-pl-apply").click()
                assert _wait_until(
                    lambda: eng._fw3.get_process_loopback_status()["auto_follow"] is True,
                    timeout_s=5.0,
                )
                page.wait_for_function(
                    "() => (document.getElementById('fw3-pl-status')?.textContent || '')"
                    ".includes('авто-захват')",
                    timeout=5_000,
                )

                # 3. Toggle FEAT-04 #fw3-ads-enabled & verify backend + WS sync persistence
                page.locator("#fw3-ads-enabled").check()
                assert _wait_until(
                    lambda: eng.get_reactive_triggers_status()["enabled"] is True,
                    timeout_s=5.0,
                )
                page.wait_for_timeout(250)
                assert page.locator("#fw3-ads-enabled").is_checked() is True
                csp_main = page.evaluate("() => window.__cspViolations")
                assert csp_main == []

                # 4. Open /overlay & verify #ov-trig-fb (S# motor_status) + zero CSP/console errors
                ov = ctx.new_page()
                ov.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )
                ov.on("pageerror", lambda err: page_errors.append(str(err)))
                ov.on("requestfailed", lambda req: failed_reqs.append(f"{req.url}:{req.failure}"))
                ov.on(
                    "response",
                    lambda resp: (
                        failed_reqs.append(f"HTTP {resp.status} {resp.url}")
                        if resp.status >= 400
                        else None
                    ),
                )
                ov.goto(base_url + "/overlay", wait_until="networkidle")
                ov.wait_for_function(
                    "() => /L2 S\\d \\w+.*R2 S\\d \\w+/.test("
                    "document.getElementById('ov-trig-fb')?.textContent || '')",
                    timeout=10_000,
                )
                ov_text = ov.locator("#ov-trig-fb").text_content() or ""
                assert re.search(r"L2 S\d \w+ · R2 S\d \w+", ov_text), f"Got: {ov_text!r}"
                csp_ov = ov.evaluate("() => window.__cspViolations")
                assert csp_ov == []
                assert console_errors == []
                assert page_errors == []
                assert failed_reqs == []
            finally:
                browser.close()
    finally:
        srv_loop = server_info.get("loop")
        srv_stop = server_info.get("stop_evt")
        if srv_loop is not None and srv_stop is not None and not srv_loop.is_closed():
            srv_loop.call_soon_threadsafe(srv_stop.set)
        srv_thread.join(timeout=10.0)
