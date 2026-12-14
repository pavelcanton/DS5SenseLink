"""Round 2 adversarial test suite for Wave C Track 2 (core/ Engine Coordinators, F1-F14)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import io
import pathlib
import socket
import threading
import time
import wave
from collections.abc import Callable
from typing import Any
from unittest.mock import patch

import pytest
from tests._waiver_helpers import allow_mock

import dualsense_bridge.audio.endpoint_volume as ep_vol_mod
import dualsense_bridge.audio.live_stream as live_stream_mod
import dualsense_bridge.audio.process_loopback as pl_mod
import dualsense_bridge.audio.wasapi_com as wasapi_com_mod
import dualsense_bridge.audio.wasapi_ctypes as wasapi_ctypes_mod
import dualsense_bridge.core._runtime._hid_async as hid_async_mod
import dualsense_bridge.core.engine as engine_mod
import dualsense_bridge.telemetry.dsu_server as dsu_mod
import dualsense_bridge.transport.win32_hid as win32_hid_mod
from dualsense_bridge.audio.endpoint_volume import MockAudioEndpointController
from dualsense_bridge.audio.live_stream import (
    LiveAudioHapticsWorker,
    LiveHapticsStatus,
    MockLoopbackCapture,
)
from dualsense_bridge.core._runtime._engine_audio import _CoalescedBurstRunner
from dualsense_bridge.core._runtime._fw2_runtime import Fw2RuntimeCoordinator
from dualsense_bridge.core._runtime._fw3_runtime import _MockProcessLoopbackCapture
from dualsense_bridge.core._runtime._hid_async import (
    CoalescedAsyncFlusher,
    cancel_task_safely,
    discover_hid_cancellable,
    try_hotplug_reconnect,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameDetector, GameMetadata
from dualsense_bridge.protocol.calibration import build_feature_calibration_report
from dualsense_bridge.protocol.constants import (
    AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
    DUALSENSE_EDGE_PID,
    DUALSENSE_PID,
    SONY_VID,
    MuteLedMode,
)
from dualsense_bridge.protocol.edge import DS_BUTTONS2_MUTE, EDGE_BUTTONS2_PADDLE_LEFT
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport


class _FakePhysicalTx:
    """Thread-safe deterministic physical HID transport fake for concurrency & yield tests."""

    def __init__(
        self,
        info: DeviceInfo,
        *,
        connected: bool = True,
        raw_imu_calibration: bytes | None = None,
        on_close: Callable[[], None] | None = None,
        on_send: Callable[[OutputCommand], None] | None = None,
        on_read: Callable[[], InputState | None] | None = None,
    ) -> None:
        self._info = info
        self._connected = connected
        self._raw_imu_calibration = raw_imu_calibration
        self._on_close = on_close
        self._on_send = on_send
        self._on_read = on_read
        self._lock = threading.Lock()
        self.input_queue: list[InputState] = []
        self.sent_commands: list[OutputCommand] = []
        self.open_calls = 0
        self.close_calls = 0
        self.read_calls = 0
        self.read_error_once: BaseException | None = None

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
            self.open_calls += 1
            self._connected = True

    def close(self) -> None:
        if self._on_close is not None:
            self._on_close()
        with self._lock:
            self.close_calls += 1
            self._connected = False

    def enqueue(self, states: list[InputState]) -> None:
        with self._lock:
            self.input_queue.extend(states)

    def read_input(self, timeout_ms: int = 4) -> InputState | None:
        del timeout_ms
        if self._on_read is not None:
            return self._on_read()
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
        if self._on_send is not None:
            self._on_send(command)
        with self._lock:
            if not self._connected:
                raise OSError("HID transport closed")
            self.sent_commands.append(command)
            if self._info.connection_mode == "bluetooth":
                return build_bt_output_report(command)
            return build_usb_output_report(command)

    def prime_bt_audio(self) -> bytes:
        with self._lock:
            if not self._connected:
                raise OSError("HID transport closed")
            return b"\x32" + bytes(77)

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        with self._lock:
            if not self._connected:
                raise OSError("HID transport closed")
            return b"\x32" + tlv_64b[:64]


class _SpyBtOps:
    """Fake BtDisconnectOps tracking calls and supporting deterministic fault injection."""

    def __init__(self, *, fault: BaseException | None = None) -> None:
        self.fault = fault
        self.disconnected: list[int] = []
        self.done_evt = threading.Event()

    def find_first_radio(self) -> tuple[int | None, int | None, int]:
        if self.fault is not None:
            err = self.fault
            self.fault = None
            raise err
        return 101, 202, 0

    def find_next_radio(self, find_handle: int) -> tuple[int | None, int]:
        del find_handle
        return None, 259

    def find_radio_close(self, find_handle: int) -> None:
        del find_handle

    def disconnect_acl(self, radio_handle: int, bth_addr: int) -> tuple[bool, int]:
        del radio_handle
        self.disconnected.append(bth_addr)
        self.done_evt.set()
        return True, 0

    def close_handle(self, handle: int) -> None:
        del handle


class _CustomFatal(BaseException):
    """Non-Exception BaseException used to test transactional worker cleanup."""


def _make_dev(
    path: str, mode: ConnectionMode, *, pid: int = DUALSENSE_PID, mac: str = ""
) -> DeviceInfo:
    return DeviceInfo(
        path=path,
        vid=SONY_VID,
        pid=pid,
        product_name="DualSense",
        connection_mode=mode,
        mac_address=mac,
    )


def _native_usb_game() -> GameMetadata:
    return GameMetadata(
        exe_names=("native_demo.exe",),
        title="Native USB Demo",
        profile_id="fps_shooter",
        native_dualsense_usb=True,
        native_dualsense_bt=False,
        notes="",
        game_id="native_usb_demo",
        passthrough_mode="native_usb_yield",
    )


def _make_wav_b64() -> str:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(48000)
        wf.writeframes(b"\x00\x10\x00\xf0" * 64)
    return base64.b64encode(buf.getvalue()).decode("ascii")


class _FnProbe:
    """Deterministic ProcessProbe wrapper for foreground exe tests."""

    def __init__(self, fn: Callable[[], str | None]) -> None:
        self._fn = fn

    def get_foreground_exe(self) -> str | None:
        return self._fn()


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# 1. F1 [P0] Auto-Yield HID Violation on BT/Mock -> USB Hot-Plug Reconnect
@pytest.mark.integration
def test_r2_hotplug_bt_to_usb_native_yield_zero_hid_io_leak(tmp_path: pathlib.Path) -> None:
    native = _native_usb_game()
    det = GameDetector(probe=_FnProbe(lambda: "native_demo.exe"), catalog=(native,))
    close_entered = threading.Event()
    allow_close = threading.Event()

    def _slow_bt_close() -> None:
        close_entered.set()
        allow_close.wait(timeout=2.0)

    bt_tx = _FakePhysicalTx(_make_dev("bt://pad0", "bluetooth"), on_close=_slow_bt_close)
    usb_tx = _FakePhysicalTx(_make_dev("usb://pad0", "usb"), connected=False)
    usb_tx.enqueue([InputState(lx=250, r2=255), InputState(lx=10, l2=255)])
    eng = DualSenseWorkbenchEngine(
        bt_tx,
        profile_dir=tmp_path / "p_f1",
        game_detector=det,
        audio_endpoint_controller=MockAudioEndpointController(),
    )

    async def _run() -> None:
        await eng.start(poll_hz=30.0)
        try:
            eng.tick(poll_game=True, read_transport=False)
            assert eng.is_yielding_hid is False
            eng._last_input_rx_monotonic = time.monotonic() - 10.0

            hp = asyncio.create_task(
                try_hotplug_reconnect(eng, lambda: [usb_tx.device_info], lambda _d: usb_tx)
            )
            assert await asyncio.to_thread(close_entered.wait, 2.0)
            # Let the 250 Hz FastHidInputPump spin while old_tx.close() is blocked
            await asyncio.sleep(0.06)
            allow_close.set()
            assert await hp is True

            assert eng.is_yielding_hid is True
            assert eng._yield_reason == "native_usb_yield"
            assert usb_tx.read_calls == 0
            assert usb_tx.sent_commands == []
            assert bt_tx.close_calls == 1

            # Reverse direction (R3): USB (yielding, live_haptics active with failing unplugged
            # USB sink) -> BT (non-yielding) switches to bt_0x32 BEFORE unpausing (0 USB opens!)
            usb_close_entered = threading.Event()
            usb_close_release = threading.Event()
            usb_unplugged = [False]
            usb_render_opens = [0]

            class _FailingUsbSink:
                @property
                def endpoint_name(self) -> str:
                    return "Fake USB 4ch"

                def open(self) -> object:
                    usb_render_opens[0] += 1
                    if usb_unplugged[0]:
                        raise OSError("DualSense USB 4-ch WASAPI endpoint unplugged")
                    return object()

                def write_frames(
                    self,
                    stereo_frames: list[tuple[float, float]],
                    vcm_frames: list[tuple[float, float]],
                    *,
                    speaker_gain: float = 0.0,
                ) -> int:
                    del vcm_frames, speaker_gain
                    return len(stereo_frames)

                def close(self) -> None:
                    return None

            live_w = LiveAudioHapticsWorker(
                capture_factory=MockLoopbackCapture, usb_render_factory=_FailingUsbSink
            )
            eng._live_haptics = live_w
            eng.start_live_haptics("auto")
            assert eng.get_live_haptics_status().paused is True
            usb_unplugged[0] = True
            opens_before_hp = usb_render_opens[0]

            def _slow_usb_close() -> None:
                usb_close_entered.set()
                usb_close_release.wait(timeout=2.0)

            usb_tx._on_close = _slow_usb_close
            usb_sends_before = len(usb_tx.sent_commands)
            bt_tx2 = _FakePhysicalTx(_make_dev("bt://pad1", "bluetooth"), connected=False)
            hp_bt = asyncio.create_task(
                try_hotplug_reconnect(eng, lambda: [bt_tx2.device_info], lambda _d: bt_tx2)
            )
            assert await asyncio.to_thread(usb_close_entered.wait, 2.0)
            await asyncio.sleep(0.05)
            assert usb_render_opens[0] == opens_before_hp
            usb_close_release.set()
            assert await hp_bt is True
            deadline = time.monotonic() + 2.0
            while eng.get_live_haptics_status().sink_mode != "bt_0x32":
                assert time.monotonic() < deadline
                await asyncio.sleep(0.01)
            assert usb_render_opens[0] == opens_before_hp
            assert len(usb_tx.sent_commands) == usb_sends_before == 0
            assert eng.is_yielding_hid is False
            assert len(bt_tx2.sent_commands) >= 1
            live_st = eng.get_live_haptics_status()
            assert live_st.running is True and live_st.paused is False
            assert live_st.sink_mode == "bt_0x32"
        finally:
            await eng.stop()

    asyncio.run(_run())


# 2. F2 [P0] --mock Zero-COM Violation on start_live_haptics("usb_4ch") & Mock Speaker-Mute Leak
@allow_mock("WAIVER-040")
@pytest.mark.integration
def test_r2_mock_mode_zero_com_usb_4ch_and_yield_exit_speaker_mute(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("Win32 COM / HID API must NEVER be called in --mock mode")

    monkeypatch.setattr(wasapi_ctypes_mod, "Win32WasapiLoopbackCapture", _forbid)
    monkeypatch.setattr(wasapi_ctypes_mod, "Win32WasapiDualSenseRender", _forbid)
    monkeypatch.setattr(wasapi_com_mod, "enumerate_wasapi_render_endpoints", _forbid)
    monkeypatch.setattr(live_stream_mod, "Win32WasapiLoopbackCapture", _forbid)
    monkeypatch.setattr(live_stream_mod, "Win32WasapiDualSenseRender", _forbid)
    monkeypatch.setattr(pl_mod, "Win32ProcessLoopbackCapture", _forbid)
    monkeypatch.setattr(win32_hid_mod, "Win32HidTransport", _forbid)
    monkeypatch.setattr(win32_hid_mod, "enumerate_dualsense_hid_devices", _forbid)
    monkeypatch.setattr(engine_mod, "Win32HidTransport", _forbid)
    monkeypatch.setattr(engine_mod, "enumerate_dualsense_hid_devices", _forbid)
    monkeypatch.setattr(ep_vol_mod, "create_default_audio_endpoint_controller", _forbid)

    mock_tx = MockDualSenseTransport(wire_mode="usb")
    mock_tx.open()
    native = _native_usb_game()
    active_exe = [""]
    det = GameDetector(probe=_FnProbe(lambda: active_exe[0] or None), catalog=(native,))
    eng = DualSenseWorkbenchEngine(
        mock_tx,
        profile_dir=tmp_path / "p_f2",
        game_detector=det,
        os_build=22631,
        explicit_mock=True,
    )
    eng._fw3._platform = "win32"
    eng._fw3._process_loopback_supported = True

    try:
        with pytest.raises(ValueError, match="usb_4ch"):
            eng.start_live_haptics("usb_4ch")
        assert eng.get_live_haptics_status().running is False

        with pytest.raises(ValueError, match="bt_0x32"):
            eng.start_live_haptics("bt_0x32")

        st_auto = eng.start_live_haptics("auto")
        assert st_auto.running is True and st_auto.sink_mode == "mock"

        ch_res = eng.run_channel_test("vcm_left")
        assert ch_res["played"] is False
        t10_res = eng.process_base64_haptic_audio(_make_wav_b64())
        assert t10_res["played"] is False and t10_res["playback_backend"] == "mock"

        pl_st = eng.configure_process_loopback(4242, include_tree=True)
        assert pl_st["active"] is True
        assert eng.scan_controllers()["connected_count"] == 1
        assert eng.disconnect_bluetooth()["ok"] is False
        eng._last_discovery_monotonic = 0.0
        asyncio.run(eng._maybe_handle_hotplug())

        # Enter & exit native_usb_yield under simulated USB -> ZERO speaker mute reports on mock!
        eng.set_connection_policy(simulated_connection_mode="usb")
        sent_before = len(mock_tx.sent_reports)
        active_exe[0] = "native_demo.exe"
        eng.tick(poll_game=True, read_transport=False)
        assert eng.is_yielding_hid is True
        active_exe[0] = ""
        eng.tick(poll_game=True, read_transport=False)
        assert eng.is_yielding_hid is False
        new_cmds = [r.command for r in mock_tx.sent_reports[sent_before:]]
        assert not any(c.audio_control == AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS for c in new_cmds)
    finally:
        eng.stop_live_haptics()
        asyncio.run(eng.stop())


# 3. F3 [P0] T3 Multi-Pad Mid-Scan Yield TOCTOU, Post-stop() Leak & Slot-Profile Firewall
@allow_mock("WAIVER-039", "WAIVER-040")
@pytest.mark.integration
def test_r2_t3_post_enum_yield_toctou_post_stop_leak_and_slot_profile_firewall(
    tmp_path: pathlib.Path,
) -> None:
    prim_info = _make_dev("bt://primary", "bluetooth")
    sec_info = _make_dev("bt://secondary-1", "bluetooth")
    prim_tx = _FakePhysicalTx(prim_info)
    created_sec: list[_FakePhysicalTx] = []

    def _sec_factory(dev: DeviceInfo) -> _FakePhysicalTx:
        tx = _FakePhysicalTx(dev, connected=False)
        created_sec.append(tx)
        return tx

    enum_mode = ["normal"]
    enum_entered = threading.Event()
    enum_release = threading.Event()

    def _enum() -> list[DeviceInfo]:
        if enum_mode[0] == "block_for_stop":
            enum_entered.set()
            enum_release.wait(timeout=2.0)
        return [prim_info, sec_info]

    eng = DualSenseWorkbenchEngine(
        prim_tx,
        profile_dir=tmp_path / "p_f3",
        audio_endpoint_controller=MockAudioEndpointController(),
        multi_pad_transport_factory=_sec_factory,
        multi_pad_enumerator=_enum,
    )

    # (a) Post-line-258 barrier right at sync_discovered_devices entry -> 0 opens, 0 sends, no error
    sync_entered = threading.Event()
    sync_release = threading.Event()
    orig_sync = eng._fw3._multi_pad.sync_discovered_devices

    def _barrier_sync(*args: Any, **kwargs: Any) -> Any:
        if kwargs.get("yield_active") is False and not sync_entered.is_set():
            sync_entered.set()
            sync_release.wait(timeout=2.0)
        return orig_sync(*args, **kwargs)

    with patch.object(eng._fw3._multi_pad, "sync_discovered_devices", side_effect=_barrier_sync):
        res_holder: list[dict[str, Any]] = []
        th = threading.Thread(target=lambda: res_holder.append(eng.scan_controllers()))
        th.start()
        assert sync_entered.wait(timeout=2.0)
        eng._policy.force_set_yield_active(True)
        eng._on_enter_yield()
        sync_release.set()
        th.join(timeout=2.0)

    assert len(created_sec) == 0
    assert res_holder[0]["connected_count"] == 1
    assert all(slot["last_error"] is None for slot in res_holder[0]["slots"])
    eng._policy.force_set_yield_active(False)

    # (b) Mid-enum stop() completes before enumerator returns -> 0 secondary opens after stop()!
    enum_mode[0] = "block_for_stop"
    th_stop = threading.Thread(target=eng.scan_controllers)
    th_stop.start()
    assert enum_entered.wait(timeout=2.0)
    asyncio.run(eng.stop())
    enum_release.set()
    th_stop.join(timeout=2.0)
    assert len(created_sec) == 0

    # Fresh scan after stop() + reopen works cleanly (not permanently wedged in _stopping!)
    enum_mode[0] = "normal"
    prim_tx.open()
    st_ok = eng.scan_controllers()
    assert st_ok["connected_count"] == 2 and len(created_sec) == 1
    sec_tx = created_sec[0]

    # (c) Yielded select_controller_slot_profile(1, ...) closes secondary & sends 0 HID writes!
    sends_before = len(sec_tx.sent_commands)
    eng._policy.force_set_yield_active(True)
    st_prof, slot1 = eng.select_controller_slot_profile(1, "fps_shooter")
    assert st_prof["connected_count"] == 1
    assert slot1["profile_id"] == "fps_shooter"
    assert sec_tx.is_connected is False
    assert len(sec_tx.sent_commands) == sends_before
    eng._policy.force_set_yield_active(False)

    # (d) Disconnected primary on_enter_yield passes empty primary path -> preserves slot metadata
    eng._fw3.scan_controllers([sec_info], primary_device_path="", yield_active=False)
    prim_tx._info = sec_info  # same path as slot 1, but primary is disconnected
    prim_tx.close()
    eng._on_enter_yield()
    st_disc = eng._fw3.get_multi_pad_status()
    assert st_disc["slots"][1]["device_key"] != ""

    # (e) R2: Stale scan_controllers() paused across yield exit NEVER kills newer scan's live pad!
    prim_tx._info = prim_info
    prim_tx.open()
    eng._fw3.close_all()
    in_sync_a = threading.Event()
    rel_sync_a = threading.Event()
    paused_once = [False]
    orig_sync_r2 = eng._fw3._multi_pad.sync_discovered_devices

    def _pause_first_sync(*a: Any, **kw: Any) -> Any:
        if not paused_once[0] and not kw.get("yield_active", False):
            paused_once[0] = True
            res = orig_sync_r2(*a, **kw)
            in_sync_a.set()
            rel_sync_a.wait(timeout=2.0)
            return res
        return orig_sync_r2(*a, **kw)

    with patch.object(
        eng._fw3._multi_pad, "sync_discovered_devices", side_effect=_pause_first_sync
    ):
        t_scan_a = threading.Thread(target=eng.scan_controllers)
        t_scan_a.start()
        assert in_sync_a.wait(timeout=2.0)
        # Yield enters (bumps _scan_gen) and exits before Thread B scans!
        eng._policy.force_set_yield_active(True)
        eng._on_enter_yield()
        eng._policy.force_set_yield_active(False)
        t_scan_b = threading.Thread(target=eng.scan_controllers)
        t_scan_b.start()
        time.sleep(0.03)
        rel_sync_a.set()
        t_scan_a.join(timeout=2.0)
        t_scan_b.join(timeout=2.0)

    st_r2 = eng.get_multi_pad_status()
    assert st_r2["connected_count"] == 2
    assert st_r2["slots"][1]["connected"] is True and st_r2["slots"][1]["device_key"] != ""
    assert created_sec[-1].is_connected is True
    asyncio.run(eng.stop())


# 4. F4 [P1] HID Handle Leak on CancelledError in discover_hid_cancellable & try_hotplug_reconnect
@allow_mock("WAIVER-040")
@pytest.mark.integration
def test_r2_discover_and_hotplug_late_cancel_during_close_zero_handle_leak(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    info = _make_dev("usb://cancel-close", "usb")

    @allow_mock("WAIVER-040")
    async def _run() -> None:
        # (a) Cancel discover_hid_cancellable right at await to_thread(_close_quietly, pending)
        late_tx = _FakePhysicalTx(info, connected=False)
        cancels: set[threading.Event] = set()
        orig_handoff = hid_async_mod._discover_with_handoff
        orig_to_thread = asyncio.to_thread
        close_wait_hit = asyncio.Event()
        task_ref: list[asyncio.Task[Any]] = []

        def _handoff_then_cancel(*args: Any, **kwargs: Any) -> Any:
            tx = orig_handoff(*args, **kwargs)
            args[2].set()  # flip cancel_evt after handoff published tx
            return tx

        async def _intercept_to_thread(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
            if fn is hid_async_mod._close_quietly:
                close_wait_hit.set()
                task_ref[0].cancel()
                await asyncio.sleep(0)
            return await orig_to_thread(fn, *args, **kwargs)

        monkeypatch.setattr(hid_async_mod, "_discover_with_handoff", _handoff_then_cancel)
        monkeypatch.setattr(asyncio, "to_thread", _intercept_to_thread)
        t = asyncio.create_task(
            discover_hid_cancellable(lambda: [info], lambda _d: late_tx, cancels)
        )
        task_ref.append(t)
        with pytest.raises(asyncio.CancelledError):
            await t
        assert close_wait_hit.is_set()
        assert late_tx.close_calls >= 1 and late_tx.is_connected is False

        # (b) Cancel try_hotplug_reconnect during old_tx close after _swap_transport(new_tx)
        monkeypatch.setattr(hid_async_mod, "_discover_with_handoff", orig_handoff)
        old_tx = _FakePhysicalTx(_make_dev("usb://old", "usb"), connected=True)
        new_tx = _FakePhysicalTx(_make_dev("usb://new", "usb"), connected=False)
        eng = DualSenseWorkbenchEngine(
            old_tx, profile_dir=tmp_path / "p_f4",
            audio_endpoint_controller=MockAudioEndpointController(),
        )
        eng._running = True
        hp_ref: list[asyncio.Task[bool]] = []

        async def _cancel_on_old_close(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
            if fn is hid_async_mod._close_quietly and args and args[0] is old_tx:
                hp_ref[0].cancel()
                await asyncio.sleep(0)
            return await orig_to_thread(fn, *args, **kwargs)

        monkeypatch.setattr(asyncio, "to_thread", _cancel_on_old_close)
        hp = asyncio.create_task(
            try_hotplug_reconnect(eng, lambda: [new_tx.device_info], lambda _d: new_tx)
        )
        hp_ref.append(hp)
        with pytest.raises(asyncio.CancelledError):
            await hp
        assert old_tx.close_calls >= 1 and old_tx.is_connected is False
        monkeypatch.setattr(asyncio, "to_thread", orig_to_thread)
        await eng.stop()

    asyncio.run(_run())


# 5. F5 [P1] cancel_task_safely & CoalescedAsyncFlusher.cancel_all Propagate Caller Cancellation
@pytest.mark.unit
def test_r2_cancel_task_safely_and_flusher_cancel_all_propagate_caller_cancel() -> None:
    @allow_mock("WAIVER-040")
    async def _run() -> None:
        # (a) cancel_task_safely with stubborn child task
        in_handler = asyncio.Event()
        release_child = asyncio.Event()

        async def _stubborn() -> None:
            try:
                await asyncio.sleep(10.0)
            except asyncio.CancelledError:
                in_handler.set()
                await release_child.wait()
                raise

        child = asyncio.create_task(_stubborn())
        await asyncio.sleep(0)
        stopper = asyncio.create_task(cancel_task_safely(child))
        await in_handler.wait()
        stopper.cancel()
        with pytest.raises(asyncio.CancelledError):
            await stopper
        release_child.set()
        with contextlib.suppress(asyncio.CancelledError):
            await child

        # Normal cancel when caller is NOT cancelled suppresses child CancelledError cleanly
        normal = asyncio.create_task(asyncio.sleep(10.0))
        await asyncio.sleep(0)
        await cancel_task_safely(normal)
        assert normal.cancelled() is True

        # (b) CoalescedAsyncFlusher.cancel_all propagates caller cancel & retains _task on abort
        in_flush = threading.Event()
        release_flush = threading.Event()

        def _slow_flush(**_kw: Any) -> bytes:
            in_flush.set()
            release_flush.wait(timeout=2.0)
            return b"\x01"

        flusher = CoalescedAsyncFlusher(_slow_flush)
        assert flusher.schedule_background(note="slow") is True
        assert await asyncio.to_thread(in_flush.wait, 2.0)
        c_task = asyncio.create_task(flusher.cancel_all())
        await asyncio.sleep(0)
        c_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await c_task
        release_flush.set()
        await flusher.cancel_all()
        assert flusher._task is None

        # R7: If cancel_task_safely raises CancelledError while _drain is still active,
        # cancel_all() retains _task so a retried cancel_all() still awaits & finishes _drain!
        gate = asyncio.Event()
        flusher2 = CoalescedAsyncFlusher(lambda **_kw: b"\x02")

        async def _waiting_invoke(_now: float | None, _note: str, _rec: bool) -> bytes:
            await gate.wait()
            return b"\x02"

        with patch.object(flusher2, "_invoke_flush", side_effect=_waiting_invoke):
            assert flusher2.schedule_background(note="wait") is True
            await asyncio.sleep(0)
            orig_drain = flusher2._task
            assert orig_drain is not None and not orig_drain.done()
            with (
                patch.object(
                    hid_async_mod, "cancel_task_safely", side_effect=asyncio.CancelledError
                ),
                pytest.raises(asyncio.CancelledError),
            ):
                await flusher2.cancel_all()
            assert flusher2._task is orig_drain and not orig_drain.done()
            await flusher2.cancel_all()
            assert flusher2._task is None and orig_drain.done()

    asyncio.run(_run())


# 6. F6 [P1] Stale-Transport Swap Poisoning & Dual-Poller Detent Ordering
@allow_mock("WAIVER-040")
@pytest.mark.integration
def test_r2_stale_transport_swap_and_dual_poller_detent_ordering(tmp_path: pathlib.Path) -> None:
    calib_a = build_feature_calibration_report(gyro_bias=(10, -10, 5), sign_bt_crc=True)
    tx_a = _FakePhysicalTx(_make_dev("bt://old-a", "bluetooth"), raw_imu_calibration=calib_a)
    tx_b = _FakePhysicalTx(_make_dev("usb://new-b", "usb"), raw_imu_calibration=None)
    eng = DualSenseWorkbenchEngine(
        tx_a, profile_dir=tmp_path / "p_f6a",
        audio_endpoint_controller=MockAudioEndpointController(),
    )
    eng.update_power_guardian_config({"enabled": True, "battery_fuel_bar_enabled": True})

    # (a) Barrier-paused _finalize_physical_input and get_snapshot across _swap_transport(tx_b)
    fin_entered, fin_release = threading.Event(), threading.Event()
    orig_fin = hid_async_mod._finalize_physical_input

    def _paused_fin(*args: Any, **kwargs: Any) -> Any:
        fin_entered.set()
        fin_release.wait(timeout=2.0)
        return orig_fin(*args, **kwargs)

    snap_entered, snap_release = threading.Event(), threading.Event()
    orig_sync_s0 = eng._sync_fw3_primary_slot

    def _paused_sync_s0(tx: Any, inp: Any) -> None:
        if tx is tx_a and not snap_entered.is_set():
            snap_entered.set()
            snap_release.wait(timeout=2.0)
        orig_sync_s0(tx, inp)

    tx_a.enqueue([InputState(battery_percent=15, battery_status="discharging")])
    with (
        patch.object(hid_async_mod, "_finalize_physical_input", side_effect=_paused_fin),
        patch.object(eng, "_sync_fw3_primary_slot", side_effect=_paused_sync_s0),
    ):
        t_poll = threading.Thread(target=lambda: asyncio.run(eng._poll_physical_input()))
        t_snap = threading.Thread(target=eng.get_snapshot)
        t_poll.start()
        t_snap.start()
        assert fin_entered.wait(timeout=2.0)
        assert snap_entered.wait(timeout=2.0)
        old = eng._swap_transport(tx_b)
        old.close()
        fin_release.set()
        snap_release.set()
        t_poll.join(timeout=2.0)
        t_snap.join(timeout=2.0)

    assert eng.get_health_lab_summary()["imu_calibrated"] is False
    assert eng._fw2.apply_output_overlays(OutputCommand()) == OutputCommand()
    s0 = eng.get_multi_pad_status()["slots"][0]
    assert s0["connected"] is True and s0["connection_mode"] == "usb"
    assert tx_b.sent_commands == []

    # (a2) R1: Barrier-pause right BEFORE _fw2.on_input_sample inside _on_fw2_input_sample!
    tx_r1a = _FakePhysicalTx(_make_dev("bt://r1-a", "bluetooth"), raw_imu_calibration=calib_a)
    tx_r1b = _FakePhysicalTx(_make_dev("usb://r1-b", "usb"), raw_imu_calibration=None)
    eng_r1 = DualSenseWorkbenchEngine(
        tx_r1a, profile_dir=tmp_path / "p_r1",
        audio_endpoint_controller=MockAudioEndpointController(),
    )
    eng_r1.update_power_guardian_config({"enabled": True, "battery_fuel_bar_enabled": True})
    r1_entered, r1_release = threading.Event(), threading.Event()
    orig_ingest = eng_r1._fw3.ingest_trigger_input

    def _pause_before_fw2(inp: Any, **kw: Any) -> Any:
        r1_entered.set()
        r1_release.wait(timeout=2.0)
        return orig_ingest(inp, **kw)

    with patch.object(eng_r1._fw3, "ingest_trigger_input", side_effect=_pause_before_fw2):
        t_r1 = threading.Thread(
            target=eng_r1._on_fw2_input_sample,
            args=(tx_r1a, InputState(battery_percent=15, battery_status="discharging")),
        )
        t_r1.start()
        assert r1_entered.wait(timeout=2.0)
        old_r1 = eng_r1._swap_transport(tx_r1b)
        old_r1.close()
        r1_release.set()
        t_r1.join(timeout=2.0)

    assert eng_r1.get_health_lab_summary()["imu_calibrated"] is False
    assert eng_r1._fw2.apply_output_overlays(OutputCommand()) == OutputCommand()
    asyncio.run(eng_r1.stop())

    # (b) R8-1: _read_transport_for_step swaps mock -> physical inside nullcontext.__enter__
    # (between is_mock check and with body) -> 0 unlocked physical reads & returns (mock_tx, None)
    mock_tx = MockDualSenseTransport(wire_mode="usb")
    mock_tx.open()
    eng_m = DualSenseWorkbenchEngine(
        mock_tx, profile_dir=tmp_path / "p_f6b",
        audio_endpoint_controller=MockAudioEndpointController(),
    )
    phys_read_without_lock = False
    spy_called = 0

    def _check_lock_read() -> InputState | None:
        nonlocal phys_read_without_lock, spy_called
        spy_called += 1
        acquired = eng_m._hid_read_lock.acquire(blocking=False)
        if acquired:
            eng_m._hid_read_lock.release()
            phys_read_without_lock = True
        return InputState()

    phys_spy = _FakePhysicalTx(_make_dev("usb://spy", "usb"), on_read=_check_lock_read)

    class _SwappingNullContext:
        def __enter__(self) -> None:
            eng_m._transport = phys_spy

        def __exit__(self, *_exc: object) -> None:
            return None

    with patch.object(contextlib, "nullcontext", side_effect=_SwappingNullContext):
        ret = eng_m._read_transport_for_step()
    assert phys_read_without_lock is False
    assert spy_called == 0
    assert ret == (mock_tx, None)

    # (c) Concurrent FastHidInputPump + poll_physical_input over monotonic l2 ramp -> 1 detent click
    det_tx = _FakePhysicalTx(_make_dev("usb://detent", "usb"))
    eng_d = DualSenseWorkbenchEngine(
        det_tx, profile_dir=tmp_path / "p_f6c",
        audio_endpoint_controller=MockAudioEndpointController(),
    )
    eng_d.update_trigger_detents_config(
        {"enabled": True, "detent_positions": [96], "hysteresis": 12}
    )
    ramp = [
        InputState(l2=v, sensor_timestamp=1000 * (i + 1))
        for i, v in enumerate((0, 40, 80, 100, 120, 150))
    ]

    async def _run_dual() -> None:
        await eng_d.start(poll_hz=60.0)
        try:
            det_tx.enqueue(ramp)
            for _ in range(10):
                await eng_d._poll_physical_input()
                await asyncio.sleep(0.005)
            # Also verify direct out-of-order _finalize_physical_input drops stale rx_seq!
            stale_seq = eng_d._fast_hid_pump._finalized_seq - 1
            hid_async_mod._finalize_physical_input(
                eng_d, det_tx, InputState(l2=0), time.monotonic(), None,
                sync_flush=False, rx_seq=stale_seq,
            )
            assert eng_d.get_trigger_detents_status()["left_clicks"] == 1
        finally:
            await eng_d.stop()

    asyncio.run(_run_dual())
    asyncio.run(eng.stop())
    asyncio.run(eng_m.stop())


# 7. F7 [P1] flush_output() Concurrent Overlay Mutation Never Dropped (+ Eco Unlatch)
@pytest.mark.integration
def test_r2_flush_output_concurrent_overlay_mutation_never_dropped(tmp_path: pathlib.Path) -> None:
    send_entered = threading.Event()
    allow_send = threading.Event()
    block_first = [True]

    def _on_send(_cmd: OutputCommand) -> None:
        if block_first[0]:
            block_first[0] = False
            send_entered.set()
            allow_send.wait(timeout=2.0)

    tx = _FakePhysicalTx(_make_dev("usb://f7", "usb"), on_send=_on_send)
    eng = DualSenseWorkbenchEngine(
        tx, profile_dir=tmp_path / "p_f7",
        audio_endpoint_controller=MockAudioEndpointController(),
    )
    eng.set_auto_profile_enabled(False)

    th = threading.Thread(target=eng.flush_output)
    th.start()
    assert send_entered.wait(timeout=2.0)
    # Concurrently mutate FW2 overlay while flush_output is blocked inside send_output()
    eng._fw2.update_led_effects_config({"mode": "battery"})
    with eng._fw2._lock:
        eng._fw2._ov.rgb = (255, 0, 0)
    allow_send.set()
    th.join(timeout=2.0)

    assert eng._last_sent_command is not None
    assert eng._last_sent_command.lightbar_rgb == (0, 112, 243)
    assert eng._sync_arbiter_step_ex(poll_game=False, read_transport=False)[0] is True
    eng.tick(poll_game=False, read_transport=False)
    assert tx.sent_commands[-1].lightbar_rgb == (255, 0, 0)

    # Eco one-shot unlatch: disabling Power Guardian sends mpr=0 once and does not loop-flush
    eng._fw2.update_led_effects_config({"mode": "static"})
    with eng._fw2._lock:
        eng._fw2._ov.eco = False
        eng._fw2._ov.eco_mpr_clear = True
    eng.flush_output(note="eco_unlatch")
    assert tx.sent_commands[-1].motor_power_reduction == 0
    assert eng._last_sent_command.motor_power_reduction is None
    assert eng._sync_arbiter_step_ex(poll_game=False, read_transport=False)[0] is False
    asyncio.run(eng.stop())


# 8. F8 + F10 [P1] stop() BaseException, Pre-Lock Cancel, Audio Drain Order & start() Rollback
@pytest.mark.integration
def test_r2_stop_base_exception_prelock_cancel_audio_drain_and_start_rollback(
    tmp_path: pathlib.Path,
) -> None:
    events: list[str] = []
    sec_info = _make_dev("bt://sec-f8", "bluetooth")
    sec_txs: list[_FakePhysicalTx] = []

    def _mk_sec(dev: DeviceInfo) -> _FakePhysicalTx:
        t = _FakePhysicalTx(dev, connected=False)
        sec_txs.append(t)
        return t

    tx = _FakePhysicalTx(
        _make_dev("usb://f8", "usb"), on_close=lambda: events.append("tx_close")
    )
    eng = DualSenseWorkbenchEngine(
        tx,
        profile_dir=tmp_path / "p_f8",
        audio_endpoint_controller=MockAudioEndpointController(),
        multi_pad_transport_factory=_mk_sec,
        multi_pad_enumerator=lambda: [tx.device_info, sec_info],
    )
    eng.scan_controllers()
    assert len(sec_txs) == 1 and sec_txs[0].is_connected

    orig_finish = eng._audio.finish_stop
    orig_fw3_close = eng._fw3.close_all
    fw3_closed_under_lock = [False]

    def _spy_finish() -> None:
        events.append("audio_finish_stop")
        orig_finish()

    def _spy_fw3_close() -> None:
        fw3_closed_under_lock[0] = eng._lifecycle_lock.locked()
        orig_fw3_close()

    @allow_mock("WAIVER-040")
    async def _run() -> None:
        # (a) KeyboardInterrupt inside telemetry.stop() still closes transport, resets flags & fw3
        async def _ki_telemetry_stop() -> dict[str, Any]:
            raise KeyboardInterrupt("user interrupt")

        with (
            patch.object(eng._telemetry, "stop", side_effect=_ki_telemetry_stop),
            patch.object(eng._audio, "finish_stop", side_effect=_spy_finish),
            patch.object(eng._fw3, "close_all", side_effect=_spy_fw3_close),
            pytest.raises(KeyboardInterrupt),
        ):
            await eng.stop()

        assert tx.is_connected is False
        assert sec_txs[0].is_connected is False
        assert fw3_closed_under_lock[0] is True
        assert events.index("audio_finish_stop") < events.index("tx_close")
        assert eng._stopping is False
        assert eng._fw2._stopping is False
        assert eng._fw3._stopping is False
        assert eng._audio._stopping_channel_tests is False
        assert eng._audio._burst_runner._stopping is False

        # (b) R6: Pre-lock cancelled stop() after lock release preserves live secondary pads
        # AND never wedges _stopping or _fw2/_fw3._stopping!
        tx.open()
        st_live = eng.scan_controllers()
        assert st_live["connected_count"] == 2 and sec_txs[-1].is_connected is True
        await eng._lifecycle_lock.acquire()
        stop_task = asyncio.create_task(eng.stop())
        await asyncio.sleep(0)
        stop_task.cancel()
        eng._lifecycle_lock.release()  # released BEFORE stop_task unwinds!
        with pytest.raises(asyncio.CancelledError):
            await stop_task
        assert sec_txs[-1].is_connected is True
        assert eng.get_multi_pad_status()["connected_count"] == 2
        assert eng._stopping is False
        assert eng._fw2._stopping is False
        assert eng._fw3._stopping is False
        await eng.stop()

        # (c) Partial start() failure rolls back _running, _was_connected, pump, and opened tx
        tx.close()
        with (
            patch.object(eng._fast_hid_pump, "start", side_effect=RuntimeError("pump boom")),
            pytest.raises(RuntimeError, match="pump boom"),
        ):
            await eng.start(poll_hz=20.0)
        assert eng.is_running is False
        assert eng._was_connected is False
        assert eng._loop_task is None
        assert tx.is_connected is False

        # (d) Restarting while prior _loop_task is cancelling replaces it with a live loop task
        await eng.start(poll_hz=20.0)
        old_loop = eng._loop_task
        assert old_loop is not None
        old_loop.cancel()
        assert old_loop.cancelling() > 0
        await eng.start(poll_hz=20.0)
        assert eng.is_running is True
        assert eng._loop_task is not None and eng._loop_task is not old_loop
        assert not eng._loop_task.done()
        await eng.stop()

    asyncio.run(_run())


# 9. F9 [P1] CoalescedAsyncFlusher Closed-Loop Recovery & Replay record=False Coalescing
@pytest.mark.integration
def test_r2_flusher_closed_loop_recovery_and_replay_no_self_record(tmp_path: pathlib.Path) -> None:
    # (a) Closed Loop 1 -> Loop 2 recovery in flush() & cancel_all()
    started = threading.Event()
    release = threading.Event()
    calls: list[str] = []

    def _flush_fn(*, now: float | None = None, note: str = "", record: bool = True) -> bytes:
        del now, record
        calls.append(note)
        if note == "loop1":
            started.set()
            release.wait(timeout=2.0)
        return note.encode("ascii")

    flusher = CoalescedAsyncFlusher(_flush_fn)
    loop1 = asyncio.new_event_loop()
    try:
        async def _kick() -> None:
            assert flusher.schedule_background(note="loop1") is True
            assert await asyncio.to_thread(started.wait, 2.0)

        loop1.run_until_complete(_kick())
    finally:
        loop1.close()
    release.set()

    async def _loop2_verify() -> None:
        raw = await asyncio.wait_for(flusher.flush(note="loop2"), timeout=1.0)
        assert raw == b"loop2"
        await flusher.cancel_all()

    asyncio.run(_loop2_verify())

    # (b) Replay record=False coalesced with telemetry record=True -> 0 self-recorded frames
    first_entered = threading.Event()
    allow_first = threading.Event()
    first_send = [True]

    def _on_send(_cmd: OutputCommand) -> None:
        if first_send[0]:
            first_send[0] = False
            first_entered.set()
            allow_first.wait(timeout=2.0)

    tx = _FakePhysicalTx(_make_dev("usb://f9", "usb"), on_send=_on_send)
    eng = DualSenseWorkbenchEngine(
        tx, profile_dir=tmp_path / "p_f9",
        audio_endpoint_controller=MockAudioEndpointController(),
    )

    async def _run_replay_coalesce() -> None:
        eng.start_recording("no_self_rec")
        t1 = asyncio.create_task(eng.flush_output_async(note="initial_rec", record=True))
        assert await asyncio.to_thread(first_entered.wait, 2.0)
        count_after_start = eng._recorder.frame_count
        t_rep = asyncio.create_task(eng.flush_output_async(note="replay:r", record=False))
        await asyncio.sleep(0)
        assert eng._async_flusher.schedule_background(note="telemetry:forza", record=True) is True
        assert eng._async_flusher._pending is not None
        assert eng._async_flusher._pending[2] is False
        allow_first.set()
        await asyncio.gather(t1, t_rep)
        # initial_rec captured 1 frame, coalesced replay+telemetry MUST NOT capture (record=False)
        assert eng._recorder.frame_count == count_after_start + 1
        await eng.stop()

    asyncio.run(_run_replay_coalesce())


# 10. F11 [P1] F7 Process Loopback Dynamic is_mock Refresh & apply_factory_cb Rollback
@allow_mock("WAIVER-040")
@pytest.mark.integration
def test_r2_f7_hotplug_is_mock_refresh_and_apply_factory_cb_rollback(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    created_win32: list[int] = []

    class _FakeWin32ProcCap:
        def __init__(self, target_pid: int, **_kw: Any) -> None:
            created_win32.append(target_pid)
            self._pid = target_pid

        @property
        def endpoint_name(self) -> str:
            return f"Win32 Proc ({self._pid})"

        def open(self) -> None:
            return None

        def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
            del timeout_ms
            raise OSError(r"C:\Users\TestUser\MOCKBOARD.dll read fault")

        def close(self) -> None:
            return None

    monkeypatch.setattr(pl_mod, "Win32ProcessLoopbackCapture", _FakeWin32ProcCap)

    mock_tx = MockDualSenseTransport(wire_mode="usb")
    mock_tx.open()
    eng = DualSenseWorkbenchEngine(
        mock_tx, profile_dir=tmp_path / "p_f11", os_build=22631, explicit_mock=False,
        audio_endpoint_controller=MockAudioEndpointController(),
    )
    eng._fw3._platform = "win32"
    eng._fw3._process_loopback_supported = True

    installed_facs: list[Any] = []
    orig_apply = eng._audio.apply_capture_factory

    def _capture_apply(live: Any, fac: Any) -> None:
        installed_facs.append(fac)
        orig_apply(live, fac)

    with patch.object(eng._audio, "apply_capture_factory", side_effect=_capture_apply):
        eng.configure_process_loopback(4242, include_tree=True)

    fac = installed_facs[-1]
    # While on Mock -> factory produces _MockProcessLoopbackCapture (0 Win32 calls)
    c1 = fac()
    assert isinstance(c1._inner, _MockProcessLoopbackCapture) and created_win32 == []

    # Swap Mock -> Physical USB -> same factory dynamically instantiates Win32 capture!
    phys_tx = _FakePhysicalTx(_make_dev("usb://f11", "usb"))
    eng._swap_transport(phys_tx)
    c2 = fac()
    assert isinstance(c2._inner, _FakeWin32ProcCap) and created_win32 == [4242]

    # Swap Physical -> Mock -> dynamically reverts to _MockProcessLoopbackCapture (0 new Win32)!
    eng._swap_transport(mock_tx)
    c3 = fac()
    assert isinstance(c3._inner, _MockProcessLoopbackCapture) and created_win32 == [4242]

    # (b) Failing apply_factory_cb rolls back PID/gen/status & gen-1 error scrubs TestUser/MOCKBOARD
    def _boom_cb(_f: Any) -> None:
        raise RuntimeError("live worker rejected factory")

    with pytest.raises(RuntimeError, match="rejected"):
        eng._fw3.configure_process_loopback(9999, apply_factory_cb=_boom_cb)

    st_after = eng.get_process_loopback_status()
    assert st_after["target_pid"] == 4242 and st_after["active"] is True
    with pytest.raises(OSError):
        c2.read_stereo_frames()
    st_err = eng.get_process_loopback_status()
    assert st_err["active"] is False and st_err["last_error"] is not None
    assert "TestUser" not in st_err["last_error"] and "MOCKBOARD" not in st_err["last_error"]
    asyncio.run(eng.stop())


# 11. F12 [P1] FW2 Yield Deck Suppression, No Phantom Long-Press & Post-Yield BT Recovery
@pytest.mark.unit
def test_r2_fw2_yield_deck_suppression_no_phantom_long_press_and_bt_recovery() -> None:
    ep = MockAudioEndpointController()
    bt_ops = _SpyBtOps()
    cycles: list[int] = []
    fw2 = Fw2RuntimeCoordinator(
        ep, on_cycle_profile=lambda: cycles.append(1), bt_disconnect_ops=bt_ops
    )
    fw2.update_hardware_deck_config(
        {
            "enabled": True,
            "mute_long_action": "toggle_master_mute",
            "edge_paddle_left_action": "cycle_profile",
        }
    )
    fw2.update_power_guardian_config(
        {"enabled": True, "idle_disarm_seconds": 10.0, "auto_bt_disconnect_minutes": 5}
    )

    # (a) Mute + Edge paddle during yield_active=True -> 0 deck actions
    mic_before = ep.get_status().mic_muted
    eff_y = fw2.on_input_sample(
        InputState(buttons_2=DS_BUTTONS2_MUTE | EDGE_BUTTONS2_PADDLE_LEFT),
        pid=DUALSENSE_EDGE_PID, connection_mode="bluetooth", connected=True,
        yield_active=True, mac_address="AA:BB:CC:DD:EE:FF", now=10.0,
    )
    assert eff_y.needs_flush is False
    assert ep.get_status().mic_muted == mic_before and cycles == []

    # (b) Arm idle disarm/eco (t=80..95), then press Mute at t=100, enter yield ->
    # on_enter_yield() resets timers AND clears transient disarm/mute_led/eco (eco_mpr_clear=True)!
    fw2.update_power_guardian_config({"auto_eco_throttle_enabled": True})
    fw2.on_input_sample(
        InputState(battery_percent=10, battery_status="discharging"),
        pid=DUALSENSE_PID, connection_mode="bluetooth", connected=True,
        mac_address="AA:BB:CC:DD:EE:FF", now=80.0,
    )
    fw2.on_input_sample(
        InputState(battery_percent=10, battery_status="discharging"),
        pid=DUALSENSE_PID, connection_mode="bluetooth", connected=True,
        mac_address="AA:BB:CC:DD:EE:FF", now=95.0,
    )
    master_before = ep.get_status().master_muted
    fw2.on_input_sample(
        InputState(buttons_2=DS_BUTTONS2_MUTE, battery_percent=10, battery_status="discharging"),
        pid=DUALSENSE_PID, connection_mode="bluetooth", connected=True,
        mac_address="AA:BB:CC:DD:EE:FF", now=100.0,
    )
    fw2.on_enter_yield()
    fb = TriggerEffect(mode="feedback")
    post_yield_ov = fw2.apply_output_overlays(OutputCommand(left_trigger=fb))
    assert post_yield_ov.left_trigger == fb
    assert post_yield_ov.mute_led is None
    assert post_yield_ov.motor_power_reduction == 0  # eco_mpr_clear latched cleanly!
    eff_post = fw2.on_input_sample(
        InputState(), pid=DUALSENSE_PID, connection_mode="bluetooth", connected=True,
        mac_address="AA:BB:CC:DD:EE:FF", now=700.0,
    )
    assert ep.get_status().master_muted == master_before
    assert eff_post.bt_disconnect_triggered is False
    assert fw2.apply_output_overlays(OutputCommand(left_trigger=fb)).left_trigger == fb

    # (c) Idle across 5m during yield -> exit yield without moving sticks -> idle 5m post-yield ->
    # BT disconnect fires cleanly (not permanently swallowed!)
    fw2.on_input_sample(
        InputState(), pid=DUALSENSE_PID, connection_mode="bluetooth", connected=True,
        yield_active=True, mac_address="AA:BB:CC:DD:EE:FF", now=1200.0,
    )
    fw2.on_enter_yield()
    fw2.on_input_sample(
        InputState(), pid=DUALSENSE_PID, connection_mode="bluetooth", connected=True,
        mac_address="AA:BB:CC:DD:EE:FF", now=1205.0,
    )
    eff_bt = fw2.on_input_sample(
        InputState(), pid=DUALSENSE_PID, connection_mode="bluetooth", connected=True,
        mac_address="AA:BB:CC:DD:EE:FF", now=1510.0,
    )
    assert eff_bt.bt_disconnect_triggered is True
    assert bt_ops.done_evt.wait(timeout=2.0)
    assert len(bt_ops.disconnected) == 1
    asyncio.run(fw2.stop())


# 12. F8 [P1] FW2 BT-Thread Wedge Recovery & Concurrent start_dsu vs fw2.stop() Race
@allow_mock("WAIVER-040")
@pytest.mark.integration
def test_r2_fw2_bt_thread_wedge_and_dsu_stop_race(tmp_path: pathlib.Path) -> None:
    ep = MockAudioEndpointController()
    bt_ops = _SpyBtOps(fault=_CustomFatal("fatal base exc"))
    fw2 = Fw2RuntimeCoordinator(ep, bt_disconnect_ops=bt_ops)

    # (a) Thread.start raising RuntimeError rolls back _bt_disconnect_in_flight & thread
    with (
        patch.object(threading.Thread, "start", side_effect=RuntimeError("thread limit")),
        pytest.raises(RuntimeError, match="thread limit"),
    ):
        fw2._trigger_bt_disconnect_async("AA:BB:CC:DD:EE:FF")
    assert fw2._bt_disconnect_in_flight is False and fw2._bt_disconnect_thread is None

    # BaseException in ops still resets _bt_disconnect_in_flight in worker finally:
    thread_excs: list[BaseException | None] = []
    orig_hook = threading.excepthook
    threading.excepthook = lambda args: thread_excs.append(args.exc_value)
    try:
        assert fw2._trigger_bt_disconnect_async("AA:BB:CC:DD:EE:FF") is True
        th1 = fw2._bt_disconnect_thread
        if th1 is not None:
            th1.join(timeout=2.0)
    finally:
        threading.excepthook = orig_hook
    assert any(isinstance(e, _CustomFatal) for e in thread_excs)
    assert fw2._bt_disconnect_in_flight is False

    # Retry now succeeds cleanly!
    assert fw2._trigger_bt_disconnect_async("AA:BB:CC:DD:EE:FF") is True
    assert bt_ops.done_evt.wait(timeout=2.0)
    assert len(bt_ops.disconnected) == 1
    asyncio.run(fw2.stop())

    # (b) Concurrent start_dsu() vs fw2.stop() -> 0 leaked UDP sockets + stop joins BT thread
    @allow_mock("WAIVER-040")
    async def _run_dsu_race() -> None:
        port = _free_udp_port()
        start_entered = asyncio.Event()
        release_start = asyncio.Event()
        orig_dsu_start = dsu_mod.DsuMotionServer.start
        created_srvs: list[dsu_mod.DsuMotionServer] = []

        async def _slow_dsu_start(self_srv: dsu_mod.DsuMotionServer) -> int:
            created_srvs.append(self_srv)
            res = await orig_dsu_start(self_srv)
            start_entered.set()
            await release_start.wait()
            return res

        with patch.object(dsu_mod.DsuMotionServer, "start", _slow_dsu_start):
            t_start = asyncio.create_task(fw2.start_dsu(host="127.0.0.1", port=port))
            await start_entered.wait()
            t_stop = asyncio.create_task(fw2.stop())
            await asyncio.sleep(0)
            release_start.set()
            with pytest.raises(RuntimeError, match="Stopping"):
                await t_start
            await t_stop

        assert len(created_srvs) == 1 and created_srvs[0].get_status()["running"] is False
        assert fw2.get_dsu_status()["running"] is False and fw2._stopping is False

        # (b2) R5-4A: Cancelled fw2.stop() vs in-flight start_dsu() -> _stop_gen rejects leak!
        start_entered.clear()
        release_start.clear()
        port2 = _free_udp_port()
        with patch.object(dsu_mod.DsuMotionServer, "start", _slow_dsu_start):
            t_start2 = asyncio.create_task(fw2.start_dsu(host="127.0.0.1", port=port2))
            await start_entered.wait()
            t_stop2 = asyncio.create_task(fw2.stop())
            await asyncio.sleep(0)
            t_stop2.cancel()
            with pytest.raises(asyncio.CancelledError):
                await t_stop2
            assert fw2._stopping is False
            release_start.set()
            with pytest.raises(RuntimeError, match="Stopping"):
                await t_start2
        assert created_srvs[-1].get_status()["running"] is False
        assert fw2.get_dsu_status()["running"] is False

        # (b3) R5-4B: Mid-engine.stop() (after fw2.stop, during audio.finish_stop) rejects start_dsu
        dsu_tx = _FakePhysicalTx(_make_dev("usb://r5-dsu", "usb"))
        eng_dsu = DualSenseWorkbenchEngine(
            dsu_tx, profile_dir=tmp_path / "p_r5_dsu",
            audio_endpoint_controller=MockAudioEndpointController(),
        )
        fin_enter, fin_rel = threading.Event(), threading.Event()
        orig_fin = eng_dsu._audio.finish_stop

        def _pause_fin() -> None:
            fin_enter.set()
            fin_rel.wait(timeout=2.0)
            orig_fin()

        with patch.object(eng_dsu._audio, "finish_stop", side_effect=_pause_fin):
            t_eng_stop = asyncio.create_task(eng_dsu.stop())
            assert await asyncio.to_thread(fin_enter.wait, 2.0)
            assert eng_dsu._fw2._stopping is True
            with pytest.raises(RuntimeError, match="Stopping"):
                await eng_dsu.start_dsu(host="127.0.0.1", port=_free_udp_port())
            fin_rel.set()
            await t_eng_stop
        assert eng_dsu.get_dsu_status()["running"] is False
        assert eng_dsu._fw2._stopping is False

        # Even if stop_dsu() raises, fw2.stop() still joins active _bt_disconnect_thread!
        joined_done = threading.Event()
        block_bt = threading.Event()

        def _wait_bt() -> None:
            block_bt.wait(timeout=2.0)
            joined_done.set()

        worker_th = threading.Thread(target=_wait_bt)
        worker_th.start()
        fw2._bt_disconnect_thread = worker_th
        block_bt.set()
        with (
            patch.object(fw2, "stop_dsu", side_effect=RuntimeError("dsu stop boom")),
            pytest.raises(RuntimeError, match="dsu stop boom"),
        ):
            await fw2.stop()
        assert not worker_th.is_alive() and joined_done.is_set() and fw2._stopping is False

    asyncio.run(_run_dsu_race())


# 13. F13 [P1] on_input_sample Per-Subsystem Exception Isolation & FastHidInputPump Survival
@allow_mock("WAIVER-040")
@pytest.mark.integration
def test_r2_fw2_tick_exception_isolation_and_fast_hid_pump_survival(tmp_path: pathlib.Path) -> None:
    tx = _FakePhysicalTx(_make_dev("bt://f13", "bluetooth"))
    eng = DualSenseWorkbenchEngine(
        tx, profile_dir=tmp_path / "p_f13",
        audio_endpoint_controller=MockAudioEndpointController(),
    )
    eng.update_power_guardian_config(
        {"enabled": True, "idle_disarm_seconds": 10.0, "auto_eco_throttle_enabled": True}
    )

    # (a) R4: Active mute_led & rgb are PRESERVED on transient Deck/LED/HealthBench faults!
    eng.update_hardware_deck_config({"enabled": True, "sync_mute_led": True})
    eng.update_led_effects_config({"mode": "battery"})
    with eng._fw2._lock:
        eng._fw2._ov.mute_led = MuteLedMode.ON
        eng._fw2._ov.rgb = (85, 215, 32)

    low_idle = InputState(battery_percent=10, battery_status="discharging")
    with (
        patch.object(eng._fw2._health_bench, "record_sample", side_effect=ValueError("hb corrupt")),
        patch.object(eng._fw2._dsu, "push_input_state", side_effect=ValueError("dsu corrupt")),
        patch.object(eng._fw2._hardware_deck, "process_input", side_effect=ValueError("deck")),
        patch.object(eng._fw2._led_effects, "tick", side_effect=ValueError("led corrupt")),
    ):
        eng._fw2._dsu_running = True
        eff1 = eng._fw2.on_input_sample(
            low_idle, pid=DUALSENSE_PID, connection_mode="bluetooth", connected=True, now=1.0
        )
        ov1 = eng._fw2.apply_output_overlays(OutputCommand())
        assert ov1.mute_led == MuteLedMode.ON and ov1.lightbar_rgb == (85, 215, 32)
        assert eff1.overlay_changed is True or ov1.motor_power_reduction is not None
        # Second sample while eco already active -> 0 spurious overlay wipe/flash!
        eff2 = eng._fw2.on_input_sample(
            low_idle, pid=DUALSENSE_PID, connection_mode="bluetooth", connected=True, now=2.0
        )
        assert eff2.overlay_changed is False
        ov2 = eng._fw2.apply_output_overlays(OutputCommand())
        assert ov2.mute_led == MuteLedMode.ON and ov2.lightbar_rgb == (85, 215, 32)
        eng._fw2.on_input_sample(
            low_idle, pid=DUALSENSE_PID, connection_mode="bluetooth", connected=True, now=15.0
        )
        eng._fw2._dsu_running = False

    overlaid = eng._fw2.apply_output_overlays(
        OutputCommand(left_trigger=TriggerEffect(mode="feedback", position=2, strength=5))
    )
    assert overlaid.left_trigger == TriggerEffect(mode="off")
    assert overlaid.motor_power_reduction is not None
    assert overlaid.mute_led == MuteLedMode.ON and overlaid.lightbar_rgb == (85, 215, 32)

    # FastHidInputPump survives non-OSError ValueError in read_input and keeps draining!
    async def _run_pump() -> None:
        await eng.start(poll_hz=20.0)
        try:
            tx.read_error_once = ValueError("corrupt report")
            tx.enqueue([InputState(lx=200, sensor_timestamp=12_000)])
            deadline = time.monotonic() + 2.0
            while eng.get_snapshot()["input"]["lx"] != 200:
                assert time.monotonic() < deadline
                await asyncio.sleep(0.01)
            assert eng._fast_hid_pump.is_running is True
        finally:
            await eng.stop()

        # Verify start() self-join guard when invoked on the pump's own thread (after real stop)
        pump = eng._fast_hid_pump
        pump._stop_evt = threading.Event()
        pump._stop_evt.set()
        pump._thread = threading.current_thread()
        try:
            pump.start(join_timeout_s=0.05)  # must return cleanly, never RuntimeError!
        finally:
            pump._thread = None
            pump._stop_evt = None
        assert not any(
            th.name == "dualsense-fast-hid" and th.is_alive() for th in threading.enumerate()
        )

    asyncio.run(_run_pump())


# 14. F14 [P2] Mute-LED TOCTOU, Wiretap Yield Buffer, Haptics Patch Atomicity, Snapshot & NaN A2T
@allow_mock("WAIVER-040")
@pytest.mark.integration
def test_r2_mute_led_toctou_wiretap_yield_buffer_haptics_patch_and_snapshot_atomicity(
    tmp_path: pathlib.Path,
) -> None:
    mock_tx = MockDualSenseTransport(wire_mode="usb")
    mock_tx.open()
    native = _native_usb_game()
    exe_box = [""]
    det = GameDetector(probe=_FnProbe(lambda: exe_box[0] or None), catalog=(native,))
    eng = DualSenseWorkbenchEngine(
        mock_tx, profile_dir=tmp_path / "p_f14", game_detector=det, explicit_mock=True,
        audio_endpoint_controller=MockAudioEndpointController(),
    )

    # (a) _sync_mute_led_cache TOCTOU after disabling deck + on_transport_reset resets _led_effects
    eng.update_hardware_deck_config({"enabled": True, "sync_mute_led": True})
    stale_status = {"desired_mute_led": MuteLedMode.ON}
    eng.update_hardware_deck_config({"enabled": False})
    eng._fw2._sync_mute_led_cache(stale_status)
    assert eng._fw2.apply_output_overlays(OutputCommand()).mute_led is None

    with patch.object(
        eng._fw2._led_effects, "reset", wraps=eng._fw2._led_effects.reset
    ) as spy_led_reset:
        eng._fw2.on_transport_reset(
            raw_imu_calibration=None, connection_mode="bluetooth", connected=True
        )
        assert spy_led_reset.call_count == 1

    # (b) 150 idle yielded ticks do NOT evict earlier dsx_packet / hid_diff wiretap events
    eng.set_wiretap_enabled(True)
    eng.apply_manual_command(OutputCommand(lightbar_rgb=(10, 20, 30)), label="pre_yield")
    eng.record_dsx_wiretap_packet(
        instruction_count=1, instruction_types=[1], applied=1, errors=0, note="keep"
    )
    eng.set_connection_policy(simulated_connection_mode="usb")
    exe_box[0] = "native_demo.exe"
    eng.tick(poll_game=True, read_transport=False, now=1.0)
    assert eng.is_yielding_hid is True
    for idx in range(150):
        eng.tick(poll_game=True, read_transport=False, now=2.0 + idx * 0.03)
    dsx_evs = eng.get_wiretap_events(channel="dsx_packet")
    assert any(ev["details"]["note"] == "keep" for ev in dsx_evs)
    assert len(eng.get_wiretap_events(channel="hid_diff")) >= 1
    exe_box[0] = ""
    eng.tick(poll_game=True, read_transport=False, now=10.0)

    # (c) Concurrent disjoint configure_haptics patches never lose updates + burst runner rollback
    bar = threading.Barrier(2)

    def _patch_a() -> None:
        bar.wait(timeout=2.0)
        eng.configure_haptics(crossover_hz=210.0)

    def _patch_b() -> None:
        bar.wait(timeout=2.0)
        eng.configure_haptics(haptics_gain=1.45)

    t_a, t_b = threading.Thread(target=_patch_a), threading.Thread(target=_patch_b)
    t_a.start()
    t_b.start()
    t_a.join(timeout=2.0)
    t_b.join(timeout=2.0)
    final_cfg = eng._audio.haptics_config
    assert final_cfg.crossover_hz == pytest.approx(210.0)
    assert final_cfg.haptics_gain == pytest.approx(1.45)

    runner = _CoalescedBurstRunner()
    with (
        patch.object(threading.Thread, "start", side_effect=RuntimeError("no thread")),
        pytest.raises(RuntimeError, match="no thread"),
    ):
        runner.submit(lambda _evt: None)
    ran = threading.Event()
    assert runner.submit(lambda _evt: ran.set()) is True
    assert ran.wait(timeout=2.0)
    runner.stop()

    # (d) select_profile & get_snapshot atomicity under _policy.lock (zero torn GAME_PROFILE+yield)
    torn: list[dict[str, Any]] = []
    stop_chk = threading.Event()

    def _toggler() -> None:
        for i in range(40):
            exe_box[0] = "native_demo.exe" if (i % 2 == 0) else ""
            eng.tick(poll_game=True, read_transport=False)
            eng.select_profile("fps_shooter" if (i % 2 == 0) else "default")
        stop_chk.set()

    th_tog = threading.Thread(target=_toggler)
    th_tog.start()
    while not stop_chk.is_set():
        arb = eng.get_snapshot()["arbitration"]
        if arb["yield_active"] and arb["active_source"] == "GAME_PROFILE":
            torn.append(arb)
    th_tog.join(timeout=3.0)
    assert torn == []
    eng.select_profile("fps_shooter")
    assert eng._default_profile_id == "fps_shooter"
    assert eng.get_multi_pad_status()["slots"][0]["profile_id"] == "fps_shooter"

    # (e) NaN left channel in evaluate_live_status_for_a2t preserves finite right channel!
    eng.update_audio_trigger_config({"enabled": True, "threshold": 0.25, "cooldown_ms": 50})
    nan_status = LiveHapticsStatus(
        running=True, frames_processed=512,
        rms_left=float("nan"), rms_right=0.9, peak_left=float("nan"), peak_right=0.95,
    )
    cmd_a2t, ttl_s, st_a2t = eng._audio.evaluate_live_status_for_a2t(
        nan_status, connection_mode="usb", yield_active=False, now=100.0
    )
    assert cmd_a2t is not None and ttl_s > 0.0 and st_a2t is not None
    asyncio.run(eng.stop())


@pytest.mark.unit
def test_w3_fix10_hid_async_handoff_pump_restart_and_prelock_cancel(
    tmp_path: pathlib.Path,
) -> None:
    # 1. consume_prelock_stop_cancel helper encapsulation oracle
    assert hid_async_mod.consume_prelock_stop_cancel(None) is False

    async def _check_prelock() -> None:
        cur = asyncio.current_task()
        assert cur is not None
        assert hid_async_mod.consume_prelock_stop_cancel(cur) is False
        hid_async_mod._PRELOCK_STOP_CANCELS.add(cur)
        assert hid_async_mod.consume_prelock_stop_cancel(cur) is True
        assert hid_async_mod.consume_prelock_stop_cancel(cur) is False

    asyncio.run(_check_prelock())

    # 2. _discover_with_handoff & discover_and_open_hid_transport late-cancel close
    dev = DeviceInfo("usb://late-cancel", SONY_VID, DUALSENSE_PID, "DS5", "usb")
    opened_txs: list[_FakePhysicalTx] = []

    def _make_tx(d: DeviceInfo) -> _FakePhysicalTx:
        tx = _FakePhysicalTx(d, connected=False)
        opened_txs.append(tx)
        return tx

    # Pre-cancelled event before enumeration
    pre_cancel = threading.Event()
    pre_cancel.set()
    assert (
        hid_async_mod.discover_and_open_hid_transport(
            lambda: [dev], _make_tx, cancel_event=pre_cancel
        )
        is None
    )

    # Cancelled inside enumerate_fn before opening candidate
    mid_cancel = threading.Event()

    def _enum_and_cancel() -> list[DeviceInfo]:
        mid_cancel.set()
        return [dev]

    assert (
        hid_async_mod.discover_and_open_hid_transport(
            _enum_and_cancel, _make_tx, cancel_event=mid_cancel
        )
        is None
    )

    # Late cancel via state["cancelled"] = True right after candidate open -> handoff closes tx
    late_cancel = threading.Event()
    handoff_state: dict[str, Any] = {"cancelled": True, "tx": None}
    assert (
        hid_async_mod._discover_with_handoff(
            lambda: [dev], _make_tx, late_cancel, threading.Lock(), handoff_state
        )
        is None
    )
    assert (
        len(opened_txs) == 1
        and opened_txs[0].close_calls == 1
        and not opened_txs[0].is_connected
    )

    # discover_hid_cancellable: cancel_evt flips True after worker returns -> closes published tx
    opened_txs.clear()
    orig_handoff = hid_async_mod._discover_with_handoff

    def _publish_then_cancel(
        enum_fn: Any,
        tx_cls: Any,
        cancel_evt: threading.Event,
        lock: threading.Lock,
        st: dict[str, Any],
    ) -> Any:
        cand = orig_handoff(enum_fn, tx_cls, cancel_evt, lock, st)
        cancel_evt.set()
        return cand

    @allow_mock("WAIVER-040")
    async def _check_late_async_cancel() -> None:
        cancels: set[threading.Event] = set()
        with patch.object(
            hid_async_mod, "_discover_with_handoff", side_effect=_publish_then_cancel
        ):
            res_tx, evt = await discover_hid_cancellable(lambda: [dev], _make_tx, cancels)
        assert res_tx is None and evt.is_set() and cancels == set()

    asyncio.run(_check_late_async_cancel())
    assert len(opened_txs) == 1 and opened_txs[0].close_calls == 1

    # 3. FastHidInputPump restart: join slow dying thread (defer if alive, restart once exited)
    info = DeviceInfo("usb://pump-restart", SONY_VID, DUALSENSE_PID, "DS5", "usb")
    tx = _FakePhysicalTx(info, connected=True)
    eng = DualSenseWorkbenchEngine(
        tx, profile_dir=tmp_path / "p_pump", audio_endpoint_controller=MockAudioEndpointController()
    )
    pump = eng._fast_hid_pump

    block = threading.Event()
    old_stop = threading.Event()
    old_stop.set()

    def _lingering_worker() -> None:
        block.wait(timeout=3.0)

    lingering = threading.Thread(target=_lingering_worker, daemon=True)
    lingering.start()
    with pump._lock:
        pump._thread, pump._stop_evt = lingering, old_stop

    # Still alive after short timeout -> start() defers restart cleanly
    pump.start(join_timeout_s=0.02)
    assert pump._thread is lingering

    # Release old thread -> start() joins it and spawns fresh pump cleanly
    block.set()
    pump.start(join_timeout_s=2.0)
    assert pump.is_running and pump._thread is not lingering
    pump.stop()
    asyncio.run(eng.stop())
