# ruff: noqa: N802
"""Exhaustive live audio-haptics state machine, timer scope, pacing & yield tests."""

from __future__ import annotations

import asyncio
import ctypes
import pathlib
import struct
import sys
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio import live_stream
from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.audio.live_stream import (
    _BT_MAX_PENDING_FRAMES,
    _USB_MAX_PENDING_FRAMES,
    BT_HAPTICS_CADENCE_S,
    BT_HAPTICS_CHUNK_FRAMES,
    LiveAudioHapticsWorker,
    LiveHapticsStatus,
    MockLoopbackCapture,
    _high_res_timer_scope,
    _is_recoverable_device_error,
)
from dualsense_bridge.audio.wasapi_com import WasapiEndpointDescriptor, WasapiRenderFormat
from dualsense_bridge.audio.wasapi_ctypes import (
    AUDCLNT_E_DEVICE_INVALIDATED,
    AUDCLNT_E_RESOURCES_INVALIDATED,
    AUDCLNT_E_SERVICE_NOT_RUNNING,
    WasapiDeviceInvalidatedError,
)
from dualsense_bridge.core import engine as engine_mod
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameDetector, GameMetadata
from dualsense_bridge.protocol.constants import DUALSENSE_PID, SONY_VID
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_haptics_report,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport

# =============================================================================
# Deterministic Test Doubles
# =============================================================================


class _FakeProcessProbe:
    def __init__(self, exe: str | None = None) -> None:
        self.exe = exe

    def get_foreground_exe(self) -> str | None:
        return self.exe


class _FakeTransport:
    """Physical transport simulating USB-C, DS5Dongle USB, Bluetooth, or Disconnected."""

    def __init__(
        self,
        mode: ConnectionMode,
        *,
        connected: bool = True,
        product: str = "DualSense Wireless Controller",
    ) -> None:
        self._info = DeviceInfo(f"fake://{mode}", SONY_VID, DUALSENSE_PID, product, mode)
        self._connected = connected
        self.sent_commands: list[OutputCommand] = []
        self.bt_prime_count = 0
        self.bt_haptics_payloads: list[bytes] = []
        self.next_input: InputState | None = InputState(lx=128, ly=128)
        self.fail_bt_exc: BaseException | None = None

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

    def close(self) -> None:
        self._connected = False

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        del timeout_ms
        return self.next_input if self._connected else None

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        del max_drain
        return self.read_input(timeout_ms=timeout_ms)

    def send_output(self, command: OutputCommand) -> bytes:
        if not self._connected:
            raise OSError("HID device is not open")
        self.sent_commands.append(command)
        return (
            build_bt_output_report(command, seq=1)
            if self._info.connection_mode == "bluetooth"
            else build_usb_output_report(command)
        )

    def prime_bt_audio(self) -> bytes:
        if self.fail_bt_exc is not None:
            raise self.fail_bt_exc
        if not self._connected:
            raise OSError("HID device is not open")
        self.bt_prime_count += 1
        return build_bt_output_report(OutputCommand(), seq=1, report_id=0x32, include_state=True)

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        if self.fail_bt_exc is not None:
            raise self.fail_bt_exc
        if not self._connected:
            raise OSError("HID device is not open")
        self.bt_haptics_payloads.append(tlv_64b)
        return build_bt_haptics_report(2, len(self.bt_haptics_payloads) & 0xFF, tlv_64b)


class _ScriptedCapture:
    def __init__(
        self,
        plan: list[list[tuple[float, float]] | BaseException] | None = None,
        *,
        default_frames: list[tuple[float, float]] | None = None,
        fail_open: BaseException | None = None,
        fail_close: bool = False,
    ) -> None:
        self._plan = list(plan) if plan is not None else []
        self._default = default_frames if default_frames is not None else [(0.4, -0.4)] * 512
        self._fail_open = fail_open
        self._fail_close = fail_close
        self.open_count = 0
        self.close_count = 0

    @property
    def endpoint_name(self) -> str:
        return "Scripted System Loopback"

    def open(self) -> None:
        self.open_count += 1
        if self._fail_open is not None:
            raise self._fail_open

    @allow_mock("WAIVER-028")
    def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
        del timeout_ms
        time.sleep(0.002)
        if self._plan:
            nxt = self._plan.pop(0)
            if isinstance(nxt, BaseException):
                raise nxt
            return nxt
        return list(self._default)

    def close(self) -> None:
        self.close_count += 1
        if self._fail_close:
            raise OSError("capture close error")


class _ScriptedUsbRender:
    def __init__(
        self,
        *,
        sample_rate: int = 48_000,
        max_write: int | None = None,
        write_plan: list[int | BaseException] | None = None,
        fail_open: BaseException | None = None,
        fail_close: bool = False,
    ) -> None:
        self.render_format = WasapiRenderFormat(4, sample_rate, 32, "float32")
        self._max_write = max_write
        self._write_plan = list(write_plan) if write_plan is not None else []
        self._fail_open = fail_open
        self._fail_close = fail_close
        self.open_count = 0
        self.close_count = 0
        self.frames_written = 0
        self.chunks_written: list[int] = []
        self.opened_event = threading.Event()
        self.closed_event = threading.Event()
        self.wrote_event = threading.Event()

    @property
    def endpoint_name(self) -> str:
        return "Scripted DualSense 4-ch WASAPI"

    def open(self) -> object:
        self.open_count += 1
        self.opened_event.set()
        if self._fail_open is not None:
            raise self._fail_open
        return self.render_format

    def write_frames(
        self,
        stereo_frames: list[tuple[float, float]],
        vcm_frames: list[tuple[float, float]],
        *,
        speaker_gain: float = 0.0,
    ) -> int:
        del stereo_frames, speaker_gain
        if self._write_plan:
            nxt = self._write_plan.pop(0)
            if isinstance(nxt, BaseException):
                raise nxt
            take = nxt
        elif self._max_write is not None:
            take = min(self._max_write, len(vcm_frames))
        else:
            take = len(vcm_frames)
        self.chunks_written.append(take)
        self.frames_written += take
        if take > 0:
            self.wrote_event.set()
        return take

    def close(self) -> None:
        self.close_count += 1
        self.closed_event.set()
        if self._fail_close:
            raise OSError("render close error")


@allow_mock("WAIVER-028")
def _wait_until(pred: Any, timeout_s: float = 1.5) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.005)
    return bool(pred())


def _live_worker_threads() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == "dualsense-live-haptics" and t.is_alive()]


# =============================================================================
# 1. Scoped winmm.timeBeginPeriod(1) / timeEndPeriod(1) Exact Pairing
# =============================================================================


class _FakeDllFn:
    """Callable WinDLL function mock supporting ctypes .argtypes / .restype assignment."""

    def __init__(self, fn: Callable[..., Any]) -> None:
        self._fn = fn
        self.argtypes: list[Any] = []
        self.restype: Any = None

    def __call__(self, *args: Any) -> Any:
        return self._fn(*args)


@pytest.mark.unit
class TestHighResTimerScopePairing:
    @allow_mock("WAIVER-029")
    def test_timer_scope_exact_pairing_normal_exception_error_and_platform(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[tuple[str, int]] = []

        class _FakeWinmm:
            def __init__(self, begin_ret: int = 0, fail_end: bool = False) -> None:
                def _begin(ms: int) -> int:
                    calls.append(("begin", ms))
                    return begin_ret

                def _end(ms: int) -> int:
                    calls.append(("end", ms))
                    if fail_end:
                        raise OSError("end failed")
                    return 0

                self.timeBeginPeriod = _FakeDllFn(_begin)
                self.timeEndPeriod = _FakeDllFn(_end)

        monkeypatch.setattr(sys, "platform", "win32")

        # 1. Normal exit -> exact (begin, 1) + (end, 1)
        monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_k: _FakeWinmm(0))
        with _high_res_timer_scope(1) as acquired:
            assert acquired is True
            assert calls == [("begin", 1)]
        assert calls == [("begin", 1), ("end", 1)]

        # 2. Exception raised inside scope -> timeEndPeriod(1) STILL paired!
        calls.clear()
        with pytest.raises(RuntimeError, match="boom"), _high_res_timer_scope(1) as acquired:
            assert acquired is True
            raise RuntimeError("boom")
        assert calls == [("begin", 1), ("end", 1)]

        # 3. timeBeginPeriod returns non-zero (TIMERR_NOCANDO=97) -> NOT acquired, NO timeEndPeriod
        calls.clear()
        monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_k: _FakeWinmm(97))
        with _high_res_timer_scope(1) as acquired:
            assert acquired is False
        assert calls == [("begin", 1)]

        # 4. timeEndPeriod OSError suppressed cleanly
        calls.clear()
        monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_k: _FakeWinmm(0, True))
        with _high_res_timer_scope(1) as acquired:
            assert acquired is True
        assert calls == [("begin", 1), ("end", 1)]

        # 5. WinDLL("winmm") raises OSError -> yields False cleanly
        calls.clear()

        def _no_winmm(*_a: Any, **_k: Any) -> Any:
            raise OSError("missing winmm")

        monkeypatch.setattr(ctypes, "WinDLL", _no_winmm)
        with _high_res_timer_scope(1) as acquired:
            assert acquired is False
        assert calls == []

        # 6. Non-Windows platform never loads winmm
        monkeypatch.setattr(sys, "platform", "linux")
        with _high_res_timer_scope(1) as acquired:
            assert acquired is False

    @allow_mock("WAIVER-029")
    def test_worker_thread_acquires_and_releases_timer_period_on_stop_and_fatal_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        events: list[str] = []

        class _TrackWinmm:
            def __init__(self) -> None:
                def _begin(ms: int) -> int:
                    events.append(f"begin:{ms}")
                    return 0

                def _end(ms: int) -> int:
                    events.append(f"end:{ms}")
                    return 0

                self.timeBeginPeriod = _FakeDllFn(_begin)
                self.timeEndPeriod = _FakeDllFn(_end)

        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_k: _TrackWinmm())
        monkeypatch.setattr(live_stream, "enter_pro_audio_mmcss", lambda: None)
        monkeypatch.setattr(live_stream, "leave_pro_audio_mmcss", lambda _h: None)

        # Clean start -> stop
        w = LiveAudioHapticsWorker(capture_factory=_ScriptedCapture)
        w.start(sink_mode="mock")
        assert _wait_until(lambda: w.get_status().frames_processed > 0)
        w.stop()
        assert events == ["begin:1", "end:1"]

        # Fatal non-recoverable error in worker thread still calls timeEndPeriod(1)
        events.clear()
        cap = _ScriptedCapture()
        bad_sink = _ScriptedUsbRender(fail_open=OSError("Access denied fatal"))
        w2 = LiveAudioHapticsWorker(
            capture_factory=lambda: cap, usb_render_factory=lambda: bad_sink
        )
        w2.start(sink_mode="usb_4ch", connection_mode="usb")
        assert _wait_until(lambda: not w2.get_status().running)
        w2.stop()
        assert events == ["begin:1", "end:1"]
        assert cap.open_count == 1 and cap.close_count == 1


# =============================================================================
# 2. BT Deadline Pacing Math (Zero Drift) & Severe Backpressure Queue Caps
# =============================================================================


@pytest.mark.unit
class TestBtDeadlinePacingAndQueueCaps:
    @allow_mock("WAIVER-029")
    def test_bt_deadline_pacing_zero_cumulative_drift_and_stall_reanchor(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Virtual clock with +1.5 ms OS sleep overshoot on EVERY sleep call
        clock = [100.0]
        send_times: list[float] = []

        def _fake_perf() -> float:
            return clock[0]

        def _fake_sleep(dt: float) -> None:
            clock[0] += dt + 0.0015  # deterministic +1.5 ms timer overshoot!

        monkeypatch.setattr(time, "perf_counter", _fake_perf)
        monkeypatch.setattr(time, "sleep", _fake_sleep)

        class _ClockBtSink:
            def __init__(self) -> None:
                self.primed = 0

            def prime_bt_audio(self) -> bytes:
                self.primed += 1
                return b""

            def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
                assert len(tlv_64b) == 64
                send_times.append(clock[0])
                return b""

        sink = _ClockBtSink()
        worker = LiveAudioHapticsWorker()
        worker._bt_sink = sink

        # Emit 40 consecutive 512-frame chunks (2 chunks per call = 20 calls)
        for _ in range(20):
            sent = worker._emit_bt_chunks([(0.25, -0.25)] * (BT_HAPTICS_CHUNK_FRAMES * 2))
            assert sent == 2

        assert sink.primed == 1
        assert len(send_times) == 40
        # Packet 0 sent at t0=100.0; packet 39 MUST stay anchored to t0 + 39*cadence
        # (with naive `now + cadence` it would have drifted by 39 * 1.5ms = 58.5ms!)
        expected_last = 100.0 + 39 * BT_HAPTICS_CADENCE_S
        drift = abs(send_times[-1] - expected_last)
        assert drift < 0.003, f"Cumulative pacing drift detected: {drift * 1000:.2f} ms"

        # After a 1.0 s silence stall, next chunk re-anchors _next_bt_tick (no burst storm!)
        clock[0] += 1.0
        assert worker._emit_bt_chunks([(0.1, -0.1)] * BT_HAPTICS_CHUNK_FRAMES) == 1
        assert worker._next_bt_tick == pytest.approx(clock[0] + BT_HAPTICS_CADENCE_S, abs=1e-9)

        # Pausing mid-sleep aborts transmission cleanly without calling send_bt_haptics
        before_count = len(send_times)

        def _pause_on_sleep(dt: float) -> None:
            clock[0] += dt
            worker.set_paused(True, reason="direct_hid_mod_yield")

        monkeypatch.setattr(time, "sleep", _pause_on_sleep)
        assert worker._emit_bt_chunks([(0.3, -0.3)] * BT_HAPTICS_CHUNK_FRAMES) == 0
        assert len(send_times) == before_count
        # Already paused -> immediate 0 return
        assert worker._emit_bt_chunks([(0.3, -0.3)] * BT_HAPTICS_CHUNK_FRAMES) == 0

        # Pause happening during prime_bt_audio() keeps _bt_primed False
        class _PauseOnPrimeSink:
            def prime_bt_audio(self) -> bytes:
                worker.set_paused(True, reason="yield")
                return b""

            def send_bt_haptics(self, _tlv: bytes) -> bytes:
                return b""

        worker.set_paused(False)
        worker._bt_primed = False
        worker._bt_sink = _PauseOnPrimeSink()
        assert worker._emit_bt_chunks([(0.2, -0.2)] * BT_HAPTICS_CHUNK_FRAMES) == 0
        assert worker._bt_primed is False

        # None bt_sink returns 0 cleanly
        worker._bt_sink = None
        assert worker._emit_bt_chunks([(0.1, -0.1)] * BT_HAPTICS_CHUNK_FRAMES) == 0

    @allow_mock("WAIVER-029")
    def test_bt_pending_and_usb_pending_queue_caps_under_severe_backpressure(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(time, "sleep", lambda _dt: None)

        # 1. _bt_pending cap: inject 10,000 frames (> _BT_MAX_PENDING_FRAMES=2048)
        # First chunk tagged with -0.8, tail 2048 frames tagged with +0.8 -> ONLY tail survives!
        bt_tx = _FakeTransport("bluetooth")
        worker = LiveAudioHapticsWorker()
        worker._bt_sink = bt_tx
        burst = [(-0.8, -0.8)] * 7_952 + [(0.8, 0.8)] * _BT_MAX_PENDING_FRAMES
        sent = worker._emit_bt_chunks(burst)
        assert sent == _BT_MAX_PENDING_FRAMES // BT_HAPTICS_CHUNK_FRAMES  # exactly 4 packets!
        assert len(worker._bt_pending) == 0
        for pkt in bt_tx.bt_haptics_payloads:
            vals = struct.unpack("<64b", pkt)
            assert all(v > 90 for v in vals), "Old head frames leaked instead of newest tail!"

        # 2. _usb_pending cap: stalled sink returns 0 five times -> tail capped at 4800 frames
        stalled_sink = _ScriptedUsbRender(write_plan=[0, 0, 0, 0, 0])
        huge_stereo = [(0.1, -0.1)] * 8_000
        huge_vcm = [(-0.5, -0.5)] * 3_200 + [(0.7, 0.7)] * _USB_MAX_PENDING_FRAMES
        wrote = worker._write_usb_render(stalled_sink, huge_stereo, huge_vcm, speaker_gain=0.0)
        assert wrote == 0
        assert len(worker._usb_pending_vcm) == _USB_MAX_PENDING_FRAMES
        assert worker._usb_pending_vcm[0] == (0.7, 0.7)

        # Next call with healthy sink drains queued 4800 + new 200 = 5000 frames cleanly
        healthy_sink = _ScriptedUsbRender(max_write=1_500)
        wrote2 = worker._write_usb_render(
            healthy_sink, [(0.2, -0.2)] * 200, [(0.3, -0.3)] * 200, speaker_gain=0.0
        )
        assert wrote2 == _USB_MAX_PENDING_FRAMES + 200
        assert worker._usb_pending_vcm == []
        assert healthy_sink.chunks_written == [1_500, 1_500, 1_500, 500]

        # Paused during partial USB write drops tail instead of queueing
        worker.set_paused(True, reason="yield")
        dropped = worker._write_usb_render(stalled_sink, [(0.1, 0.1)] * 16, [(0.1, 0.1)] * 16, 0.0)
        assert dropped == 0
        assert worker._usb_pending_vcm == []


# =============================================================================
# 3. Exhaustive Connection x Yield x Live-Haptics x Hot-Plug Matrix
# =============================================================================


@pytest.mark.unit
class TestExhaustiveConnectionYieldMatrix:
    @pytest.mark.parametrize(
        (
            "conn_kind",
            "game_mode",
            "force_override",
            "live_active",
            "exp_yield",
            "exp_reason",
        ),
        [
            # USB native x all game modes
            ("usb_native", "native_usb_yield", False, True, True, "native_usb_yield"),
            ("usb_native", "native_usb_yield", False, False, True, "native_usb_yield"),
            ("usb_native", "native_usb_yield", True, True, False, ""),
            ("usb_native", "direct_hid_mod_yield", False, True, True, "direct_hid_mod_yield"),
            ("usb_native", "direct_hid_mod_yield", True, True, False, ""),
            ("usb_native", "both_yield", False, True, True, "direct_hid_mod_yield"),
            ("usb_native", "profile", False, True, False, ""),
            ("usb_native", "idle", False, True, False, ""),
            # USB dongle (DS5Dongle presents as USB) x all game modes
            ("usb_dongle", "native_usb_yield", False, True, True, "native_usb_yield"),
            ("usb_dongle", "direct_hid_mod_yield", False, True, True, "direct_hid_mod_yield"),
            ("usb_dongle", "profile", False, False, False, ""),
            ("usb_dongle", "idle", False, True, False, ""),
            # Bluetooth x all game modes (NEVER native_usb_yield; DOES direct_hid_mod_yield!)
            ("bluetooth", "native_usb_yield", False, True, False, ""),
            ("bluetooth", "native_usb_yield", False, False, False, ""),
            ("bluetooth", "direct_hid_mod_yield", False, True, True, "direct_hid_mod_yield"),
            ("bluetooth", "direct_hid_mod_yield", True, True, False, ""),
            ("bluetooth", "profile", False, True, False, ""),
            ("bluetooth", "idle", False, True, False, ""),
            # Disconnected x yield modes
            ("disconnected_usb", "native_usb_yield", False, False, True, "native_usb_yield"),
            ("disconnected_bt", "direct_hid_mod_yield", False, False, True, "direct_hid_mod_yield"),
            ("disconnected_bt", "idle", False, False, False, ""),
        ],
    )
    def test_connection_x_yield_x_live_haptics_matrix(
        self,
        tmp_path: pathlib.Path,
        conn_kind: str,
        game_mode: str,
        force_override: bool,
        live_active: bool,
        exp_yield: bool,
        exp_reason: str,
    ) -> None:
        custom_catalog = (
            GameMetadata(
                game_id="native_game",
                title="Native USB Game",
                exe_names=("native.exe",),
                profile_id="tlou_stealth",
                native_dualsense_usb=True,
                native_dualsense_bt=False,
                passthrough_mode="native_usb_yield",
                notes="native USB",
            ),
            GameMetadata(
                game_id="mod_game",
                title="Direct HID Mod Game",
                exe_names=("modgame.exe",),
                profile_id="default",
                native_dualsense_usb=False,
                native_dualsense_bt=False,
                passthrough_mode="direct_hid_mod_yield",
                notes="direct hid mod",
            ),
            GameMetadata(
                game_id="profile_game",
                title="Standard Profile Game",
                exe_names=("profile.exe",),
                profile_id="cyberpunk_2077",
                native_dualsense_usb=False,
                native_dualsense_bt=False,
                passthrough_mode="profile",
                notes="profile",
            ),
        )
        exe_map: dict[str, str | None] = {
            "native_usb_yield": "native.exe",
            "direct_hid_mod_yield": "modgame.exe",
            "both_yield": "native.exe",
            "profile": "profile.exe",
            "idle": None,
        }
        if conn_kind == "usb_native":
            tx = _FakeTransport("usb", connected=True, product="DualSense USB-C")
        elif conn_kind == "usb_dongle":
            tx = _FakeTransport("usb", connected=True, product="DS5Dongle (Pico 2 W)")
        elif conn_kind == "bluetooth":
            tx = _FakeTransport("bluetooth", connected=True, product="DualSense BT")
        elif conn_kind == "disconnected_usb":
            tx = _FakeTransport("usb", connected=False)
        else:
            tx = _FakeTransport("bluetooth", connected=False)

        sink = _ScriptedUsbRender()
        worker = LiveAudioHapticsWorker(
            capture_factory=_ScriptedCapture, usb_render_factory=lambda: sink
        )
        probe = _FakeProcessProbe(exe_map[game_mode])
        engine = DualSenseWorkbenchEngine(
            tx,
            profile_dir=tmp_path / "profiles",
            game_detector=GameDetector(probe=probe, catalog=custom_catalog),
            live_haptics=worker,
        )
        try:
            if game_mode == "both_yield":
                engine.toggle_direct_hid_yield_game("native_game", True)
            if force_override:
                engine.set_connection_policy(force_override_native=True)
            if live_active:
                engine.start_live_haptics(sink_mode="auto")

            snap = engine.tick(poll_game=True)
            arb = snap["arbitration"]
            assert arb["yield_active"] is exp_yield
            assert arb["yield_reason"] == exp_reason
            assert engine.is_yielding_hid is exp_yield

            if exp_yield:
                tx_before = len(tx.sent_commands)
                assert engine.flush_output() == b""
                assert asyncio.run(engine.flush_output_async()) == b""
                assert len(tx.sent_commands) == tx_before
                if live_active:
                    assert worker.get_status().paused is True
                    assert worker.get_status().pause_reason == exp_reason
                    if tx.device_info.connection_mode == "usb":
                        assert _wait_until(lambda: sink.close_count >= 1 or sink.open_count == 0)
            else:
                if live_active:
                    assert worker.get_status().paused is False
                    if tx.device_info.connection_mode == "usb":
                        assert _wait_until(lambda: sink.frames_written > 0)
                    elif tx.device_info.connection_mode == "bluetooth":
                        assert _wait_until(lambda: len(tx.bt_haptics_payloads) >= 1)
                if game_mode == "profile" and tx.is_connected:
                    assert arb["active_source"] == "GAME_PROFILE"
                    assert arb["label"] == "cyberpunk_2077"
        finally:
            engine.stop_live_haptics()
        assert _wait_until(lambda: not _live_worker_threads())

    @allow_mock("WAIVER-029")
    def test_hotplug_usb_to_disconnect_to_bt_to_dongle_and_auto_resolution(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. Direct LiveAudioHapticsWorker hot-plug USB -> disconnect -> BT -> USB handoff
        bt_tx = _FakeTransport("bluetooth")
        usb_sinks: list[_ScriptedUsbRender] = []

        def _make_sink() -> _ScriptedUsbRender:
            s = _ScriptedUsbRender()
            usb_sinks.append(s)
            return s

        worker = LiveAudioHapticsWorker(
            capture_factory=_ScriptedCapture, usb_render_factory=_make_sink
        )
        worker._reconnect_backoff_min_s = 0.02
        worker._reconnect_backoff_max_s = 0.05

        # Invalid bt_0x32 without sink rejected cleanly
        with pytest.raises(ValueError, match="bt_0x32"):
            worker.start(sink_mode="bt_0x32", connection_mode="bluetooth", bt_sink=None)

        # reconfigure_transport while stopped is a clean no-op
        assert worker.reconfigure_transport(
            connection_mode="usb", bt_sink=None, connected=False
        ).running is False

        # Start in auto + USB -> resolves to usb_4ch
        worker.start(sink_mode="auto", connection_mode="usb")
        assert _wait_until(lambda: usb_sinks and usb_sinks[0].frames_written > 0)
        assert worker.get_status().sink_mode == "usb_4ch"
        assert worker.get_status().to_dict()["sink_mode"] == "usb_4ch"

        # Hot-unplug -> enters reconnecting & closes USB render sink
        worker.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=False)
        assert _wait_until(
            lambda: worker.get_status().reconnecting is True and usb_sinks[0].close_count == 1
        )
        assert worker.get_status().pause_reason == "device_reconnecting"

        # Hot-plug over Bluetooth -> wakes immediately & transitions to bt_0x32!
        worker.reconfigure_transport(connection_mode="bluetooth", bt_sink=bt_tx, connected=True)
        assert _wait_until(
            lambda: worker.get_status().sink_mode == "bt_0x32"
            and worker.get_status().reconnecting is False
            and len(bt_tx.bt_haptics_payloads) >= 1
        )
        assert bt_tx.bt_prime_count >= 1

        # Hot-plug back to USB -> transitions back to usb_4ch!
        worker.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=True)
        assert _wait_until(
            lambda: worker.get_status().sink_mode == "usb_4ch"
            and len(usb_sinks) >= 2
            and usb_sinks[-1].frames_written > 0
        )
        # Idempotent reconfigure with identical mode/bt/connected is a clean no-op
        worker.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=True)

        # Config update while running swaps processor safely
        worker.update_config(HapticsConfig(crossover_hz=200.0, haptics_gain=1.5))
        worker.stop()
        assert not worker.get_status().running
        assert not _live_worker_threads()

        # 2. _resolve_sink_mode auto discovery (ARCH-001: USB skips dead-outcome COM enum)
        monkeypatch.setattr(
            live_stream,
            "enumerate_wasapi_render_endpoints",
            lambda: [WasapiEndpointDescriptor("ep", "DualSense", "VID_054C&PID_0CE6", True)],
        )
        w_auto = LiveAudioHapticsWorker()
        assert w_auto._resolve_sink_mode("auto", "usb", None) == "usb_4ch"
        monkeypatch.setattr(live_stream, "enumerate_wasapi_render_endpoints", lambda: [])
        assert w_auto._resolve_sink_mode("auto", "usb", None) == "usb_4ch"
        assert w_auto._resolve_sink_mode("auto", "bluetooth", bt_tx) == "bt_0x32"
        assert w_auto._resolve_sink_mode("auto", "mock", None) == "mock"

        # 3. Full DualSenseWorkbenchEngine hot-plug lifecycle (mock -> USB -> disconnect -> BT)
        usb_dev = DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6#1", SONY_VID, DUALSENSE_PID, "DS5", "usb")
        bt_dev = DeviceInfo(r"\\?\hid#bt", SONY_VID, DUALSENSE_PID, "DS5 BT", "bluetooth")
        discovered: list[DeviceInfo] = [usb_dev]
        created: list[_FakeTransport] = []

        def _make_tx(dev: DeviceInfo) -> _FakeTransport:
            t = _FakeTransport(dev.connection_mode, connected=False, product=dev.product_name)
            created.append(t)
            return t

        monkeypatch.setattr(engine_mod, "enumerate_dualsense_hid_devices", lambda: list(discovered))
        monkeypatch.setattr(engine_mod, "Win32HidTransport", _make_tx)

        async def _run_engine_hotplug() -> None:
            mock_tx = MockDualSenseTransport(wire_mode="usb")
            probe = _FakeProcessProbe("tlou-i.exe")
            live = LiveAudioHapticsWorker(
                capture_factory=_ScriptedCapture, usb_render_factory=_ScriptedUsbRender
            )
            live._reconnect_backoff_min_s = 0.02
            eng = DualSenseWorkbenchEngine(
                mock_tx,
                profile_dir=tmp_path / "hp_eng",
                game_detector=GameDetector(probe=probe),
                live_haptics=live,
                explicit_mock=False,
            )
            eng._discovery_interval_s = 0.0
            eng._last_discovery_monotonic = 0.0
            def _eff_mode() -> ConnectionMode:
                return eng.effective_connection_mode

            await eng.start(poll_hz=120.0)
            try:
                eng.start_live_haptics(sink_mode="auto")
                # Upgrades mock -> USB and enters native_usb_yield for tlou-i.exe
                for _ in range(50):
                    if not eng.is_mock and eng.is_yielding_hid and live.get_status().paused:
                        break
                    await asyncio.sleep(0.01)
                assert _eff_mode() == "usb"
                assert eng.is_yielding_hid is True
                assert live.get_status().paused is True

                # Disconnect USB, switch to BT -> leaves native_usb_yield & switches worker to BT!
                discovered[:] = [bt_dev]
                created[0].close()
                for _ in range(50):
                    if _eff_mode() == "bluetooth" and live.get_status().sink_mode == "bt_0x32":
                        break
                    await asyncio.sleep(0.01)
                assert _eff_mode() == "bluetooth"
                assert eng.is_yielding_hid is False
                assert live.get_status().sink_mode == "bt_0x32"
            finally:
                await eng.stop()

        asyncio.run(_run_engine_hotplug())
        assert not _live_worker_threads()


# =============================================================================
# 4. WasapiDeviceInvalidatedError Auto-Recovery, Leak Guard & Edge Paths
# =============================================================================


@pytest.mark.unit
class TestWasapiInvalidationRecoveryAndCleanup:
    def test_recoverable_error_classifier_and_automatic_restart_without_zombies(self) -> None:
        assert _is_recoverable_device_error(
            WasapiDeviceInvalidatedError("inv", hresult=AUDCLNT_E_DEVICE_INVALIDATED)
        )
        assert _is_recoverable_device_error(
            WasapiDeviceInvalidatedError("svc", hresult=AUDCLNT_E_SERVICE_NOT_RUNNING)
        )
        assert _is_recoverable_device_error(OSError("Win32 error 1167: device not connected"))
        assert _is_recoverable_device_error(OSError("HID device is not open"))
        assert not _is_recoverable_device_error(OSError("Access denied"))
        assert not _is_recoverable_device_error(ValueError("bad value"))

        # Simulate:
        # Cycle 1: opens, writes 512 frames, then raises WasapiDeviceInvalidatedError!
        # Cycle 2 (reconnecting): open() raises transient OSError -> keeps retrying!
        # Cycle 3: succeeds & streams frames cleanly!
        cap_instances: list[_ScriptedCapture] = []
        sink_instances: list[_ScriptedUsbRender] = []
        attempt = [0]

        def _cap_factory() -> _ScriptedCapture:
            c = _ScriptedCapture()
            cap_instances.append(c)
            return c

        def _sink_factory() -> _ScriptedUsbRender:
            idx = attempt[0]
            attempt[0] += 1
            if idx == 0:
                s = _ScriptedUsbRender(
                    write_plan=[
                        512,
                        WasapiDeviceInvalidatedError(
                            "unplugged", hresult=AUDCLNT_E_DEVICE_INVALIDATED
                        ),
                    ]
                )
            elif idx == 1:
                s = _ScriptedUsbRender(fail_open=OSError("No active DualSense endpoint yet"))
            else:
                s = _ScriptedUsbRender()
            sink_instances.append(s)
            return s

        worker = LiveAudioHapticsWorker(
            capture_factory=_cap_factory, usb_render_factory=_sink_factory
        )
        worker._reconnect_backoff_min_s = 0.015
        worker._reconnect_backoff_max_s = 0.04

        worker.start(sink_mode="usb_4ch", connection_mode="usb")
        assert _wait_until(
            lambda: len(sink_instances) >= 3
            and sink_instances[2].frames_written > 0
            and worker.get_status().reconnecting is False,
            timeout_s=2.0,
        )
        assert worker.get_status().last_error is None
        assert len(_live_worker_threads()) == 1

        # Repeated restart cycles leave ZERO zombie threads
        worker.start(sink_mode="mock")
        assert _wait_until(lambda: worker.get_status().sink_mode == "mock")
        assert len(_live_worker_threads()) == 1
        worker.stop()
        assert not _live_worker_threads()

        # Every capture instance opened was closed exactly once
        for c in cap_instances:
            assert c.open_count == c.close_count

    def test_pause_resume_then_device_invalidation_must_close_reopened_usb_sink(self) -> None:
        """STRICT HANDLE-LEAK ORACLE: UsbRenderSink reopened after unpause MUST be closed on error!

        Exposes real COM handle-leak & double-close bug in live_stream.py:678-736 where
        _run_session_cycle's finally block closes the stale usb_render reference instead of
        the live UsbRenderSink created inside _stream_until_event._sync_usb_render_for_pause().
        """
        sinks: list[_ScriptedUsbRender] = []

        def _sink_factory() -> _ScriptedUsbRender:
            idx = len(sinks)
            if idx == 0:
                # Reopened after unpause -> raises WasapiDeviceInvalidatedError on write!
                s = _ScriptedUsbRender(
                    write_plan=[
                        WasapiDeviceInvalidatedError(
                            "unplugged after resume", hresult=AUDCLNT_E_DEVICE_INVALIDATED
                        )
                    ]
                )
            else:
                s = _ScriptedUsbRender()
            sinks.append(s)
            return s

        worker = LiveAudioHapticsWorker(
            capture_factory=_ScriptedCapture, usb_render_factory=_sink_factory
        )
        worker._reconnect_backoff_min_s = 0.02
        # Start WHILE PAUSED (_open_backends returns usb_render=None while yielded)
        worker.set_paused(True, reason="native_usb_yield")
        worker.start(sink_mode="usb_4ch", connection_mode="usb")
        assert _wait_until(
            lambda: worker.get_status().render_endpoint == "DualSense 4-ch WASAPI (Yielded)"
        )

        # Unpause -> _sync_usb_render_for_pause opens sinks[0], which then fails with 0x88890004!
        worker.set_paused(False)
        assert _wait_until(lambda: len(sinks) >= 2 and sinks[1].frames_written > 0, timeout_s=2.0)
        worker.stop()
        assert not _live_worker_threads()

        # EVERY opened UsbRenderSink MUST be closed exactly once (zero leaks, zero double-close!)
        for idx, sink in enumerate(sinks):
            assert sink.close_count == sink.open_count, (
                f"UsbRenderSink[{idx}] leaked/double-closed: "
                f"open_count={sink.open_count}, close_count={sink.close_count}"
            )

    @allow_mock("WAIVER-028")
    def test_mock_loopback_bt_paused_resampling_silence_and_cleanup_errors(self) -> None:
        # 1. MockLoopbackCapture contract
        mc = MockLoopbackCapture(frame_count=64)
        assert mc.read_stereo_frames() == []
        mc.open()
        assert "Mock" in mc.endpoint_name
        frames = mc.read_stereo_frames(timeout_ms=2)
        assert len(frames) == 64 and any(abs(lv) > 0.0 for lv, _ in frames)
        mc.close()
        assert mc.read_stereo_frames() == []

        # 2. BT 0x32 started paused does NOT prime; unpausing lazily primes; disconnect waits
        bt_tx = _FakeTransport("bluetooth")
        w_bt = LiveAudioHapticsWorker(capture_factory=_ScriptedCapture)
        w_bt.set_paused(True, reason="direct_hid_mod_yield")
        w_bt.start(sink_mode="bt_0x32", connection_mode="bluetooth", bt_sink=bt_tx)
        time.sleep(0.03)
        assert bt_tx.bt_prime_count == 0 and len(bt_tx.bt_haptics_payloads) == 0
        w_bt.set_paused(False)
        assert _wait_until(
            lambda: bt_tx.bt_prime_count == 1 and len(bt_tx.bt_haptics_payloads) >= 1
        )
        # Reconfigure with mock mode while running is ignored; stop cleans up
        w_bt.stop()

        # 3. 44.1 kHz render resampling + silence meter reset + close error suppression
        batches: list[list[tuple[float, float]] | BaseException] = [
            [(0.5, -0.5)] * 512,
            [],
            [],
        ]
        cap_s = _ScriptedCapture(plan=batches, default_frames=[], fail_close=True)
        sink_441 = _ScriptedUsbRender(sample_rate=44_100, fail_close=True)
        w_441 = LiveAudioHapticsWorker(
            capture_factory=lambda: cap_s, usb_render_factory=lambda: sink_441
        )
        w_441.start(sink_mode="usb_4ch", connection_mode="usb")
        assert _wait_until(lambda: sink_441.frames_written == 470)
        assert _wait_until(
            lambda: w_441.get_status().rms_left == 0.0 and w_441.get_status().peak_left == 0.0
        )
        # Pause triggers _sync_usb_render_for_pause close suppression; resume + stop exercises
        # _close_backends usb_render.close() suppression too
        w_441.set_paused(True, reason="native_usb_yield")
        assert _wait_until(lambda: sink_441.close_count >= 1)
        w_441.set_paused(False)
        assert _wait_until(lambda: sink_441.open_count >= 2)
        w_441.stop()

        # _wait_backoff returns immediately when _stop_event is already set
        w_441._stop_event.set()
        w_441._wait_backoff(5.0)

        # 4. _open_backends cleanup error suppression when both render.open and cap.close fail
        bad_cap = _ScriptedCapture(fail_close=True)
        bad_ren = _ScriptedUsbRender(fail_open=RuntimeError("render open boom"))
        w_err = LiveAudioHapticsWorker(
            capture_factory=lambda: bad_cap, usb_render_factory=lambda: bad_ren
        )
        w_err.start(sink_mode="usb_4ch", connection_mode="usb")
        assert _wait_until(lambda: not w_err.get_status().running)
        assert w_err.get_status().last_error == "render open boom"
        w_err.stop()

        # 5. Direct _open_backends with bt_sink=None raises RuntimeError
        w_nobt = LiveAudioHapticsWorker(capture_factory=_ScriptedCapture)
        with pytest.raises(RuntimeError, match="bt_0x32"):
            w_nobt._open_backends("bt_0x32")

        # 6. Mock mode ignores reconfigure_transport even while running
        w_mock = LiveAudioHapticsWorker(capture_factory=_ScriptedCapture)
        w_mock.start(sink_mode="mock")
        st_m = w_mock.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=False)
        assert st_m.sink_mode == "mock" and st_m.reconnecting is False
        w_mock.stop()

        # 7. _should_wait_for_hardware covers mock, disconnected, and bt_sink=None
        w_hw = LiveAudioHapticsWorker()
        w_hw._requested_sink_mode = "mock"
        assert w_hw._should_wait_for_hardware("mock") is False
        w_hw._requested_sink_mode = "auto"
        w_hw._transport_connected = False
        assert w_hw._should_wait_for_hardware("usb_4ch") is True
        w_hw._transport_connected = True
        w_hw._bt_sink = None
        assert w_hw._should_wait_for_hardware("bt_0x32") is True

        # 8. LiveHapticsStatus defaults & serialization
        st = LiveHapticsStatus()
        d = st.to_dict()
        assert d["running"] is False and d["sink_mode"] == "mock" and d["last_error"] is None


# =============================================================================
# 5. Arbitrated RT Concurrency, Generation Isolation & Recovery Oracles (TB1-3,5,6,8,10)
# =============================================================================


@pytest.mark.unit
class TestArbitratedLiveConcurrencyOracles:
    @allow_mock("WAIVER-028", "WAIVER-029")
    def test_tb1_resampler_concurrent_pause_reconfigure_no_attribute_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """TB1 (kills B1): Pause/reconfig between resampler lookup & .process() never crashes."""
        entered_process = threading.Event()
        release_process = threading.Event()
        orig_process = live_stream.StereoLinearResampler.process
        hook_armed = [True]

        def _hooked_process(
            self_r: live_stream.StereoLinearResampler, frames: list[tuple[float, float]]
        ) -> list[tuple[float, float]]:
            if hook_armed[0]:
                hook_armed[0] = False
                entered_process.set()
                release_process.wait(timeout=2.0)
            return orig_process(self_r, frames)

        monkeypatch.setattr(live_stream.StereoLinearResampler, "process", _hooked_process)

        sink = _ScriptedUsbRender(sample_rate=44_100)
        worker = LiveAudioHapticsWorker(
            capture_factory=_ScriptedCapture, usb_render_factory=lambda: sink
        )
        worker.start(sink_mode="usb_4ch", connection_mode="usb")
        assert entered_process.wait(timeout=2.0)
        # Clear _usb_*_resampler concurrently while worker is about to call .process()
        worker.set_paused(True, reason="native_usb_yield")
        worker.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=True)
        release_process.set()

        # Worker MUST stay alive (no AttributeError thread crash!) and resume cleanly
        time.sleep(0.05)
        assert worker.get_status().running is True
        assert worker.get_status().last_error is None
        assert len(_live_worker_threads()) == 1
        worker.set_paused(False)
        assert _wait_until(lambda: sink.frames_written > 0, timeout_s=2.0)
        worker.stop()
        assert not _live_worker_threads()

        # Non-positive render sample_rate falls back cleanly to 48 kHz
        bad_rate_sink = _ScriptedUsbRender(sample_rate=48_000)
        bad_rate_sink.render_format = WasapiRenderFormat(4, -44_100, 32, "float32")
        fresh_w = LiveAudioHapticsWorker()
        wrote = fresh_w._write_usb_render(bad_rate_sink, [(0.1, -0.1)] * 8, [(0.1, -0.1)] * 8, 0.0)
        assert wrote == 8

    @allow_mock("WAIVER-029")
    def test_tb2_generation_stop_event_isolation_and_thread_start_rollback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """TB2 (kills B2): Per-gen stop event prevents dual live workers; Thread.start rollback."""
        # (a) Thread.start() failure rolls back running=False cleanly
        w_fail = LiveAudioHapticsWorker(capture_factory=_ScriptedCapture)

        def _boom_start(self_t: threading.Thread) -> None:
            del self_t
            raise RuntimeError("can't start new thread")

        with monkeypatch.context() as mp:
            mp.setattr(threading.Thread, "start", _boom_start)
            with pytest.raises(RuntimeError, match="can't start"):
                w_fail.start(sink_mode="mock")
        assert w_fail.get_status().running is False

        # (b) Thread #1 blocked in read_stereo_frames beyond join timeout -> gen #2 stays isolated
        t1_blocked = threading.Event()
        release_t1 = threading.Event()
        t1_reads = [0]
        t2_reads = [0]
        caps: list[Any] = []
        mmcss_events: list[str] = []

        def _enter_mmcss_tb2() -> int:
            mmcss_events.append("enter")
            return 0x123

        def _leave_mmcss_tb2(_h: int | None) -> None:
            mmcss_events.append("leave")

        monkeypatch.setattr(live_stream, "enter_pro_audio_mmcss", _enter_mmcss_tb2)
        monkeypatch.setattr(live_stream, "leave_pro_audio_mmcss", _leave_mmcss_tb2)

        class _GenCapture:
            def __init__(self, idx: int) -> None:
                self.idx = idx
                self.open_count = 0
                self.close_count = 0

            @property
            def endpoint_name(self) -> str:
                return f"GenCapture-{self.idx}"

            def open(self) -> None:
                self.open_count += 1

            @allow_mock("WAIVER-028")
            def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
                del timeout_ms
                if self.idx == 0:
                    t1_reads[0] += 1
                    t1_blocked.set()
                    release_t1.wait(timeout=5.0)
                    return [(0.5, -0.5)] * 64
                time.sleep(0.002)
                t2_reads[0] += 1
                return [(0.25, -0.25)] * 64

            def close(self) -> None:
                self.close_count += 1

        def _cap_factory() -> _GenCapture:
            c = _GenCapture(len(caps))
            caps.append(c)
            return c

        # Use a short join timeout via Thread.join wrapper on Thread #1 so test runs in <0.2s
        orig_join = threading.Thread.join

        def _fast_join(self_t: threading.Thread, timeout: float | None = None) -> None:
            orig_join(self_t, timeout=0.05 if timeout == 1.5 else timeout)

        monkeypatch.setattr(threading.Thread, "join", _fast_join)

        w = LiveAudioHapticsWorker(capture_factory=_cap_factory)
        w.start(sink_mode="mock")
        assert t1_blocked.wait(timeout=2.0)

        # Stop times out while Thread #1 is still blocked, then immediately start Thread #2!
        st_stopped = w.stop()
        assert st_stopped.running is False
        w.start(sink_mode="mock")
        assert _wait_until(
            lambda: t2_reads[0] >= 3 and w.get_status().capture_endpoint == "GenCapture-1"
        )

        # Release Thread #1 -> MUST exit immediately via its own stop_event (never loop or clobber!)
        release_t1.set()
        assert _wait_until(lambda: caps[0].close_count == 1, timeout_s=2.0)
        assert t1_reads[0] == 1
        assert w.get_status().running is True
        assert w.get_status().capture_endpoint == "GenCapture-1"

        w.stop()
        assert _wait_until(lambda: not _live_worker_threads(), timeout_s=2.0)
        assert caps[0].open_count == caps[0].close_count == 1
        assert caps[1].open_count == caps[1].close_count == 1
        assert mmcss_events.count("enter") == mmcss_events.count("leave") == 2

    @allow_mock("WAIVER-029")
    def test_tb3_reconfigure_transport_does_not_hold_lock_across_wasapi_enum(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """TB3 (kills B3): Lock stays free during blocking COM enum; stale enum cannot clobber."""
        enum_entered = threading.Event()
        enum_release = threading.Event()

        worker = LiveAudioHapticsWorker(capture_factory=_ScriptedCapture)
        orig_resolve = worker._resolve_sink_mode

        def _blocking_resolve(
            requested: Any, conn: str, bt: Any
        ) -> Any:
            if conn == "usb":
                enum_entered.set()
                enum_release.wait(timeout=3.0)
            return orig_resolve(requested, conn, bt)

        monkeypatch.setattr(worker, "_resolve_sink_mode", _blocking_resolve)
        worker.start(sink_mode="auto", connection_mode="mock")
        assert _wait_until(lambda: worker.get_status().frames_processed > 0)

        reconf_done = threading.Event()

        def _do_reconf() -> None:
            worker.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=True)
            reconf_done.set()

        t = threading.Thread(target=_do_reconf, daemon=True)
        t.start()
        assert enum_entered.wait(timeout=2.0)

        # While COM enumeration is blocked, hot-path operations MUST complete in <50ms!
        t0 = time.perf_counter()
        _ = worker.get_status()
        worker.set_paused(True, reason="yield")
        worker.set_paused(False)
        worker._process_batch([(0.1, -0.1)] * 32, "mock", None)
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.05, f"Hot-path blocked on _lock during COM enum: {elapsed:.3f}s"

        # Newer disconnect arrives while slow enumeration is in-flight -> MUST NOT be overwritten!
        worker.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=False)
        enum_release.set()
        assert reconf_done.wait(timeout=2.0)
        assert worker.get_status().reconnecting is True
        assert worker._transport_connected is False
        worker.stop()
        assert not _live_worker_threads()

    def test_tb5_worker_recovers_on_audclnt_e_resources_invalidated(self) -> None:
        """TB5 (kills B5 worker): 0x88890026 triggers automatic reconnect to Cycle 2."""
        assert _is_recoverable_device_error(
            WasapiDeviceInvalidatedError("reclaimed", hresult=AUDCLNT_E_RESOURCES_INVALIDATED)
        )
        assert _is_recoverable_device_error(OSError("IAudioClient::Start failed: 0x88890026"))

        sinks: list[_ScriptedUsbRender] = []

        def _make_sink() -> _ScriptedUsbRender:
            if not sinks:
                s = _ScriptedUsbRender(
                    write_plan=[
                        256,
                        WasapiDeviceInvalidatedError(
                            "resources reclaimed", hresult=AUDCLNT_E_RESOURCES_INVALIDATED
                        ),
                    ]
                )
            else:
                s = _ScriptedUsbRender()
            sinks.append(s)
            return s

        worker = LiveAudioHapticsWorker(
            capture_factory=_ScriptedCapture, usb_render_factory=_make_sink
        )
        worker._reconnect_backoff_min_s = 0.015
        worker.start(sink_mode="usb_4ch", connection_mode="usb")
        assert _wait_until(
            lambda: len(sinks) >= 2
            and sinks[1].frames_written > 0
            and worker.get_status().reconnecting is False,
            timeout_s=2.0,
        )
        worker.stop()
        assert all(s.open_count == s.close_count for s in sinks)

    @allow_mock("WAIVER-028")
    def test_tb6_bt_prime_race_with_pause_and_transport_swap(self) -> None:
        """TB6 (kills B6): Yield/transport-swap during prime_bt_audio() keeps _bt_primed False."""
        # (a) Pause triggered inside prime_bt_audio() during _open_backends("bt_0x32")
        events_a: list[str] = []
        w_a = LiveAudioHapticsWorker(capture_factory=_ScriptedCapture)
        first_prime = [True]

        class _PauseOnFirstPrimeBt:
            def prime_bt_audio(self) -> bytes:
                events_a.append("prime")
                if first_prime[0]:
                    first_prime[0] = False
                    w_a.set_paused(True, reason="direct_hid_mod_yield")
                return b""

            def send_bt_haptics(self, _tlv: bytes) -> bytes:
                events_a.append("send")
                return b""

        sink_a = _PauseOnFirstPrimeBt()
        w_a.start(sink_mode="bt_0x32", connection_mode="bluetooth", bt_sink=sink_a)
        assert _wait_until(lambda: events_a == ["prime"], timeout_s=2.0)
        time.sleep(0.03)
        assert w_a._bt_primed is False
        assert "send" not in events_a
        w_a.set_paused(False)
        assert _wait_until(lambda: "send" in events_a, timeout_s=2.0)
        assert events_a[:3] == ["prime", "prime", "send"]
        w_a.stop()

        # (b) Transport swap during prime_bt_audio() -> new sink MUST prime before any send!
        events_b: list[str] = []
        w_b = LiveAudioHapticsWorker(capture_factory=_ScriptedCapture)

        class _RecordingBtSink:
            def __init__(self, tag: str, on_prime: Callable[[], None] | None = None) -> None:
                self.tag = tag
                self.on_prime = on_prime

            def prime_bt_audio(self) -> bytes:
                events_b.append(f"{self.tag}:prime")
                if self.on_prime is not None:
                    cb = self.on_prime
                    self.on_prime = None
                    cb()
                return b""

            def send_bt_haptics(self, _tlv: bytes) -> bytes:
                events_b.append(f"{self.tag}:send")
                return b""

        bt_tx_2 = _RecordingBtSink("tx2")

        def _swap_to_tx2() -> None:
            w_b.reconfigure_transport(connection_mode="bluetooth", bt_sink=bt_tx_2, connected=True)

        bt_tx_1 = _RecordingBtSink("tx1", on_prime=_swap_to_tx2)
        w_b.start(sink_mode="bt_0x32", connection_mode="bluetooth", bt_sink=bt_tx_1)
        assert _wait_until(lambda: "tx2:send" in events_b, timeout_s=2.0)
        assert "tx1:send" not in events_b
        assert events_b.index("tx2:prime") < events_b.index("tx2:send")
        w_b.stop()

    @allow_mock("WAIVER-028", "WAIVER-029")
    def test_tb8_unplug_mid_open_unexpected_exception_and_pause_toctou(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """TB8 (kills B8 & B9): Unplug mid-open, TypeError non-zombie, no pause TOCTOU/inflation."""
        # (a) Unplug mid-_open_backends() MUST NOT clobber reconnecting=False
        in_open = threading.Event()
        release_open = threading.Event()
        opened_caps: list[Any] = []

        class _SlowOpenCapture(_ScriptedCapture):
            def open(self) -> None:
                super().open()
                if len(opened_caps) == 1:
                    in_open.set()
                    release_open.wait(timeout=2.0)

        def _cap_f() -> _SlowOpenCapture:
            c = _SlowOpenCapture()
            opened_caps.append(c)
            return c

        w_unplug = LiveAudioHapticsWorker(
            capture_factory=_cap_f, usb_render_factory=_ScriptedUsbRender
        )
        w_unplug._reconnect_backoff_min_s = 0.02
        w_unplug.start(sink_mode="usb_4ch", connection_mode="usb")
        assert in_open.wait(timeout=2.0)
        w_unplug.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=False)
        release_open.set()
        time.sleep(0.05)
        assert w_unplug.get_status().reconnecting is True
        assert opened_caps[0].close_count == 1
        w_unplug.stop()

        # (b) Unexpected TypeError in capture stops worker cleanly (no zombie running=True!)
        mmcss_log: list[str] = []

        def _enter_mmcss_tb8() -> int:
            mmcss_log.append("in")
            return 1

        def _leave_mmcss_tb8(_h: int | None) -> None:
            mmcss_log.append("out")

        monkeypatch.setattr(live_stream, "enter_pro_audio_mmcss", _enter_mmcss_tb8)
        monkeypatch.setattr(live_stream, "leave_pro_audio_mmcss", _leave_mmcss_tb8)
        cap_err = _ScriptedCapture(plan=[TypeError("unexpected ctypes type mismatch")])
        ren_err = _ScriptedUsbRender()
        w_err = LiveAudioHapticsWorker(
            capture_factory=lambda: cap_err, usb_render_factory=lambda: ren_err
        )
        w_err.start(sink_mode="usb_4ch", connection_mode="usb")
        assert _wait_until(lambda: w_err.get_status().running is False, timeout_s=2.0)
        err_msg = w_err.get_status().last_error
        assert err_msg is not None and "TypeError" in err_msg
        assert _wait_until(lambda: not _live_worker_threads(), timeout_s=2.0)
        assert cap_err.open_count == cap_err.close_count == 1
        assert ren_err.open_count == ren_err.close_count == 1
        assert mmcss_log == ["in", "out"]

        # (c) Pause mid-render.open() closes immediately + _process_batch never inflates on None
        w_p = LiveAudioHapticsWorker(capture_factory=_ScriptedCapture)
        w_p._process_batch([(0.5, -0.5)] * 64, "usb_4ch", None)
        assert w_p.get_status().frames_processed == 0 and w_p.get_status().rms_left == 0.0

        pause_once = [True]

        class _PauseDuringOpenRender(_ScriptedUsbRender):
            def open(self) -> object:
                res = super().open()
                if pause_once[0]:
                    pause_once[0] = False
                    w_race.set_paused(True, reason="native_usb_yield")
                return res

        sink_r = _PauseDuringOpenRender()
        w_race = LiveAudioHapticsWorker(
            capture_factory=_ScriptedCapture, usb_render_factory=lambda: sink_r
        )
        w_race.start(sink_mode="usb_4ch", connection_mode="usb")
        assert _wait_until(
            lambda: sink_r.open_count == 1 and sink_r.close_count == 1, timeout_s=2.0
        )
        assert w_race.get_status().frames_processed == sink_r.frames_written == 0
        w_race.set_paused(False)
        assert _wait_until(lambda: sink_r.frames_written > 0, timeout_s=2.0)
        w_race.stop()
        assert w_race.get_status().frames_processed == sink_r.frames_written
        assert sink_r.open_count == sink_r.close_count

        # (d) Mock mode with disconnected transport MUST NOT spin open/close in a loop!
        mock_in_open = threading.Event()
        mock_release = threading.Event()
        mock_cap_opens = [0]

        class _MockOpenHookCapture(_ScriptedCapture):
            def open(self) -> None:
                super().open()
                mock_cap_opens[0] += 1
                if mock_cap_opens[0] == 1:
                    mock_in_open.set()
                    mock_release.wait(timeout=2.0)

        w_mock_disc = LiveAudioHapticsWorker(capture_factory=_MockOpenHookCapture)
        w_mock_disc.start(sink_mode="mock")
        assert mock_in_open.wait(timeout=2.0)
        w_mock_disc.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=False)
        mock_release.set()
        assert _wait_until(lambda: w_mock_disc.get_status().frames_processed > 0, timeout_s=2.0)
        time.sleep(0.05)
        assert mock_cap_opens[0] == 1
        assert w_mock_disc.get_status().reconnecting is False
        w_mock_disc.stop()
        assert not _live_worker_threads()

    @allow_mock("WAIVER-028")
    def test_tb10_bt_saturation_concurrency_and_usb_pending_reconfig_guard(self) -> None:
        """TB10 (kills B11 + BT stress): Bounded BT queue under concurrency & clean USB reconfig."""
        # (a) Multi-threaded BT saturation stress with slow send + concurrent pause/status/stop
        sent_payloads: list[bytes] = []
        max_pending_seen = [0]

        class _SlowBtSink:
            def prime_bt_audio(self) -> bytes:
                return b""

            @allow_mock("WAIVER-028")
            def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
                assert len(tlv_64b) == 64
                time.sleep(0.003)
                sent_payloads.append(tlv_64b)
                return b""

        class _BurstCapture(_ScriptedCapture):
            @allow_mock("WAIVER-028")
            def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
                del timeout_ms
                time.sleep(0.001)
                return [(0.6, -0.6)] * 1_024

        w_bt = LiveAudioHapticsWorker(capture_factory=_BurstCapture)
        w_bt.start(sink_mode="bt_0x32", connection_mode="bluetooth", bt_sink=_SlowBtSink())
        for step in range(25):
            with w_bt._lock:
                cur_len = len(w_bt._bt_pending)
            if cur_len > max_pending_seen[0]:
                max_pending_seen[0] = cur_len
            _ = w_bt.get_status()
            if step in (8, 16):
                w_bt.set_paused(True, reason="yield")
            elif step in (10, 18):
                w_bt.set_paused(False)
            time.sleep(0.004)
        st_final = w_bt.stop()
        assert not _live_worker_threads()
        assert max_pending_seen[0] <= _BT_MAX_PENDING_FRAMES
        assert st_final.bt_packets_sent == len(sent_payloads)

        # (b) reconfigure_transport() mid-write_frames() stall MUST NOT repopulate _usb_pending_*
        reconf_triggered = threading.Event()
        sinks_u2: list[_ScriptedUsbRender] = []

        class _StallDisconnectRender(_ScriptedUsbRender):
            def write_frames(
                self,
                stereo_frames: list[tuple[float, float]],
                vcm_frames: list[tuple[float, float]],
                *,
                speaker_gain: float = 0.0,
            ) -> int:
                del stereo_frames, vcm_frames, speaker_gain
                if not reconf_triggered.is_set():
                    reconf_triggered.set()
                    w_u2.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=False)
                return 0

        def _u2_sink_factory() -> _ScriptedUsbRender:
            s: _ScriptedUsbRender = (
                _StallDisconnectRender() if not sinks_u2 else _ScriptedUsbRender()
            )
            sinks_u2.append(s)
            return s

        w_u2 = LiveAudioHapticsWorker(
            capture_factory=_ScriptedCapture, usb_render_factory=_u2_sink_factory
        )
        w_u2._reconnect_backoff_min_s = 0.02
        w_u2.start(sink_mode="usb_4ch", connection_mode="usb")
        assert reconf_triggered.wait(timeout=2.0)
        assert _wait_until(
            lambda: w_u2.get_status().reconnecting is True and sinks_u2[0].close_count == 1,
            timeout_s=2.0,
        )
        with w_u2._lock:
            assert w_u2._usb_pending_vcm == [] and w_u2._usb_pending_stereo == []
        # Reconnect into Cycle 2 and confirm clean streaming with zero leaked handles
        w_u2.reconfigure_transport(connection_mode="usb", bt_sink=None, connected=True)
        assert _wait_until(
            lambda: len(sinks_u2) >= 2 and sinks_u2[1].frames_written > 0, timeout_s=2.0
        )
        w_u2.stop()
        assert not _live_worker_threads()
        assert all(s.open_count == s.close_count for s in sinks_u2)
