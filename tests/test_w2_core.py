# ruff: noqa: N802
"""Wave 2 Core & Data hard-oracle regression suite (A1-A13, B1-B14, C1 & modularization)."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import math
import os
import pathlib
import struct
import sys
import threading
import time
import types
import wave
from types import MappingProxyType
from typing import Any

import pytest
from pydantic import ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio.dsp import MicDspConfig, MicDspTelemetry
from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.audio.live_stream import LiveAudioHapticsWorker, LiveHapticsStatus
from dualsense_bridge.core import catalog_sync as catalog_sync_mod
from dualsense_bridge.core import engine as engine_mod
from dualsense_bridge.core._runtime._engine_audio import _CoalescedBurstRunner
from dualsense_bridge.core._runtime._fs_guard import (
    atomic_write_text,
    has_reparse_segment,
    has_symlink_or_mount_ancestor,
    is_symlink_or_reparse,
    loads_strict_json,
    read_bounded_regular_bytes,
)
from dualsense_bridge.core._runtime._hid_async import (
    CoalescedAsyncFlusher,
    discover_and_open_hid_transport,
    discover_hid_cancellable,
    run_engine_loop,
)
from dualsense_bridge.core._runtime._snapshot import SnapshotOutputCache, build_engine_snapshot
from dualsense_bridge.core._runtime._subscribers import SnapshotBroadcaster
from dualsense_bridge.core.audio_trigger import AudioToTriggerEngine, AudioTriggerConfig
from dualsense_bridge.core.catalog_sync import (
    DEFAULT_CATALOG_SYNC_BASE,
    MAX_CATALOG_JSON_BYTES,
    CatalogManager,
    _default_https_fetcher,
    validate_catalog_sync_url,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import (
    GAME_CATALOG,
    GameCatalogEntry,
    GameDetector,
    GameMetadata,
    WindowsProcessProbe,
    _parse_passthrough_mode,
)
from dualsense_bridge.core.game_scanner import (
    _find_matching_exe,
    _parse_steam_acf,
    _parse_steam_library_dirs,
    _parse_top_level_vdf_kv,
    _read_manifest_text,
    _resolve_local_dir,
    scan_epic_manifests,
    scan_rockstar_installs,
    scan_steam_libraries,
)
from dualsense_bridge.core.profiles import (
    BUILTIN_PROFILES,
    CommandArbiter,
    ProfileConfigModel,
    ProfileStore,
    TriggerConfigModel,
    sanitize_profile_id,
)
from dualsense_bridge.core.recipes import (
    RecipeValidationError,
    decode_recipe,
    encode_profile_recipe,
)
from dualsense_bridge.core.recorder import (
    MAX_RECORDING_JSON_BYTES,
    RecordingFrame,
    RecordingReplayer,
    SessionRecorder,
    TriggerRecording,
)
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.protocol.constants import (
    DANGEROUS_TRIGGER_OPCODES,
    DUALSENSE_PID,
    SONY_VID,
    LedBrightness,
)
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect, UnsafeTriggerOpcodeError
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport

# ---------------------------------------------------------------------------
# Deterministic Test Doubles
# ---------------------------------------------------------------------------


class _StaticProbe:
    def __init__(self, exe: str | None = None) -> None:
        self.exe = exe

    def get_foreground_exe(self) -> str | None:
        return self.exe


class _FakePhysicalTx:
    def __init__(
        self,
        mode: ConnectionMode = "usb",
        *,
        connected: bool = True,
        open_error: BaseException | None = None,
    ) -> None:
        self._info = DeviceInfo(f"fake://{mode}", SONY_VID, DUALSENSE_PID, f"DS5-{mode}", mode)
        self._connected = connected
        self._open_error = open_error
        self.sent: list[OutputCommand] = []
        self.bt_tlvs: list[bytes] = []
        self.bt_primes = 0
        self.open_calls = 0
        self.close_calls = 0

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
        self.open_calls += 1
        if self._open_error is not None:
            raise self._open_error
        self._connected = True

    def close(self) -> None:
        self.close_calls += 1
        self._connected = False

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        del timeout_ms
        return InputState() if self._connected else None

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        del max_drain
        return self.read_input(timeout_ms=timeout_ms)

    def send_output(self, command: OutputCommand) -> bytes:
        if not self._connected:
            raise OSError("not open")
        self.sent.append(command)
        return (
            build_bt_output_report(command)
            if self._info.connection_mode == "bluetooth"
            else build_usb_output_report(command)
        )

    def prime_bt_audio(self) -> bytes:
        self.bt_primes += 1
        return b"\x32" * 142

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        self.bt_tlvs.append(tlv_64b)
        return b"\x32" * 142


class _FakeUsbSink:
    def __init__(
        self,
        *,
        delay_s: float = 0.0,
        overlap_tracker: list[int] | None = None,
        overlap_lock: threading.Lock | None = None,
    ) -> None:
        self.render_format = types.SimpleNamespace(sample_rate=48_000)
        self._delay_s = delay_s
        self._tracker = overlap_tracker
        self._lock = overlap_lock
        self.open_count = 0
        self.close_count = 0
        self.opened_event = threading.Event()
        self.closed_event = threading.Event()

    @property
    def endpoint_name(self) -> str:
        return "Fake DualSense 4-ch"

    def open(self) -> object:
        self.open_count += 1
        self.opened_event.set()
        if self._tracker is not None and self._lock is not None:
            with self._lock:
                self._tracker[0] += 1
                self._tracker[1] = max(self._tracker[1], self._tracker[0])
        return self.render_format

    @allow_mock("WAIVER-087")
    def write_frames(
        self,
        stereo_frames: list[tuple[float, float]],
        vcm_frames: list[tuple[float, float]],
        *,
        speaker_gain: float = 0.0,
    ) -> int:
        del stereo_frames, speaker_gain
        if self._delay_s > 0:
            time.sleep(self._delay_s)
        return len(vcm_frames)

    def close(self) -> None:
        self.close_count += 1
        if self._tracker is not None and self._lock is not None:
            with self._lock:
                self._tracker[0] = max(0, self._tracker[0] - 1)
        self.closed_event.set()


def _make_wav_b64(n_frames: int = 512) -> str:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(48_000)
        wf.writeframes(struct.pack("<" + "h" * (n_frames * 2), *([5000, -5000] * n_frames)))
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _create_link_or_junction(
    link_path: pathlib.Path, target: pathlib.Path, *, is_dir: bool
) -> bool:
    if is_dir and sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link_path))
        return True
    try:
        os.symlink(target, link_path, target_is_directory=is_dir)
        return True
    except OSError:
        return False


# ===========================================================================
# PART 1: core-rev-a Findings (A1 - A13) & Opcode Firewall
# ===========================================================================


@pytest.mark.unit
class TestA1ReplayRumbleAndLifecycle:
    """A1: Replay uses set_layer, stops rumble on (0,0)/cancel, avoids self-record/yield/stop."""

    def test_a1_replay_zero_frame_stops_rumble_and_clears_slot(
        self, tmp_path: pathlib.Path
    ) -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p")
        # Prior MANUAL_LAB trigger must NOT leak across replay frames
        eng.apply_trigger("left", TriggerEffect(mode="feedback", position=2, strength=6))
        rec = TriggerRecording(
            name="rumble_stop",
            frames=(
                RecordingFrame(offset_ms=0, motor_left=200, motor_right=150),
                RecordingFrame(offset_ms=5, motor_left=0, motor_right=0),
            ),
        )
        eng.load_recording(rec)
        start_idx = len(mock.sent_reports)
        played = asyncio.run(eng.replay_recording(speed=10.0))
        assert played == 2
        sent = [r.command for r in mock.sent_reports[start_idx:]]
        assert len(sent) == 3
        assert (sent[0].motor_left, sent[0].motor_right, sent[0].enable_rumble) == (200, 150, True)
        # Frame 1 MUST emit one-shot stop-rumble (0, 0, enable_rumble=True) and NOT leak L2 trigger
        assert (sent[1].motor_left, sent[1].motor_right, sent[1].enable_rumble) == (0, 0, True)
        assert sent[1].left_trigger == TriggerEffect(mode="off")
        # Cleanup flush restores post-clear base state even when motors are inactive
        assert (sent[2].motor_left, sent[2].motor_right) == (0, 0)
        assert sent[2].left_trigger == TriggerEffect(mode="off")
        assert eng._motors_active is False
        assert "MANUAL_LAB" not in eng.get_snapshot()["arbitration"]["active_layers"]

    def test_a1_cancel_mid_rumble_sends_stop_and_idle_cancel_sends_none(
        self, tmp_path: pathlib.Path
    ) -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p")

        async def _run() -> None:
            # 1. Cancel while motors are spinning -> MUST clear MANUAL_LAB & send stop-rumble!
            rec_hot = TriggerRecording(
                name="hot_cancel",
                frames=(
                    RecordingFrame(offset_ms=0, motor_left=220, motor_right=180),
                    RecordingFrame(offset_ms=5000, motor_left=0, motor_right=0),
                ),
            )
            eng.load_recording(rec_hot)
            idx0 = len(mock.sent_reports)
            task = asyncio.create_task(eng.replay_recording(speed=1.0))
            await asyncio.sleep(0.04)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            cmds = [r.command for r in mock.sent_reports[idx0:]]
            assert len(cmds) == 2
            assert cmds[0].motor_left == 220 and cmds[1].motor_left == 0
            assert cmds[1].enable_rumble is True
            assert eng._motors_active is False
            assert "MANUAL_LAB" not in eng.get_snapshot()["arbitration"]["active_layers"]

            # 2. User manual command during replay is NOT clobbered by replay cleanup
            rec_ovr = TriggerRecording(
                name="ovr",
                frames=(
                    RecordingFrame(offset_ms=0, lightbar_rgb=(1, 2, 3)),
                    RecordingFrame(offset_ms=5000, lightbar_rgb=(4, 5, 6)),
                ),
            )
            eng.load_recording(rec_ovr)
            task2 = asyncio.create_task(eng.replay_recording(speed=1.0))
            await asyncio.sleep(0.04)
            eng.apply_manual_command(OutputCommand(lightbar_rgb=(99, 88, 77)), label="user_kept")
            task2.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task2
            assert eng.get_snapshot()["arbitration"]["label"] == "user_kept"
            assert eng.get_snapshot()["output"]["lightbar_rgb"] == [99, 88, 77]

        asyncio.run(_run())

    def test_a1_no_self_recording_yield_guard_and_stop_cancels_replay(
        self, tmp_path: pathlib.Path
    ) -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p")
        rec = TriggerRecording(
            name="loop_guard",
            frames=(
                RecordingFrame(offset_ms=0, lightbar_rgb=(10, 20, 30)),
                RecordingFrame(offset_ms=10, lightbar_rgb=(40, 50, 60)),
            ),
        )
        eng.load_recording(rec)

        # Replay while recording MUST NOT capture replay frames
        eng.start_recording("active_rec")
        frames_before = eng._recorder.frame_count
        assert asyncio.run(eng.replay_recording(speed=10.0)) == 2
        assert eng._recorder.frame_count == frames_before
        eng.stop_recording()

        # Replay while yielding returns 0 and does NOT mutate MANUAL_LAB
        eng._yield_active = True
        assert asyncio.run(eng.replay_recording(speed=10.0)) == 0
        assert "MANUAL_LAB" not in eng.get_snapshot()["arbitration"]["active_layers"]
        eng._yield_active = False

        # engine.stop() cancels & awaits active replay task cleanly
        async def _test_stop_cancels() -> None:
            slow = TriggerRecording(
                name="slow_stop",
                frames=(
                    RecordingFrame(offset_ms=0, motor_left=150),
                    RecordingFrame(offset_ms=5000, motor_left=0),
                ),
            )
            eng.load_recording(slow)
            replay_task = asyncio.create_task(eng.replay_recording(speed=1.0))
            await asyncio.sleep(0.04)
            await eng.stop()
            assert replay_task.done()
            assert mock.is_connected is False

        asyncio.run(_test_stop_cancels())


@pytest.mark.unit
class TestA2A3A4ConcurrencyAndLifecycle:
    """A2 yield TOCTOU, A3 multi-thread safety, A4 lifecycle/shutdown & hotplug handle leak."""

    def test_a2_yield_toctou_blocks_mute_a2t_type10_and_channel_test(
        self, tmp_path: pathlib.Path
    ) -> None:
        tx = _FakePhysicalTx("usb", connected=True)
        sink = _FakeUsbSink()
        eng = DualSenseWorkbenchEngine(
            tx, profile_dir=tmp_path / "p", usb_render_factory=lambda: sink
        )
        eng.update_audio_trigger_config({"enabled": True, "threshold": 0.2, "transient_delta": 0.0})

        # 1. mute_usb_speaker_for_haptics re-checks live is_yielding inside _flush_lock
        yield_flag = [True]
        sent_before = len(tx.sent)
        eng._audio.mute_usb_speaker_for_haptics(
            tx,
            connection_mode="usb",
            yield_active=False,
            is_yielding=lambda: yield_flag[0],
            flush_lock=eng._flush_lock,
        )
        assert len(tx.sent) == sent_before

        # 2. run_channel_test re-checks live is_yielding INSIDE _playback_lock
        res_ch = eng._audio.run_channel_test_for_transport(
            "vcm_left",
            tx,
            connection_mode="usb",
            yield_active=False,
            is_mock=False,
            is_yielding=lambda: True,
        )
        assert res_ch["played"] is False and res_ch["backend"] == "yielded"
        assert sink.open_count == 0

        # 3. evaluate_audio_trigger_layer re-checks live is_yielding atomically under _policy_lock
        res_a2t = eng._audio.evaluate_audio_trigger_layer(
            eng._arbiter,
            0.5,
            0.9,
            connection_mode="usb",
            yield_active=False,
            flush_cb=lambda _n: b"",
            now=5.0,
            is_yielding=lambda: True,
            policy_lock=eng._policy.lock,
        )
        assert res_a2t["triggered"] is False
        assert "AUDIO_TRIGGER" not in eng._arbiter.resolve(now=5.0).active_layers

        # 4. Type 10 worker job checks live is_yielding before touching hardware
        flag_t10 = [False]
        res_t10 = eng._audio.process_type10_for_transport(
            _make_wav_b64(512),
            tx,
            connection_mode="usb",
            yield_active=False,
            is_mock=False,
            is_yielding=lambda: flag_t10[0],
        )
        assert res_t10["played"] is True
        assert sink.closed_event.wait(timeout=2.0)
        flag_t10[0] = True
        res_t10_y = eng._audio.process_type10_for_transport(
            _make_wav_b64(512),
            tx,
            connection_mode="usb",
            yield_active=False,
            is_mock=False,
            is_yielding=lambda: flag_t10[0],
        )
        assert res_t10_y["played"] is False and res_t10_y["playback_backend"] == "yielded"
        asyncio.run(eng.stop())

    def test_a3_multithreaded_yield_set_recorder_arbiter_and_transport_coherence(
        self, tmp_path: pathlib.Path
    ) -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p")
        assert isinstance(eng._direct_hid_yield_games, frozenset)

        errors: list[BaseException] = []
        stop_evt = threading.Event()

        def _toggle_worker() -> None:
            try:
                for i in range(80):
                    eng.toggle_direct_hid_yield_game(f"game_{i % 10}", i % 2 == 0)
            except BaseException as exc:
                errors.append(exc)

        def _snap_worker() -> None:
            try:
                while not stop_evt.is_set():
                    snap = eng.get_snapshot()
                    assert isinstance(snap["arbitration"]["direct_hid_yield_games"], list)
            except BaseException as exc:
                errors.append(exc)

        def _rec_worker() -> None:
            try:
                for i in range(60):
                    eng._recorder.start(f"s_{i}", now=float(i))
                    eng._recorder.capture(OutputCommand(motor_left=i % 255), now=float(i) + 0.01)
                    eng._recorder.stop()
            except BaseException as exc:
                errors.append(exc)

        def _trig_worker(side: Any) -> None:
            try:
                eff = TriggerEffect(mode="feedback", position=2, strength=4)
                for _ in range(60):
                    eng.apply_trigger(side, eff)
            except BaseException as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=_toggle_worker),
            threading.Thread(target=_snap_worker),
            threading.Thread(target=_rec_worker),
            threading.Thread(target=_rec_worker),
            threading.Thread(target=_trig_worker, args=("left",)),
            threading.Thread(target=_trig_worker, args=("right",)),
        ]
        for th in threads:
            th.start()
        for th in (threads[0], threads[2], threads[3], threads[4], threads[5]):
            th.join(timeout=5.0)
        stop_evt.set()
        threads[1].join(timeout=5.0)
        assert errors == []

        # Atomic select_profile sets DEFAULT and clears MANUAL_LAB together
        eng.apply_manual_command(OutputCommand(lightbar_rgb=(9, 8, 7)))
        eng.select_profile("fps_shooter")
        snap_p = eng.get_snapshot()
        assert snap_p["arbitration"]["active_source"] == "DEFAULT"
        assert snap_p["arbitration"]["label"] == "fps_shooter"

    @allow_mock("WAIVER-088")
    def test_a4_stop_isolation_cancel_hotplug_handle_leak_and_run_loop_errors(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. stop() isolates step errors and CancelledError without leaking transport close
        tx = _FakePhysicalTx("usb", connected=True)

        class _ExplodingTelemetry:
            async def stop(self) -> dict[str, Any]:
                raise RuntimeError("telemetry boom")

            def get_status(self) -> dict[str, Any]:
                return {"running": False}

        class _ExplodingLive:
            def get_status(self) -> LiveHapticsStatus:
                return LiveHapticsStatus()

            def stop(self) -> LiveHapticsStatus:
                raise OSError("wasapi boom")

            def set_paused(self, paused: bool, reason: str = "") -> LiveHapticsStatus:
                del paused, reason
                return LiveHapticsStatus()

        eng = DualSenseWorkbenchEngine(
            tx,
            profile_dir=tmp_path / "p1",
            live_haptics=_ExplodingLive(),  # type: ignore[arg-type]
            telemetry_manager=_ExplodingTelemetry(),  # type: ignore[arg-type]
        )
        asyncio.run(eng.stop())
        assert tx.close_calls >= 1

        # 2. Cancelling _try_hotplug_reconnect mid-open closes late-opened HID handle in worker!
        open_entered = threading.Event()
        allow_open_finish = threading.Event()
        late_tx = _FakePhysicalTx("usb", connected=False)
        orig_open = late_tx.open

        def _slow_open() -> None:
            open_entered.set()
            allow_open_finish.wait(timeout=2.0)
            orig_open()

        late_tx.open = _slow_open  # type: ignore[method-assign]
        info = DeviceInfo("usb://late", SONY_VID, DUALSENSE_PID, "DS5", "usb")
        monkeypatch.setattr(engine_mod, "enumerate_dualsense_hid_devices", lambda: [info])
        monkeypatch.setattr(engine_mod, "Win32HidTransport", lambda _d: late_tx)

        async def _test_cancel_hotplug() -> None:
            eng2 = DualSenseWorkbenchEngine(
                MockDualSenseTransport(), profile_dir=tmp_path / "p2", explicit_mock=False
            )
            eng2._running = True
            hp_task = asyncio.create_task(eng2._try_hotplug_reconnect())
            assert await asyncio.to_thread(open_entered.wait, 2.0)
            hp_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await hp_task
            allow_open_finish.set()
            # Worker finishes open(), sees cancel_evt.is_set(), and MUST close late_tx!
            for _ in range(50):
                if late_tx.close_calls >= 1:
                    break
                await asyncio.sleep(0.01)
            assert late_tx.close_calls == 1 and late_tx.is_connected is False
            await eng2.stop()

        asyncio.run(_test_cancel_hotplug())

        # 3. _run_loop catches RuntimeError inside tick and clears _running in finally on exit
        @allow_mock("WAIVER-088")
        async def _test_run_loop() -> None:
            eng3 = DualSenseWorkbenchEngine(
                MockDualSenseTransport(), profile_dir=tmp_path / "p3", explicit_mock=True
            )
            calls = [0]

            async def _bad_poll() -> None:
                calls[0] += 1
                if calls[0] == 1:
                    raise RuntimeError("transient runtime error")
                raise ValueError("fatal exit")

            monkeypatch.setattr(eng3, "_poll_physical_input", _bad_poll)
            eng3._running = True
            with pytest.raises(ValueError, match="fatal exit"):
                await eng3._run_loop(0.001)
            assert calls[0] == 2
            assert eng3.is_running is False

        asyncio.run(_test_run_loop())


@pytest.mark.unit
class TestA5ToA13AudioFlusherRecorderValidationSnapshot:
    """A5 burst/channel race, A6 flusher, A7 recorder, A8 validators, A9-A13."""

    @allow_mock("WAIVER-087")
    def test_a5_burst_runner_no_stranded_job_and_playback_serialization(
        self, tmp_path: pathlib.Path
    ) -> None:
        # 1. Tight worker-exit race stress test: last submitted job MUST always run
        runner = _CoalescedBurstRunner()
        completed: list[int] = []
        done_evt = threading.Event()
        for i in range(120):
            idx = i
            if i == 119:
                def _last_job(_c: Any, k: int = idx) -> None:
                    completed.append(k)
                    done_evt.set()

                runner.submit(_last_job)
            else:
                def _job(_c: Any, k: int = idx) -> None:
                    completed.append(k)

                runner.submit(_job)
            if i % 10 == 0:
                time.sleep(0.001)
        assert done_evt.wait(timeout=3.0)
        assert 119 in completed
        runner.stop()

        # 2. Shared _playback_lock serializes Type 10 and channel test (max concurrency == 1)
        tracker = [0, 0]  # [current, max_seen]
        tlock = threading.Lock()
        tx = _FakePhysicalTx("usb", connected=True)
        eng = DualSenseWorkbenchEngine(
            tx,
            profile_dir=tmp_path / "p",
            usb_render_factory=lambda: _FakeUsbSink(
                delay_s=0.02, overlap_tracker=tracker, overlap_lock=tlock
            ),
        )
        wav = _make_wav_b64(512)
        eng.process_base64_haptic_audio(wav)
        res_ch = eng.run_channel_test("vcm_left", duration_ms=60)
        assert res_ch["played"] is True
        assert tracker[1] == 1
        asyncio.run(eng.stop())

    def test_a6_coalesced_flusher_base_exception_and_cancel_all_race(self) -> None:
        async def _run() -> None:
            gate = threading.Event()
            started = threading.Event()

            def _slow(*, now: float | None = None, note: str = "") -> bytes:
                del now, note
                started.set()
                gate.wait(2.0)
                return b"ok"

            flusher = CoalescedAsyncFlusher(_slow)
            t1 = asyncio.create_task(flusher.flush(note="a"))
            await asyncio.to_thread(started.wait, 2.0)
            # Queue a second waiter while _drain is awaiting to_thread
            t2 = asyncio.create_task(flusher.flush(note="b"))
            await asyncio.sleep(0.01)
            # Cancel drain task directly -> BOTH t1 (popped) AND t2 (queued) MUST be cancelled
            assert flusher._task is not None
            flusher._task.cancel()
            gate.set()
            for t in (t1, t2):
                with pytest.raises(asyncio.CancelledError):
                    await t
            assert flusher._task is None and flusher._waiters == []

            # cancel_all() cleans up cleanly even with queued flush
            gate.clear()
            started.clear()
            t3 = asyncio.create_task(flusher.flush(note="c"))
            await asyncio.to_thread(started.wait, 2.0)
            cancel_task = asyncio.create_task(flusher.cancel_all())
            t4 = asyncio.create_task(flusher.flush(note="d"))
            gate.set()
            await cancel_task
            for t in (t3, t4):
                with pytest.raises(asyncio.CancelledError):
                    await t
            assert flusher._task is None and flusher._waiters == []

        asyncio.run(_run())

    def test_a7_recorder_schema_and_session_recorder_hardening(
        self, tmp_path: pathlib.Path
    ) -> None:
        # extra="forbid", NaN/Infinity, bool-as-int, note > 256, > 2 MiB JSON, direct bad trigger
        with pytest.raises(ValueError):
            TriggerRecording.from_json('{"name":"x","extra_top":1,"frames":[]}')
        with pytest.raises(ValueError):
            TriggerRecording.from_json('{"name":"x","frames":[{"offset_ms":0,"extra_f":1}]}')
        with pytest.raises(ValueError):
            TriggerRecording.from_json('{"name":"x","frames":[{"offset_ms":NaN}]}')
        with pytest.raises(ValueError):
            TriggerRecording.from_json('{"name":"x","frames":[{"offset_ms":Infinity}]}')
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=True)
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=0, motor_left=True)
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=0, lightbar_rgb=(True, False, True))
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=0, note="n" * 257)
        with pytest.raises(ValidationError):
            RecordingFrame(
                offset_ms=0,
                right_trigger=TriggerConfigModel(
                    mode="weapon", position=1, end_position=5, strength=7
                ),
            )
        with pytest.raises(ValueError, match="safety cap"):
            TriggerRecording.from_json(" " * (MAX_RECORDING_JSON_BYTES + 1))

        # SessionRecorder validation + sanitized start_recording + stop clears _frames
        for bad_mf in (0, -5, True, False, 1.5, "10"):
            with pytest.raises(ValueError):
                SessionRecorder(max_frames=bad_mf)  # type: ignore[arg-type]
        sr = SessionRecorder(max_frames=10)
        for bad_now in (float("nan"), float("inf"), float("-inf"), True, False, "1"):
            with pytest.raises(ValueError):
                sr.start("x", now=bad_now)  # type: ignore[arg-type]
        sr.start("ok", now=10.0)
        for bad_now in (float("nan"), float("inf"), True):
            with pytest.raises(ValueError):
                sr.capture(OutputCommand(), now=bad_now)
        sr.capture(OutputCommand(), now=11.0)
        r1 = sr.stop()
        assert len(r1.frames) == 1 and sr.frame_count == 0
        r2 = sr.stop()
        assert len(r2.frames) == 0

        mock = MockDualSenseTransport()
        mock.open()
        eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p")
        started = eng.start_recording("   ")
        assert started == {"recording": True, "name": "session"}

    def test_a8_engine_and_audio_entrypoint_validation(self, tmp_path: pathlib.Path) -> None:
        mock = MockDualSenseTransport()
        mock.open()
        eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p")
        eff = TriggerEffect(mode="feedback", position=2, strength=4)

        with pytest.raises(ValueError):
            eng.apply_trigger("bogus", eff)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eng.apply_trigger("left", eff, source="BOGUS")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eng.apply_mod_command(OutputCommand(), ttl_seconds=float("nan"))
        with pytest.raises(ValueError):
            eng.apply_mod_command(OutputCommand(), ttl_seconds=-1.0)
        with pytest.raises(ValueError):
            eng.apply_mod_command(OutputCommand(), ttl_seconds=True)
        with pytest.raises(ValueError):
            eng.apply_mod_command(OutputCommand(), now=float("nan"))
        with pytest.raises(ValueError):
            asyncio.run(eng.start(poll_hz=float("inf")))
        with pytest.raises(ValueError):
            asyncio.run(eng.start(poll_hz=0.0))
        with pytest.raises(ValueError):
            asyncio.run(eng.start(poll_hz=241.0))
        with pytest.raises(ValueError):
            asyncio.run(eng.start(poll_hz=True))
        with pytest.raises(ValueError):
            eng.set_connection_policy(direct_hid_yield_games="tlou_part_1")
        with pytest.raises(ValueError):
            eng.set_connection_policy(simulated_connection_mode="bogus")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eng.set_connection_policy(force_override_native=1)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eng.set_auto_profile_enabled(1)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            asyncio.run(eng.replay_recording(speed=False))
        with pytest.raises(ValueError):
            eng.run_haptics_pipeline([], rumble_left=float("nan"))  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eng.run_haptics_pipeline([], rumble_right=True)

        # Opcode firewall 0xFC-0xFE across entrypoints
        for dangerous in sorted(DANGEROUS_TRIGGER_OPCODES):
            with pytest.raises((UnsafeTriggerOpcodeError, ValueError)):
                TriggerEffect(mode=hex(dangerous))  # type: ignore[arg-type]

    def test_a9_a10_a11_a12_a13_broadcaster_dsp_live_snapshot_and_swap(
        self, tmp_path: pathlib.Path
    ) -> None:
        # A9: Subscriber copy isolation, off-loop call_soon_threadsafe, stop() clears
        async def _test_a9() -> None:
            bc = SnapshotBroadcaster()
            q1 = bc.subscribe()
            q2 = bc.subscribe()
            await asyncio.to_thread(bc.broadcast, {"nested": {"k": 1}})
            await asyncio.sleep(0.02)
            s1 = q1.get_nowait()
            s2 = q2.get_nowait()
            s1["nested"]["k"] = 999
            assert s2["nested"]["k"] == 1
            bc.clear()
            assert len(bc) == 0

        asyncio.run(_test_a9())

        # A10: Concurrent haptics & mic DSP config swaps + processing under leaf locks
        mock = MockDualSenseTransport()
        mock.open()
        eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p")
        dsp_errs: list[BaseException] = []

        def _dsp_stress() -> None:
            try:
                for i in range(40):
                    eng.update_haptics_config(HapticsConfig(haptics_gain=1.0 + (i % 3) * 0.1))
                    res = eng.run_haptics_pipeline([(0.2, -0.2)] * 64, rumble_left=50)
                    assert math.isfinite(res["vcm_rms_left"])
                    eng.update_mic_dsp_config(MicDspConfig(boost_db=float(i % 6)))
                    mres = eng.run_mic_dsp_test([0.1, -0.1] * 32)
                    assert mres["sample_count"] == 64
            except BaseException as exc:
                dsp_errs.append(exc)

        th1, th2 = threading.Thread(target=_dsp_stress), threading.Thread(target=_dsp_stress)
        th1.start()
        th2.start()
        th1.join(timeout=5.0)
        th2.join(timeout=5.0)
        assert dsp_errs == []

        # A11: Mock + simulated BT must not use mock as bt_sink; disconnected -> reconnecting
        eng.set_connection_policy(simulated_connection_mode="bluetooth")
        st_mock_bt = eng.start_live_haptics("auto")
        assert st_mock_bt.sink_mode == "mock"
        eng.stop_live_haptics()

        disc_tx = _FakePhysicalTx("usb", connected=False)
        disc_eng = DualSenseWorkbenchEngine(
            disc_tx,
            profile_dir=tmp_path / "p_disc",
            live_haptics=LiveAudioHapticsWorker(usb_render_factory=lambda: _FakeUsbSink()),
        )
        st_disc = disc_eng.start_live_haptics("usb_4ch")
        assert st_disc.reconnecting is True and st_disc.paused is True
        disc_eng.stop_live_haptics()

        # A12: _snapshot.py sanitizes NaN/Inf/bool floats -> strict json.dumps(allow_nan=False)
        cache = SnapshotOutputCache()
        bad_live = LiveHapticsStatus(
            running=True, rms_left=float("nan"), peak_right=float("inf")
        )
        bad_snap = build_engine_snapshot(
            timestamp=float("nan"),
            cache=cache,
            device_info=mock.device_info,
            connected=True,
            is_mock=True,
            latest_input=InputState(),
            resolved=eng._arbiter.resolve(),
            arbitration_meta=eng._policy.snapshot_meta(connection_mode="mock"),
            tx_count=0,
            last_raw_tx=b"",
            audio_snapshot={
                "vcm_rms": [float("nan"), float("-inf")],
                "mic_telemetry": {
                    "input_rms_db": float("nan"),
                    "output_rms_db": float("inf"),
                    "gate_gain_db": True,
                    "gate_open": False,
                    "peak_level": float("nan"),
                },
                "live_haptics": cache.serialize_live_haptics(bad_live),
            },
            audio_trigger={"active": False, "last_rms": float("nan"), "config": {"threshold": 0.3}},
            telemetry={"speed_kmh": float("inf")},
            recorder=eng._recorder,
        )
        dumped = json.dumps(bad_snap, allow_nan=False)
        assert "NaN" not in dumped and "Infinity" not in dumped
        assert MicDspTelemetry(-120.0, -120.0, -30.0, False, 0.0).gate_open is False

        # A13: _swap_transport resets state; yield clears/skips TELEMETRY; RuntimeError discovery
        eng.apply_manual_command(OutputCommand(motor_left=200, enable_rumble=True))
        eng.set_mock_input(r2=240)
        assert eng._motors_active is True
        new_mock = MockDualSenseTransport()
        new_mock.open()
        eng._swap_transport(new_mock)
        assert eng._motors_active is False and eng._last_raw_tx == b""
        assert eng.get_snapshot()["input"]["r2"] == 0

        # Yield clears TELEMETRY and ignores new telemetry frames while yielding
        eng.simulate_telemetry("forza", is_race_on=True, brake=0.8)
        assert "TELEMETRY" in eng.get_snapshot()["arbitration"]["active_layers"]
        dh_game = GameMetadata(
            exe_names=("dh.exe",),
            title="DH",
            profile_id="default",
            native_dualsense_usb=False,
            native_dualsense_bt=False,
            notes="",
            game_id="dh_test",
            passthrough_mode="direct_hid_mod_yield",
        )
        eng._apply_yield_and_game_layer(dh_game, now=None)
        assert "TELEMETRY" not in eng.get_snapshot()["arbitration"]["active_layers"]
        eng.simulate_telemetry("forza", is_race_on=False)
        assert "TELEMETRY" not in eng.get_snapshot()["arbitration"]["active_layers"]

        # discover_and_open_hid_transport catches RuntimeError from open()
        rt_info = DeviceInfo("usb://rt", SONY_VID, DUALSENSE_PID, "DS5", "usb")
        bad_rt = _FakePhysicalTx("usb", connected=False, open_error=RuntimeError("boom"))
        assert discover_and_open_hid_transport(lambda: [rt_info], lambda _d: bad_rt) is None
        assert bad_rt.close_calls == 1


# ===========================================================================
# PART 2: core-rev-b Findings (B1 - B14) + Track 3 Advisory (C1)
# ===========================================================================


@pytest.mark.unit
class TestC1AndProfilesRecipesAudioTrigger:
    """C1 LED brightness, B3 ProfileStore, B7 strict models, B8 arbiter, B11 A2T, B13 recipes."""

    def test_c1_explicit_led_brightness_false_preserves_existing_manual_brightness(self) -> None:
        # Scenario 1 (#293): DEFAULT=HIGH, MANUAL sets LOW, then patch with explicit=False
        arb = CommandArbiter()
        arb.update_layer(
            "MANUAL_LAB", OutputCommand(led_brightness=LedBrightness.LOW), now=1.0
        )
        assert arb.resolve(now=1.0).command.led_brightness == LedBrightness.LOW
        arb.update_layer(
            "MANUAL_LAB", OutputCommand(player_leds=0x0A), explicit_led_brightness=False, now=1.1
        )
        assert arb.resolve(now=1.1).command.led_brightness == LedBrightness.LOW

        # Scenario 2: DEFAULT=LOW, MANUAL sets HIGH explicitly, then patch with explicit=False
        arb2 = CommandArbiter(ProfileConfigModel(id="dim", name="Dim", led_brightness=2))
        arb2.update_layer(
            "MANUAL_LAB",
            OutputCommand(led_brightness=LedBrightness.HIGH),
            explicit_led_brightness=True,
            now=1.0,
        )
        assert arb2.resolve(now=1.0).command.led_brightness == LedBrightness.HIGH
        arb2.update_layer(
            "MANUAL_LAB", OutputCommand(player_leds=0x05), explicit_led_brightness=False, now=1.1
        )
        assert arb2.resolve(now=1.1).command.led_brightness == LedBrightness.HIGH

        # Scenario 3: DEFAULT=LOW, fresh MANUAL patch with explicit=False -> keeps DEFAULT LOW
        arb3 = CommandArbiter(ProfileConfigModel(id="dim2", name="Dim2", led_brightness=2))
        arb3.update_layer(
            "MANUAL_LAB", OutputCommand(player_leds=0x05), explicit_led_brightness=False, now=1.0
        )
        assert arb3.resolve(now=1.0).command.led_brightness == LedBrightness.LOW

    @allow_mock("WAIVER-088")
    def test_b3_profile_store_symlink_spoof_size_and_base_exception_cleanup(
        self,
        tmp_path: pathlib.Path,
        caplog: pytest.LogCaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pdir = tmp_path / "profiles"
        pdir.mkdir()
        # 1. Filename/ID spoofing rejected
        (pdir / "zz_spoof.json").write_text(
            json.dumps({"id": "default", "name": "Spoofed Default", "lightbar_rgb": [1, 1, 1]}),
            encoding="utf-8",
        )
        # 2. Oversized > 64 KiB rejected
        (pdir / "huge.json").write_text(" " * (65 * 1024), encoding="utf-8")
        # 3. Non-finite NaN rejected
        (pdir / "nan_p.json").write_text(
            '{"id": "nan_p", "name": "Bad", "player_leds": NaN}', encoding="utf-8"
        )
        with caplog.at_level("WARNING", logger="dualsense_bridge.core.profiles"):
            store = ProfileStore(pdir)
        assert store.get("default").lightbar_rgb == (0, 112, 243)
        assert sum("Skipping invalid disk profile" in r.message for r in caplog.records) == 3

        # 4. Symlink/junction directory refused BEFORE resolve
        real_dir = tmp_path / "real_dir"
        real_dir.mkdir()
        link_dir = tmp_path / "link_dir"
        if _create_link_or_junction(link_dir, real_dir, is_dir=True):
            assert is_symlink_or_reparse(link_dir) is True
            with pytest.raises(ValueError, match="symlink or junction"):
                ProfileStore(link_dir)

        # 5. BaseException (KeyboardInterrupt) cleans up .tmp in atomic_write_text
        monkeypatch.setattr(
            "dualsense_bridge.core.profiles.os.replace",
            lambda *_a: (_ for _ in ()).throw(KeyboardInterrupt("ctrl-c")),
        )
        with pytest.raises(KeyboardInterrupt):
            store.save(ProfileConfigModel(id="kb_int", name="KB"))
        assert list(pdir.glob("*.tmp")) == []
        monkeypatch.undo()

    def test_b7_b8_b11_b13_strict_models_arbiter_a2t_and_recipes(self) -> None:
        # B7: bool-as-int rejected, tuple zones, MappingProxyType BUILTIN_PROFILES, controls
        assert isinstance(BUILTIN_PROFILES, MappingProxyType)
        with pytest.raises(TypeError):
            BUILTIN_PROFILES["x"] = BUILTIN_PROFILES["default"]  # type: ignore[index]
        assert isinstance(BUILTIN_PROFILES["racing_sim"].left_trigger.zones, tuple)

        for bad_trig in (
            {"mode": "feedback", "position": True},
            {"mode": "feedback", "end_position": False},
            {"mode": "feedback", "strength": True},
            {"mode": "vibration", "frequency": True},
            {"mode": "feedback", "zones": [True, 0, 0, 0, 0, 0, 0, 0, 0, 0]},
        ):
            with pytest.raises(ValidationError):
                TriggerConfigModel.model_validate(bad_trig)

        for bad_prof in (
            {"id": "p", "name": "P", "lightbar_rgb": (True, False, True)},
            {"id": "p", "name": "P", "player_leds": True},
            {"id": "p", "name": "P", "mute_led": True},
            {"id": "p", "name": "P", "preserve_audio_haptics": 1},
            {"id": "p", "name": "Bad\nName"},
            {"id": "p", "name": "Bad\x85Name"},
            {"id": "p", "name": "OK", "description": "Bad\x00Desc"},
            {"id": "p", "name": "OK", "description": "\ud800"},
        ):
            with pytest.raises(ValidationError):
                ProfileConfigModel.model_validate(bad_prof)

        # B8: CommandArbiter validates source/now/ttl and preserves existing expires_at on update
        arb = CommandArbiter()
        with pytest.raises(ValueError):
            arb.set_layer("INVALID", OutputCommand())  # type: ignore[arg-type]
        for bad_ttl in (float("nan"), float("inf"), -1.0, True, False):
            with pytest.raises(ValueError):
                arb.set_layer("MANUAL_LAB", OutputCommand(), ttl_seconds=bad_ttl, now=10.0)
        for bad_now in (float("nan"), float("inf"), True):
            with pytest.raises(ValueError):
                arb.resolve(now=bad_now)
        arb.set_layer("MOD_UDP", OutputCommand(lightbar_rgb=(1, 2, 3)), ttl_seconds=5.0, now=10.0)
        arb.update_layer("MOD_UDP", OutputCommand(player_leds=0x0A), ttl_seconds=None, now=12.0)
        assert arb.resolve(now=14.9).active_source == "MOD_UDP"
        assert arb.resolve(now=15.0).active_source == "DEFAULT"

        # B11: OverflowError -> ValueError, huge now rejected, fractional bt_max_hz works
        with pytest.raises(ValueError):
            AudioTriggerConfig(threshold=10**400)
        a2t = AudioToTriggerEngine(
            AudioTriggerConfig(
                enabled=True, threshold=0.3, transient_delta=0.0, cooldown_ms=50, bt_max_hz=1.9
            )
        )
        with pytest.raises(ValueError):
            a2t.evaluate_sample(10**400, 0.5, now=1.0)
        with pytest.raises(ValueError):
            a2t.get_status(now=10**400)
        with pytest.raises(ValueError):
            a2t.evaluate_sample(0.5, 0.9, now=1e308)
        with pytest.raises(ValueError):
            a2t.evaluate_sample(0.5, 0.9, now=1e18)

        # Fractional bt_max_hz=1.9 fires at t=0.0 AND t=0.55 (2 pulses within 1s, not crushed to 1!)
        c0, _, _ = a2t.evaluate_sample(0.5, 0.9, connection_mode="bluetooth", now=0.0)
        c1, _, _ = a2t.evaluate_sample(0.5, 0.9, connection_mode="bluetooth", now=0.55)
        c2, _, _ = a2t.evaluate_sample(0.5, 0.9, connection_mode="bluetooth", now=0.90)
        assert c0 is not None and c1 is not None and c2 is None

        # B13: DecodedRecipe.to_profile normalizes errors to RecipeValidationError
        dec = decode_recipe(encode_profile_recipe(BUILTIN_PROFILES["default"]))
        with pytest.raises(RecipeValidationError):
            dec.to_profile("../bad")
        with pytest.raises(RecipeValidationError):
            dec.to_profile("CON")


@pytest.mark.unit
class TestB1B2B4B5B6B9B10B12B14CatalogDataDetectorScanner:
    """B1/B2/B6/B12 catalog_sync, B4/B10/B14 scanner, B5 data loader, B9/B14 detector."""

    @pytest.mark.parametrize(
        "bad_url",
        [
            "https://raw.githubusercontent.com/pavelcanton/dualsense-bridge/%2e%2e/%2e%2e/attacker/evil/main/x.json",
            "https://raw.githubusercontent.com:/pavelcanton/dualsense-bridge/main/x.json",
            "https://raw.githubusercontent.com/pavelcanton/dualsense-bridge/main/x.json?q=1",
            "https://raw.githubusercontent.com/pavelcanton/dualsense-bridge/main/x.json#frag",
            "https://raw.githubusercontent.com/pavelcanton/dualsense-bridge/main/x.json;p=1",
            "https://raw.githubusercontent.com/pavelcanton/dualsense-bridge/main/x\x85.json",
            "https://raw.githubusercontent.com/pavelcanton/dualsense-bridge/main/caf\u00e9.json",
            "https://raw.githubusercontent.com/pavelcanton/dualsense-bridge//main/x.json",
            "https://raw.githubusercontent.com/pavelcanton/dualsense-bridge/./main/x.json",
            None,
            123,
        ],
    )
    def test_b1_validate_catalog_sync_url_blocks_traversal_and_malformed(
        self, bad_url: Any
    ) -> None:
        with pytest.raises(ValueError):
            validate_catalog_sync_url(bad_url)

    @allow_mock("WAIVER-088")
    def test_b2_b6_b12_catalog_sync_recursion_nan_deepcopy_override_order_and_trust_env(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # B2: 6 KiB deep nesting local file does NOT crash CatalogManager.__init__
        (tmp_path / "synced_games.json").write_text("[" * 3000 + "]" * 3000, encoding="utf-8")
        # B6: bool & NaN in sync_meta.json ignored cleanly
        (tmp_path / "sync_meta.json").write_text('{"last_sync_ts": true}', encoding="utf-8")
        mgr = CatalogManager(catalogs_dir=tmp_path)
        assert mgr.get_status()["last_sync_ts"] is None

        (tmp_path / "sync_meta.json").write_text('{"last_sync_ts": NaN}', encoding="utf-8")
        mgr_nan = CatalogManager(catalogs_dir=tmp_path)
        assert mgr_nan.get_status()["last_sync_ts"] is None

        # B2: Remote RecursionError & NaN raise ValueError (never uncaught RecursionError!)
        async def _deep_fetch(_url: str, _mb: int) -> bytes:
            return ("[" * 3000 + "]" * 3000).encode("ascii")

        mgr_deep = CatalogManager(catalogs_dir=tmp_path / "deep", fetcher=_deep_fetch)
        with pytest.raises(ValueError, match="nesting depth"):
            asyncio.run(mgr_deep.sync_from_github())

        async def _nan_guide_fetch(url: str, _mb: int) -> bytes:
            if url.endswith("games_catalog.json"):
                return json.dumps(load_json_resource("games_catalog.json")).encode("utf-8")
            if url.endswith("mods_catalog.json"):
                return json.dumps(load_json_resource("mods_catalog.json")).encode("utf-8")
            return b'{"revisions": [NaN], "connection_plans": []}'

        mgr_ng = CatalogManager(catalogs_dir=tmp_path / "ng", fetcher=_nan_guide_fetch)
        with pytest.raises(ValueError, match="Non-finite"):
            asyncio.run(mgr_ng.sync_from_github())

        # B12: id=None auto-slugifies; mgr.mods deepcopy isolation; pop-and-reinsert order; dup exe
        mgr_u = CatalogManager(catalogs_dir=tmp_path / "u")
        saved_g = mgr_u.upsert_user_game(
            {"id": None, "title": "Null ID Game", "exe_names": ["NullIdGame.exe"]}
        )
        assert saved_g["id"] == "user_game_null_id_game"
        saved_m = mgr_u.upsert_user_mod(
            {
                "id": None,
                "name": "Null ID Mod",
                "tier": "github_release",
                "category": "Mod",
                "games": ["user_game_null_id_game"],
                "repo": "o/r",
                "version": "v1",
                "license": "MIT",
                "stars": 1,
                "trust": "community",
                "bridge_mode": "companion",
                "asset_type": "zip",
                "release_api_url": "https://api.github.com/repos/o/r/releases/latest",
                "page_url": "https://github.com/o/r",
            }
        )
        assert saved_m["id"] == "user_mod_null_id_mod"
        mods_copy = mgr_u.mods
        assert isinstance(mods_copy, tuple)
        assert isinstance(mods_copy[0].games, tuple)
        assert mods_copy[0] is not mgr_u.mods[0]

        # Pop-and-reinsert: user overriding bundled game id with exe from another game moves to end
        first_bundled_id = mgr_u.games[0].game_id
        mgr_u.upsert_user_game(
            {
                "id": first_bundled_id,
                "title": "Overridden First",
                "exe_names": ["Cyberpunk2077.exe"],
            }
        )
        det = GameDetector(probe=_StaticProbe("Cyberpunk2077.exe"), catalog=mgr_u.games)
        _, matched = det.detect_active_game()
        assert matched is not None and matched.game_id == first_bundled_id

        # Duplicate exe_names inside synced games catalog rejected
        async def _dup_exe_fetch(url: str, _mb: int) -> bytes:
            if url.endswith("games_catalog.json"):
                return json.dumps(
                    [
                        {"id": "g1", "title": "G1", "exe_names": ["Same.exe"]},
                        {"id": "g2", "title": "G2", "exe_names": ["same.exe"]},
                    ]
                ).encode("utf-8")
            return json.dumps(load_json_resource("mods_catalog.json")).encode("utf-8")

        mgr_dup = CatalogManager(catalogs_dir=tmp_path / "dup", fetcher=_dup_exe_fetch)
        with pytest.raises(ValueError, match="Duplicate executable"):
            asyncio.run(mgr_dup.sync_from_github())

        # B12: _default_https_fetcher passes trust_env=False and extracts path filename cleanly
        seen_trust_env: list[bool] = []

        class _FakeResp:
            status = 404
            content_length = 0

            async def __aenter__(self) -> _FakeResp:
                return self

            async def __aexit__(self, *_a: object) -> None:
                return None

        class _FakeSession:
            def __init__(self, **kwargs: Any) -> None:
                seen_trust_env.append(bool(kwargs.get("trust_env", True)))

            async def __aenter__(self) -> _FakeSession:
                return self

            async def __aexit__(self, *_a: object) -> None:
                return None

            def get(self, _url: str, **_kw: Any) -> _FakeResp:
                return _FakeResp()

        monkeypatch.setattr(
            "dualsense_bridge.core.catalog_sync.aiohttp.ClientSession", _FakeSession
        )
        with pytest.raises(ValueError, match="HTTP 404 for games_catalog.json"):
            asyncio.run(
                _default_https_fetcher(
                    f"{DEFAULT_CATALOG_SYNC_BASE}/games_catalog.json", MAX_CATALOG_JSON_BYTES
                )
            )
        assert seen_trust_env == [False]

    def test_b5_data_loader_rejects_reserved_names_colon_and_non_json(self) -> None:
        for bad in (
            "CON",
            "NUL",
            "CON.json",
            "PRN.json",
            "AUX.json",
            "COM1.json",
            "LPT9.json",
            "C:games_catalog.json",
            "__init__.py",
            "../games_catalog.json",
            "sub/games_catalog.json",
            "games..json",
            "games.json\x00",
            "",
            None,
        ):
            with pytest.raises(ValueError):
                load_json_resource(bad)  # type: ignore[arg-type]

    def test_b9_b14_game_detector_telemetry_schema_and_probe_edge_cases(self) -> None:
        # B9: codemasters & scs accepted
        for src in ("codemasters", "scs"):
            e = GameCatalogEntry.model_validate(
                {
                    "id": f"sim_{src}",
                    "title": "Sim",
                    "exe_names": ["sim.exe"],
                    "telemetry_source": src,
                }
            )
            assert e.telemetry_source == src

        # B9: invalid steam_app_id, profile_id, recommended_mods, control chars, reserved exes
        for bad_entry in (
            {"id": "g", "title": "G", "exe_names": ["a.exe"], "steam_app_id": True},
            {"id": "g", "title": "G", "exe_names": ["a.exe"], "profile_id": "../../CON"},
            {"id": "g", "title": "G", "exe_names": ["a.exe"], "profile_id": "CON"},
            {"id": "g", "title": "G", "exe_names": ["a.exe"], "recommended_mods": ["../evil"]},
            {"id": "g", "title": "G", "exe_names": ["a.exe"], "recommended_mods": ["CON"]},
            {"id": "g", "title": "G\x85", "exe_names": ["a.exe"]},
            {"id": "g", "title": "G", "exe_names": ["a.exe"], "notes": "bad\x00note"},
            {"id": "g", "title": "G", "exe_names": ["CON.exe"]},
            {"id": "g", "title": "G", "exe_names": ["COM1.exe"]},
            {"id": "g", "title": "G", "exe_names": ["NUL.exe"]},
        ):
            with pytest.raises(ValidationError):
                GameCatalogEntry.model_validate(bad_entry)

        # B14: empty/root-only QueryFullProcessImageNameW returns None; probe whitespace stripped
        class _U32:
            def GetForegroundWindow(self) -> int:
                return 1

            def GetWindowThreadProcessId(self, _h: int, pid_out: Any) -> int:
                import ctypes

                ctypes.cast(pid_out, ctypes.POINTER(ctypes.c_uint32)).contents.value = 42
                return 1

        class _K32:
            def __init__(self, img: str) -> None:
                self._img = img

            def OpenProcess(self, *_a: Any) -> int:
                return 99

            def QueryFullProcessImageNameW(self, _h: int, _f: int, buf: Any, _l: Any) -> bool:
                buf.value = self._img
                return True

            def CloseHandle(self, _h: int) -> bool:
                return True

        assert WindowsProcessProbe(libs=(_U32(), _K32(""))).get_foreground_exe() is None
        assert WindowsProcessProbe(libs=(_U32(), _K32("C:\\"))).get_foreground_exe() is None
        det = GameDetector(probe=_StaticProbe("  Cyberpunk2077.exe  "))
        exe, matched = det.detect_active_game()
        assert exe == "cyberpunk2077.exe" and matched is not None
        assert _parse_passthrough_mode("telemetry") == "telemetry"

    @allow_mock("WAIVER-088")
    def test_b4_b10_b14_game_scanner_junctions_acf_nesting_epic_o1_and_oserror(
        self,
        tmp_path: pathlib.Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        # B14: Nested ACF block cannot overwrite top-level appid/installdir
        acf_text = (
            '"AppState"\n{\n'
            '  "UserConfig" { "appid" "999" "installdir" "evil_nested" }\n'
            '  "appid" "1091500"\n'
            '  "installdir" "Cyberpunk 2077"\n'
            '  "MountedDepots" { "appid" "888" "installdir" "other_nested" }\n'
            "}\n"
        )
        kv = _parse_top_level_vdf_kv(acf_text)
        assert kv["appid"] == "1091500" and kv["installdir"] == "Cyberpunk 2077"

        # B4: Steam common/installdir junction rejected BEFORE .resolve()!
        steam_root = tmp_path / "SteamJ"
        common = steam_root / "steamapps" / "common"
        common.mkdir(parents=True)
        outside = tmp_path / "OutsideTarget"
        outside.mkdir()
        link_game = common / "Cyberpunk 2077"
        if _create_link_or_junction(link_game, outside, is_dir=True):
            acf_path = steam_root / "steamapps" / "appmanifest_1091500.acf"
            acf_path.write_text(acf_text, encoding="utf-8")
            by_appid = {g.steam_app_id: g for g in GAME_CATALOG if g.steam_app_id is not None}
            assert _parse_steam_acf(acf_path, common.resolve(), by_appid, set()) is None
            # Junction steam_root & Rockstar folder rejected too
            assert scan_steam_libraries(steam_roots=[link_game]) == []
            assert scan_rockstar_installs(override_folders={"rdr2": link_game}) == []

        # B4: Bounded manifest read rejects oversized file via fd without OOM
        big_mf = tmp_path / "big.acf"
        big_mf.write_bytes(b"A" * 1024)
        with pytest.raises(ValueError, match="safety cap"):
            _read_manifest_text(big_mf, max_bytes=128)
        with pytest.raises(ValueError, match="safety cap"):
            read_bounded_regular_bytes(big_mf, max_bytes=128)

        # B10: Epic O(1) scan calls Path.glob at most 5 times (NOT 57*5=285!) & survives OSError
        epic_dir = tmp_path / "EpicO1"
        epic_dir.mkdir()
        unk_dir = tmp_path / "UnknownEpicGame"
        unk_dir.mkdir()
        (epic_dir / "u.item").write_text(
            json.dumps({"InstallLocation": str(unk_dir), "LaunchExecutable": "Nope.exe"}),
            encoding="utf-8",
        )
        glob_calls = [0]
        orig_glob = pathlib.Path.glob

        def _counting_glob(self: pathlib.Path, pattern: str) -> Any:
            if self == unk_dir:
                glob_calls[0] += 1
            return orig_glob(self, pattern)

        monkeypatch.setattr(pathlib.Path, "glob", _counting_glob)
        assert scan_epic_manifests(manifests_dir=epic_dir) == []
        monkeypatch.undo()
        assert glob_calls[0] <= 5

        # B10: OSError in glob does not abort scan; logs omit raw local path
        monkeypatch.setattr(
            pathlib.Path, "glob", lambda _s, _p: (_ for _ in ()).throw(OSError("perm denied"))
        )
        assert _find_matching_exe(unk_dir, ("NonExistent.exe",)) is None
        monkeypatch.undo()

        # Verify PII-free logs on bad ACF
        bad_acf = tmp_path / "secret_user_folder" / "appmanifest_1.acf"
        bad_acf.parent.mkdir()
        bad_acf.write_text("{", encoding="utf-8")
        with caplog.at_level("DEBUG", logger="dualsense_bridge.core.game_scanner"):
            _parse_steam_acf(bad_acf, common.resolve(), {}, set())
        assert all("secret_user_folder" not in r.getMessage() for r in caplog.records)

        # Verify _fs_guard atomic_write_text + loads_strict_json direct oracle
        target = tmp_path / "guard.json"
        atomic_write_text(target, '{"ok": 1}\n')
        assert loads_strict_json(target.read_text(encoding="utf-8")) == {"ok": 1}


# ===========================================================================
# PART 3: Step 3 Round 2 Re-Audit Hard-Oracle Regressions (R2-A1..A6, R2-B1..B4)
# ===========================================================================


@pytest.mark.unit
class TestRound2AuditOracles:
    """Hard-oracle tests for all 10 Round 2 re-audit fixes (R2-A1..A6, R2-B1..B4)."""

    @allow_mock("WAIVER-087")
    def test_r2_a1_mock_usb_no_hw_leak_and_disconnected_physical_no_open_race(
        self, tmp_path: pathlib.Path
    ) -> None:
        # (a) Mock + simulated USB MUST NOT open 4-ch WASAPI sink or emit USB speaker mute
        usb_opens = [0]

        class _CountingUsbSink(_FakeUsbSink):
            def open(self) -> None:
                usb_opens[0] += 1
                super().open()

        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        live_mock = LiveAudioHapticsWorker(usb_render_factory=lambda: _CountingUsbSink())
        eng_mock = DualSenseWorkbenchEngine(
            mock, profile_dir=tmp_path / "p_m", live_haptics=live_mock
        )
        eng_mock.set_connection_policy(simulated_connection_mode="usb")
        tx_before = len(mock.sent_reports)
        st_m = eng_mock.start_live_haptics("auto")
        time.sleep(0.05)
        assert st_m.sink_mode == "mock"
        assert usb_opens[0] == 0
        assert len(mock.sent_reports) == tx_before
        # Re-switching policy while live is running in mock must also keep 0 USB opens
        eng_mock.set_connection_policy(simulated_connection_mode="bluetooth")
        eng_mock.set_connection_policy(simulated_connection_mode="usb")
        time.sleep(0.05)
        assert usb_opens[0] == 0
        eng_mock.stop_live_haptics()

        # (b) Disconnected physical USB MUST NOT open render sink before reconnecting=True
        fatal_opens = [0]

        class _FatalUsbSink(_FakeUsbSink):
            def open(self) -> None:
                fatal_opens[0] += 1
                raise RuntimeError("Access denied fatal")

        disc_tx = _FakePhysicalTx("usb", connected=False)
        live_disc = LiveAudioHapticsWorker(usb_render_factory=lambda: _FatalUsbSink())
        eng_disc = DualSenseWorkbenchEngine(
            disc_tx, profile_dir=tmp_path / "p_d", live_haptics=live_disc
        )
        st_d = eng_disc.start_live_haptics("usb_4ch")
        try:
            time.sleep(0.05)
            st_d2 = eng_disc.get_live_haptics_status()
            assert fatal_opens[0] == 0
            assert st_d.reconnecting is True and st_d.paused is True
            assert st_d2.running is True and st_d2.reconnecting is True
            assert st_d2.last_error is None
        finally:
            eng_disc.stop_live_haptics()

    @allow_mock("WAIVER-088")
    def test_r2_a2_discover_hid_cancellable_late_cancel_closes_handle(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        info = DeviceInfo("usb://late_cancel", SONY_VID, DUALSENSE_PID, "DS5", "usb")
        late_tx = _FakePhysicalTx("usb", connected=False)
        published = threading.Event()
        release_worker = threading.Event()
        import dualsense_bridge.core._runtime._hid_async as hid_async_mod

        orig_discover = hid_async_mod._discover_with_handoff

        def _slow_handoff(*args: Any, **kwargs: Any) -> Any:
            res = orig_discover(*args, **kwargs)
            published.set()
            release_worker.wait(timeout=2.0)
            return res

        monkeypatch.setattr(hid_async_mod, "_discover_with_handoff", _slow_handoff)

        async def _run() -> None:
            cancels: set[threading.Event] = set()
            task = asyncio.create_task(
                discover_hid_cancellable(lambda: [info], lambda _d: late_tx, cancels)
            )
            await asyncio.to_thread(published.wait, 2.0)
            task.cancel()
            release_worker.set()
            with pytest.raises(asyncio.CancelledError):
                await task

        asyncio.run(_run())
        assert late_tx.close_calls == 1

    def test_r2_a3_unvalidated_command_effect_explicit_led_never_brick_arbiter(
        self, tmp_path: pathlib.Path
    ) -> None:
        mock = MockDualSenseTransport()
        mock.open()
        eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p_val")

        with pytest.raises(TypeError):
            eng.apply_manual_command("not_a_cmd")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            eng.apply_mod_command(123)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            eng.apply_trigger("left", "bad_effect")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            eng.apply_manual_command(
                OutputCommand(), explicit_led_brightness="false"  # type: ignore[arg-type]
            )
        with pytest.raises(ValueError):
            eng._arbiter.set_layer(
                "MANUAL_LAB",
                OutputCommand(),
                explicit_led_brightness=1,  # type: ignore[arg-type]
            )
        with pytest.raises(TypeError):
            eng._arbiter.select_default_profile("bad", label="x")  # type: ignore[arg-type]
        # Arbiter and engine remain completely healthy (not bricked!)
        snap = eng.tick()
        assert snap["arbitration"]["active_source"] == "DEFAULT"
        assert eng.flush_output() != b""

    def test_r2_a4_atomic_policy_reapply_prevents_stale_active_game_toctou(
        self, tmp_path: pathlib.Path
    ) -> None:
        native_game = GameMetadata(
            exe_names=("tlou.exe",),
            title="TLOU",
            profile_id="default",
            native_dualsense_usb=True,
            native_dualsense_bt=False,
            notes="",
            game_id="tlou_r2",
            passthrough_mode="native_usb_yield",
        )
        probe = _StaticProbe("tlou.exe")
        det = GameDetector(probe=probe, catalog=(native_game,))
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p_pol", game_detector=det)
        eng.set_connection_policy(simulated_connection_mode="usb")
        # Stress concurrent foreground sync + set_connection_policy + toggle + reapply
        errs: list[Exception] = []

        def _sync_worker() -> None:
            try:
                for _ in range(80):
                    eng._policy.sync_foreground_game(
                        "tlou.exe", native_game, connection_mode="usb", now=None
                    )
            except Exception as exc:  # pragma: no cover
                errs.append(exc)

        def _policy_worker() -> None:
            try:
                for i in range(80):
                    eng.toggle_direct_hid_yield_game("other_game", bool(i % 2))
                    eng._policy.reapply_active_game(connection_mode="usb", now=None)
            except Exception as exc:  # pragma: no cover
                errs.append(exc)

        t1, t2 = threading.Thread(target=_sync_worker), threading.Thread(target=_policy_worker)
        t1.start()
        t2.start()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)
        assert errs == []
        assert eng._policy.active_game == native_game
        assert eng.is_yielding_hid is True and eng._yield_reason == "native_usb_yield"

    def test_r2_a5_single_subscriber_deepcopy_and_closed_loop_pruning(
        self, tmp_path: pathlib.Path
    ) -> None:
        mock = MockDualSenseTransport()
        mock.open()
        eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p_sub")
        q = eng.subscribe()
        assert len(eng._subscribers) == 1
        ret_snap = eng.tick()
        queued = q.get_nowait()
        assert ret_snap is not queued
        ret_snap["device"]["product_name"] = "MUTATED_BY_CALLER"
        assert queued["device"]["product_name"] != "MUTATED_BY_CALLER"

        # Closed-loop RuntimeError from call_soon_threadsafe prunes queue into dead
        bc = SnapshotBroadcaster()

        class _DyingLoop:
            def is_closed(self) -> bool:
                return False

            def call_soon_threadsafe(self, *_a: Any) -> None:
                raise RuntimeError("Event loop is closed")

        q_dead: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=4)
        bc._entries[q_dead] = _DyingLoop()  # type: ignore[assignment]
        assert len(bc) == 1
        bc.broadcast({"v": 1})
        assert len(bc) == 0

    @allow_mock("WAIVER-087", "WAIVER-088")
    def test_r2_a6_lifecycle_start_idempotent_loop_guard_channel_drain_and_replayer(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # (a) start() while already running & momentarily disconnected must NOT call tx.open()
        tx = _FakePhysicalTx("usb", connected=True)
        eng = DualSenseWorkbenchEngine(tx, profile_dir=tmp_path / "p_lc")

        async def _test_start_and_loop_guard() -> None:
            await eng.start(poll_hz=60.0)
            tx._connected = False
            opens_before = tx.open_calls
            await eng.start(poll_hz=60.0)
            assert tx.open_calls == opens_before
            await eng.stop()

            # (b) Stale run_engine_loop exiting must NOT clear host._running for a newer _loop_task
            eng._running = True
            newer_task = asyncio.create_task(asyncio.sleep(10.0))
            eng._loop_task = newer_task
            stale_task = asyncio.create_task(run_engine_loop(eng, 0.001))
            await asyncio.sleep(0.01)
            stale_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await stale_task
            assert eng._running is True
            newer_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await newer_task
            eng._running = False
            eng._loop_task = None

        asyncio.run(_test_start_and_loop_guard())

        # (c) Queued channel test blocked on _playback_lock is drained by finish_stop & fast-returns
        t1_in = threading.Event()
        t1_release = threading.Event()

        def _blocking_burst(*_a: Any, **_kw: Any) -> dict[str, Any]:
            t1_in.set()
            t1_release.wait(timeout=2.0)
            return {"target": "vcm_left", "played": True, "backend": "mock"}

        monkeypatch.setattr(
            "dualsense_bridge.core._runtime._engine_audio.run_channel_test_burst", _blocking_burst
        )
        res2: list[dict[str, Any]] = []
        th1 = threading.Thread(target=lambda: eng.run_channel_test("vcm_left"))
        th2 = threading.Thread(target=lambda: res2.append(eng.run_channel_test("vcm_right")))
        th1.start()
        assert t1_in.wait(timeout=2.0)
        th2.start()
        time.sleep(0.03)
        eng._audio.begin_stop()
        finish_done = threading.Event()

        def _finish_and_signal() -> None:
            eng._audio.finish_stop()
            finish_done.set()

        th_fin = threading.Thread(target=_finish_and_signal)
        th_fin.start()
        time.sleep(0.03)
        assert not finish_done.is_set()
        t1_release.set()
        th1.join(timeout=2.0)
        th2.join(timeout=2.0)
        th_fin.join(timeout=2.0)
        assert finish_done.is_set()
        assert res2 and res2[0]["backend"] == "stopping"
        monkeypatch.undo()

        # (d) RecordingReplayer.cancel_all loops until newly registered tasks are also cancelled
        async def _test_replayer_loop() -> None:
            rep = RecordingReplayer()
            spawned: list[asyncio.Task[object]] = []

            async def _sleeper(spawn_child: bool) -> None:
                try:
                    await asyncio.sleep(10.0)
                except asyncio.CancelledError:
                    if spawn_child:
                        child: asyncio.Task[object] = asyncio.create_task(_sleeper(False))
                        rep._tasks.add(child)
                        spawned.append(child)
                    raise

            first: asyncio.Task[object] = asyncio.create_task(_sleeper(True))
            rep._tasks.add(first)
            await asyncio.sleep(0.01)
            await rep.cancel_all()
            assert first.cancelled()
            assert spawned and spawned[0].cancelled()
            assert len(rep._tasks) == 0

        asyncio.run(_test_replayer_loop())

    @allow_mock("WAIVER-088")
    def test_r2_b1_b3_b4_catalog_sync_overflow_rollback_reset_epoch_and_port_0443(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # R2-B4(c): Leading-zero port :0443 rejected
        with pytest.raises(ValueError, match="port"):
            validate_catalog_sync_url(
                "https://raw.githubusercontent.com:0443/pavelcanton/dualsense-bridge/main/x.json"
            )

        # R2-B1: 400-digit int in sync_meta.json ignored cleanly without OverflowError
        cdir = tmp_path / "ovf_cat"
        cdir.mkdir()
        (cdir / "sync_meta.json").write_text(
            '{"last_sync_ts": ' + ("1" + "0" * 399) + "}", encoding="utf-8"
        )
        mgr_ovf = CatalogManager(catalogs_dir=cdir)
        assert mgr_ovf.get_status()["last_sync_ts"] is None

        # R2-B3(a): Partial write failure on write #2 rolls back write #1 (fresh + existing)
        games_b = json.dumps(load_json_resource("games_catalog.json")).encode("utf-8")
        mods_b = json.dumps(load_json_resource("mods_catalog.json")).encode("utf-8")
        guide_b = json.dumps(load_json_resource("buyers_guide.json")).encode("utf-8")

        async def _ok_fetch(url: str, _mb: int) -> bytes:
            if url.endswith("games_catalog.json"):
                return games_b
            if url.endswith("mods_catalog.json"):
                return mods_b
            return guide_b

        fresh_dir = tmp_path / "torn_fresh"
        mgr_torn = CatalogManager(catalogs_dir=fresh_dir, fetcher=_ok_fetch)
        orig_write = catalog_sync_mod._atomic_write_json

        def _fail_on_mods(path: pathlib.Path, payload: Any) -> None:
            if path.name == "synced_mods.json":
                raise PermissionError("disk locked")
            orig_write(path, payload)

        monkeypatch.setattr(catalog_sync_mod, "_atomic_write_json", _fail_on_mods)
        with pytest.raises(PermissionError):
            asyncio.run(mgr_torn.sync_from_github())
        monkeypatch.undo()
        assert not (fresh_dir / "synced_games.json").exists()
        assert mgr_torn.get_status()["has_synced_overlay"] is False

        # Existing synced files restored verbatim when subsequent sync fails mid-write
        asyncio.run(mgr_torn.sync_from_github())
        prev_games = (fresh_dir / "synced_games.json").read_bytes()
        monkeypatch.setattr(catalog_sync_mod, "_atomic_write_json", _fail_on_mods)
        with pytest.raises(PermissionError):
            asyncio.run(mgr_torn.sync_from_github())
        monkeypatch.undo()
        assert (fresh_dir / "synced_games.json").read_bytes() == prev_games

        # R2-B3(b): Concurrent reset_synced() mid-fetch aborts stale persistence
        async def _test_reset_race() -> None:
            in_fetch = asyncio.Event()
            release_fetch = asyncio.Event()

            async def _paused_fetch(url: str, mb: int) -> bytes:
                if url.endswith("games_catalog.json"):
                    in_fetch.set()
                    await release_fetch.wait()
                return await _ok_fetch(url, mb)

            rdir = tmp_path / "reset_race"
            mgr_r = CatalogManager(catalogs_dir=rdir, fetcher=_paused_fetch)
            sync_task = asyncio.create_task(mgr_r.sync_from_github())
            await in_fetch.wait()
            mgr_r.reset_synced()
            release_fetch.set()
            st = await sync_task
            assert st["has_synced_overlay"] is False
            assert not (rdir / "synced_games.json").exists()

        asyncio.run(_test_reset_race())

    @allow_mock("WAIVER-088")
    def test_r2_b2_game_scanner_junction_steamapps_ancestor_and_scandir(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # (a) Junctioned steamapps rejected by _parse_steam_library_dirs
        evil_sa = tmp_path / "EvilSteamApps"
        evil_sa.mkdir()
        extra_lib = tmp_path / "ExtraLib"
        extra_lib.mkdir()
        escaped_lib = str(extra_lib).replace("\\", "\\\\")
        (evil_sa / "libraryfolders.vdf").write_text(
            f'"libraryfolders"\n{{\n  "1" {{ "path" "{escaped_lib}" }}\n}}\n',
            encoding="utf-8",
        )
        steam_root = tmp_path / "SteamRoot"
        steam_root.mkdir()
        sa_link = steam_root / "steamapps"
        if _create_link_or_junction(sa_link, evil_sa, is_dir=True):
            libs = _parse_steam_library_dirs(steam_root)
            assert libs == [steam_root]

        # (b) Ancestor NTFS junction rejected BEFORE resolve(); cloud tag 0x9000001A allowed
        real_parent = tmp_path / "RealParent"
        (real_parent / "SubGame").mkdir(parents=True)
        junc_parent = tmp_path / "JuncParent"
        if _create_link_or_junction(junc_parent, real_parent, is_dir=True):
            assert _resolve_local_dir(str(junc_parent / "SubGame")) is None

        # Verify OneDrive cloud reparse tag (0x9000001A) is NOT falsely flagged as symlink/mount
        benign_st = types.SimpleNamespace(
            st_mode=0o040755, st_file_attributes=0x0400, st_reparse_tag=0x9000001A
        )
        mount_st = types.SimpleNamespace(
            st_mode=0o040755, st_file_attributes=0x0400, st_reparse_tag=0xA0000003
        )
        monkeypatch.setattr(os, "lstat", lambda _p: benign_st)
        assert has_symlink_or_mount_ancestor(tmp_path / "OneDriveDir" / "Game") is False
        monkeypatch.setattr(os, "lstat", lambda _p: mount_st)
        assert has_symlink_or_mount_ancestor(tmp_path / "Junc" / "Game") is True
        monkeypatch.undo()

        # (c) os.scandir traversal NEVER descends into junctioned subdirs and never calls Path.glob
        game_dir = tmp_path / "GameInstall"
        game_dir.mkdir()
        evil_exe_dir = tmp_path / "EvilExeTarget"
        evil_exe_dir.mkdir()
        (evil_exe_dir / "Cyberpunk2077.exe").write_bytes(b"MZ")
        junc_sub = game_dir / "JuncSub"
        if _create_link_or_junction(junc_sub, evil_exe_dir, is_dir=True):
            scanned_dirs: list[pathlib.Path] = []
            orig_scandir = os.scandir

            def _spy_scandir(p: Any) -> Any:
                scanned_dirs.append(pathlib.Path(p))
                return orig_scandir(p)

            monkeypatch.setattr(os, "scandir", _spy_scandir)
            monkeypatch.setattr(
                pathlib.Path,
                "glob",
                lambda *_a: (_ for _ in ()).throw(AssertionError("Path.glob must not be called")),
            )
            assert _find_matching_exe(game_dir, ("Cyberpunk2077.exe",)) is None
            assert junc_sub not in scanned_dirs
            monkeypatch.undo()

        # Verify os.scandir OSError degrades gracefully
        monkeypatch.setattr(
            os, "scandir", lambda _p: (_ for _ in ()).throw(OSError("access denied"))
        )
        assert _find_matching_exe(game_dir, ("Cyberpunk2077.exe",)) is None
        monkeypatch.undo()

    def test_r2_b4_arbiter_ttl_precision_collapse_and_prestrip_control_chars(self) -> None:
        arb = CommandArbiter()
        with pytest.raises(ValueError, match="precision|overflow"):
            arb.set_layer("MANUAL_LAB", OutputCommand(), ttl_seconds=5.0, now=1e308)

        assert sanitize_profile_id(" ok_id ") == "ok_id"
        for bad_pid in ("ok\n", "ok\r", "ok\t", "ok\x85", "\x00ok", "ok\ud800"):
            with pytest.raises(ValueError):
                sanitize_profile_id(bad_pid)

        for bad_entry in (
            {"id": "g1", "title": "G", "exe_names": ["g.exe"], "profile_id": "default\n"},
            {"id": "g1", "title": "G", "exe_names": ["g.exe"], "telemetry_source": "forza\n"},
            {"id": "g1", "title": "G", "exe_names": ["g.exe"], "telemetry_source": "forza\x85"},
        ):
            with pytest.raises(ValidationError):
                GameCatalogEntry.model_validate(bad_entry)

    def test_r3_a1_disconnected_start_exception_restores_pause_and_yield_state(
        self, tmp_path: pathlib.Path
    ) -> None:
        # (a) Unyielded disconnected physical transport: bt_0x32 raises ValueError,
        #     MUST NOT leak paused=True / pause_reason='device_reconnecting'
        disc_tx = _FakePhysicalTx("bluetooth", connected=False)
        live = LiveAudioHapticsWorker()
        eng = DualSenseWorkbenchEngine(disc_tx, profile_dir=tmp_path / "p_r3a1", live_haptics=live)
        assert live.get_status().paused is False
        assert live.get_status().pause_reason == ""
        with pytest.raises(ValueError, match="bt_0x32"):
            eng.start_live_haptics("bt_0x32")
        st_after = eng.get_live_haptics_status()
        assert st_after.running is False
        assert st_after.paused is False
        assert st_after.pause_reason == ""
        assert st_after.reconnecting is False

        # (b) Disconnected physical transport with sink_mode='mock' does not pre-pause/reconnect
        st_mock = eng.start_live_haptics("mock")
        try:
            assert st_mock.running is True and st_mock.reconnecting is False
            assert st_mock.paused is False
        finally:
            eng.stop_live_haptics()

        # (c) Already yielded disconnected transport: failed bt_0x32 preserves yield pause_reason
        native_game = GameMetadata(
            exe_names=("native.exe",),
            title="Native",
            profile_id="default",
            native_dualsense_usb=True,
            native_dualsense_bt=False,
            notes="",
            game_id="native_r3",
            passthrough_mode="native_usb_yield",
        )
        disc_usb = _FakePhysicalTx("usb", connected=False)
        live_y = LiveAudioHapticsWorker()
        eng_y = DualSenseWorkbenchEngine(
            disc_usb, profile_dir=tmp_path / "p_r3a1y", live_haptics=live_y
        )
        eng_y._apply_yield_and_game_layer(native_game, now=None)
        assert live_y.get_status().paused is True
        assert live_y.get_status().pause_reason == "native_usb_yield"
        with pytest.raises(ValueError, match="bt_0x32"):
            eng_y.start_live_haptics("bt_0x32")
        st_y = eng_y.get_live_haptics_status()
        assert st_y.paused is True and st_y.pause_reason == "native_usb_yield"

    def test_r3_b1_dotdot_after_missing_segment_blocked_in_fs_guard_and_scanner(
        self, tmp_path: pathlib.Path
    ) -> None:
        real_parent = tmp_path / "RealParentR3"
        (real_parent / "SubGame").mkdir(parents=True)
        junc_parent = tmp_path / "JuncParentR3"
        _create_link_or_junction(junc_parent, real_parent, is_dir=True)

        win_bypass = f"{tmp_path}\\NoSuchDir\\..\\JuncParentR3\\SubGame"
        posix_bypass = f"{tmp_path.as_posix()}/NoSuchDir/../JuncParentR3/SubGame"
        for raw in (win_bypass, posix_bypass):
            assert _resolve_local_dir(raw) is None
            assert has_symlink_or_mount_ancestor(pathlib.Path(raw)) is True
        assert has_reparse_segment(tmp_path, pathlib.Path("NoSuchDir/../JuncParentR3")) is True
        assert has_reparse_segment(tmp_path / "NoSuchDir" / "..", pathlib.Path("SubGame")) is True
        # Legitimate directory whose name contains '..' inside a component still resolves
        dotted_dir = tmp_path / "Game..v2"
        dotted_dir.mkdir()
        assert _resolve_local_dir(str(dotted_dir)) == dotted_dir.resolve()

    def test_w3_fix01_device_info_to_dict_zero_pii_and_mock_preservation(
        self, tmp_path: pathlib.Path
    ) -> None:
        from dualsense_bridge.core._runtime._snapshot import device_info_to_dict
        from dualsense_bridge.protocol.constants import DUALSENSE_EDGE_PID

        raw_path = r"\\?\hid#vid_054c&pid_0df2#7&1234abcd&0&0000#{4d1e55b2}"
        raw_serial = "SN-998877665544"
        raw_mac = "11:22:33:44:55:66"
        edge_info = DeviceInfo(
            path=raw_path,
            vid=SONY_VID,
            pid=DUALSENSE_EDGE_PID,
            product_name="\x1b[31mDualSense\x07 Edge\x00\x1b[0m",
            connection_mode="bluetooth",
            serial=raw_serial,
            mac_address=raw_mac,
            firmware_version="0x00010500\x00",
        )
        pub = device_info_to_dict(edge_info)
        assert pub["path"] == "<redacted>"
        assert pub["serial"] == "<redacted>"
        assert pub["mac_address"] == "11:22:33:**:**:66"
        assert pub["product_name"] == "DualSense Edge"
        assert pub["firmware_version"] == "0x00010500"
        assert pub["is_edge"] is True
        dumped = json.dumps(pub, allow_nan=False)
        for leaked in (raw_path, raw_serial, raw_mac, "44:55", "\x1b", "\x07", "\x00"):
            assert leaked not in dumped

        # Verify engine snapshot also redacts physical device PII and preserves mock:// path
        mock_eng = DualSenseWorkbenchEngine(
            MockDualSenseTransport(), profile_dir=tmp_path / "p_fix01_mock"
        )
        mock_snap = mock_eng.get_snapshot()["device"]
        assert mock_snap["path"].startswith("mock://")
        assert mock_snap["is_edge"] is False

        phys_tx = _FakePhysicalTx("bluetooth", connected=True)
        phys_tx._info = edge_info
        phys_eng = DualSenseWorkbenchEngine(phys_tx, profile_dir=tmp_path / "p_fix01_phys")
        phys_snap = phys_eng.get_snapshot()["device"]
        assert phys_snap["path"] == "<redacted>"
        assert phys_snap["serial"] == "<redacted>"
        assert phys_snap["mac_address"] == "11:22:33:**:**:66"
        assert phys_snap["product_name"] == "DualSense Edge"
        assert phys_snap["is_edge"] is True
