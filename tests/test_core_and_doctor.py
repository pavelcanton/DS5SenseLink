# ruff: noqa: N802
"""Red-Team state-machine, concurrency, privacy & passive-diagnostics oracles.

Independent verification suites covering:
- Engine concurrency, hot-plug reconnect, wake resync & yield precedence (`core/engine.py`)
- Coalesced async HID flusher & snapshot cache (`core/_hid_async.py`, `core/_snapshot.py`)
- Profiles, immutable Pydantic strictness & 5-layer CommandArbiter (`core/profiles.py`)
- TriggerRecording monotonicity, DoS caps, playback & mid-replay cancel (`core/recorder.py`)
- Foreground game detector & Win32 process probe (`core/game_detector.py`)
- Strictly passive doctor TCP table parsing & PII scrubbing (`doctor/checks.py`)
"""

from __future__ import annotations

import asyncio
import base64
import ctypes
import io
import json
import logging
import pathlib
import socket
import struct
import sys
import threading
import types
import wave
from typing import Any

import pytest
from pydantic import SecretStr, ValidationError
from tests._waiver_helpers import allow_mock

from dualsense_bridge.audio.dsp import MicDspConfig
from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.audio.live_stream import LiveAudioHapticsWorker, LiveHapticsStatus
from dualsense_bridge.audio.playback import AudioEndpointInfo
from dualsense_bridge.audio.wasapi_com import WasapiEndpointDescriptor
from dualsense_bridge.core import engine as engine_mod
from dualsense_bridge.core import profiles as profiles_mod
from dualsense_bridge.core._runtime import _snapshot as snapshot_mod
from dualsense_bridge.core._runtime._hid_async import (
    CoalescedAsyncFlusher,
    discover_and_open_hid_transport,
    read_transport_latest,
)
from dualsense_bridge.core._runtime._snapshot import SnapshotOutputCache
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import (
    GAME_CATALOG,
    GameDetector,
    GameMetadata,
    WindowsProcessProbe,
    _get_win32_fg_libs,
    _parse_passthrough_mode,
)
from dualsense_bridge.core.profiles import (
    BUILTIN_PROFILES,
    CommandArbiter,
    ProfileConfigModel,
    ProfileStore,
    TriggerConfigModel,
    merge_output_commands,
    sanitize_profile_id,
)
from dualsense_bridge.core.recorder import (
    MAX_RECORDING_FRAMES,
    MAX_RECORDING_OFFSET_MS,
    RecordingFrame,
    SessionRecorder,
    TriggerRecording,
)
from dualsense_bridge.doctor import checks as doctor_checks_mod
from dualsense_bridge.doctor.checks import (
    _AF_INET,
    _AF_INET6,
    _ERROR_INSUFFICIENT_BUFFER,
    _NO_ERROR,
    _TCP_TABLE_OWNER_PID_LISTENER,
    DiagnosticItem,
    DiagnosticReport,
    ServiceRecord,
    WindowsSystemProbe,
    _check_bluetooth,
    _check_dsx_udp_port,
    _check_dualsense_hardware,
    _check_optional_drivers,
    _check_os_loopback,
    _check_port_3240_and_rudesktop,
    _check_usbip_driver,
    _is_driver_date_outdated,
    _MibTcp6RowOwnerPid,
    _MibTcpRowOwnerPid,
    _parse_driver_inf_version,
    _query_windows_tcp_listener_ports,
    run_diagnostics,
)
from dualsense_bridge.protocol.constants import (
    BT_CRC_SEED_OUTPUT,
    DUALSENSE_EDGE_PID,
    DUALSENSE_PID,
    SONY_VID,
    LedBrightness,
    MuteLedMode,
)
from dualsense_bridge.protocol.crc32 import verify_bt_crc32
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.telemetry.receivers import TelemetryManager
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport


class _FakePhysicalTransport:
    """Simulated physical USB/BT ControllerTransport (+ BtHapticsSink)."""

    def __init__(
        self,
        info: DeviceInfo,
        *,
        connected: bool = False,
        open_error: Exception | None = None,
    ) -> None:
        self._info = info
        self._connected = connected
        self._open_error = open_error
        self.open_calls = 0
        self.close_calls = 0
        self.sent_commands: list[OutputCommand] = []
        self.input_queue: list[InputState | None] = []
        self.send_error: Exception | None = None
        self.bt_primed = 0
        self.bt_haptics: list[bytes] = []

    @property
    def device_info(self) -> DeviceInfo:
        return self._info

    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def raw_imu_calibration(self) -> bytes | None:
        return None

    def disconnect(self) -> None:
        self._connected = False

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
        if not self._connected or not self.input_queue:
            return None
        return self.input_queue.pop(0)

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        del max_drain
        return self.read_input(timeout_ms=timeout_ms)

    def send_output(self, command: OutputCommand) -> bytes:
        if self.send_error is not None:
            raise self.send_error
        if not self._connected:
            raise OSError("HID device is not open")
        self.sent_commands.append(command)
        if self._info.connection_mode == "bluetooth":
            return build_bt_output_report(command)
        return build_usb_output_report(command)

    def prime_bt_audio(self) -> bytes:
        self.bt_primed += 1
        return b"\x32" * 142

    def send_bt_haptics(self, tlv_64b: bytes) -> bytes:
        self.bt_haptics.append(tlv_64b)
        return b"\x32" * 142


class _SpyLiveHaptics:
    """Controllable stand-in for LiveAudioHapticsWorker tracking pause & reconfigure calls."""

    def __init__(self, *, running: bool = False) -> None:
        self._status = LiveHapticsStatus(running=running, sink_mode="usb_4ch")
        self.pause_calls: list[tuple[bool, str]] = []
        self.reconfig_calls: list[tuple[str, bool, bool]] = []
        self.stop_calls = 0
        self.configs: list[HapticsConfig] = []

    def get_status(self) -> LiveHapticsStatus:
        return self._status

    def update_config(self, config: HapticsConfig) -> None:
        self.configs.append(config)

    def set_paused(self, paused: bool, reason: str = "") -> LiveHapticsStatus:
        self.pause_calls.append((paused, reason))
        self._status = LiveHapticsStatus(
            running=self._status.running,
            paused=paused,
            pause_reason=reason,
            sink_mode=self._status.sink_mode,
        )
        return self._status

    def reconfigure_transport(
        self, *, connection_mode: str, bt_sink: object, connected: bool
    ) -> LiveHapticsStatus:
        self.reconfig_calls.append((connection_mode, bt_sink is not None, connected))
        self._status = LiveHapticsStatus(
            running=self._status.running,
            paused=self._status.paused,
            reconnecting=not connected,
            sink_mode="bt_0x32" if connection_mode == "bluetooth" else "usb_4ch",
        )
        return self._status

    def start(
        self, *, sink_mode: str = "auto", connection_mode: str = "mock", bt_sink: object = None
    ) -> LiveHapticsStatus:
        del sink_mode, bt_sink
        self._status = LiveHapticsStatus(
            running=True,
            paused=self._status.paused,
            pause_reason=self._status.pause_reason,
            sink_mode="bt_0x32" if connection_mode == "bluetooth" else "usb_4ch",
        )
        return self._status

    def stop(self) -> LiveHapticsStatus:
        self.stop_calls += 1
        self._status = LiveHapticsStatus(running=False)
        return self._status


class _FakeProcessProbe:
    def __init__(self, exe: str | None = None) -> None:
        self.exe = exe

    def get_foreground_exe(self) -> str | None:
        return self.exe


class _FakeSystemProbe:
    def __init__(
        self,
        *,
        os_build: int = 19045,
        port_3240_listening: bool = False,
        udp_6969_free: bool = True,
        bt_active: bool = True,
        services: dict[str, ServiceRecord] | None = None,
        hid_devices: list[DeviceInfo] | None = None,
        audio_endpoints: list[AudioEndpointInfo] | None = None,
    ) -> None:
        self._build = os_build
        self._p3240 = port_3240_listening
        self._u6969 = udp_6969_free
        self._bt = bt_active
        self._services = services or {}
        self._hid = hid_devices or []
        self._audio = audio_endpoints or []

    def get_os_build(self) -> int:
        return self._build

    def is_tcp_port_listening(self, port: int) -> bool:
        return self._p3240 if port == 3240 else False

    def is_udp_port_available(self, port: int) -> bool:
        return self._u6969 if port == 6969 else True

    def query_service(self, name: str) -> ServiceRecord:
        return self._services.get(name, ServiceRecord(name=name, installed=False))

    def has_active_bluetooth_radio(self) -> bool:
        return self._bt

    def list_dualsense_hid(self) -> list[DeviceInfo]:
        return list(self._hid)

    def list_audio_endpoints(self) -> list[AudioEndpointInfo]:
        return list(self._audio)


def _make_base64_wav(frames: int = 512) -> str:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(48_000)
        pcm = struct.pack("<" + "h" * (frames * 2), *([4000, -4000] * frames))
        wf.writeframes(pcm)
    return base64.b64encode(buf.getvalue()).decode("ascii")


@pytest.mark.unit
class TestEngineStateMachineHotPlugAndConcurrencyOracle:
    """Engine concurrency, snapshot invalidation, hot-plug reconnect, wake & yield oracles."""

    def test_concurrent_snapshot_readers_while_toggling_triggers_profiles_lightbar_and_reconnect(
        self, tmp_path: pathlib.Path
    ) -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "conc_p", os_build=19045)

        stop_evt = threading.Event()
        errors: list[BaseException] = []
        snapshots_read = 0
        count_lock = threading.Lock()

        def _reader() -> None:
            nonlocal snapshots_read
            try:
                while not stop_evt.is_set():
                    snap = engine.get_snapshot()
                    assert isinstance(snap["device"], dict) and "path" in snap["device"]
                    assert len(snap["output"]["left_curve"]) == 10
                    assert len(snap["output"]["right_curve"]) == 10
                    assert len(snap["output"]["lightbar_rgb"]) == 3
                    with count_lock:
                        snapshots_read += 1
            except BaseException as exc:
                errors.append(exc)

        def _mutator() -> None:
            try:
                weapon = TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
                bow = TriggerEffect(
                    mode="bow", position=1, end_position=7, strength=6, snap_force=7
                )
                for i in range(60):
                    engine.apply_trigger("right", weapon if i % 2 == 0 else bow)
                    engine.apply_manual_command(
                        OutputCommand(lightbar_rgb=(i % 256, (i * 3) % 256, (i * 7) % 256))
                    )
                    if i % 5 == 0:
                        engine.select_profile("fps_shooter" if i % 10 == 0 else "racing_sim")
                    if i % 7 == 0:
                        mode: ConnectionMode = "bluetooth" if i % 14 == 0 else "usb"
                        engine.set_connection_policy(simulated_connection_mode=mode)
                    if i % 11 == 0:
                        replacement = MockDualSenseTransport(wire_mode="usb")
                        replacement.open()
                        old = engine._swap_transport(replacement)
                        old.close()
            except BaseException as exc:
                errors.append(exc)
            finally:
                stop_evt.set()

        readers = [threading.Thread(target=_reader) for _ in range(5)]
        mutator = threading.Thread(target=_mutator)
        for th in readers:
            th.start()
        mutator.start()
        mutator.join()
        for th in readers:
            th.join()

        assert errors == [], f"Concurrency failure: {errors!r}"
        assert snapshots_read >= 50

    def test_snapshot_cache_invalidation_immediate_on_every_mutation_and_isolation(
        self, tmp_path: pathlib.Path
    ) -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "cache_p", os_build=19045)

        s0 = engine.get_snapshot()
        assert s0["output"]["right_trigger"]["mode"] == "off"
        assert s0["output"]["right_curve"] == [0.0] * 10
        assert s0["output"]["lightbar_rgb"] == [0, 112, 243]

        # 1. Trigger mutation MUST invalidate curve & trigger dict immediately
        weapon = TriggerEffect(mode="weapon", position=2, end_position=5, strength=8)
        engine.apply_trigger("right", weapon)
        s1 = engine.get_snapshot()
        assert s1["output"]["right_trigger"]["mode"] == "weapon"
        assert s1["output"]["right_curve"] == weapon.sample_force_curve()
        assert s1["output"]["right_curve"] != [0.0] * 10

        # 2. Lightbar mutation MUST appear immediately
        engine.apply_manual_command(OutputCommand(lightbar_rgb=(250, 10, 20)))
        s2 = engine.get_snapshot()
        assert s2["output"]["lightbar_rgb"] == [250, 10, 20]

        # 3. Profile switch MUST clear manual override and update both trigger curves immediately
        engine.select_profile("racing_sim")
        s3 = engine.get_snapshot()
        assert s3["arbitration"]["active_source"] == "DEFAULT"
        assert s3["output"]["left_trigger"]["mode"] == "feedback"
        assert s3["output"]["right_trigger"]["mode"] == "vibration"
        assert s3["output"]["lightbar_rgb"] == [16, 185, 129]

        # 4. Audio/Mic config mutations MUST update snapshot immediately
        engine.update_haptics_config(HapticsConfig(haptics_gain=1.75))
        engine.update_mic_dsp_config(MicDspConfig(boost_db=9.0))
        s4 = engine.get_snapshot()
        assert s4["audio"]["haptics_config"]["haptics_gain"] == 1.75
        assert s4["audio"]["mic_dsp_config"]["boost_db"] == 9.0

        # 5. Transport swap MUST invalidate cached device_info immediately
        new_info = DeviceInfo(
            path="usb://ds5-edge-new",
            vid=SONY_VID,
            pid=DUALSENSE_EDGE_PID,
            product_name="DualSense Edge",
            connection_mode="usb",
            mac_address="AA:BB:CC:DD:EE:FF",
            firmware_version="0x00010500",
        )
        new_tx = _FakePhysicalTransport(new_info, connected=True)
        engine._swap_transport(new_tx)
        s5 = engine.get_snapshot()
        assert s5["device"]["path"] == "<redacted>"
        assert s5["device"]["pid"] == DUALSENSE_EDGE_PID
        assert s5["device"]["mac_address"] == "AA:BB:CC:**:**:FF"
        assert s5["device"]["is_edge"] is True

        # 6. Caller mutating returned snapshot MUST NOT corrupt engine cache
        s5["device"]["product_name"] = "CORRUPTED"
        s5["audio"]["loopback"]["mode"] = "CORRUPTED"
        s5["output"]["right_curve"].clear()
        s6 = engine.get_snapshot()
        assert s6["device"]["product_name"] == "DualSense Edge"
        assert s6["audio"]["loopback"]["mode"] == "system_loopback_fallback"
        assert len(s6["output"]["right_curve"]) == 10

    @allow_mock("WAIVER-003")
    def test_snapshot_cache_atomic_update_under_concurrent_readers(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """REAL CONCURRENCY ORACLE: SnapshotOutputCache must never return stale dict to reader."""
        cache = SnapshotOutputCache()
        info_a = DeviceInfo("usb://a", SONY_VID, DUALSENSE_PID, "DS5-A", "usb")
        info_b = DeviceInfo("usb://b", SONY_VID, DUALSENSE_EDGE_PID, "DS5-B", "usb")
        first_a = cache.serialize_device(info_a)
        assert first_a["product_name"] == "DS5-A"
        assert first_a["path"] == "<redacted>"

        entered = threading.Event()
        release = threading.Event()
        orig_ser = snapshot_mod.device_info_to_dict

        def _paused_ser(info: DeviceInfo) -> dict[str, Any]:
            if info == info_b:
                entered.set()
                release.wait(timeout=2.0)
            return orig_ser(info)

        monkeypatch.setattr(snapshot_mod, "device_info_to_dict", _paused_ser)

        res_t1: dict[str, Any] = {}
        t1 = threading.Thread(target=lambda: res_t1.update(cache.serialize_device(info_b)))
        t1.start()
        assert entered.wait(timeout=2.0)

        concurrent_result = cache.serialize_device(info_b)
        release.set()
        t1.join(timeout=2.0)
        monkeypatch.undo()

        assert concurrent_result.get("product_name") == "DS5-B", (
            f"Stale/torn SnapshotOutputCache dict returned to reader: {concurrent_result!r}"
        )
        assert concurrent_result.get("path") == "<redacted>"
        assert res_t1.get("product_name") == "DS5-B"
        assert res_t1.get("path") == "<redacted>"

    @allow_mock("WAIVER-003")
    def test_hotplug_disconnect_auto_rediscover_and_ds5dongle_wake_resync(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        usb_info_1 = DeviceInfo("usb://ds5-1", SONY_VID, DUALSENSE_PID, "DualSense USB", "usb")
        usb_info_2 = DeviceInfo("usb://ds5-dongle", SONY_VID, DUALSENSE_PID, "DS5Dongle", "usb")
        tx1 = _FakePhysicalTransport(usb_info_1, connected=False)
        spy_haptics = _SpyLiveHaptics(running=True)

        engine = DualSenseWorkbenchEngine(
            tx1,
            profile_dir=tmp_path / "hp_p",
            os_build=22631,
            live_haptics=spy_haptics,  # type: ignore[arg-type]
        )

        # discover_and_open_hid_transport skips broken first interface and opens second
        bad_info = DeviceInfo("usb://broken", SONY_VID, DUALSENSE_PID, "Broken", "usb")
        created_broken = _FakePhysicalTransport(bad_info, open_error=OSError("busy"))
        created_good = _FakePhysicalTransport(usb_info_2)
        opened = discover_and_open_hid_transport(
            lambda: [bad_info, usb_info_2],
            lambda dev: created_broken if dev == bad_info else created_good,
        )
        assert opened is created_good and created_good.is_connected
        assert created_broken.close_calls == 1
        assert (
            discover_and_open_hid_transport(lambda: [], lambda d: _FakePhysicalTransport(d)) is None
        )

        @allow_mock("WAIVER-003")
        async def _run() -> None:
            # 1. Start engine on initially-closed tx1 -> opens tx1, sends initial state
            await engine.start(poll_hz=200.0)
            await engine.start(poll_hz=200.0)  # Idempotent when loop task already active
            assert engine.is_running is True
            assert tx1.open_calls == 1 and len(tx1.sent_commands) >= 1

            # Exercise _run_loop broadcast, arbiter_sync flush, and OSError resilience
            sub_q = engine.subscribe()
            engine._arbiter.set_layer("MANUAL_LAB", OutputCommand(lightbar_rgb=(1, 2, 3)))
            await asyncio.sleep(0.03)
            assert not sub_q.empty()
            # Trigger OSError in _poll_physical_input inside _run_loop -> caught cleanly
            orig_poll = engine._poll_physical_input
            did_raise = False

            async def _poll_once_oserror() -> None:
                nonlocal did_raise
                if not did_raise:
                    did_raise = True
                    raise OSError("transient usb hiccup")
                await orig_poll()

            monkeypatch.setattr(engine, "_poll_physical_input", _poll_once_oserror)
            await asyncio.sleep(0.03)
            monkeypatch.setattr(engine, "_poll_physical_input", orig_poll)
            assert did_raise is True
            engine.unsubscribe(sub_q)

            # 2. Simulate physical USB unplug -> _maybe_handle_hotplug notifies live haptics
            tx1.disconnect()
            engine._last_discovery_monotonic = 0.0
            monkeypatch.setattr(engine_mod, "enumerate_dualsense_hid_devices", lambda: [])
            await engine._maybe_handle_hotplug()
            assert spy_haptics.reconfig_calls[-1] == ("usb", False, False)

            # 3. Discovery OSError handled cleanly
            monkeypatch.setattr(
                engine_mod,
                "enumerate_dualsense_hid_devices",
                lambda: (_ for _ in ()).throw(OSError("SetupAPI busy")),
            )
            assert await engine._try_hotplug_reconnect() is False

            # 4. Auto-rediscover DS5Dongle -> closes old tx1, swaps tx2, mutes USB speaker, resyncs
            tx2 = _FakePhysicalTransport(usb_info_2)
            monkeypatch.setattr(engine_mod, "enumerate_dualsense_hid_devices", lambda: [usb_info_2])
            monkeypatch.setattr(engine_mod, "Win32HidTransport", lambda _dev: tx2)
            engine._last_discovery_monotonic = 0.0
            await engine._maybe_handle_hotplug()
            assert tx1.close_calls >= 1
            snap_dev = engine.get_snapshot()["device"]
            assert snap_dev["product_name"] == "DS5Dongle"
            assert snap_dev["path"] == "<redacted>"
            assert spy_haptics.reconfig_calls[-1] == ("usb", True, True)
            assert len(tx2.sent_commands) >= 2

            # Also cover reconnect when live haptics is stopped (skips speaker mute)
            spy_haptics.stop()
            tx3 = _FakePhysicalTransport(usb_info_2)
            monkeypatch.setattr(engine_mod, "Win32HidTransport", lambda _dev: tx3)
            assert await engine._try_hotplug_reconnect() is True

            # 5. DS5Dongle wake resync after >=3s silence (+ empty read_latest_input returns None)
            await engine._poll_physical_input()  # Queue empty -> returns early
            tx_count_before_wake = len(tx3.sent_commands)
            engine._wake_resync_silence_s = 3.0
            engine._last_input_rx_monotonic = None
            tx3.input_queue.append(InputState(lx=128, l2=10))
            await engine._poll_physical_input()
            assert len(tx3.sent_commands) == tx_count_before_wake
            assert engine._last_input_rx_monotonic is not None

            # Simulate 4.0s silence -> wake input arrives -> MUST trigger wake_resync flush!
            engine._last_input_rx_monotonic -= 4.0
            tx3.input_queue.append(InputState(lx=200, r2=255))
            await engine._poll_physical_input()
            assert len(tx3.sent_commands) == tx_count_before_wake + 1
            assert engine.get_snapshot()["input"]["r2"] == 255

            # When yield_active=True, wake input MUST NOT flush output to HID!
            engine._yield_active = True
            engine._last_input_rx_monotonic -= 6.0
            tx3.input_queue.append(InputState(lx=64))
            await engine._poll_physical_input()
            assert len(tx3.sent_commands) == tx_count_before_wake + 1
            engine._yield_active = False

            # Safe flush & USB speaker mute error paths
            tx3.send_error = OSError("usb write err")
            assert engine._flush_output_safe(note="err") == b""
            assert await engine._flush_output_async_safe(note="err_async") == b""
            engine._mute_usb_speaker_for_haptics()
            tx3.send_error = None

            # _schedule_bg_flush while running event loop & while yielded
            engine._schedule_bg_flush(note="bg_phys")
            engine._yield_active = True
            engine._schedule_bg_flush(note="bg_yielded")
            engine._yield_active = False
            await asyncio.sleep(0.02)

            # Subscriber broadcast + full queue drop-oldest + stop cleanup
            q = engine.subscribe()
            for idx in range(20):
                engine._broadcast({"seq": idx})
            assert q.full() and q.get_nowait()["seq"] == 4
            engine.unsubscribe(q)

            await engine.stop()
            assert engine.is_running is False
            assert tx3.close_calls >= 1

            # 6. Shutdown race: discovery finishes when _running=False -> closes new_tx cleanly
            tx_late = _FakePhysicalTransport(usb_info_2)
            monkeypatch.setattr(engine_mod, "Win32HidTransport", lambda _dev: tx_late)
            assert await engine._try_hotplug_reconnect() is False
            assert tx_late.close_calls == 1

            # 7. explicit_mock=True NEVER attempts hot-plug discovery over mock
            mock_tx = MockDualSenseTransport(wire_mode="usb")
            mock_tx.open()
            explicit_eng = DualSenseWorkbenchEngine(
                mock_tx, profile_dir=tmp_path / "exp_m", explicit_mock=True
            )
            enum_called = False

            def _should_not_enum() -> list[DeviceInfo]:
                nonlocal enum_called
                enum_called = True
                return []

            monkeypatch.setattr(engine_mod, "enumerate_dualsense_hid_devices", _should_not_enum)
            explicit_eng._last_discovery_monotonic = 0.0
            await explicit_eng._maybe_handle_hotplug()
            assert enum_called is False

            # _notify_live_haptics_transport tolerates custom worker without reconfigure_transport
            no_reconfig_eng = DualSenseWorkbenchEngine(
                mock_tx,
                profile_dir=tmp_path / "no_rc",
                live_haptics=types.SimpleNamespace(
                    get_status=lambda: LiveHapticsStatus(),
                    set_paused=lambda *_a, **_kw: LiveHapticsStatus(),
                    stop=lambda: LiveHapticsStatus(),
                ),
            )
            no_reconfig_eng._notify_live_haptics_transport()
            monkeypatch.undo()

        asyncio.run(_run())

    def test_dual_connection_auto_yield_precedence_and_bt_fallback(
        self, tmp_path: pathlib.Path
    ) -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        proc_probe = _FakeProcessProbe(exe="tlou-i.exe")
        spy_haptics = _SpyLiveHaptics(running=True)
        engine = DualSenseWorkbenchEngine(
            mock,
            profile_dir=tmp_path / "yield_p",
            game_detector=GameDetector(probe=proc_probe),
            os_build=22631,
            live_haptics=spy_haptics,  # type: ignore[arg-type]
        )

        # 1. On simulated USB + native_usb_yield game -> MUST yield HID & pause live haptics
        engine.set_connection_policy(
            simulated_connection_mode="usb", direct_hid_yield_games=["custom_dh"]
        )
        snap_usb = engine.tick(poll_game=True)
        assert engine.is_yielding_hid is True
        assert snap_usb["arbitration"]["yield_active"] is True
        assert snap_usb["arbitration"]["yield_reason"] == "native_usb_yield"
        assert snap_usb["arbitration"]["active_source"] == "DEFAULT"
        assert spy_haptics.pause_calls[-1] == (True, "native_usb_yield")

        tx_count_yielded = len(mock.sent_reports)
        assert engine.flush_output() == b""
        assert asyncio.run(engine.flush_output_async()) == b""
        assert len(mock.sent_reports) == tx_count_yielded

        # 2. Direct-HID mod yield takes PRECEDENCE over native_usb_yield (even on BT & Mock!)
        engine.toggle_direct_hid_yield_game("   ", True)  # Blank ignored
        snap_dh = engine.toggle_direct_hid_yield_game("tlou_part_1", True)
        assert snap_dh["arbitration"]["yield_active"] is True
        assert snap_dh["arbitration"]["yield_reason"] == "direct_hid_mod_yield"

        arb_bt_dh = engine.set_connection_policy(simulated_connection_mode="bluetooth")
        assert arb_bt_dh["yield_active"] is True
        assert arb_bt_dh["yield_reason"] == "direct_hid_mod_yield"

        # 3. Disable direct-HID yield while on Bluetooth -> BT fallback activates GAME_PROFILE!
        snap_bt_fb = engine.toggle_direct_hid_yield_game("tlou_part_1", False)
        assert snap_bt_fb["arbitration"]["yield_active"] is False
        assert snap_bt_fb["arbitration"]["active_source"] == "GAME_PROFILE"
        assert spy_haptics.pause_calls[-1] == (False, "")

        # Exercise simulated_connection_mode="mock" branch
        mock_pol = engine.set_connection_policy(simulated_connection_mode="mock")
        assert mock_pol["connection_mode"] == "mock"

        # 4. Back to USB -> yields again; force_override_native overrides ALL yields
        engine.set_connection_policy(simulated_connection_mode="usb")
        assert engine.is_yielding_hid is True
        arb_ovr = engine.set_connection_policy(force_override_native=True)
        assert arb_ovr["yield_active"] is False
        assert arb_ovr["active_source"] == "GAME_PROFILE"

        # 5. set_auto_profile_enabled(False) while yielding (live_haptics running & stopped) & idle
        engine.set_connection_policy(force_override_native=False)
        assert engine.is_yielding_hid is True
        engine.set_auto_profile_enabled(False)
        assert engine.is_yielding_hid is False
        assert engine.get_snapshot()["arbitration"]["auto_profile_enabled"] is False
        engine.set_auto_profile_enabled(False)  # Not yielding branch
        engine.set_auto_profile_enabled(True)
        spy_haptics.stop()
        engine.tick(poll_game=True)
        assert engine.is_yielding_hid is True
        engine.set_auto_profile_enabled(False)  # Yielding with live haptics stopped
        engine.set_auto_profile_enabled(True)

        # 6. Telemetry game -> leaving telemetry game clears TELEMETRY layer
        proc_probe.exe = "ForzaHorizon5.exe"
        engine.tick(poll_game=True)
        engine.simulate_telemetry("forza", is_race_on=True, brake=0.9, abs_active=True)
        assert engine.get_snapshot()["arbitration"]["active_source"] == "TELEMETRY"
        proc_probe.exe = "notepad.exe"
        engine.tick(poll_game=True)
        assert engine.get_snapshot()["arbitration"]["active_source"] == "DEFAULT"

        # 7. Game with passthrough_mode="direct_hid_mod_yield" directly
        dh_game = GameMetadata(
            exe_names=("dhmod.exe",),
            title="Direct HID Mod Game",
            profile_id="fps_shooter",
            native_dualsense_usb=False,
            native_dualsense_bt=False,
            notes="",
            game_id="dh_mod_game",
            passthrough_mode="direct_hid_mod_yield",
        )
        engine._apply_yield_and_game_layer(dh_game, now=None)
        assert engine.is_yielding_hid is True
        assert engine.get_snapshot()["arbitration"]["yield_reason"] == "direct_hid_mod_yield"

        # Invalid profile_id clears GAME_PROFILE safely
        bad_game = GameMetadata(
            exe_names=("bad.exe",),
            title="Bad",
            profile_id="no_such_profile",
            native_dualsense_usb=False,
            native_dualsense_bt=False,
            notes="",
            game_id="bad_g",
            passthrough_mode="profile",
        )
        engine._apply_yield_and_game_layer(bad_game, now=None)
        assert engine.get_snapshot()["arbitration"]["active_source"] == "DEFAULT"

        # Closed mock transport returns None from read_input during tick
        mock.close()
        engine.tick(poll_game=False, read_transport=True)

    def test_coalesced_async_flusher_telemetry_haptics_mic_and_ttl_motor_stop(
        self, tmp_path: pathlib.Path
    ) -> None:
        # 1. read_transport_latest prefers read_latest_input and falls back to read_input
        class _OnlyReadInput:
            def read_input(self, timeout_ms: int = 16) -> InputState:
                return InputState(lx=timeout_ms)

        class _LatestNonInput:
            def read_latest_input(self, timeout_ms: int = 4) -> object:
                del timeout_ms
                return "not-an-input"

        assert read_transport_latest(_OnlyReadInput(), 7) == InputState(lx=7)  # type: ignore[arg-type]
        assert read_transport_latest(_LatestNonInput(), 4) is None  # type: ignore[arg-type]

        # 2. CoalescedAsyncFlusher: coalescing, bg schedule while running, done waiter & cancel_all
        flusher_no_loop = CoalescedAsyncFlusher(lambda **_kw: b"\x02")
        assert flusher_no_loop.schedule_background(note="no_loop") is False

        async def _test_flusher() -> None:
            calls: list[str] = []

            def _slow_flush(*, now: float | None = None, note: str = "") -> bytes:
                del now
                calls.append(note)
                return note.encode("ascii")

            flusher = CoalescedAsyncFlusher(_slow_flush)
            r1, r2 = await asyncio.gather(
                flusher.flush(note="first"), flusher.flush(note="second")
            )
            assert r1 == b"second" and r2 == b"second"
            assert flusher.schedule_background(note="bg1") is True
            assert flusher.schedule_background(note="bg2") is True  # While task already running
            await asyncio.sleep(0.02)
            assert "bg2" in calls

            # Error propagation to waiters vs silent logging when no waiters + cancelled waiter
            err_gate = threading.Event()

            def _err_flush(*, now: float | None = None, note: str = "") -> bytes:
                del now, note
                err_gate.wait(1.0)
                raise OSError("hid gone")

            err_flusher = CoalescedAsyncFlusher(_err_flush)
            cancelled_waiter = asyncio.create_task(err_flusher.flush(note="cancel_me"))
            await asyncio.sleep(0.01)
            cancelled_waiter.cancel()
            err_gate.set()
            with pytest.raises(asyncio.CancelledError):
                await cancelled_waiter
            await asyncio.sleep(0.02)

            err_flusher2 = CoalescedAsyncFlusher(
                lambda **_kw: (_ for _ in ()).throw(OSError("hid gone"))
            )
            with pytest.raises(OSError, match="hid gone"):
                await err_flusher2.flush(note="fail_wait")
            assert err_flusher2.schedule_background(note="fail_bg") is True
            await asyncio.sleep(0.02)

            # cancel_all cancels both in-flight task AND queued un-popped waiters
            gate = threading.Event()
            block_flusher = CoalescedAsyncFlusher(lambda **_kw: (gate.wait(2.0), b"ok")[1])
            t_inflight = asyncio.create_task(block_flusher.flush(note="inflight"))
            await asyncio.sleep(0.02)
            t_queued = asyncio.create_task(block_flusher.flush(note="queued"))
            await asyncio.sleep(0.01)
            await block_flusher.cancel_all()
            gate.set()
            for task in (t_inflight, t_queued):
                with pytest.raises(asyncio.CancelledError):
                    await task

        asyncio.run(_test_flusher())

        # 3. Engine pipelines: haptics, base64 WAV, mic DSP, telemetry, live haptics, profiles, TTL
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        tm = TelemetryManager(
            forza_port=-1, f1_port=-1, beamng_port=-1, shm_reader=lambda _n, _s: None
        )
        engine = DualSenseWorkbenchEngine(
            mock,
            profile_dir=tmp_path / "eng_pipe",
            os_build=19045,
            telemetry_manager=tm,
            live_haptics=LiveAudioHapticsWorker(),
        )
        tm._on_frame = engine._handle_telemetry_frame

        h_res = engine.run_haptics_pipeline([])
        assert h_res["frames_processed"] == 512 and len(h_res["bt_tlv_0x12_hex"]) == 128
        wav_res = engine.process_base64_haptic_audio(_make_base64_wav(512))
        assert wav_res["frames_processed"] == 512 and wav_res["pcm_4ch_bytes"] == 512 * 8

        mic_res = engine.run_mic_dsp_test([0.1, -0.1] * 120)
        assert mic_res["sample_count"] == 240 and "telemetry" in mic_res

        st_run = engine.start_live_haptics("auto")
        assert st_run.running is True and engine.get_live_haptics_status().running is True
        st_stop = engine.stop_live_haptics()
        assert st_stop.running is False

        async def _test_tel() -> None:
            t_start = await engine.start_telemetry()
            assert t_start["running"] is True
            engine.simulate_telemetry("forza", is_race_on=True, brake=0.8, abs_active=True)
            tx_after_first = len(mock.sent_reports)
            engine.simulate_telemetry("forza", is_race_on=True, brake=0.8, abs_active=True)
            assert len(mock.sent_reports) == tx_after_first
            engine.simulate_telemetry("forza", is_race_on=False)
            assert engine.get_telemetry_status()["running"] is True
            t_stop = await engine.stop_telemetry()
            assert t_stop["running"] is False

        asyncio.run(_test_tel())

        custom = ProfileConfigModel(id="my_lab", name="My Lab", lightbar_rgb=(9, 9, 9))
        assert engine.save_custom_profile(custom).id == "my_lab"
        assert any(p.id == "my_lab" for p in engine.list_profiles())
        assert engine.set_mock_input(lx=222, r2=199).r2 == 199

        phys = _FakePhysicalTransport(
            DeviceInfo("usb://p", SONY_VID, DUALSENSE_PID, "DS5", "usb"), connected=True
        )
        phys_eng = DualSenseWorkbenchEngine(phys, profile_dir=tmp_path / "phys_p")
        with pytest.raises(RuntimeError, match="only available in Mock mode"):
            phys_eng.set_mock_input(lx=10)

        # TTL expiry sends one-shot rumble stop bits & preserves audio haptics (no duplicate spam)
        engine.apply_mod_command(
            OutputCommand(
                lightbar_rgb=(255, 0, 0),
                motor_left=200,
                motor_right=150,
                enable_rumble=True,
                preserve_audio_haptics=True,
            ),
            ttl_seconds=5.0,
            now=100.0,
        )
        tx_before = len(mock.sent_reports)
        assert mock.sent_reports[-1].raw_bytes[4] == 200
        snap_exp = engine.tick(now=106.0, poll_game=False)
        assert snap_exp["arbitration"]["active_source"] == "DEFAULT"
        assert len(mock.sent_reports) == tx_before + 1
        stop_wire = mock.sent_reports[-1].raw_bytes
        assert (stop_wire[1] & 0x03) == 0x02
        assert (stop_wire[39] & 0x04) == 0x04
        assert stop_wire[3] == 0 and stop_wire[4] == 0
        engine.tick(now=107.0, poll_game=False)
        assert len(mock.sent_reports) == tx_before + 1

        engine.apply_manual_command(OutputCommand(lightbar_rgb=(1, 2, 3)))
        engine.clear_manual_override()
        engine.apply_mod_command(OutputCommand(lightbar_rgb=(4, 5, 6)))
        engine.reset_mod_override()
        assert engine.get_snapshot()["arbitration"]["active_source"] == "DEFAULT"


@pytest.mark.unit
class TestProfilesAndCommandArbiterOracle:
    """5-layer priority matrix, lease expiry, Pydantic strictness & atomic persistence."""

    def test_command_arbiter_5_layer_priority_matrix_lease_expiry_and_merge_semantics(self) -> None:
        arb = CommandArbiter()
        arb.clear_layer("DEFAULT")
        arb.set_layer("DEFAULT", OutputCommand(lightbar_rgb=(1, 2, 3)), ttl_seconds=1.0, now=10.0)
        assert arb.resolve(now=500.0).active_source == "DEFAULT"

        # Stack all 5 layers: MOD_UDP (DSX UDP) > MANUAL_LAB > TELEMETRY > GAME_PROFILE > DEFAULT
        arb.set_layer(
            "GAME_PROFILE", OutputCommand(lightbar_rgb=(10, 10, 10)), ttl_seconds=0.0, now=100.0
        )
        arb.set_layer("TELEMETRY", OutputCommand(motor_left=60), ttl_seconds=20.0, now=100.0)
        arb.set_layer("MANUAL_LAB", OutputCommand(player_leds=0x0A), ttl_seconds=10.0, now=100.0)
        arb.set_layer("MOD_UDP", OutputCommand(mute_led=MuteLedMode.ON), ttl_seconds=5.0, now=100.0)

        r_all = arb.resolve(now=104.999)
        assert r_all.active_source == "MOD_UDP"
        assert r_all.active_layers == (
            "MOD_UDP",
            "MANUAL_LAB",
            "TELEMETRY",
            "GAME_PROFILE",
            "DEFAULT",
        )
        assert r_all.command.mute_led == MuteLedMode.ON
        assert r_all.command.player_leds == 0x0A
        assert r_all.command.motor_left == 60
        assert r_all.command.lightbar_rgb == (10, 10, 10)

        # Exact boundary t=105.0 expires MOD_UDP -> falls back to MANUAL_LAB
        r_105 = arb.resolve(now=105.0)
        assert r_105.active_source == "MANUAL_LAB"
        assert r_105.active_layers == ("MANUAL_LAB", "TELEMETRY", "GAME_PROFILE", "DEFAULT")

        # update_layer after expiry starts fresh (expired MuteLedMode.ON does NOT persist!)
        arb.update_layer(
            "MOD_UDP", OutputCommand(lightbar_rgb=(99, 88, 77)), ttl_seconds=1.0, now=106.0
        )
        r_106 = arb.resolve(now=106.0)
        assert r_106.active_source == "MOD_UDP"
        assert r_106.command.lightbar_rgb == (99, 88, 77)
        assert r_106.command.mute_led is None

        # At t=110.0 MOD_UDP & MANUAL_LAB expired -> TELEMETRY wins
        r_110 = arb.resolve(now=110.0)
        assert r_110.active_source == "TELEMETRY"
        assert r_110.active_layers == ("TELEMETRY", "GAME_PROFILE", "DEFAULT")

        # At t=120.0 TELEMETRY expires -> GAME_PROFILE (ttl=0, persistent) wins
        r_120 = arb.resolve(now=120.0)
        assert r_120.active_source == "GAME_PROFILE"
        assert r_120.active_layers == ("GAME_PROFILE", "DEFAULT")

        # Exhaustive merge_output_commands across all 19 fields & preserve_audio_haptics tri-state
        left_a = TriggerEffect(mode="feedback", position=2, strength=4)
        left_b = TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
        right_a = TriggerEffect(mode="vibration", position=3, strength=5, frequency=20)
        right_b = TriggerEffect(mode="bow", position=1, end_position=7, strength=6, snap_force=7)
        base = OutputCommand(
            left_trigger=left_a,
            right_trigger=right_a,
            motor_left=120,
            motor_right=60,
            enable_rumble=True,
            preserve_audio_haptics=False,
            lightbar_rgb=(1, 2, 3),
            lightbar_fade_out=False,
            player_leds=0x04,
            player_leds_instant=False,
            led_brightness=LedBrightness.LOW,
            mute_led=MuteLedMode.ON,
            speaker_volume=50,
            headphone_volume=40,
            mic_volume=20,
            audio_control=0x11,
            audio_control2=0x22,
            motor_power_reduction=0x33,
            allow_unofficial_triggers=True,
        )
        assert merge_output_commands(base, OutputCommand()) == base
        stopped = merge_output_commands(base, OutputCommand(enable_rumble=True))
        assert stopped.motor_left == 0 and stopped.motor_right == 0
        assert stopped.enable_rumble is True
        full = OutputCommand(
            left_trigger=left_b,
            right_trigger=right_b,
            motor_left=255,
            motor_right=128,
            enable_rumble=True,
            preserve_audio_haptics=True,
            lightbar_rgb=(9, 8, 7),
            lightbar_fade_out=True,
            player_leds=0x1F,
            player_leds_instant=True,
            led_brightness=LedBrightness.MEDIUM,
            mute_led=MuteLedMode.PULSE,
            speaker_volume=0,
            headphone_volume=127,
            mic_volume=64,
            audio_control=0x25,
            audio_control2=0x07,
            motor_power_reduction=0x00,
            allow_unofficial_triggers=False,
        )
        assert merge_output_commands(base, full) == full
        assert (
            merge_output_commands(
                OutputCommand(allow_unofficial_triggers=False),
                OutputCommand(allow_unofficial_triggers=True),
            ).allow_unofficial_triggers
            is False
        )

    def test_pydantic_immutability_range_validation_and_builtins_wire_encoding(self) -> None:
        prof = ProfileConfigModel(id="imm_test", name="Immutable")
        with pytest.raises(ValidationError):
            prof.name = "Mutated"
        trig = TriggerConfigModel(mode="feedback", position=2, strength=4)
        with pytest.raises(ValidationError):
            trig.strength = 8

        for bad_zones in (
            (1,) * 9,
            (1,) * 11,
            (0, -1, 0, 0, 0, 0, 0, 0, 0, 0),
            (9,) + (0,) * 9,
        ):
            with pytest.raises(ValidationError):
                TriggerConfigModel(mode="feedback", zones=bad_zones)
        with pytest.raises(ValueError):
            TriggerConfigModel(mode="weapon", position=1, end_position=5, strength=6).to_effect()
        for bad_rgb in ((256, 0, 0), (0, -1, 0)):
            with pytest.raises(ValidationError):
                ProfileConfigModel(id="bad_rgb", name="Bad", lightbar_rgb=bad_rgb)
        with pytest.raises(ValidationError):
            ProfileConfigModel(id="bad_led", name="Bad", player_leds=0x20)
        with pytest.raises(ValidationError):
            ProfileConfigModel(id="bad_mute", name="Bad", mute_led=3)

        for eff in (
            TriggerEffect(mode="off"),
            TriggerEffect(mode="feedback", zones=(0, 1, 2, 3, 4, 5, 6, 7, 8, 8)),
            TriggerEffect(mode="weapon", position=2, end_position=6, strength=7),
            TriggerEffect(mode="vibration", position=3, strength=5, frequency=25),
            TriggerEffect(mode="bow", position=1, end_position=7, strength=6, snap_force=7),
            TriggerEffect(
                mode="galloping",
                position=2,
                end_position=8,
                first_foot=2,
                second_foot=5,
                frequency=6,
            ),
            TriggerEffect(
                mode="machine",
                position=2,
                end_position=8,
                amplitude_a=3,
                amplitude_b=7,
                frequency=30,
                period=3,
            ),
        ):
            assert TriggerConfigModel.from_effect(eff).to_effect() == eff

        assert len(BUILTIN_PROFILES) == 12
        for pid, bp in BUILTIN_PROFILES.items():
            assert bp.id == pid
            cmd = bp.to_output_command()
            usb = build_usb_output_report(cmd)
            bt = build_bt_output_report(cmd)
            assert len(usb) == 48 and usb[0] == 0x02
            assert len(bt) == 78 and verify_bt_crc32(bt, seed=BT_CRC_SEED_OUTPUT) is True

    def test_pydantic_models_must_reject_unknown_fields(self) -> None:
        """REAL SCHEMA ORACLE: Pydantic profile/trigger schemas MUST reject unknown fields."""
        with pytest.raises(ValidationError):
            TriggerConfigModel.model_validate({"mode": "off", "unknown_injected_field": 123})
        with pytest.raises(ValidationError):
            ProfileConfigModel.model_validate(
                {"id": "strict_profile", "name": "Strict", "unexpected_extra_key": "evil"}
            )

    @allow_mock("WAIVER-003")
    def test_profile_store_atomic_write_corrupt_json_recovery_and_traversal_guard(
        self,
        tmp_path: pathlib.Path,
        caplog: pytest.LogCaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        assert sanitize_profile_id("  valid_ID-48  ") == "valid_ID-48"
        assert sanitize_profile_id("z" * 48) == "z" * 48
        for bad in (
            "", "   ", "z" * 49, "../evil", "a/b", "a\\b", "bad.json", "has space",
            "CON", "prn", "AUX", "nul", "COM0", "COM9", "lpt0", "lpt9",
        ):
            with pytest.raises(ValueError):
                sanitize_profile_id(bad)

        assert len(ProfileStore(tmp_path / "missing_p").list_profiles()) == 12
        with pytest.raises(KeyError):
            ProfileStore(tmp_path / "missing_p").get("no_such_id")

        # Corrupt JSON, bad UTF-8, list JSON, deep nesting, bad default, invalid trigger bounds
        pdir = tmp_path / "profiles"
        pdir.mkdir()
        valid = ProfileConfigModel(id="custom_ok", name="Custom OK", lightbar_rgb=(5, 6, 7))
        (pdir / "custom_ok.json").write_text(valid.model_dump_json(), encoding="utf-8")
        (pdir / "broken.json").write_text("{broken", encoding="utf-8")
        (pdir / "bad_utf8.json").write_bytes(b"\xff\xfe\x00\x00")
        (pdir / "list.json").write_text("[]", encoding="utf-8")
        (pdir / "deep.json").write_text("[" * 3000 + "]" * 3000, encoding="utf-8")
        (pdir / "default.json").write_text(
            json.dumps({"id": "default", "name": "Bad Default", "lightbar_rgb": [999, 0, 0]}),
            encoding="utf-8",
        )
        (pdir / "bad_trig.json").write_text(
            json.dumps(
                {
                    "id": "bad_trig",
                    "name": "Bad",
                    "right_trigger": {
                        "mode": "weapon",
                        "position": 1,
                        "end_position": 5,
                        "strength": 7,
                    },
                }
            ),
            encoding="utf-8",
        )

        with caplog.at_level(logging.WARNING, logger="dualsense_bridge.core.profiles"):
            store = ProfileStore(pdir)
        assert store.get("custom_ok").lightbar_rgb == (5, 6, 7)
        assert store.get("default").lightbar_rgb == (0, 112, 243)
        with pytest.raises(KeyError):
            store.get("bad_trig")
        assert sum("Skipping invalid disk profile" in r.message for r in caplog.records) == 6

        # Atomic write leaves zero .tmp & cleans up on os.replace failure without clobbering V1
        store.save(ProfileConfigModel(id="atomic_p", name="V1", lightbar_rgb=(1, 2, 3)))
        assert list(pdir.glob("*.tmp")) == []
        monkeypatch.setattr(
            "dualsense_bridge.core.profiles.os.replace",
            lambda *_a: (_ for _ in ()).throw(OSError("replace fail")),
        )
        with pytest.raises(OSError, match="replace fail"):
            store.save(ProfileConfigModel(id="atomic_p", name="V2", lightbar_rgb=(9, 9, 9)))
        assert list(pdir.glob("*.tmp")) == []
        assert ProfileStore(pdir).get("atomic_p").name == "V1"
        monkeypatch.undo()

        monkeypatch.setattr(profiles_mod, "sanitize_profile_id", lambda _s: "../escaped")
        with pytest.raises(ValueError, match="Path traversal"):
            store.save(valid)
        monkeypatch.undo()


@pytest.mark.unit
class TestTriggerRecordingOracle:
    """Monotonicity, negative/multi-day DoS caps, exact playback order & mid-playback cancel."""

    def test_trigger_recording_monotonicity_dos_caps_capture_and_json_roundtrip(self) -> None:
        # 1. Negative offsets & multi-day DoS offsets MUST be rejected
        for bad_offset in (-1, -60_000, MAX_RECORDING_OFFSET_MS + 1, 86_400_000, 7 * 86_400_000):
            with pytest.raises(ValidationError):
                RecordingFrame(offset_ms=bad_offset)

        # 2. Non-monotonic offset_ms MUST be rejected (constructor AND from_json)
        with pytest.raises(ValidationError, match="offset_ms"):
            TriggerRecording(
                name="non_mono",
                frames=(RecordingFrame(offset_ms=500), RecordingFrame(offset_ms=499)),
            )
        with pytest.raises(ValidationError, match="offset_ms"):
            TriggerRecording.from_json(
                json.dumps({"name": "non_mono", "frames": [{"offset_ms": 100}, {"offset_ms": 50}]})
            )

        # 3. Frame count cap, name bounds, RGB/motor bounds, deep nesting & invalid trigger bounds
        with pytest.raises(ValidationError):
            TriggerRecording(
                name="too_many",
                frames=tuple(RecordingFrame(offset_ms=0) for _ in range(MAX_RECORDING_FRAMES + 1)),
            )
        with pytest.raises(ValidationError):
            TriggerRecording(name="", frames=())
        with pytest.raises(ValidationError):
            TriggerRecording(name="a" * 65, frames=())
        for bad_rgb in ((256, 0, 0), (0, -1, 0)):
            with pytest.raises(ValidationError):
                RecordingFrame(offset_ms=0, lightbar_rgb=bad_rgb)
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=0, motor_left=-1)
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=0, motor_right=256)
        with pytest.raises(ValueError, match="nesting depth"):
            TriggerRecording.from_json("[" * 3000 + "]" * 3000)
        with pytest.raises(ValueError):
            TriggerRecording.from_json("{invalid")
        with pytest.raises(ValueError):
            TriggerRecording.from_json(
                json.dumps(
                    {
                        "name": "bad_trig",
                        "frames": [
                            {
                                "offset_ms": 0,
                                "right_trigger": {
                                    "mode": "weapon",
                                    "position": 1,
                                    "end_position": 5,
                                    "strength": 7,
                                },
                            }
                        ],
                    }
                )
            )

        # 4. Exact JSON round-trip
        rec = TriggerRecording(
            name="exact_rt",
            frames=(
                RecordingFrame(
                    offset_ms=0,
                    left_trigger=TriggerConfigModel(mode="feedback", position=2, strength=4),
                    motor_left=0,
                    lightbar_rgb=(10, 20, 30),
                    note="f0",
                ),
                RecordingFrame(
                    offset_ms=250,
                    right_trigger=TriggerConfigModel(
                        mode="weapon", position=2, end_position=5, strength=7
                    ),
                    motor_left=180,
                    motor_right=90,
                    lightbar_rgb=(200, 100, 50),
                    note="f1",
                ),
            ),
        )
        assert rec.duration_ms == 250
        restored = TriggerRecording.from_json(rec.to_json())
        assert restored == rec
        assert restored.frames[0].to_output_command().enable_rumble is False
        assert restored.frames[1].to_output_command().enable_rumble is True

        # 5. SessionRecorder capture clamps (idle, max_frames, negative/backwards/huge clock)
        sr = SessionRecorder(max_frames=1)
        assert sr.is_recording is False and sr.capture(OutputCommand()) is None
        sr.start("   ", now=100.0)
        f0 = sr.capture(OutputCommand(), now=50.0)
        assert f0 is not None and f0.offset_ms == 0 and sr.frame_count == 1
        assert sr.capture(OutputCommand(), now=101.0) is None
        done = sr.stop()
        assert done.name == "session" and sr.last_recording == done

        sr2 = SessionRecorder(max_frames=10)
        sr2.start("x" * 80, now=10.0)
        f_a = sr2.capture(OutputCommand(), now=11.0)
        f_b = sr2.capture(OutputCommand(), now=10.5)
        f_c = sr2.capture(OutputCommand(), now=999_999.0)
        assert f_a is not None and f_b is not None and f_c is not None
        assert f_b.offset_ms == f_a.offset_ms == 1000
        assert f_c.offset_ms == MAX_RECORDING_OFFSET_MS
        done2 = sr2.stop()
        assert len(done2.name) == 64
        assert sr2.load(rec) == rec

    def test_exact_playback_order_sleep_cap_and_clean_mid_playback_cancellation(
        self, tmp_path: pathlib.Path
    ) -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "rec_p", os_build=19045)

        assert asyncio.run(engine.replay_recording()) == 0
        engine.load_recording(TriggerRecording(name="empty", frames=()))
        assert asyncio.run(engine.replay_recording()) == 0

        ordered = TriggerRecording(
            name="ordered_4",
            frames=(
                RecordingFrame(offset_ms=0, lightbar_rgb=(11, 22, 33)),
                RecordingFrame(offset_ms=10, lightbar_rgb=(44, 55, 66)),
                RecordingFrame(offset_ms=20, lightbar_rgb=(77, 88, 99)),
                RecordingFrame(offset_ms=30, lightbar_rgb=(111, 122, 133)),
            ),
        )
        engine.load_recording(ordered)
        start_idx = len(mock.sent_reports)
        played = asyncio.run(engine.replay_recording(speed=10.0))
        assert played == 4
        sent_rgbs = [r.command.lightbar_rgb for r in mock.sent_reports[start_idx:]]
        assert sent_rgbs == [
            (11, 22, 33), (44, 55, 66), (77, 88, 99), (111, 122, 133), (0, 112, 243)
        ]

        long_rec = TriggerRecording(
            name="dos_long",
            frames=(RecordingFrame(offset_ms=0), RecordingFrame(offset_ms=MAX_RECORDING_OFFSET_MS)),
        )
        engine.load_recording(long_rec)
        with pytest.raises(ValueError, match="exceeds cap"):
            asyncio.run(engine.replay_recording(speed=0.1))

        async def _test_cancel() -> None:
            slow_rec = TriggerRecording(
                name="slow_cancel",
                frames=(
                    RecordingFrame(offset_ms=0, lightbar_rgb=(1, 1, 1)),
                    RecordingFrame(offset_ms=5000, lightbar_rgb=(2, 2, 2)),
                    RecordingFrame(offset_ms=6000, lightbar_rgb=(3, 3, 3)),
                ),
            )
            engine.load_recording(slow_rec)
            before_n = len(mock.sent_reports)
            task = asyncio.create_task(engine.replay_recording(speed=float("nan")))
            await asyncio.sleep(0.05)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            played_rgbs = [r.command.lightbar_rgb for r in mock.sent_reports[before_n:]]
            assert played_rgbs == [(1, 1, 1), (0, 112, 243)]
            # Follow-up recording & replay work cleanly after cancellation
            engine.start_recording("post_cancel")
            engine.apply_manual_command(OutputCommand(lightbar_rgb=(5, 5, 5)))
            captured = engine.stop_recording()
            assert engine.get_last_recording() == captured
            assert await engine.replay_recording(speed=10.0) >= 1

        asyncio.run(_test_cancel())


@pytest.mark.unit
class TestGameDetectorOracle:
    """Foreground Win32 process probe & 57-game catalog lookup oracle."""

    @allow_mock("WAIVER-003")
    def test_game_detector_all_games_and_win32_process_probe_failure_modes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        for raw, exp in (
            ("native_usb_yield", "native_usb_yield"),
            ("direct_hid_mod_yield", "direct_hid_mod_yield"),
            ("telemetry", "telemetry"),
            ("dsx_udp", "dsx_udp"),
            ("profile", "profile"),
            ("unknown_mode", "profile"),
        ):
            assert _parse_passthrough_mode(raw) == exp

        probe = _FakeProcessProbe(None)
        detector = GameDetector(probe=probe)
        assert len(detector.catalog) == len(GAME_CATALOG) >= 50
        assert detector.get_by_id("missing_game") is None
        assert detector.detect_active_game() == (None, None)
        probe.exe = ""
        assert detector.detect_active_game() == (None, None)
        probe.exe = "Notepad.EXE"
        assert detector.detect_active_game() == ("notepad.exe", None)

        for game in GAME_CATALOG:
            assert detector.get_by_id(game.game_id) == game
            d = game.to_dict()
            assert d["id"] == game.game_id and d["exe_names"] == list(game.exe_names)
            for exe in game.exe_names:
                probe.exe = exe.upper()
                assert detector.detect_active_game() == (exe.lower(), game)

        class _User32:
            def __init__(self, hwnd: int, pid: int) -> None:
                self._hwnd = hwnd
                self._pid = pid

            def GetForegroundWindow(self) -> int:
                return self._hwnd

            def GetWindowThreadProcessId(self, _hwnd: int, pid_out: Any) -> int:
                ctypes.cast(pid_out, ctypes.POINTER(ctypes.c_uint32)).contents.value = self._pid
                return 1

        class _Kernel32:
            def __init__(self, snap_handle: int, entries: list[tuple[int, str]]) -> None:
                self._snap = snap_handle
                self._entries = entries
                self._idx = 0
                self.closed: list[int] = []

            def CreateToolhelp32Snapshot(self, _flags: int, _pid: int) -> int:
                return self._snap

            def Process32FirstW(self, _snap: int, entry_ptr: Any) -> bool:
                self._idx = 0
                return self.Process32NextW(_snap, entry_ptr)

            def Process32NextW(self, _snap: int, entry_ptr: Any) -> bool:
                if self._idx >= len(self._entries):
                    return False
                pid_v, name = self._entries[self._idx]
                self._idx += 1
                entry_ptr._obj.th32ProcessID = pid_v
                entry_ptr._obj.szExeFile = name
                return True

            def CloseHandle(self, h: int) -> bool:
                self.closed.append(int(h))
                return True

        monkeypatch.setattr(sys, "platform", "linux")
        assert WindowsProcessProbe().get_foreground_exe() is None
        monkeypatch.undo()

        no_hwnd = WindowsProcessProbe(libs=(_User32(0, 0), _Kernel32(0x1, [(9, "a.exe")])))
        assert no_hwnd.get_foreground_exe() is None
        k_pid0 = _Kernel32(0x1, [(9, "a.exe")])
        assert WindowsProcessProbe(libs=(_User32(0x10, 0), k_pid0)).get_foreground_exe() is None
        assert k_pid0.closed == []
        k_nosnap = _Kernel32(0, [(9, "a.exe")])
        assert WindowsProcessProbe(libs=(_User32(0x10, 9), k_nosnap)).get_foreground_exe() is None
        assert k_nosnap.closed == []
        k_miss = _Kernel32(0x55, [(77, "other.exe")])
        assert WindowsProcessProbe(libs=(_User32(0x10, 9), k_miss)).get_foreground_exe() is None
        assert k_miss.closed == [0x55]

        k_hit = _Kernel32(0x77, [(9, "Returnal-Win64-Shipping.EXE")])
        assert (
            WindowsProcessProbe(libs=(_User32(0x10, 9), k_hit)).get_foreground_exe()
            == "returnal-win64-shipping.exe"
        )
        assert k_hit.closed == [0x77]
        if sys.platform == "win32":
            assert _get_win32_fg_libs() is _get_win32_fg_libs()
            live = WindowsProcessProbe().get_foreground_exe()
            assert live is None or live == live.lower()


@pytest.mark.unit
class TestDoctorPassiveAndPiiScrubbingOracle:
    """Hard passive-only TCP invariant, GetExtendedTcpTable parsing & PII scrubbing oracles."""

    @allow_mock("WAIVER-003")
    def test_hard_passive_only_invariant_zero_tcp_connect_and_tcp_table_parsing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. HARD PASSIVE-ONLY INVARIANT: ANY active TCP connect attempt FAILS THE TEST!
        def _forbid_active_connect(*args: Any, **kwargs: Any) -> Any:
            pytest.fail(f"FORBIDDEN active TCP connect attempted: args={args!r}, kwargs={kwargs!r}")

        monkeypatch.setattr(socket.socket, "connect", _forbid_active_connect)
        monkeypatch.setattr(socket.socket, "connect_ex", _forbid_active_connect)
        monkeypatch.setattr(socket, "create_connection", _forbid_active_connect)

        probe = WindowsSystemProbe()
        _ = probe.is_tcp_port_listening(3240)
        live_report = run_diagnostics(probe)
        assert len(live_report.items) == 7
        assert live_report.recommended_usbip_port >= 3241

        # 2. Live passive ephemeral loopback TCP listener check on Windows (ZERO TCP handshake!)
        if sys.platform == "win32":
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
                srv.bind(("127.0.0.1", 0))
                srv.listen(1)
                srv.setblocking(False)
                eph_port = int(srv.getsockname()[1])
                assert probe.is_tcp_port_listening(eph_port) is True
                with pytest.raises(BlockingIOError):
                    srv.accept()
            assert probe.is_tcp_port_listening(eph_port) is False

        # 3. GetExtendedTcpTable parsing across IPv4 / IPv6 / listening / absent / retries / errors
        seen_table_classes: list[int] = []
        v4_row1 = _MibTcpRowOwnerPid(
            dwState=2, dwLocalPort=socket.htons(3240) | 0xABCD0000, dwOwningPid=100
        )
        v4_row2 = _MibTcpRowOwnerPid(dwState=2, dwLocalPort=socket.htons(8765), dwOwningPid=101)
        v4_payload = bytes(ctypes.c_uint32(50)) + bytes(v4_row1) + bytes(v4_row2)
        v6_row = _MibTcp6RowOwnerPid(dwLocalPort=socket.htons(3240), dwState=2, dwOwningPid=200)
        v6_payload = bytes(ctypes.c_uint32(1)) + bytes(v6_row)
        empty_payload = bytes(ctypes.c_uint32(0))

        class _MockIphlpapi:
            def __init__(self, payload: bytes, *, grow_once: bool = False) -> None:
                self._payload = payload
                self._grow_once = grow_once
                self.calls = 0

            def GetExtendedTcpTable(
                self,
                buf: Any,
                size_ptr: Any,
                _order: bool,
                _af: int,
                tbl_class: int,
                _res: int,
            ) -> int:
                self.calls += 1
                seen_table_classes.append(tbl_class)
                sz = ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_uint32)).contents
                if self.calls == 1 and self._grow_once:
                    sz.value = 16
                    return _ERROR_INSUFFICIENT_BUFFER
                if buf is None or sz.value < len(self._payload):
                    sz.value = len(self._payload)
                    return _ERROR_INSUFFICIENT_BUFFER
                ctypes.memmove(buf, self._payload, len(self._payload))
                return _NO_ERROR

        dll_v4 = _MockIphlpapi(v4_payload, grow_once=True)
        assert _query_windows_tcp_listener_ports(_AF_INET, iphlpapi=dll_v4) == {3240, 8765}
        assert dll_v4.calls == 3
        assert _query_windows_tcp_listener_ports(_AF_INET6, iphlpapi=_MockIphlpapi(v6_payload)) == {
            3240
        }
        assert _query_windows_tcp_listener_ports(
            _AF_INET, iphlpapi=_MockIphlpapi(empty_payload)
        ) == set()
        assert all(tc == _TCP_TABLE_OWNER_PID_LISTENER for tc in seen_table_classes)

        # Error branches: init err, tiny size, loop err, retry exhaustion, OSError, non-win32
        class _InitFail:
            def GetExtendedTcpTable(self, *_a: Any) -> int:
                return 5

        class _TinySize:
            def GetExtendedTcpTable(self, _b: Any, sz_p: Any, *_a: Any) -> int:
                ctypes.cast(sz_p, ctypes.POINTER(ctypes.c_uint32)).contents.value = 2
                return _ERROR_INSUFFICIENT_BUFFER

        class _AlwaysSmall:
            def GetExtendedTcpTable(self, _b: Any, sz_p: Any, *_a: Any) -> int:
                ctypes.cast(sz_p, ctypes.POINTER(ctypes.c_uint32)).contents.value = 64
                return _ERROR_INSUFFICIENT_BUFFER

        class _LoopErr:
            def __init__(self) -> None:
                self.n = 0

            def GetExtendedTcpTable(self, _b: Any, sz_p: Any, *_a: Any) -> int:
                self.n += 1
                if self.n == 1:
                    ctypes.cast(sz_p, ctypes.POINTER(ctypes.c_uint32)).contents.value = 32
                    return _ERROR_INSUFFICIENT_BUFFER
                return 87

        assert _query_windows_tcp_listener_ports(_AF_INET, iphlpapi=_InitFail()) == set()
        assert _query_windows_tcp_listener_ports(_AF_INET, iphlpapi=_TinySize()) == set()
        assert _query_windows_tcp_listener_ports(_AF_INET, iphlpapi=_AlwaysSmall()) == set()
        assert _query_windows_tcp_listener_ports(_AF_INET, iphlpapi=_LoopErr()) == set()

        monkeypatch.setattr(
            doctor_checks_mod,
            "_query_windows_tcp_listener_ports",
            lambda _f: (_ for _ in ()).throw(OSError("iphlpapi fail")),
        )
        assert probe.is_tcp_port_listening(3240) is False
        monkeypatch.setattr(sys, "platform", "linux")
        assert probe.is_tcp_port_listening(3240) is False
        monkeypatch.undo()
        monkeypatch.setattr(sys, "platform", "linux")
        assert _query_windows_tcp_listener_ports(_AF_INET) == set()
        monkeypatch.undo()

    def test_hard_pii_scrubbing_oracle_zero_usernames_local_paths_or_secrets_in_report(
        self,
    ) -> None:
        """REAL PRIVACY ORACLE: serialized report MUST scrub paths, usernames, UNC & SecretStr."""
        probe = _FakeSystemProbe(
            os_build=19045,
            port_3240_listening=True,
            services={
                "usbipd": ServiceRecord(
                    name="usbipd",
                    installed=True,
                    image_path=(
                        r'"C:\Users\Alice\AppData\Local\RuDesktop\usbipd.exe" '
                        r'--extra=C:\Users\Alice\bin;D:\Users\Bob\tools;'
                        r'\\corp-nas.internal\home\Alice\usbipd'
                    ),
                ),
                "usbip2_ude": ServiceRecord(
                    name="usbip2_ude",
                    installed=True,
                    image_path=r"%USERPROFILE%\Downloads\AliceDriver\usbip2_ude.sys",
                    driver_date="08/21/2025",
                    driver_version="18.25.35.984",
                ),
            },
        )
        base_report = run_diagnostics(probe)
        base_json = json.dumps(base_report.to_dict(), ensure_ascii=False)
        for forbidden in (
            "Alice",
            "Bob",
            r"C:\Users",
            r"D:\Users",
            "%USERPROFILE%",
            "corp-nas.internal",
        ):
            assert forbidden not in base_json, (
                f"PII / local path {forbidden!r} survived in run_diagnostics().to_dict()!"
            )

    def test_hard_pii_scrubbing_oracle_secret_str_must_serialize_redacted_never_crash(
        self,
    ) -> None:
        """REAL PRIVACY ORACLE: SecretStr in DiagnosticReport details must serialize redacted."""
        secret_val = SecretStr("nx-super-secret-token-99887766")
        report = DiagnosticReport(
            os_build=19045,
            recommended_usbip_port=3241,
            items=(
                DiagnosticItem(
                    code="CUSTOM_CONTEXT",
                    title="Custom Context",
                    level="info",
                    summary=r"Loaded config from C:\Users\Alice\Documents\cfg.json",
                    details={
                        "path_env": r"C:\Users\Alice\bin;D:\Users\Bob\Scripts;%USERPROFILE%\tools",
                        "unc_share": r"\\corp-nas.internal\users\Alice\share",
                        "api_key": secret_val,
                    },
                ),
            ),
        )
        serialized = json.dumps(report.to_dict(), ensure_ascii=False)
        for forbidden in (
            "Alice",
            "Bob",
            r"C:\Users",
            r"D:\Users",
            "%USERPROFILE%",
            "corp-nas.internal",
            "nx-super-secret-token-99887766",
        ):
            assert forbidden not in serialized, (
                f"PII / secret {forbidden!r} survived in DiagnosticReport.to_dict()!"
            )

    @allow_mock("WAIVER-003")
    def test_doctor_all_checks_matrices_inf_parser_winreg_bluetooth_and_wasapi(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. _is_driver_date_outdated & _check_os_loopback boundaries
        assert _is_driver_date_outdated(None) is False
        assert _is_driver_date_outdated("") is False
        assert _is_driver_date_outdated("2025-08-21") is False
        assert _is_driver_date_outdated("09/26/2026") is True
        assert _is_driver_date_outdated("09/27/2026") is False
        assert _is_driver_date_outdated("09/28/2026") is False

        assert _check_os_loopback(19045).level == "warn"
        assert _check_os_loopback(20347).level == "warn"
        assert _check_os_loopback(20348).level == "ok"
        assert _check_os_loopback(22631).level == "ok"

        # 2. _check_port_3240_and_rudesktop all 4 states
        rd_svc = ServiceRecord("usbipd", True, image_path=r"C:\Program Files\RuDesktop\usbipd.exe")
        ot_svc = ServiceRecord("usbipd", True, image_path=r"C:\Other\usbipd.exe")
        i1, p1 = _check_port_3240_and_rudesktop(
            _FakeSystemProbe(port_3240_listening=True, services={"usbipd": rd_svc})
        )
        assert i1.level == "warn" and "RuDesktop" in i1.summary and p1 == 3241
        i2, _ = _check_port_3240_and_rudesktop(
            _FakeSystemProbe(port_3240_listening=True, services={"usbipd": ot_svc})
        )
        assert i2.level == "warn" and "existing TCP service" in i2.summary
        i3, _ = _check_port_3240_and_rudesktop(
            _FakeSystemProbe(port_3240_listening=False, services={"usbipd": rd_svc})
        )
        assert i3.level == "warn" and "RuDesktop" in i3.summary
        i4, _ = _check_port_3240_and_rudesktop(_FakeSystemProbe(port_3240_listening=False))
        assert i4.level == "ok"

        # 3. _check_usbip_driver, _check_optional_drivers, _check_bluetooth, _check_dsx_udp_port
        assert _check_usbip_driver(_FakeSystemProbe()).level == "info"
        assert _check_usbip_driver(
            _FakeSystemProbe(
                services={"usbip2_ude": ServiceRecord("usbip2_ude", True, driver_date="08/21/2025")}
            )
        ).level == "warn"
        assert _check_usbip_driver(
            _FakeSystemProbe(
                services={"usbip2_ude": ServiceRecord("usbip2_ude", True, driver_date="09/27/2026")}
            )
        ).level == "ok"
        for has_v, has_h, exp in (
            (False, False, "info"),
            (True, False, "info"),
            (False, True, "info"),
            (True, True, "ok"),
        ):
            opt = _check_optional_drivers(
                _FakeSystemProbe(
                    services={
                        "ViGEmBus": ServiceRecord("ViGEmBus", has_v),
                        "HidHide": ServiceRecord("HidHide", has_h),
                    }
                )
            )
            assert opt.level == exp and (opt.recommendation is None) is (exp == "ok")

        assert _check_bluetooth(_FakeSystemProbe(bt_active=True)).level == "ok"
        assert _check_bluetooth(_FakeSystemProbe(bt_active=False)).level == "warn"

        assert _check_dsx_udp_port(_FakeSystemProbe(udp_6969_free=True), 6969).level == "ok"
        assert _check_dsx_udp_port(_FakeSystemProbe(udp_6969_free=False), 6969).level == "warn"
        own_dsx = _check_dsx_udp_port(
            _FakeSystemProbe(udp_6969_free=False), 6969, own_dsx_port=6969
        )
        assert own_dsx.level == "ok" and own_dsx.details is not None
        assert own_dsx.details["owned_by_self"] is True

        # 4. _check_dualsense_hardware: absent, USB-after-BT, BT-no-audio, USB+audio+meta
        assert _check_dualsense_hardware(_FakeSystemProbe()).level == "info"
        usb_dev = DeviceInfo(
            "usb://ds5",
            SONY_VID,
            DUALSENSE_PID,
            "DualSense",
            "usb",
            mac_address="AA:BB:CC:DD:EE:FF",
            firmware_version="0x00010500",
        )
        assert "USB-after-BT" in _check_dualsense_hardware(
            _FakeSystemProbe(hid_devices=[usb_dev], audio_endpoints=[])
        ).title
        bt_dev = DeviceInfo("bt://ds5", SONY_VID, DUALSENSE_PID, "DualSense BT", "bluetooth")
        assert _check_dualsense_hardware(_FakeSystemProbe(hid_devices=[bt_dev])).level == "ok"
        hw_ok = _check_dualsense_hardware(
            _FakeSystemProbe(
                hid_devices=[usb_dev],
                audio_endpoints=[
                    AudioEndpointInfo(0, "DualSense", "output", 4, True),
                    AudioEndpointInfo(1, "DualSense Mic", "input", 2, True),
                ],
            )
        )
        assert hw_ok.level == "ok" and hw_ok.details is not None
        assert hw_ok.details["devices"] == [
            {
                "name": "DualSense",
                "mode": "usb",
                "pid": "0xce6",
                "mac_address": "AA:BB:CC:DD:EE:FF",
                "firmware_version": "0x00010500",
            }
        ]

        err_rep = DiagnosticReport(19045, 3241, (DiagnosticItem("E", "Err", "error", "boom"),))
        assert err_rep.has_errors is True and err_rep.warning_count == 0
        assert err_rep.to_dict()["has_errors"] is True

        # 5. _parse_driver_inf_version & WindowsSystemProbe (UDP, winreg, BluetoothAPIs, WASAPI)
        assert _parse_driver_inf_version("") == (None, None)
        assert _parse_driver_inf_version(str(tmp_path / "missing" / "d.sys")) == (None, None)
        drv_dir = tmp_path / "WinRoot" / "System32" / "DriverStore" / "usbip2"
        drv_dir.mkdir(parents=True)
        (drv_dir / "01_nover.inf").write_text("[Version]\nClass=USB\n", encoding="utf-8")
        assert _parse_driver_inf_version(str(drv_dir / "usbip2_ude.sys")) == (None, None)
        bad_inf = drv_dir / "02_unreadable.inf"
        bad_inf.write_text("DriverVer = 01/01/2020,1.0", encoding="utf-8")
        (drv_dir / "03_real.inf").write_text(
            "[Version]\nDriverVer = 09/27/2026,0.9.8.1\n", encoding="utf-8"
        )
        orig_read = pathlib.Path.read_text
        monkeypatch.setattr(
            pathlib.Path,
            "read_text",
            lambda self, *a, **kw: (
                (_ for _ in ()).throw(OSError("locked"))
                if self.name == "02_unreadable.inf"
                else orig_read(self, *a, **kw)
            ),
        )
        monkeypatch.setenv("SYSTEMROOT", str(tmp_path / "WinRoot"))
        assert _parse_driver_inf_version(
            r'"\SystemRoot\System32\DriverStore\usbip2\usbip2_ude.sys"'
        ) == ("09/27/2026", "0.9.8.1")
        monkeypatch.undo()
        bad_inf.unlink()

        probe = WindowsSystemProbe()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            eph_udp = int(udp.getsockname()[1])
            assert probe.is_udp_port_available(eph_udp) is False
        assert probe.is_udp_port_available(eph_udp) is True

        # WASAPI VID/PID-verified endpoints & fallback to winmm
        winmm_eps = [
            AudioEndpointInfo(0, "Truncated Localized Name", "output", 4, False),
            AudioEndpointInfo(0, "Mic (Wireless Controller)", "input", 2, True),
        ]
        wasapi_eps = [
            WasapiEndpointDescriptor(
                endpoint_id="{0}.{ds5}",
                friendly_name="Localized DualSense Speaker",
                instance_id=r"{1}.USB\VID_054C&PID_0CE6&MI_00\7&1",
                is_dualsense=True,
            ),
            types.SimpleNamespace(
                endpoint_id="{0}.{realtek}",
                friendly_name="Realtek Audio",
                instance_id=r"{1}.HDAUDIO\VEN_10EC",
                is_dualsense=False,
                channels=2,
            ),
        ]
        monkeypatch.setattr(doctor_checks_mod, "enumerate_winmm_audio_devices", lambda: winmm_eps)
        monkeypatch.setattr(
            doctor_checks_mod, "enumerate_wasapi_render_endpoints", lambda: wasapi_eps
        )
        eps = probe.list_audio_endpoints()
        assert len([e for e in eps if e.direction == "output" and e.is_dualsense]) == 1
        assert len([e for e in eps if e.direction == "input" and e.is_dualsense]) == 1
        monkeypatch.setattr(
            doctor_checks_mod,
            "enumerate_wasapi_render_endpoints",
            lambda: (_ for _ in ()).throw(OSError("COM fail")),
        )
        assert probe.list_audio_endpoints() == winmm_eps
        monkeypatch.setattr(doctor_checks_mod, "enumerate_wasapi_render_endpoints", list)
        assert probe.list_audio_endpoints() == winmm_eps
        monkeypatch.undo()

        monkeypatch.setattr(sys, "platform", "linux")
        assert probe.query_service("usbip2_ude") == ServiceRecord("usbip2_ude", False)
        assert probe.has_active_bluetooth_radio() is False
        monkeypatch.undo()

        if sys.platform == "win32":
            class _RegKey:
                def __init__(self, vals: dict[str, object]) -> None:
                    self._vals = vals

                def __enter__(self) -> _RegKey:
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

            reg_map: dict[str, dict[str, object]] = {
                r"SYSTEM\CurrentControlSet\Services\svc_ok": {
                    "DisplayName": "Test Svc",
                    "ImagePath": str(drv_dir / "usbip2_ude.sys"),
                    "Start": 3,
                },
                r"SYSTEM\CurrentControlSet\Services\svc_bad": {"Start": "nan"},
            }
            fake_winreg = types.SimpleNamespace(
                HKEY_LOCAL_MACHINE=2,
                OpenKey=lambda _h, k: (
                    _RegKey(reg_map[k]) if k in reg_map else (_ for _ in ()).throw(OSError("nope"))
                ),
                QueryValueEx=lambda key, name: (
                    (key._vals[name], 1)
                    if name in key._vals
                    else (_ for _ in ()).throw(OSError("noval"))
                ),
            )
            monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
            ok_svc = probe.query_service("svc_ok")
            assert ok_svc.installed and ok_svc.start_type == 3
            assert ok_svc.driver_version == "0.9.8.1"
            bad_svc = probe.query_service("svc_bad")
            assert bad_svc.installed and bad_svc.display_name == "" and bad_svc.start_type is None
            assert probe.query_service("svc_absent").installed is False
            monkeypatch.undo()

            closed_h: list[int] = []

            def _make_bth(find_h: int, radio_h: int) -> tuple[Any, list[int]]:
                closed_f: list[int] = []

                def _find_first(_p: Any, radio_ptr: Any) -> int:
                    ctypes.cast(radio_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = (
                        radio_h or None
                    )
                    return find_h

                def _find_close(h: int) -> bool:
                    closed_f.append(int(h))
                    return True

                return (
                    types.SimpleNamespace(
                        BluetoothFindFirstRadio=_find_first,
                        BluetoothFindRadioClose=_find_close,
                    ),
                    closed_f,
                )

            def _close_handle(h: Any) -> bool:
                closed_h.append(int(h.value if hasattr(h, "value") else h))
                return True

            k32_stub = types.SimpleNamespace(CloseHandle=_close_handle)
            bth_on, cf_on = _make_bth(0xA1, 0xB2)
            monkeypatch.setattr(
                ctypes, "WinDLL", lambda n, **_kw: bth_on if n == "BluetoothAPIs" else k32_stub
            )
            assert probe.has_active_bluetooth_radio() is True
            assert cf_on == [0xA1] and closed_h == [0xB2]

            closed_h.clear()
            bth_null, cf_null = _make_bth(0xC3, 0)
            monkeypatch.setattr(
                ctypes, "WinDLL", lambda n, **_kw: bth_null if n == "BluetoothAPIs" else k32_stub
            )
            assert probe.has_active_bluetooth_radio() is True
            assert cf_null == [0xC3] and closed_h == []

            bth_off, _ = _make_bth(0, 0)
            monkeypatch.setattr(
                ctypes, "WinDLL", lambda n, **_kw: bth_off if n == "BluetoothAPIs" else k32_stub
            )
            assert probe.has_active_bluetooth_radio() is False

            monkeypatch.setattr(
                ctypes, "WinDLL", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("no dll"))
            )
            assert probe.has_active_bluetooth_radio() is False
            monkeypatch.undo()

    @allow_mock("WAIVER-003")
    def test_wave3_doctor_dll_pinning_log_scrub_loopback_and_public_exports(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        import ctypes
        import logging
        import types

        import dualsense_bridge.doctor as doctor_pkg
        from dualsense_bridge.audio.wasapi_com import WasapiEndpointDescriptor
        from dualsense_bridge.doctor import _scrub as doctor_scrub
        from dualsense_bridge.doctor import _win32_net as win32_net
        from dualsense_bridge.doctor import checks as doctor_checks

        # 1. Public exports and removed unused relays
        assert doctor_pkg.scrub_pii_text is doctor_scrub._scrub_pii_text
        assert doctor_pkg.scrub_diag_value is doctor_scrub._scrub_diag_value
        assert doctor_pkg.extract_service_executable is doctor_scrub._extract_service_executable
        for removed in ("_UDP_TABLE_OWNER_PID", "_get_iphlpapi", "_MibUdpRowOwnerPid"):
            assert not hasattr(doctor_checks, removed)

        # 2. _win32_net._get_iphlpapi passes winmode=0x00000800 and raises when WinDLL is None
        calls: list[tuple[str, dict[str, Any]]] = []

        def _fake_windll(name: str, **kwargs: Any) -> Any:
            calls.append((name, kwargs))
            return types.SimpleNamespace(
                GetExtendedTcpTable=types.SimpleNamespace(),
                GetExtendedUdpTable=types.SimpleNamespace(),
                BluetoothFindFirstRadio=types.SimpleNamespace(),
                BluetoothFindRadioClose=types.SimpleNamespace(),
                CloseHandle=types.SimpleNamespace(),
            )

        monkeypatch.setattr(ctypes, "WinDLL", _fake_windll)
        dll = win32_net._get_iphlpapi()
        assert dll is not None
        assert calls[-1] == ("iphlpapi", {"use_last_error": True, "winmode": 0x00000800})

        calls.clear()
        bth, k32 = doctor_checks._load_bluetooth_dlls()
        assert bth is not None and k32 is not None
        assert calls == [
            ("BluetoothAPIs", {"use_last_error": True, "winmode": 0x00000800}),
            ("kernel32", {"use_last_error": True, "winmode": 0x00000800}),
        ]

        monkeypatch.setattr(ctypes, "WinDLL", None)
        with pytest.raises(OSError, match="WinDLL"):
            win32_net._get_iphlpapi()
        with pytest.raises(OSError, match="WinDLL"):
            doctor_checks._load_bluetooth_dlls()
        monkeypatch.undo()

        # 3. Debug logs scrub PII on Bluetooth, winmm, and WASAPI errors; unnamed WASAPI safe
        probe = WindowsSystemProbe()
        monkeypatch.setattr(sys, "platform", "win32")
        caplog.set_level(logging.DEBUG, logger=doctor_checks.__name__)
        monkeypatch.setattr(
            doctor_checks,
            "_load_bluetooth_dlls",
            lambda: (_ for _ in ()).throw(
                OSError(r"BTH fail C:\Users\SecretAlice\bt.log token=ghp_secret1234")
            ),
        )
        assert probe.has_active_bluetooth_radio() is False
        monkeypatch.setattr(
            doctor_checks,
            "enumerate_winmm_audio_devices",
            lambda: (_ for _ in ()).throw(OSError(r"winmm C:\Users\SecretAlice\a.wav")),
        )
        monkeypatch.setattr(
            doctor_checks,
            "enumerate_wasapi_render_endpoints",
            lambda: (_ for _ in ()).throw(RuntimeError(r"wasapi C:\Users\SecretAlice\b.wav")),
        )
        assert probe.list_audio_endpoints() == []
        assert "SecretAlice" not in caplog.text and "ghp_secret1234" not in caplog.text

        raw_guid = "{0.0.0.00000000}.{11111111-2222-3333-4444-555555555555}"
        monkeypatch.setattr(doctor_checks, "enumerate_winmm_audio_devices", lambda: [])
        monkeypatch.setattr(
            doctor_checks,
            "enumerate_wasapi_render_endpoints",
            lambda: [
                WasapiEndpointDescriptor(
                    endpoint_id=raw_guid,
                    friendly_name="",
                    instance_id=r"USB\VID_054C&PID_0CE6\SERIAL99",
                    is_dualsense=True,
                )
            ],
        )
        eps = probe.list_audio_endpoints()
        assert len(eps) == 1 and eps[0].name == "Unnamed WASAPI Endpoint"
        assert raw_guid not in eps[0].name

        # 4. _check_os_loopback handles mode == "unavailable" cleanly
        unavail = _check_os_loopback(0)
        assert unavail.level == "warn"
        assert unavail.title == "WASAPI Audio Loopback (Unavailable)"
        assert "Win10 Fallback" not in unavail.title
        assert unavail.details is not None and unavail.details["mode"] == "unavailable"

        # 5. _check_usbip_driver handles unknown date cleanly alongside _is_driver_date_outdated
        unk = _check_usbip_driver(
            _FakeSystemProbe(
                services={"usbip2_ude": ServiceRecord("usbip2_ude", True, driver_date=None)}
            )
        )
        assert unk.level == "info"
