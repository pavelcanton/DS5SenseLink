# ruff: noqa: N802
"""Unit & integration tests for Layer 2 (Transport, Doctor) and Layer 3 (Core Engine)."""

from __future__ import annotations

import asyncio
import ctypes
import pathlib
import socket
import sys
import threading
from typing import Any

import pytest
from pydantic import ValidationError

from dualsense_bridge import __version__
from dualsense_bridge.audio.playback import AudioEndpointInfo
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameDetector, WindowsProcessProbe
from dualsense_bridge.core.game_scanner import scan_epic_manifests, scan_steam_libraries
from dualsense_bridge.core.profiles import (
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
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.doctor.checks import (
    _AF_INET,
    _AF_INET6,
    _ERROR_INSUFFICIENT_BUFFER,
    _NO_ERROR,
    ServiceRecord,
    WindowsSystemProbe,
    _MibTcp6RowOwnerPid,
    _MibTcpRowOwnerPid,
    _query_windows_tcp_listener_ports,
    run_diagnostics,
)
from dualsense_bridge.protocol.constants import (
    BT_CRC_SEED_OUTPUT,
    DUALSENSE_EDGE_PID,
    DUALSENSE_PID,
    SONY_VID,
    LedBrightness,
    TriggerOpcode,
)
from dualsense_bridge.protocol.crc32 import verify_bt_crc32
from dualsense_bridge.protocol.reports import OutputCommand
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.transport.win32_hid import infer_connection_mode


class _FakeProbe:
    def __init__(
        self,
        *,
        os_build: int = 19045,
        port_3240_listening: bool = True,
        udp_6969_free: bool = True,
        bt_active: bool = False,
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


class _FakeProcessProbe:
    def __init__(self, exe: str | None = None) -> None:
        self.exe = exe

    def get_foreground_exe(self) -> str | None:
        return self.exe


@pytest.mark.unit
class TestTransportAndDoctor:
    def test_mock_transport_usb_and_bt_wire_encoding(self) -> None:
        usb_mock = MockDualSenseTransport(wire_mode="usb")
        with pytest.raises(RuntimeError):
            usb_mock.send_output(OutputCommand())
        usb_mock.open()
        raw_usb = usb_mock.send_output(
            OutputCommand(
                right_trigger=TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
            )
        )
        assert len(raw_usb) == 48 and raw_usb[0] == 0x02 and raw_usb[11] == TriggerOpcode.WEAPON

        bt_mock = MockDualSenseTransport(wire_mode="bluetooth")
        bt_mock.open()
        raw_bt = bt_mock.send_output(OutputCommand(lightbar_rgb=(1, 2, 3)))
        assert len(raw_bt) == 78 and raw_bt[0] == 0x31
        assert verify_bt_crc32(raw_bt, seed=BT_CRC_SEED_OUTPUT) is True
        assert len(bt_mock.sent_reports) == 1

    def test_infer_connection_mode_and_edge_flag(self) -> None:
        assert infer_connection_mode(r"\\?\hid#vid_054c&pid_0ce6#7&123") == "usb"
        assert (
            infer_connection_mode(r"\\?\hid#{00001124-0000-1000-8000-00805f9b34fb}_vid&0002054c")
            == "bluetooth"
        )
        edge = DeviceInfo("p", SONY_VID, DUALSENSE_EDGE_PID, "Edge", "usb")
        assert edge.is_edge is True

    def test_doctor_detects_win10_rudesktop_outdated_usbip_and_usb_after_bt(self) -> None:
        probe = _FakeProbe(
            os_build=19045,
            port_3240_listening=True,
            bt_active=False,
            services={
                "usbipd": ServiceRecord(
                    name="usbipd",
                    installed=True,
                    image_path=r'"C:\Program Files\RuDesktop\usbipd\usbipd.exe" server',
                ),
                "usbip2_ude": ServiceRecord(
                    name="usbip2_ude",
                    installed=True,
                    driver_date="08/21/2025",
                    driver_version="18.25.35.984",
                ),
            },
            hid_devices=[DeviceInfo("usb://ds5", SONY_VID, DUALSENSE_PID, "DualSense", "usb")],
            audio_endpoints=[],  # Missing audio -> triggers USB-after-BT warning!
        )
        report = run_diagnostics(probe)
        assert report.os_build == 19045
        assert report.recommended_usbip_port == 3241
        by_code = {item.code: item for item in report.items}
        assert by_code["OS_AUDIO_LOOPBACK"].level == "warn"
        assert by_code["PORT_3240_CONFLICT"].level == "warn"
        assert "RuDesktop" in by_code["PORT_3240_CONFLICT"].summary
        assert by_code["USBIP_WIN2_DRIVER"].level == "warn"
        assert by_code["BLUETOOTH_RADIO"].level == "warn"
        assert by_code["DUALSENSE_HARDWARE"].level == "warn"
        assert "USB-after-BT" in by_code["DUALSENSE_HARDWARE"].title
        assert report.to_dict()["warning_count"] == report.warning_count

    def test_doctor_healthy_win11_setup(self) -> None:
        probe = _FakeProbe(
            os_build=22631,
            port_3240_listening=False,
            bt_active=True,
            services={
                "ViGEmBus": ServiceRecord("ViGEmBus", True),
                "HidHide": ServiceRecord("HidHide", True),
            },
            hid_devices=[DeviceInfo("usb://ds5", SONY_VID, DUALSENSE_PID, "DualSense", "usb")],
            audio_endpoints=[AudioEndpointInfo(0, "Wireless Controller", "output", 4, True)],
        )
        report = run_diagnostics(probe)
        assert report.warning_count == 0
        assert report.has_errors is False

    def test_doctor_real_local_windows_probe_is_safe_and_read_only(self) -> None:
        report = run_diagnostics()
        assert len(report.items) >= 6
        assert report.recommended_usbip_port >= 3241

    def test_doctor_driver_date_comparison_and_own_dsx_port_awareness(self) -> None:
        # 2022 and early 2026 drivers must be flagged outdated; 09/27/2026 is current
        for old_date in ("12/01/2022", "01/15/2026"):
            probe = _FakeProbe(
                os_build=22631,
                port_3240_listening=False,
                bt_active=True,
                udp_6969_free=False,
                services={
                    "usbip2_ude": ServiceRecord(
                        "usbip2_ude", True, driver_date=old_date, driver_version="0.9.0"
                    )
                },
            )
            rep = run_diagnostics(probe, own_dsx_port=6969)
            by_code = {i.code: i for i in rep.items}
            assert by_code["USBIP_WIN2_DRIVER"].level == "warn"
            # Own DSX port must report OK (not false-positive self-conflict!)
            assert by_code["DSX_UDP_PORT"].level == "ok"
            assert by_code["DSX_UDP_PORT"].details is not None
            assert by_code["DSX_UDP_PORT"].details["owned_by_self"] is True

        probe_new = _FakeProbe(
            os_build=22631,
            port_3240_listening=False,
            bt_active=True,
            services={
                "usbip2_ude": ServiceRecord(
                    "usbip2_ude", True, driver_date="09/27/2026", driver_version="0.9.8.1"
                )
            },
        )
        by_code_new = {i.code: i for i in run_diagnostics(probe_new).items}
        assert by_code_new["USBIP_WIN2_DRIVER"].level == "ok"

    def test_passive_get_extended_tcp_table_mock_and_live_zero_connect(self) -> None:
        # 1. Mocked GetExtendedTcpTable with buffer resize for both IPv4 and IPv6
        v4_row = _MibTcpRowOwnerPid(dwState=2, dwLocalPort=socket.htons(3240), dwOwningPid=4242)
        v4_table = bytes(ctypes.c_uint32(1)) + bytes(v4_row)
        v6_row = _MibTcp6RowOwnerPid(dwLocalPort=socket.htons(8765), dwState=2, dwOwningPid=4243)
        v6_table = bytes(ctypes.c_uint32(1)) + bytes(v6_row)

        class _FakeIphlpapi:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def GetExtendedTcpTable(
                self,
                buf: Any,
                size_ptr: Any,
                _order: bool,
                _af: int,
                _tbl_class: int,
                _res: int,
            ) -> int:
                sz_obj = ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_uint32)).contents
                if buf is None or sz_obj.value < len(self._payload):
                    sz_obj.value = len(self._payload)
                    return _ERROR_INSUFFICIENT_BUFFER
                ctypes.memmove(buf, self._payload, len(self._payload))
                return _NO_ERROR

        assert _query_windows_tcp_listener_ports(_AF_INET, iphlpapi=_FakeIphlpapi(v4_table)) == {
            3240
        }
        assert _query_windows_tcp_listener_ports(_AF_INET6, iphlpapi=_FakeIphlpapi(v6_table)) == {
            8765
        }

        # 2. Live Windows passive check: detects local ephemeral listener with ZERO TCP connect!
        if sys.platform == "win32":
            probe = WindowsSystemProbe()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
                srv.bind(("127.0.0.1", 0))
                srv.listen(1)
                srv.setblocking(False)
                eph_port = int(srv.getsockname()[1])
                assert probe.is_tcp_port_listening(eph_port) is True
                # Verify zero TCP client ever connected to srv
                with pytest.raises(BlockingIOError):
                    srv.accept()
            assert probe.is_tcp_port_listening(eph_port) is False

    def test_windows_process_probe_foreground_exe_and_mock_thread_safety(self) -> None:
        class _FakeUser32:
            def __init__(self, hwnd: int, pid: int) -> None:
                self.hwnd = hwnd
                self.pid = pid

            def GetForegroundWindow(self) -> int:
                return self.hwnd

            def GetWindowThreadProcessId(self, _hwnd: int, pid_out: Any) -> int:
                ctypes.cast(pid_out, ctypes.POINTER(ctypes.c_uint32)).contents.value = self.pid
                return 1

        class _FakeKernel32:
            def __init__(self, image: str | None) -> None:
                self.image = image
                self.closed: list[int] = []

            def OpenProcess(self, _acc: int, _inh: bool, pid: int) -> int:
                return 0x555 if pid else 0

            def QueryFullProcessImageNameW(
                self, _h: int, _flags: int, buf: ctypes.Array[ctypes.c_wchar], _len_ptr: object
            ) -> bool:
                if self.image is None:
                    return False
                buf.value = self.image
                return True

            def CloseHandle(self, h: int) -> bool:
                self.closed.append(int(h))
                return True

        k32_ok = _FakeKernel32(r"C:\Games\Cyberpunk 2077\bin\x64\Cyberpunk2077.exe")
        probe_ok = WindowsProcessProbe(libs=(_FakeUser32(0x10, 4242), k32_ok))
        assert probe_ok.get_foreground_exe() == "cyberpunk2077.exe"
        assert k32_ok.closed == [0x555]

        k32_fail = _FakeKernel32(None)
        probe_fail = WindowsProcessProbe(libs=(_FakeUser32(0x10, 4242), k32_fail))
        assert probe_fail.get_foreground_exe() is None
        assert k32_fail.closed == [0x555]
        assert WindowsProcessProbe(libs=(_FakeUser32(0, 0), k32_fail)).get_foreground_exe() is None

        # Concurrent MockDualSenseTransport set_simulated_input + read_input thread safety
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        errs: list[BaseException] = []

        def _writer() -> None:
            try:
                for i in range(100):
                    mock.set_simulated_input(lx=i % 256, l2=i % 256)
            except BaseException as exc:  # pragma: no cover
                errs.append(exc)

        def _reader() -> None:
            try:
                for _ in range(100):
                    assert mock.read_input() is not None
            except BaseException as exc:  # pragma: no cover
                errs.append(exc)

        t1, t2 = threading.Thread(target=_writer), threading.Thread(target=_reader)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        assert not errs


@pytest.mark.unit
class TestProfilesArbitrationRecorderAndEngine:
    def test_profile_id_sanitization_blocks_path_traversal(self, tmp_path: pathlib.Path) -> None:
        bad_ids = (
            "../evil",
            "a/b",
            "foo\\bar",
            "bad.json",
            "",
            "   ",
            "CON",
            "nul",
            "COM0",
            "COM1",
            "lpt0",
            "lpt9",
        )
        for bad in bad_ids:
            with pytest.raises(ValueError):
                sanitize_profile_id(bad)

        store = ProfileStore(tmp_path)
        custom = ProfileConfigModel(
            id="my_custom_fps",
            name="My Custom FPS",
            right_trigger=TriggerConfigModel(mode="weapon", position=2, end_position=5, strength=6),
            lightbar_rgb=(12, 34, 56),
        )
        store.save(custom)
        reloaded = ProfileStore(tmp_path)
        assert reloaded.get("my_custom_fps").lightbar_rgb == (12, 34, 56)

    def test_priority_arbitration_order_and_ttl_expiry(self) -> None:
        arbiter = CommandArbiter()
        arbiter.set_layer(
            "GAME_PROFILE", OutputCommand(lightbar_rgb=(10, 10, 10)), label="game", now=100.0
        )
        assert arbiter.resolve(now=100.0).active_source == "GAME_PROFILE"

        arbiter.set_layer(
            "MANUAL_LAB", OutputCommand(lightbar_rgb=(20, 20, 20)), label="lab", now=100.0
        )
        assert arbiter.resolve(now=100.0).active_source == "MANUAL_LAB"

        arbiter.set_layer(
            "MOD_UDP",
            OutputCommand(lightbar_rgb=(255, 0, 0)),
            label="dsx",
            ttl_seconds=5.0,
            now=100.0,
        )
        r_active = arbiter.resolve(now=102.0)
        assert r_active.active_source == "MOD_UDP"
        assert r_active.command.lightbar_rgb == (255, 0, 0)

        # After TTL expires at 105.0, falls cleanly back to MANUAL_LAB
        r_expired = arbiter.resolve(now=106.0)
        assert r_expired.active_source == "MANUAL_LAB"
        assert r_expired.command.lightbar_rgb == (20, 20, 20)

        arbiter.clear_layer("MANUAL_LAB")
        assert arbiter.resolve(now=106.0).active_source == "GAME_PROFILE"

    def test_preserve_audio_haptics_toggle_and_layer_precedence(self) -> None:
        arbiter = CommandArbiter()
        assert arbiter.resolve().command.preserve_audio_haptics is True

        # Unchecking preserve_audio_haptics disables it on MANUAL_LAB
        arbiter.update_layer("MANUAL_LAB", OutputCommand(preserve_audio_haptics=False))
        assert arbiter.resolve().command.preserve_audio_haptics is False

        # Trigger-only patch (preserve_audio_haptics=None) must preserve the False choice
        arbiter.update_layer(
            "MANUAL_LAB",
            OutputCommand(
                right_trigger=TriggerEffect(mode="weapon", position=2, end_position=5, strength=6)
            ),
        )
        assert arbiter.resolve().command.preserve_audio_haptics is False

        # Re-checking preserve_audio_haptics MUST cleanly restore True
        arbiter.update_layer("MANUAL_LAB", OutputCommand(preserve_audio_haptics=True))
        assert arbiter.resolve().command.preserve_audio_haptics is True

        # Higher-priority MOD_UDP(True) must override DEFAULT(False)
        arbiter.set_layer("DEFAULT", OutputCommand(preserve_audio_haptics=False))
        arbiter.clear_layer("MANUAL_LAB")
        assert arbiter.resolve().command.preserve_audio_haptics is False
        arbiter.update_layer("MOD_UDP", OutputCommand(preserve_audio_haptics=True))
        assert arbiter.resolve().command.preserve_audio_haptics is True

    def test_recorder_roundtrip_and_engine_auto_profile_switching(
        self, tmp_path: pathlib.Path
    ) -> None:
        rec = SessionRecorder()
        rec.start("demo", now=10.0)
        rec.capture(
            OutputCommand(
                right_trigger=TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
            ),
            note="shot",
            now=10.05,
        )
        completed = rec.stop()
        assert len(completed.frames) == 1 and completed.duration_ms == 50
        restored = TriggerRecording.from_json(completed.to_json())
        assert restored.name == "demo" and len(restored.frames) == 1

        # Engine auto game switching + replay
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        proc_probe = _FakeProcessProbe(exe="cyberpunk2077.exe")
        engine = DualSenseWorkbenchEngine(
            mock,
            profile_dir=tmp_path,
            game_detector=GameDetector(probe=proc_probe),
            os_build=19045,
        )
        snap = engine.tick(poll_game=True)
        assert snap["arbitration"]["active_source"] == "GAME_PROFILE"
        assert snap["arbitration"]["active_game"] == "Cyberpunk 2077"
        assert snap["audio"]["loopback"]["mode"] == "system_loopback_fallback"

        engine.load_recording(restored)
        played = asyncio.run(engine.replay_recording(speed=10.0))
        assert played == 1
        assert engine.get_snapshot()["arbitration"]["active_source"] == "MANUAL_LAB"

    def test_ttl_expiry_flushes_reverted_command_and_stops_rumble_motors(
        self, tmp_path: pathlib.Path
    ) -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path, os_build=19045)

        # Apply high-priority rumble + red RGB with 5s TTL at t=100.0
        engine.apply_mod_command(
            OutputCommand(
                lightbar_rgb=(255, 0, 0),
                motor_left=200,
                motor_right=120,
                enable_rumble=True,
                preserve_audio_haptics=True,
            ),
            ttl_seconds=5.0,
            now=100.0,
        )
        tx_before = len(mock.sent_reports)
        assert mock.sent_reports[-1].raw_bytes[4] == 200  # motor_left active

        # At t=106.0 TTL expires -> tick() MUST flush reverted state AND send motor-stop bits!
        snap = engine.tick(now=106.0, poll_game=False)
        assert snap["arbitration"]["active_source"] == "DEFAULT"
        assert len(mock.sent_reports) == tx_before + 1
        stop_wire = mock.sent_reports[-1].raw_bytes
        assert (stop_wire[1] & 0x03) == 0x03  # Rumble valid flags set so hardware stops motors!
        assert (stop_wire[39] & 0x04) == 0x04  # Preserve audio haptics!
        assert stop_wire[3] == 0 and stop_wire[4] == 0  # Motors zeroed

        # Next tick must NOT spam duplicate reports
        engine.tick(now=107.0, poll_game=False)
        assert len(mock.sent_reports) == tx_before + 1

    def test_merge_led_fields_deepcopy_data_recorder_caps_and_scanner_safety(
        self, tmp_path: pathlib.Path
    ) -> None:
        assert __version__ == "0.2.0"

        # 1. merge_output_commands preserves & overrides led_brightness and player_leds_instant
        base = OutputCommand(
            player_leds=0x04, led_brightness=LedBrightness.LOW, player_leds_instant=False
        )
        # Trigger-only patch does not clobber base LED brightness/instant
        m1 = merge_output_commands(base, OutputCommand(right_trigger=TriggerEffect(mode="off")))
        assert m1.led_brightness == LedBrightness.LOW and m1.player_leds_instant is False
        # Explicit brightness/instant override applies
        m2 = merge_output_commands(
            OutputCommand(player_leds=0x04),
            OutputCommand(led_brightness=LedBrightness.MEDIUM, player_leds_instant=False),
        )
        assert m2.led_brightness == LedBrightness.MEDIUM and m2.player_leds_instant is False
        # Explicit player_leds override applies its brightness/instant
        m3 = merge_output_commands(
            base,
            OutputCommand(
                player_leds=0x0A, led_brightness=LedBrightness.HIGH, player_leds_instant=True
            ),
        )
        assert (
            m3.player_leds == 0x0A
            and m3.led_brightness == LedBrightness.HIGH
            and m3.player_leds_instant is True
        )

        # 2. load_json_resource returns isolated deep copies
        g1 = load_json_resource("buyers_guide.json")
        g1["revisions"].clear()
        g2 = load_json_resource("buyers_guide.json")
        assert len(g2["revisions"]) >= 6

        # 3. TriggerRecording & RecordingFrame enforce max offset_ms & max frame count
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=MAX_RECORDING_OFFSET_MS + 1)
        with pytest.raises(ValidationError):
            TriggerRecording(
                name="too_big",
                frames=tuple(RecordingFrame(offset_ms=0) for _ in range(MAX_RECORDING_FRAMES + 1)),
            )

        # 4. Steam scanner blocks installdir path traversal & Epic scanner ignores non-dict JSON
        steam_root = tmp_path / "Steam"
        steamapps = steam_root / "steamapps"
        (steamapps / "common").mkdir(parents=True)
        outside = tmp_path / "OutsideDir"
        outside.mkdir()
        (steamapps / "appmanifest_1888930.acf").write_text(
            '"AppState" { "appid" "1888930" "installdir" "../../OutsideDir" }',
            encoding="utf-8",
        )
        assert scan_steam_libraries(steam_roots=[steam_root]) == []

        epic_dir = tmp_path / "Epic"
        epic_dir.mkdir()
        (epic_dir / "bad_list.item").write_text('["not", "an", "object"]', encoding="utf-8")
        assert scan_epic_manifests(manifests_dir=epic_dir) == []
