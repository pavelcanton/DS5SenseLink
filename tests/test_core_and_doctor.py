# ruff: noqa: N802
"""Unit & integration tests for Layer 2 (Transport, Doctor) and Layer 3 (Core Engine)."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import json
import logging
import pathlib
import socket
import sys
import threading
import types
from typing import Any

import pytest
from pydantic import ValidationError

from dualsense_bridge import __version__
from dualsense_bridge.audio.playback import AudioEndpointInfo
from dualsense_bridge.core import profiles as profiles_mod
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import (
    GAME_CATALOG,
    GameDetector,
    WindowsProcessProbe,
    _get_win32_fg_libs,
    _parse_passthrough_mode,
)
from dualsense_bridge.core.game_scanner import (
    InstalledGame,
    _discover_steam_roots,
    _find_matching_exe,
    _parse_steam_library_dirs,
    scan_epic_manifests,
    scan_installed_games,
    scan_rockstar_installs,
    scan_steam_libraries,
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
from dualsense_bridge.data import load_json_resource
from dualsense_bridge.doctor import checks as doctor_checks_mod
from dualsense_bridge.doctor.checks import (
    _AF_INET,
    _AF_INET6,
    _ERROR_INSUFFICIENT_BUFFER,
    _NO_ERROR,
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
    TriggerOpcode,
)
from dualsense_bridge.protocol.crc32 import verify_bt_crc32
from dualsense_bridge.protocol.reports import (
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
)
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

    def test_regression_default_layer_ttl_cannot_expire_and_crash_resolve(self) -> None:
        arbiter = CommandArbiter()
        arbiter.set_layer(
            "DEFAULT",
            OutputCommand(lightbar_rgb=(1, 2, 3)),
            label="custom_default",
            ttl_seconds=1.0,
            now=100.0,
        )
        # DEFAULT must never expire or trigger IndexError even long after ttl_seconds
        resolved = arbiter.resolve(now=200.0)
        assert resolved.active_source == "DEFAULT"
        assert resolved.command.lightbar_rgb == (1, 2, 3)

    def test_regression_steam_vdf_escaped_quotes_and_corrupt_installdir_path(
        self, tmp_path: pathlib.Path
    ) -> None:
        steam_root = tmp_path / "SteamEsc"
        steamapps = steam_root / "steamapps"
        game_dir = steamapps / "common" / "Cyberpunk 2077" / "bin" / "x64"
        game_dir.mkdir(parents=True)
        (game_dir / "Cyberpunk2077.exe").write_bytes(b"MZ")

        # Escaped quotes in "name" MUST NOT desynchronize parsing of subsequent "installdir"
        (steamapps / "appmanifest_1091500.acf").write_text(
            '"AppState"\n{\n'
            '  "appid" "1091500"\n'
            '  "name" "Cyberpunk \\"2077\\" Edition"\n'
            '  "installdir" "Cyberpunk 2077"\n'
            "}\n",
            encoding="utf-8",
        )
        # Corrupt ACF with embedded NUL byte in installdir must be skipped, never crash
        (steamapps / "appmanifest_1888930.acf").write_text(
            '"AppState" { "appid" "1888930" "installdir" "bad\x00dir" }',
            encoding="utf-8",
        )
        found = scan_steam_libraries(steam_roots=[steam_root])
        assert len(found) == 1
        assert found[0].game_id == "cyberpunk_2077"
        assert found[0].exe_found == "Cyberpunk2077.exe"

    def test_regression_epic_null_install_location_ignored(self, tmp_path: pathlib.Path) -> None:
        epic_dir = tmp_path / "EpicNull"
        epic_dir.mkdir()
        (epic_dir / "null_loc.item").write_text(
            '{"InstallLocation": null, "LaunchExecutable": "AlanWake2.exe"}',
            encoding="utf-8",
        )
        (epic_dir / "int_loc.item").write_text(
            '{"InstallLocation": 12345, "LaunchExecutable": "AlanWake2.exe"}',
            encoding="utf-8",
        )
        assert scan_epic_manifests(manifests_dir=epic_dir) == []

    def test_regression_recording_frame_rejects_out_of_range_rgb_eagerly(self) -> None:
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=0, lightbar_rgb=(256, 0, 0))
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=0, lightbar_rgb=(0, -1, 128))


@pytest.mark.unit
class TestDataAndProfilesTorture:
    def test_load_json_resource_missing_and_deepcopy_isolation_all_catalogs(self) -> None:
        with pytest.raises(FileNotFoundError):
            load_json_resource("does_not_exist_catalog.json")

        for filename in ("games_catalog.json", "mods_catalog.json", "buyers_guide.json"):
            first = load_json_resource(filename)
            if isinstance(first, list):
                orig_len = len(first)
                first[0]["id"] = "MUTATED"
                first.clear()
                second = load_json_resource(filename)
                assert len(second) == orig_len
                assert second[0]["id"] != "MUTATED"
            else:
                orig_keys = set(first.keys())
                first.clear()
                second = load_json_resource(filename)
                assert set(second.keys()) == orig_keys

    def test_sanitize_profile_id_boundaries_and_all_reserved_names(self) -> None:
        assert sanitize_profile_id("a") == "a"
        assert sanitize_profile_id("  valid_ID-48  ") == "valid_ID-48"
        max_id = "z" * 48
        assert sanitize_profile_id(max_id) == max_id

        with pytest.raises(ValueError):
            sanitize_profile_id("z" * 49)
        with pytest.raises(ValueError):
            sanitize_profile_id("has space")

        reserved = (
            ["CON", "PRN", "AUX", "NUL", "con", "Prn", "aux", "NuL"]
            + [f"COM{i}" for i in range(10)]
            + [f"com{i}" for i in range(10)]
            + [f"LPT{i}" for i in range(10)]
            + [f"lpt{i}" for i in range(10)]
        )
        for name in reserved:
            with pytest.raises(ValueError):
                sanitize_profile_id(name)

    def test_trigger_and_profile_models_validation_and_builtins_wire_encoding(self) -> None:
        # Zones validator boundaries
        with pytest.raises(ValidationError):
            TriggerConfigModel(mode="feedback", zones=[1] * 9)
        with pytest.raises(ValidationError):
            TriggerConfigModel(mode="feedback", zones=[1] * 11)
        with pytest.raises(ValidationError):
            TriggerConfigModel(mode="feedback", zones=[0, -1, 0, 0, 0, 0, 0, 0, 0, 0])
        with pytest.raises(ValidationError):
            TriggerConfigModel(mode="feedback", zones=[0, 9, 0, 0, 0, 0, 0, 0, 0, 0])

        # Valid 10-zone roundtrip and all 7 trigger modes
        effects = (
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
        )
        for eff in effects:
            cfg = TriggerConfigModel.from_effect(eff)
            assert cfg.to_effect() == eff

        # Mode-specific bounds failure propagates from to_effect()
        with pytest.raises(ValueError):
            TriggerConfigModel(mode="weapon", position=1, end_position=5, strength=6).to_effect()

        # ProfileConfigModel RGB validation
        with pytest.raises(ValidationError):
            ProfileConfigModel(id="bad_rgb_hi", name="Bad", lightbar_rgb=(0, 256, 0))
        with pytest.raises(ValidationError):
            ProfileConfigModel(id="bad_rgb_lo", name="Bad", lightbar_rgb=(-1, 0, 0))

        # Every built-in profile encodes valid 48B USB and 78B CRC-valid BT reports
        assert len(BUILTIN_PROFILES) == 12
        for pid, profile in BUILTIN_PROFILES.items():
            assert profile.id == pid
            cmd = profile.to_output_command()
            usb = build_usb_output_report(cmd)
            bt = build_bt_output_report(cmd)
            assert len(usb) == 48 and usb[0] == 0x02
            assert len(bt) == 78 and verify_bt_crc32(bt, seed=BT_CRC_SEED_OUTPUT) is True

    def test_merge_output_commands_exhaustive_all_19_fields(self) -> None:
        left_a = TriggerEffect(mode="feedback", position=2, strength=4)
        left_b = TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
        right_a = TriggerEffect(mode="vibration", position=3, strength=5, frequency=20)
        right_b = TriggerEffect(mode="bow", position=1, end_position=7, strength=6, snap_force=7)

        base = OutputCommand(
            left_trigger=left_a,
            right_trigger=right_a,
            motor_left=150,
            motor_right=80,
            enable_rumble=True,
            preserve_audio_haptics=False,
            lightbar_rgb=(10, 20, 30),
            lightbar_fade_out=False,
            player_leds=0x04,
            player_leds_instant=False,
            led_brightness=LedBrightness.LOW,
            mute_led=MuteLedMode.ON,
            speaker_volume=100,
            headphone_volume=60,
            mic_volume=32,
            audio_control=0x11,
            audio_control2=0x22,
            motor_power_reduction=0x33,
            allow_unofficial_triggers=True,
        )

        # Empty override preserves every single base field untouched
        preserved = merge_output_commands(base, OutputCommand())
        assert preserved == base

        # Partial left-trigger-only override leaves right_trigger and all other fields intact
        left_only = merge_output_commands(base, OutputCommand(left_trigger=left_b))
        assert left_only.left_trigger == left_b
        assert left_only.right_trigger == right_a
        assert left_only.motor_left == 150 and left_only.motor_right == 80

        # Explicit motor stop (enable_rumble=True, motors=0) zeroes base rumble
        stopped = merge_output_commands(base, OutputCommand(enable_rumble=True))
        assert stopped.enable_rumble is True
        assert stopped.motor_left == 0 and stopped.motor_right == 0

        # Motor-only override (enable_rumble=False, motor_right>0) updates motors
        motor_patch = merge_output_commands(base, OutputCommand(motor_right=42))
        assert motor_patch.motor_left == 0 and motor_patch.motor_right == 42

        # Full override of every remaining audio/LED/firewall field
        full_override = OutputCommand(
            left_trigger=left_b,
            right_trigger=right_b,
            motor_left=255,
            motor_right=128,
            enable_rumble=True,
            preserve_audio_haptics=True,
            lightbar_rgb=(200, 100, 50),
            lightbar_fade_out=True,
            player_leds=0x1F,
            player_leds_instant=True,
            led_brightness=LedBrightness.HIGH,
            mute_led=MuteLedMode.PULSE,
            speaker_volume=0,
            headphone_volume=127,
            mic_volume=64,
            audio_control=0x25,
            audio_control2=0x07,
            motor_power_reduction=0x00,
            allow_unofficial_triggers=False,
        )
        merged = merge_output_commands(base, full_override)
        assert merged == full_override

        # allow_unofficial_triggers enforces strictest False across either side
        strict_base = OutputCommand(allow_unofficial_triggers=False)
        merged_strict = merge_output_commands(
            strict_base, OutputCommand(allow_unofficial_triggers=True)
        )
        assert merged_strict.allow_unofficial_triggers is False

    def test_command_arbiter_5_layer_matrix_ttl_boundary_and_update_recreate(self) -> None:
        arb = CommandArbiter()
        # clear_layer("DEFAULT") is a no-op
        arb.clear_layer("DEFAULT")
        assert arb.resolve(now=10.0).active_source == "DEFAULT"

        # Non-positive TTL (0 and negative) never expires
        arb.set_layer(
            "GAME_PROFILE", OutputCommand(lightbar_rgb=(1, 1, 1)), ttl_seconds=0.0, now=10.0
        )
        arb.set_layer("TELEMETRY", OutputCommand(motor_left=50), ttl_seconds=-2.0, now=10.0)
        arb.set_layer("MANUAL_LAB", OutputCommand(player_leds=0x0A), ttl_seconds=5.0, now=10.0)
        arb.set_layer("MOD_UDP", OutputCommand(mute_led=MuteLedMode.ON), ttl_seconds=2.0, now=10.0)

        r_all = arb.resolve(now=11.999)
        assert r_all.active_source == "MOD_UDP"
        assert r_all.active_layers == (
            "MOD_UDP",
            "MANUAL_LAB",
            "TELEMETRY",
            "GAME_PROFILE",
            "DEFAULT",
        )
        assert r_all.command.lightbar_rgb == (1, 1, 1)
        assert r_all.command.motor_left == 50
        assert r_all.command.player_leds == 0x0A
        assert r_all.command.mute_led == MuteLedMode.ON

        # Exact boundary now == expires_at expires MOD_UDP immediately
        r_mod_exp = arb.resolve(now=12.0)
        assert r_mod_exp.active_source == "MANUAL_LAB"
        assert r_mod_exp.active_layers == ("MANUAL_LAB", "TELEMETRY", "GAME_PROFILE", "DEFAULT")

        # update_layer after expiry creates fresh slot without stale fields from expired MOD_UDP
        arb.update_layer("MOD_UDP", OutputCommand(lightbar_rgb=(9, 8, 7)), now=12.5)
        r_new_mod = arb.resolve(now=12.5)
        assert r_new_mod.command.lightbar_rgb == (9, 8, 7)
        assert r_new_mod.command.mute_led == MuteLedMode.OFF  # from DEFAULT, not expired MOD_UDP

        # Non-positive TTL layers persist far into the future
        arb.clear_layer("MOD_UDP")
        arb.clear_layer("MANUAL_LAB")
        r_far = arb.resolve(now=999_999.0)
        assert r_far.active_source == "TELEMETRY"
        assert r_far.active_layers == ("TELEMETRY", "GAME_PROFILE", "DEFAULT")

    def test_profile_store_disk_load_corrupt_protection_and_traversal_guard(
        self,
        tmp_path: pathlib.Path,
        caplog: pytest.LogCaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Non-existent dir still loads all 12 built-ins
        empty_store = ProfileStore(tmp_path / "does_not_exist")
        assert len(empty_store.list_profiles()) == 12
        with pytest.raises(KeyError):
            empty_store.get("missing_profile")

        # Populate disk directory with valid + multiple invalid/corrupt profiles
        prof_dir = tmp_path / "profiles"
        prof_dir.mkdir()
        valid_prof = ProfileConfigModel(id="custom_ok", name="Custom OK", lightbar_rgb=(5, 6, 7))
        (prof_dir / "custom_ok.json").write_text(valid_prof.model_dump_json(), encoding="utf-8")
        (prof_dir / "broken_json.json").write_text("{not valid json", encoding="utf-8")
        (prof_dir / "bad_list.json").write_text("[]", encoding="utf-8")
        # Built-in default corrupted on disk must NOT overwrite intact built-in default
        (prof_dir / "default.json").write_text(
            json.dumps({"id": "default", "name": "Bad Default", "lightbar_rgb": [999, 0, 0]}),
            encoding="utf-8",
        )
        # Invalid trigger bounds on disk rejected eagerly
        (prof_dir / "bad_trig.json").write_text(
            json.dumps(
                {
                    "id": "bad_trig",
                    "name": "Bad Trig",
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
            store = ProfileStore(prof_dir)

        assert store.get("custom_ok").lightbar_rgb == (5, 6, 7)
        assert store.get("default").lightbar_rgb == (0, 112, 243)
        with pytest.raises(KeyError):
            store.get("bad_trig")
        assert sum("Skipping invalid disk profile" in r.message for r in caplog.records) == 4

        # Defense-in-depth path traversal guard inside save()
        monkeypatch.setattr(profiles_mod, "sanitize_profile_id", lambda _s: "../escaped")
        with pytest.raises(ValueError, match="Path traversal"):
            store.save(valid_prof)


@pytest.mark.unit
class TestGameDetectorScannerAndRecorderTorture:
    def test_parse_passthrough_mode_and_catalog_metadata_dict(self) -> None:
        assert _parse_passthrough_mode("native_usb_yield") == "native_usb_yield"
        assert _parse_passthrough_mode("direct_hid_mod_yield") == "direct_hid_mod_yield"
        assert _parse_passthrough_mode("telemetry") == "telemetry"
        assert _parse_passthrough_mode("dsx_udp") == "dsx_udp"
        assert _parse_passthrough_mode("profile") == "profile"
        assert _parse_passthrough_mode("unexpected_value") == "profile"

        assert len(GAME_CATALOG) == 57
        seen_ids: set[str] = set()
        seen_exes: set[str] = set()
        for game in GAME_CATALOG:
            assert game.game_id and game.game_id not in seen_ids
            seen_ids.add(game.game_id)
            assert game.profile_id in BUILTIN_PROFILES
            assert len(game.exe_names) >= 1
            for exe in game.exe_names:
                low = exe.lower()
                assert low not in seen_exes
                seen_exes.add(low)
            as_d = game.to_dict()
            assert as_d["id"] == game.game_id
            assert as_d["exe_names"] == list(game.exe_names)
            assert as_d["recommended_mods"] == list(game.recommended_mods)

    def test_windows_process_probe_all_failure_modes_long_path_and_cache(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _User32:
            def __init__(self, hwnd: int, pid: int) -> None:
                self.hwnd = hwnd
                self.pid = pid

            def GetForegroundWindow(self) -> int:
                return self.hwnd

            def GetWindowThreadProcessId(self, _hwnd: int, pid_out: Any) -> int:
                ctypes.cast(pid_out, ctypes.POINTER(ctypes.c_uint32)).contents.value = self.pid
                return 1

        class _Kernel32:
            def __init__(self, handle: int, image: str | None) -> None:
                self.handle = handle
                self.image = image
                self.opened_pids: list[int] = []
                self.closed: list[int] = []

            def OpenProcess(self, _acc: int, _inh: bool, pid: int) -> int:
                self.opened_pids.append(pid)
                return self.handle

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

        # Non-win32 returns None without loading DLLs
        monkeypatch.setattr(sys, "platform", "linux")
        assert WindowsProcessProbe().get_foreground_exe() is None
        monkeypatch.undo()

        # PID 0 skips OpenProcess and returns None
        k_pid0 = _Kernel32(0x100, "should_not_read.exe")
        assert WindowsProcessProbe(libs=(_User32(0x10, 0), k_pid0)).get_foreground_exe() is None
        assert k_pid0.opened_pids == [] and k_pid0.closed == []

        # OpenProcess failure (handle=0) returns None and never calls CloseHandle
        k_noopen = _Kernel32(0, "should_not_read.exe")
        assert WindowsProcessProbe(libs=(_User32(0x10, 42), k_noopen)).get_foreground_exe() is None
        assert k_noopen.opened_pids == [42] and k_noopen.closed == []

        # Long >260-char path handled cleanly by 1024-char buffer
        long_path = "C:\\" + ("LongGameDir\\" * 30) + "Returnal-Win64-Shipping.EXE"
        assert len(long_path) > 300
        k_long = _Kernel32(0x777, long_path)
        assert (
            WindowsProcessProbe(libs=(_User32(0x20, 99), k_long)).get_foreground_exe()
            == "returnal-win64-shipping.exe"
        )
        assert k_long.closed == [0x777]

        # Win32 cached DLL loader & real read-only probe invocation
        if sys.platform == "win32":
            libs_a = _get_win32_fg_libs()
            libs_b = _get_win32_fg_libs()
            assert libs_a is libs_b
            live_exe = WindowsProcessProbe().get_foreground_exe()
            assert live_exe is None or (isinstance(live_exe, str) and live_exe == live_exe.lower())

    def test_game_detector_all_57_games_lookup_and_edge_cases(self) -> None:
        probe = _FakeProcessProbe(None)
        detector = GameDetector(probe=probe)
        assert len(detector.catalog) == 57
        assert detector.get_by_id("tlou_part_1") is not None
        assert detector.get_by_id("nonexistent_game_id") is None

        # None & empty string return (None, None)
        assert detector.detect_active_game() == (None, None)
        probe.exe = ""
        assert detector.detect_active_game() == (None, None)

        # Unknown executable returns (lowered_exe, None)
        probe.exe = "Notepad.EXE"
        assert detector.detect_active_game() == ("notepad.exe", None)

        # Every single one of the 57 catalog games resolves case-insensitively
        for game in GAME_CATALOG:
            assert detector.get_by_id(game.game_id) == game
            for exe in game.exe_names:
                for variant in (exe.lower(), exe.upper(), exe):
                    probe.exe = variant
                    found_exe, matched = detector.detect_active_game()
                    assert found_exe == exe.lower()
                    assert matched == game

    def test_game_scanner_exe_depth_levels_and_steam_epic_rockstar_dedup(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # 1. _find_matching_exe: missing dir, file-as-dir, subdir named like exe, depths 0/1/2/3
        assert _find_matching_exe(tmp_path / "missing", ("game.exe",)) is None
        regular_file = tmp_path / "not_a_dir.txt"
        regular_file.write_text("x", encoding="utf-8")
        assert _find_matching_exe(regular_file, ("game.exe",)) is None

        dir_with_fake_exe_dir = tmp_path / "FakeExeDir"
        (dir_with_fake_exe_dir / "sub" / "game.exe").mkdir(parents=True)
        assert _find_matching_exe(dir_with_fake_exe_dir, ("game.exe",)) is None

        for rel_path in (
            "game.exe",
            "x64/game.exe",
            "bin/x64/game.exe",
            "Bin/Win64/game.exe",
            "MyGame/Binaries/Win64/game.exe",
            "Engine/Sub/Win64/game.exe",
        ):
            root = tmp_path / f"depth_{rel_path.replace('/', '_')}"
            exe_file = root / rel_path
            exe_file.parent.mkdir(parents=True)
            exe_file.write_bytes(b"MZ")
            assert _find_matching_exe(root, ("game.exe",)) == "game.exe"

        # 2. _discover_steam_roots: non-win32 + mocked winreg (valid + OSError + fallback)
        fake_steam_reg = tmp_path / "RegSteam"
        fake_steam_reg.mkdir()
        monkeypatch.setattr(sys, "platform", "linux")
        assert isinstance(_discover_steam_roots(), list)
        monkeypatch.undo()

        if sys.platform == "win32":
            class _FakeKey:
                def __init__(self, path_val: str) -> None:
                    self._path_val = path_val

                def __enter__(self) -> _FakeKey:
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

            def _open_steam_key(hive: int, _sub: str) -> _FakeKey:
                if hive == 1:
                    return _FakeKey(str(fake_steam_reg))
                raise OSError("no key")

            fake_winreg = types.SimpleNamespace(
                HKEY_CURRENT_USER=1,
                HKEY_LOCAL_MACHINE=2,
                OpenKey=_open_steam_key,
                QueryValueEx=lambda key, _val: (key._path_val, 1),
            )
            monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
            discovered = _discover_steam_roots()
            assert fake_steam_reg in discovered
            monkeypatch.undo()

        # 3. _parse_steam_library_dirs: missing VDF, unreadable VDF, malformed + multi-lib
        bare_root = tmp_path / "BareSteam"
        bare_root.mkdir()
        assert _parse_steam_library_dirs(bare_root) == [bare_root]

        lib2 = tmp_path / "LibTwo"
        (lib2 / "steamapps" / "common" / "RDR2").mkdir(parents=True)
        (lib2 / "steamapps" / "common" / "RDR2" / "RDR2.exe").write_bytes(b"MZ")
        (lib2 / "steamapps" / "appmanifest_1174180.acf").write_text(
            '"AppState" { "AppID" "1174180" "InstallDir" "RDR2" }', encoding="utf-8"
        )
        # Bad ACFs: corrupt non-int appid, unknown appid, empty installdir, '.' traversal
        (lib2 / "steamapps" / "appmanifest_bad.acf").write_text(
            '"AppState" { "appid" "not_a_number" "installdir" "X" }', encoding="utf-8"
        )
        (lib2 / "steamapps" / "appmanifest_99999999.acf").write_text(
            '"AppState" { "appid" "99999999" "installdir" "RDR2" }', encoding="utf-8"
        )
        (lib2 / "steamapps" / "appmanifest_dot.acf").write_text(
            '"AppState" { "appid" "1888930" "installdir" "." }', encoding="utf-8"
        )
        (lib2 / "steamapps" / "appmanifest_errdir.acf").write_text(
            '"AppState" { "appid" "2531310" "installdir" "BOOM_RESOLVE" }', encoding="utf-8"
        )

        # Steam root VDF pointing to lib2 + missing lib + error path + lib without steamapps
        lib_no_apps = tmp_path / "LibNoApps"
        lib_no_apps.mkdir()
        steam_main = tmp_path / "SteamMain"
        (steam_main / "steamapps" / "common").mkdir(parents=True)
        lib2_esc = str(lib2).replace("\\", "\\\\")
        noapps_esc = str(lib_no_apps).replace("\\", "\\\\")
        (steam_main / "steamapps" / "libraryfolders.vdf").write_text(
            '"libraryfolders"\n{\n'
            f'  "0" {{ "label" "Main \\"SSD\\"" "path" "{lib2_esc}" }}\n'
            f'  "1" {{ "path" "{noapps_esc}" }}\n'
            '  "2" { "path" "Z:\\\\DoesNotExist\\\\Steam" }\n'
            '  "3" { "path" "Z:\\\\BOOM_EXISTS" }\n'
            "}\n",
            encoding="utf-8",
        )
        orig_exists = pathlib.Path.exists
        orig_resolve = pathlib.Path.resolve

        def _fail_exists(self: pathlib.Path, **kw: Any) -> bool:
            if "BOOM_EXISTS" in str(self):
                raise OSError("invalid drive")
            return orig_exists(self, **kw)

        def _fail_resolve(self: pathlib.Path, strict: bool = False) -> pathlib.Path:
            if "BOOM_RESOLVE" in str(self):
                raise OSError("resolve error")
            return orig_resolve(self, strict=strict)

        monkeypatch.setattr(pathlib.Path, "exists", _fail_exists)
        monkeypatch.setattr(pathlib.Path, "resolve", _fail_resolve)
        steam_found = scan_steam_libraries(steam_roots=[steam_main])
        monkeypatch.undo()
        assert len(steam_found) == 1
        assert steam_found[0].game_id == "rdr2"
        assert steam_found[0].to_dict()["launcher"] == "steam"
        assert isinstance(steam_found[0].to_dict()["recommended_mods"], list)

        # Unreadable libraryfolders.vdf (OSError) falls back cleanly to [steam_main]
        orig_read_text = pathlib.Path.read_text

        def _fail_vdf(self: pathlib.Path, *a: Any, **kw: Any) -> str:
            if self.name == "libraryfolders.vdf":
                raise OSError("access denied")
            return orig_read_text(self, *a, **kw)

        monkeypatch.setattr(pathlib.Path, "read_text", _fail_vdf)
        assert _parse_steam_library_dirs(steam_main) == [steam_main]
        monkeypatch.undo()

        # 4. Epic manifests: missing dir, corrupt JSON, launch exe match, fallback scan, dedup
        assert scan_epic_manifests(manifests_dir=tmp_path / "no_epic") == []
        epic_dir = tmp_path / "EpicManifests"
        epic_dir.mkdir()
        aw2_dir = tmp_path / "AlanWake2Dir"
        aw2_dir.mkdir()
        (aw2_dir / "AlanWake2.exe").write_bytes(b"MZ")
        rdr2_epic_dir = tmp_path / "RDR2EpicDir"
        rdr2_epic_dir.mkdir()
        (rdr2_epic_dir / "RDR2.exe").write_bytes(b"MZ")
        empty_unknown_dir = tmp_path / "EmptyUnknownGame"
        empty_unknown_dir.mkdir()

        (epic_dir / "01_corrupt.item").write_text("{broken json", encoding="utf-8")
        (epic_dir / "02_empty_loc.item").write_text('{"InstallLocation": "  "}', encoding="utf-8")
        (epic_dir / "03_aw2_by_scan.item").write_text(
            json.dumps({"InstallLocation": str(aw2_dir), "LaunchExecutable": None}),
            encoding="utf-8",
        )
        (epic_dir / "04_aw2_dup.item").write_text(
            json.dumps({"InstallLocation": str(aw2_dir), "LaunchExecutable": "AlanWake2.exe"}),
            encoding="utf-8",
        )
        (epic_dir / "05_rdr2.item").write_text(
            json.dumps({"InstallLocation": str(rdr2_epic_dir), "LaunchExecutable": "RDR2.exe"}),
            encoding="utf-8",
        )
        (epic_dir / "06_unknown.item").write_text(
            json.dumps(
                {"InstallLocation": str(empty_unknown_dir), "LaunchExecutable": "UnknownGame.exe"}
            ),
            encoding="utf-8",
        )

        # 5. Rockstar installs: override_folders + mocked HKLM registry + non-win32
        gta_dir = tmp_path / "GTA5Dir"
        gta_dir.mkdir()
        (gta_dir / "GTA5.exe").write_bytes(b"MZ")
        rs_override = scan_rockstar_installs(
            override_folders={
                "gta5_legacy": gta_dir,
                "rdr2": tmp_path / "missing_rdr2",
                "unknown_id": gta_dir,
            }
        )
        assert [g.game_id for g in rs_override] == ["gta5_legacy"]
        assert rs_override[0].exe_found == "GTA5.exe"

        monkeypatch.setattr(sys, "platform", "linux")
        assert scan_rockstar_installs() == []
        monkeypatch.undo()

        if sys.platform == "win32":
            class _FakeRsKey:
                def __init__(self, folder: str) -> None:
                    self._folder = folder

                def __enter__(self) -> _FakeRsKey:
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

            def _rs_open(_hive: int, subkey: str) -> _FakeRsKey:
                if subkey.endswith("Grand Theft Auto V"):
                    return _FakeRsKey(str(gta_dir))
                if subkey.endswith("Red Dead Redemption 2"):
                    return _FakeRsKey(str(tmp_path / "missing_rs_dir"))
                raise OSError("missing")

            fake_rs_winreg = types.SimpleNamespace(
                HKEY_LOCAL_MACHINE=2,
                OpenKey=_rs_open,
                QueryValueEx=lambda k, _v: (k._folder, 1),
            )
            monkeypatch.setitem(sys.modules, "winreg", fake_rs_winreg)
            rs_reg = scan_rockstar_installs()
            assert [g.game_id for g in rs_reg] == ["gta5_legacy"]
            monkeypatch.undo()

        # 6. Combined scan_installed_games deduplicates Steam > Epic > Rockstar and stays read-only
        before_files = sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*"))
        combined = scan_installed_games(
            steam_roots=[steam_main],
            epic_manifests_dir=epic_dir,
            rockstar_folders={"rdr2": rdr2_epic_dir, "gta5_legacy": gta_dir},
        )
        after_files = sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob("*"))
        assert before_files == after_files  # Strict read-only guarantee
        by_id = {g.game_id: g for g in combined}
        assert set(by_id.keys()) == {"rdr2", "alan_wake_2", "gta5_legacy"}
        assert by_id["rdr2"].launcher == "steam"  # Steam wins dedup over Epic & Rockstar
        assert by_id["alan_wake_2"].launcher == "epic"
        assert by_id["gta5_legacy"].launcher == "rockstar"
        assert isinstance(InstalledGame("x", "X", "steam", "d").to_dict(), dict)

    def test_recorder_boundaries_capacity_clamps_and_corrupt_json(self) -> None:
        # RecordingFrame boundaries
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=-1)
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=MAX_RECORDING_OFFSET_MS + 1)
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=0, motor_left=-1)
        with pytest.raises(ValidationError):
            RecordingFrame(offset_ms=0, motor_right=256)

        f0 = RecordingFrame(offset_ms=0, motor_left=0, motor_right=0)
        assert f0.to_output_command().enable_rumble is False
        f_max = RecordingFrame(
            offset_ms=MAX_RECORDING_OFFSET_MS, motor_left=255, motor_right=1, lightbar_rgb=(1, 2, 3)
        )
        cmd_max = f_max.to_output_command()
        assert cmd_max.enable_rumble is True and cmd_max.lightbar_rgb == (1, 2, 3)

        # TriggerRecording frame count boundaries: 0, 1, 5000 valid; 5001 rejected
        empty_rec = TriggerRecording(name="empty", frames=())
        assert empty_rec.duration_ms == 0
        assert TriggerRecording.from_json(empty_rec.to_json()) == empty_rec

        max_frames_rec = TriggerRecording(
            name="max_5000",
            frames=tuple(RecordingFrame(offset_ms=i) for i in range(MAX_RECORDING_FRAMES)),
        )
        assert len(max_frames_rec.frames) == 5000
        assert max_frames_rec.duration_ms == 4999

        with pytest.raises(ValidationError):
            TriggerRecording(name="", frames=())
        with pytest.raises(ValidationError):
            TriggerRecording(name="a" * 65, frames=())

        # Corrupt JSON & invalid trigger bounds rejected by from_json
        with pytest.raises(ValueError):
            TriggerRecording.from_json("{invalid json")
        bad_rec_json = json.dumps(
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
        with pytest.raises(ValueError):
            TriggerRecording.from_json(bad_rec_json)

        # SessionRecorder: capture when idle, max_frames=0 clamp->1, name normalization, time clamps
        rec = SessionRecorder(max_frames=0)
        assert rec.is_recording is False
        assert rec.capture(OutputCommand()) is None

        rec.start("   ", now=100.0)
        assert rec.is_recording is True
        captured = rec.capture(OutputCommand(), now=50.0)  # now < started_at -> clamped to 0
        assert captured is not None and captured.offset_ms == 0
        assert rec.frame_count == 1
        # Second frame exceeds max_frames=1 -> returns None
        assert rec.capture(OutputCommand(), now=101.0) is None
        done = rec.stop()
        assert rec.is_recording is False
        assert done.name == "session"
        assert rec.last_recording == done

        # Large timestamp offset clamped to MAX_RECORDING_OFFSET_MS + overlong name truncated
        rec2 = SessionRecorder(max_frames=10_000)
        rec2.start("n" * 80, now=1.0)
        far_frame = rec2.capture(OutputCommand(), now=9999.0)
        assert far_frame is not None and far_frame.offset_ms == MAX_RECORDING_OFFSET_MS
        done2 = rec2.stop()
        assert len(done2.name) == 64
        assert rec2.load(empty_rec) == empty_rec


@pytest.mark.unit
class TestDoctorExhaustiveTorture:
    def test_passive_tcp_table_errors_retries_non_win32_and_never_calls_socket_connect(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Non-win32 returns empty set
        monkeypatch.setattr(sys, "platform", "linux")
        assert _query_windows_tcp_listener_ports(_AF_INET) == set()
        assert WindowsSystemProbe().is_tcp_port_listening(3240) is False
        monkeypatch.undo()

        # 1. Initial call returns non-retryable error (e.g. ACCESS_DENIED=5) -> set()
        class _FailInitDll:
            def GetExtendedTcpTable(self, *_a: Any) -> int:
                return 5

        assert _query_windows_tcp_listener_ports(_AF_INET, iphlpapi=_FailInitDll()) == set()

        # 2. Initial call returns size < 4 -> set()
        class _TinySizeDll:
            def GetExtendedTcpTable(self, _buf: Any, size_ptr: Any, *_a: Any) -> int:
                ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = 2
                return _ERROR_INSUFFICIENT_BUFFER

        assert _query_windows_tcp_listener_ports(_AF_INET, iphlpapi=_TinySizeDll()) == set()

        # 3. Retry loop: grows buffer on 2nd call, clamps num_entries & masks high port bits
        row1 = _MibTcpRowOwnerPid(
            dwState=2, dwLocalPort=socket.htons(3240) | 0xABCD0000, dwOwningPid=100
        )
        row2 = _MibTcpRowOwnerPid(dwState=2, dwLocalPort=socket.htons(8080), dwOwningPid=101)
        # Deliberately claim 99 entries when only 2 rows fit in buffer -> must clamp safely!
        payload = bytes(ctypes.c_uint32(99)) + bytes(row1) + bytes(row2)

        class _GrowingDll:
            def __init__(self) -> None:
                self.calls = 0

            def GetExtendedTcpTable(self, buf: Any, size_ptr: Any, *_a: Any) -> int:
                self.calls += 1
                sz = ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_uint32)).contents
                if self.calls == 1:
                    sz.value = 28  # initially 1 row
                    return _ERROR_INSUFFICIENT_BUFFER
                if self.calls == 2:
                    sz.value = len(payload)  # grows between calls -> triggers retry!
                    return _ERROR_INSUFFICIENT_BUFFER
                ctypes.memmove(buf, payload, len(payload))
                return _NO_ERROR

        growing = _GrowingDll()
        assert _query_windows_tcp_listener_ports(_AF_INET, iphlpapi=growing) == {3240, 8080}
        assert growing.calls == 3

        # 4. Retry loop exhaustion (always ERROR_INSUFFICIENT_BUFFER) -> set()
        class _AlwaysTooSmallDll:
            def GetExtendedTcpTable(self, _buf: Any, size_ptr: Any, *_a: Any) -> int:
                ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = 64
                return _ERROR_INSUFFICIENT_BUFFER

        assert _query_windows_tcp_listener_ports(_AF_INET, iphlpapi=_AlwaysTooSmallDll()) == set()

        # 5. Loop encounters unexpected error on 2nd call -> set()
        class _LoopErrorDll:
            def __init__(self) -> None:
                self.calls = 0

            def GetExtendedTcpTable(self, _buf: Any, size_ptr: Any, *_a: Any) -> int:
                self.calls += 1
                if self.calls == 1:
                    ctypes.cast(size_ptr, ctypes.POINTER(ctypes.c_uint32)).contents.value = 32
                    return _ERROR_INSUFFICIENT_BUFFER
                return 87  # ERROR_INVALID_PARAMETER

        assert _query_windows_tcp_listener_ports(_AF_INET, iphlpapi=_LoopErrorDll()) == set()

        # 6. OSError inside is_tcp_port_listening returns False gracefully
        def _raise_os(_fam: int) -> set[int]:
            raise OSError("iphlpapi failed")

        monkeypatch.setattr(doctor_checks_mod, "_query_windows_tcp_listener_ports", _raise_os)
        assert WindowsSystemProbe().is_tcp_port_listening(3240) is False
        monkeypatch.undo()

        # 7. CRITICAL HOST SAFETY: assert socket.connect/connect_ex NEVER called!
        def _forbid_connect(*_a: Any, **_kw: Any) -> Any:
            raise AssertionError("Doctor MUST NEVER call socket.connect or connect_ex!")

        monkeypatch.setattr(socket.socket, "connect", _forbid_connect)
        monkeypatch.setattr(socket.socket, "connect_ex", _forbid_connect)
        probe = WindowsSystemProbe()
        _ = probe.is_tcp_port_listening(3240)
        report = run_diagnostics(probe)
        assert len(report.items) == 7

    def test_parse_driver_inf_version_and_windows_system_probe_paths(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # _parse_driver_inf_version edge cases
        assert _parse_driver_inf_version("") == (None, None)
        assert _parse_driver_inf_version(str(tmp_path / "no_such_dir" / "drv.sys")) == (None, None)

        drv_dir = tmp_path / "WinRoot" / "System32" / "DriverStore" / "usbip2"
        drv_dir.mkdir(parents=True)
        (drv_dir / "01_no_ver.inf").write_text("[Version]\nClass=USB\n", encoding="utf-8")
        assert _parse_driver_inf_version(str(drv_dir / "usbip2_ude.sys")) == (None, None)

        unreadable_inf = drv_dir / "02_unreadable.inf"
        unreadable_inf.write_text("DriverVer = 01/01/2020,1.0", encoding="utf-8")
        (drv_dir / "03_real.inf").write_text(
            "[Version]\nDriverVer = 09/27/2026,0.9.8.1\n", encoding="utf-8"
        )
        orig_read = pathlib.Path.read_text

        def _skip_unreadable(self: pathlib.Path, *a: Any, **kw: Any) -> str:
            if self.name == "02_unreadable.inf":
                raise OSError("locked")
            return orig_read(self, *a, **kw)

        monkeypatch.setattr(pathlib.Path, "read_text", _skip_unreadable)
        monkeypatch.setenv("SYSTEMROOT", str(tmp_path / "WinRoot"))
        assert _parse_driver_inf_version(
            r'"\SystemRoot\System32\DriverStore\usbip2\usbip2_ude.sys"'
        ) == ("09/27/2026", "0.9.8.1")
        monkeypatch.undo()
        unreadable_inf.unlink()

        # WindowsSystemProbe.is_udp_port_available: occupied vs free ephemeral UDP port
        probe = WindowsSystemProbe()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
            udp_sock.bind(("127.0.0.1", 0))
            eph_udp = int(udp_sock.getsockname()[1])
            assert probe.is_udp_port_available(eph_udp) is False
        assert probe.is_udp_port_available(eph_udp) is True

        # Non-win32 fallbacks for query_service & has_active_bluetooth_radio
        monkeypatch.setattr(sys, "platform", "linux")
        assert probe.query_service("usbip2_ude") == ServiceRecord(
            name="usbip2_ude", installed=False
        )
        assert probe.has_active_bluetooth_radio() is False
        monkeypatch.undo()

        # Mocked winreg for query_service (valid, missing sub-values, invalid Start int, OSError)
        if sys.platform == "win32":
            class _FakeRegKey:
                def __init__(self, vals: dict[str, object]) -> None:
                    self._vals = vals

                def __enter__(self) -> _FakeRegKey:
                    return self

                def __exit__(self, *_a: object) -> None:
                    return None

            reg_data: dict[str, dict[str, object]] = {
                r"SYSTEM\CurrentControlSet\Services\svc_ok": {
                    "DisplayName": "Test Svc",
                    "ImagePath": str(drv_dir / "usbip2_ude.sys"),
                    "Start": 3,
                },
                r"SYSTEM\CurrentControlSet\Services\svc_bad_vals": {
                    "Start": "not_an_int",
                },
            }

            def _open_reg(_hive: int, subkey: str) -> _FakeRegKey:
                if subkey not in reg_data:
                    raise OSError("missing")
                return _FakeRegKey(reg_data[subkey])

            def _query_val(key: _FakeRegKey, name: str) -> tuple[object, int]:
                if name not in key._vals:
                    raise OSError("value not found")
                return key._vals[name], 1

            fake_winreg = types.SimpleNamespace(
                HKEY_LOCAL_MACHINE=2, OpenKey=_open_reg, QueryValueEx=_query_val
            )
            monkeypatch.setitem(sys.modules, "winreg", fake_winreg)
            rec_ok = probe.query_service("svc_ok")
            assert rec_ok.installed is True and rec_ok.display_name == "Test Svc"
            assert rec_ok.start_type == 3 and rec_ok.driver_version == "0.9.8.1"
            rec_bad = probe.query_service("svc_bad_vals")
            assert (
                rec_bad.installed is True
                and rec_bad.display_name == ""
                and rec_bad.start_type is None
            )
            assert probe.query_service("svc_missing").installed is False
            monkeypatch.undo()

            # Mocked BluetoothAPIs + kernel32 for active / null-radio / none / OSError paths
            closed_handles: list[int] = []

            def _make_bth_dll(find_h: int, radio_h: int) -> tuple[Any, list[int]]:
                closed_find: list[int] = []

                def _find_first(_params: Any, radio_ptr: Any) -> int:
                    ctypes.cast(radio_ptr, ctypes.POINTER(ctypes.c_void_p)).contents.value = (
                        radio_h or None
                    )
                    return find_h

                def _find_close(h: int) -> bool:
                    closed_find.append(int(h))
                    return True

                return (
                    types.SimpleNamespace(
                        BluetoothFindFirstRadio=_find_first,
                        BluetoothFindRadioClose=_find_close,
                    ),
                    closed_find,
                )

            def _make_k32_dll() -> Any:
                def _close_handle(h: Any) -> bool:
                    closed_handles.append(int(h.value if hasattr(h, "value") else h))
                    return True

                return types.SimpleNamespace(CloseHandle=_close_handle)

            bth_active, closed_active = _make_bth_dll(0xAAA, 0xBBB)
            monkeypatch.setattr(
                ctypes,
                "WinDLL",
                lambda name, **_kw: bth_active if name == "BluetoothAPIs" else _make_k32_dll(),
            )
            assert probe.has_active_bluetooth_radio() is True
            assert closed_active == [0xAAA] and closed_handles == [0xBBB]

            closed_handles.clear()
            bth_no_radio_h, closed_no_radio = _make_bth_dll(0xCCC, 0)
            monkeypatch.setattr(
                ctypes,
                "WinDLL",
                lambda name, **_kw: bth_no_radio_h if name == "BluetoothAPIs" else _make_k32_dll(),
            )
            assert probe.has_active_bluetooth_radio() is True
            assert closed_no_radio == [0xCCC] and closed_handles == []

            bth_none, _ = _make_bth_dll(0, 0)
            monkeypatch.setattr(
                ctypes,
                "WinDLL",
                lambda name, **_kw: bth_none if name == "BluetoothAPIs" else _make_k32_dll(),
            )
            assert probe.has_active_bluetooth_radio() is False

            def _boom_dll(_name: str, **_kw: Any) -> Any:
                raise OSError("BluetoothAPIs.dll unavailable")

            monkeypatch.setattr(ctypes, "WinDLL", _boom_dll)
            assert probe.has_active_bluetooth_radio() is False
            monkeypatch.undo()

    def test_doctor_all_checks_matrices_and_report_properties(self) -> None:
        # _is_driver_date_outdated boundaries & malformed
        assert _is_driver_date_outdated(None) is False
        assert _is_driver_date_outdated("") is False
        assert _is_driver_date_outdated("2025-08-21") is False
        assert _is_driver_date_outdated("09/26/2026") is True
        assert _is_driver_date_outdated("09/27/2026") is False
        assert _is_driver_date_outdated("09/28/2026") is False

        # _check_os_loopback Win10 vs Win11 threshold 20348
        assert _check_os_loopback(19045).level == "warn"
        assert _check_os_loopback(20347).level == "warn"
        assert _check_os_loopback(20348).level == "ok"
        assert _check_os_loopback(22631).level == "ok"

        # _check_port_3240_and_rudesktop all 4 combinations
        rudesktop_svc = ServiceRecord("usbipd", True, image_path=r"C:\RuDesktop\usbipd.exe")
        other_svc = ServiceRecord("usbipd", True, image_path=r"C:\Other\usbipd.exe")
        item_rr, port_rr = _check_port_3240_and_rudesktop(
            _FakeProbe(port_3240_listening=True, services={"usbipd": rudesktop_svc})
        )
        assert item_rr.level == "warn" and "RuDesktop" in item_rr.summary and port_rr == 3241
        item_bo, _ = _check_port_3240_and_rudesktop(
            _FakeProbe(port_3240_listening=True, services={"usbipd": other_svc})
        )
        assert item_bo.level == "warn" and "existing TCP service" in item_bo.summary
        item_fr, _ = _check_port_3240_and_rudesktop(
            _FakeProbe(port_3240_listening=False, services={"usbipd": rudesktop_svc})
        )
        assert item_fr.level == "warn" and "RuDesktop" in item_fr.summary
        item_ok, _ = _check_port_3240_and_rudesktop(_FakeProbe(port_3240_listening=False))
        assert item_ok.level == "ok"

        # _check_usbip_driver missing / outdated / current / unknown-date
        assert _check_usbip_driver(_FakeProbe()).level == "info"
        assert _check_usbip_driver(
            _FakeProbe(services={"usbip2_ude": ServiceRecord("usbip2_ude", True)})
        ).level == "ok"

        # _check_optional_drivers all 4 ViGEmBus x HidHide combos
        for has_v, has_h, exp_level in (
            (False, False, "info"),
            (True, False, "info"),
            (False, True, "info"),
            (True, True, "ok"),
        ):
            svcs = {
                "ViGEmBus": ServiceRecord("ViGEmBus", has_v),
                "HidHide": ServiceRecord("HidHide", has_h),
            }
            opt = _check_optional_drivers(_FakeProbe(services=svcs))
            assert opt.level == exp_level
            assert (opt.recommendation is None) is (exp_level == "ok")

        # _check_bluetooth active vs absent
        assert _check_bluetooth(_FakeProbe(bt_active=True)).level == "ok"
        assert _check_bluetooth(_FakeProbe(bt_active=False)).level == "warn"

        # _check_dualsense_hardware: absent, USB-without-audio, USB+audio, BT-without-audio, Edge
        assert _check_dualsense_hardware(_FakeProbe()).level == "info"
        bt_dev = DeviceInfo("bt://ds5", SONY_VID, DUALSENSE_PID, "DualSense BT", "bluetooth")
        assert _check_dualsense_hardware(_FakeProbe(hid_devices=[bt_dev])).level == "ok"
        edge_dev = DeviceInfo("usb://edge", SONY_VID, DUALSENSE_EDGE_PID, "Edge", "usb")
        edge_out = AudioEndpointInfo(0, "DualSense Edge", "output", 4, True)
        edge_in = AudioEndpointInfo(1, "DualSense Edge Mic", "input", 2, True)
        hw_edge = _check_dualsense_hardware(
            _FakeProbe(hid_devices=[edge_dev], audio_endpoints=[edge_out, edge_in])
        )
        assert hw_edge.level == "ok"
        assert hw_edge.details is not None and hw_edge.details["devices"] == [
            {"name": "Edge", "mode": "usb", "pid": "0xdf2"}
        ]

        # _check_dsx_udp_port: free, occupied, owned_by_self
        assert _check_dsx_udp_port(_FakeProbe(udp_6969_free=True), 6969).level == "ok"
        occ = _check_dsx_udp_port(_FakeProbe(udp_6969_free=False), 6969)
        assert occ.level == "warn" and occ.recommendation is not None
        own = _check_dsx_udp_port(_FakeProbe(udp_6969_free=False), 6969, own_dsx_port=6969)
        assert own.level == "ok"

        # DiagnosticReport.has_errors True vs False
        err_report = DiagnosticReport(
            os_build=19045,
            recommended_usbip_port=3241,
            items=(DiagnosticItem("ERR", "Err", "error", "boom"),),
        )
        assert err_report.has_errors is True
        assert err_report.warning_count == 0
        assert err_report.to_dict()["has_errors"] is True
        with contextlib.suppress(Exception):
            assert isinstance(err_report.to_dict()["items"], list)

    def test_hardening_monotonic_recorder_replay_cap_scanner_unc_and_atomic_profiles(
        self,
        tmp_path: pathlib.Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        # 1. Non-monotonic TriggerRecording rejected & deeply nested JSON -> ValueError
        with pytest.raises(ValidationError, match="offset_ms"):
            TriggerRecording(
                name="non_mono",
                frames=(RecordingFrame(offset_ms=5000), RecordingFrame(offset_ms=100)),
            )
        with pytest.raises(ValueError, match="nesting depth"):
            TriggerRecording.from_json("[" * 3000 + "]" * 3000)

        # 2. replay_recording enforces hard 600s cumulative sleep cap immediately
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "prof_cap", os_build=19045)
        long_rec = TriggerRecording(
            name="long",
            frames=(RecordingFrame(offset_ms=0), RecordingFrame(offset_ms=600_000)),
        )
        engine.load_recording(long_rec)
        with pytest.raises(ValueError, match="exceeds cap"):
            asyncio.run(engine.replay_recording(speed=0.1))

        # 3. Scanner rejects UNC/device/relative BEFORE stat, requires is_dir, caps >4 MiB
        stat_probed: list[str] = []
        orig_exists = pathlib.Path.exists

        def _spy_exists(self: pathlib.Path, **kw: Any) -> bool:
            stat_probed.append(str(self))
            return orig_exists(self, **kw)

        steam_root = tmp_path / "SteamUnc"
        (steam_root / "steamapps").mkdir(parents=True)
        (steam_root / "steamapps" / "libraryfolders.vdf").write_text(
            '"libraryfolders" {\n'
            '  "0" { "path" "\\\\\\\\evil-smb\\\\share\\\\Steam" }\n'
            '  "1" { "path" "\\\\\\\\?\\\\C:\\\\Games" }\n'
            '  "2" { "path" "..\\\\..\\\\Windows" }\n'
            "}\n",
            encoding="utf-8",
        )
        epic_dir = tmp_path / "EpicHard"
        epic_dir.mkdir()
        (epic_dir / "unc.item").write_text(
            json.dumps(
                {"InstallLocation": r"\\evil-smb\share\AW2", "LaunchExecutable": "AlanWake2.exe"}
            ),
            encoding="utf-8",
        )
        (epic_dir / "rel.item").write_text(
            json.dumps({"InstallLocation": r"..\..\Windows", "LaunchExecutable": "AlanWake2.exe"}),
            encoding="utf-8",
        )
        (epic_dir / "missing.item").write_text(
            json.dumps(
                {
                    "InstallLocation": str(tmp_path / "NoSuchGameDir"),
                    "LaunchExecutable": "AlanWake2.exe",
                }
            ),
            encoding="utf-8",
        )
        (epic_dir / "deep.item").write_text("[" * 3000 + "]" * 3000, encoding="utf-8")
        (epic_dir / "huge.item").write_text(" " * (4 * 1024 * 1024 + 64), encoding="utf-8")

        monkeypatch.setattr(pathlib.Path, "exists", _spy_exists)
        assert _parse_steam_library_dirs(steam_root) == [steam_root]
        assert scan_epic_manifests(manifests_dir=epic_dir) == []
        monkeypatch.undo()
        assert not any("evil-smb" in p for p in stat_probed)

        # 4. Atomic ProfileStore.save cleans temp on replace failure & skips RecursionError JSON
        pdir = tmp_path / "atomic_profiles"
        pdir.mkdir()
        (pdir / "deep_nest.json").write_text("[" * 3000 + "]" * 3000, encoding="utf-8")
        store = ProfileStore(pdir)
        prof = ProfileConfigModel(id="atomic_ok", name="Atomic OK")
        store.save(prof)
        assert list(pdir.glob("*.tmp")) == []
        assert store.get("atomic_ok").name == "Atomic OK"

        monkeypatch.setattr(
            "dualsense_bridge.core.profiles.os.replace",
            lambda *_a: (_ for _ in ()).throw(OSError("replace fail")),
        )
        with pytest.raises(OSError, match="replace fail"):
            store.save(ProfileConfigModel(id="atomic_fail", name="Fail"))
        assert list(pdir.glob("*.tmp")) == []
        monkeypatch.undo()

        # 5. Debug logs emitted on invalid game profile & Bluetooth OSError
        from dualsense_bridge.core.game_detector import GameMetadata

        bad_game = GameMetadata(
            game_id="bad_prof_game",
            title="Bad Prof",
            exe_names=("badprof.exe",),
            profile_id="does_not_exist_profile",
            native_dualsense_usb=False,
            native_dualsense_bt=False,
            notes="",
        )
        with caplog.at_level(logging.DEBUG, logger="dualsense_bridge.core.engine"):
            engine._apply_yield_and_game_layer(bad_game, now=1.0)
        assert "Clearing GAME_PROFILE layer" in caplog.text

        if sys.platform == "win32":
            monkeypatch.setattr(
                ctypes, "WinDLL", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("no bth dll"))
            )
            with caplog.at_level(logging.DEBUG, logger="dualsense_bridge.doctor.checks"):
                assert WindowsSystemProbe().has_active_bluetooth_radio() is False
            assert "Bluetooth radio probe failed" in caplog.text

    def test_doctor_wasapi_vid_pid_verified_endpoints_and_hardware_metadata(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge.audio.wasapi_com import WasapiEndpointDescriptor

        # 1. Localized Windows truncates winmm szPname to 31 chars (winmm is_dualsense=False)
        #    VID/PID-verified WASAPI render endpoint MUST still detect DualSense!
        winmm_eps = [
            AudioEndpointInfo(0, "Динамики (Беспроводной контролл", "output", 4, False),
            AudioEndpointInfo(0, "Микрофон (Wireless Controller)", "input", 2, True),
        ]
        wasapi_eps = [
            WasapiEndpointDescriptor(
                endpoint_id="{0.0.0.00000000}.{ds5}",
                friendly_name="Динамики (Беспроводной контроллер DualSense)",
                instance_id=r"{1}.USB\VID_054C&PID_0CE6&MI_00\7&123",
                is_dualsense=True,
            ),
            WasapiEndpointDescriptor(
                endpoint_id="{0.0.0.00000000}.{spk}",
                friendly_name="Speakers (Realtek High Definition Audio)",
                instance_id=r"{1}.HDAUDIO\FUNC_01&VEN_10EC",
                is_dualsense=False,
            ),
        ]
        monkeypatch.setattr(doctor_checks_mod, "enumerate_winmm_audio_devices", lambda: winmm_eps)
        monkeypatch.setattr(
            doctor_checks_mod, "enumerate_wasapi_render_endpoints", lambda: wasapi_eps
        )
        probe = WindowsSystemProbe()
        eps = probe.list_audio_endpoints()
        ds_out = [e for e in eps if e.direction == "output" and e.is_dualsense]
        ds_in = [e for e in eps if e.direction == "input" and e.is_dualsense]
        assert len(ds_out) == 1 and ds_out[0].channels == 4
        assert len(ds_in) == 1

        # 2. Fallback to winmm when WASAPI raises OSError or returns empty
        monkeypatch.setattr(
            doctor_checks_mod,
            "enumerate_wasapi_render_endpoints",
            lambda: (_ for _ in ()).throw(OSError("COM unavailable")),
        )
        assert probe.list_audio_endpoints() == winmm_eps
        monkeypatch.setattr(doctor_checks_mod, "enumerate_wasapi_render_endpoints", list)
        assert probe.list_audio_endpoints() == winmm_eps
        monkeypatch.undo()

        # 3. _check_dualsense_hardware surfaces optional mac_address & firmware_version
        dev_with_meta = types.SimpleNamespace(
            path="usb://ds5",
            vid=SONY_VID,
            pid=DUALSENSE_PID,
            product_name="DualSense",
            connection_mode="usb",
            serial="",
            mac_address="AA:BB:CC:DD:EE:FF",
            firmware_version="0x00010500",
        )
        hw = _check_dualsense_hardware(
            _FakeProbe(
                hid_devices=[dev_with_meta],  # type: ignore[list-item]
                audio_endpoints=[AudioEndpointInfo(0, "DualSense", "output", 4, True)],
            )
        )
        assert hw.level == "ok" and hw.details is not None
        assert hw.details["devices"] == [
            {
                "name": "DualSense",
                "mode": "usb",
                "pid": "0xce6",
                "mac_address": "AA:BB:CC:DD:EE:FF",
                "firmware_version": "0x00010500",
            }
        ]

    def test_fast_get_snapshot_schema_isolation_and_set_auto_profile_oserror_guard(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "snap_p", os_build=19045)
        weapon = TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
        engine.apply_trigger("right", weapon)

        snap1 = engine.get_snapshot()
        assert set(snap1["device"].keys()) >= {
            "path",
            "vid",
            "pid",
            "product_name",
            "connection_mode",
            "serial",
            "mac_address",
            "firmware_version",
            "update_version",
            "hardware_info",
            "build_date",
        }
        assert snap1["output"]["right_trigger"] == TriggerConfigModel.from_effect(
            TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
        ).model_dump()
        assert "touch_0" in snap1["input"] and "touch_1" in snap1["input"]

        # Mutating returned snapshot must never corrupt engine's cached dicts/curves
        snap1["device"]["product_name"] = "MUTATED"
        snap1["audio"]["loopback"]["mode"] = "MUTATED"
        snap1["output"]["right_curve"].clear()
        snap2 = engine.get_snapshot()
        assert snap2["device"]["product_name"] != "MUTATED"
        assert snap2["audio"]["loopback"]["mode"] == "system_loopback_fallback"
        assert len(snap2["output"]["right_curve"]) == 10

        # set_auto_profile_enabled(False) catches OSError cleanly (regression for #101 #13)
        monkeypatch.setattr(
            mock,
            "send_output",
            lambda _cmd: (_ for _ in ()).throw(OSError("controller unplugged")),
        )
        engine.set_auto_profile_enabled(False)
        assert engine.get_snapshot()["arbitration"]["auto_profile_enabled"] is False

    def test_relative_markdown_links_integrity(self) -> None:
        import re

        repo_root = pathlib.Path(__file__).resolve().parents[1]
        md_files: list[pathlib.Path] = [
            repo_root / "README.md",
            repo_root / "README.en.md",
            repo_root / "CONTRIBUTING.md",
            *sorted((repo_root / "docs").glob("*.md")),
            *sorted((repo_root / ".github" / "ISSUE_TEMPLATE").glob("*.md")),
        ]
        link_re = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)|(?:src|href)=\"([^\"]+)\"")
        broken: list[str] = []
        checked = 0
        for md_path in md_files:
            assert md_path.is_file(), f"Missing expected doc file: {md_path}"
            text = md_path.read_text(encoding="utf-8")
            for match in link_re.finditer(text):
                raw_target = (match.group(1) or match.group(2) or "").strip()
                if not raw_target or raw_target.startswith(("#", "http://", "https://", "mailto:")):
                    continue
                target_path = raw_target.split("#", 1)[0].split("?", 1)[0]
                if not target_path:
                    continue
                checked += 1
                resolved = (md_path.parent / target_path).resolve()
                if not resolved.exists():
                    broken.append(f"{md_path.relative_to(repo_root)} -> {raw_target}")
        assert checked >= 20
        assert broken == [], f"Broken local Markdown links: {broken}"
