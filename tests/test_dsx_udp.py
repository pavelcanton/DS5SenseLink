"""Unit & live localhost socket tests for DSX v2 + v3.1+ Legacy UDP 6969 bridge."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import socket
import struct
import wave
from dataclasses import replace

import pytest

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.dsx_udp import (
    MAX_UDP_PACKET_BYTES,
    DsxInstructionType,
    DsxTriggerMode,
    DsxUdpServer,
    _DsxDatagramProtocol,
    process_dsx_packet,
    translate_dsx_trigger,
)
from dualsense_bridge.protocol.constants import (
    DANGEROUS_TRIGGER_OPCODES,
    DEPRECATED_TRIGGER_OPCODES,
    DUALSENSE_EDGE_PID,
    MuteLedMode,
    TriggerOpcode,
)
from dualsense_bridge.protocol.triggers import UnsafeTriggerOpcodeError
from dualsense_bridge.transport.mock import MockDualSenseTransport


def _make_engine() -> tuple[DualSenseWorkbenchEngine, MockDualSenseTransport]:
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    engine = DualSenseWorkbenchEngine(mock, os_build=19045)
    return engine, mock


def _make_test_wav_b64() -> str:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(2)
        wf.setsampwidth(2)
        wf.setframerate(48_000)
        wf.writeframes(struct.pack("<16h", *([8000, -8000] * 8)))
    return base64.b64encode(buf.getvalue()).decode("ascii")


@pytest.mark.unit
class TestDsxUdpProtocol:
    def test_all_trigger_modes_and_opcode_firewall(self) -> None:
        assert translate_dsx_trigger(DsxTriggerMode.NORMAL, []).mode == "off"
        assert translate_dsx_trigger(DsxTriggerMode.RESISTANCE, [2, 6]).mode == "feedback"
        assert translate_dsx_trigger(DsxTriggerMode.BOW, [1, 6, 5, 7]).mode == "bow"
        assert translate_dsx_trigger(DsxTriggerMode.GALLOPING, [1, 8, 2, 5, 10]).mode == "galloping"
        assert translate_dsx_trigger(DsxTriggerMode.SEMI_AUTOMATIC_GUN, [2, 5, 7]).mode == "weapon"
        assert translate_dsx_trigger(DsxTriggerMode.AUTOMATIC_GUN, [2, 6, 30]).mode == "vibration"
        assert translate_dsx_trigger(DsxTriggerMode.MACHINE, [2, 8, 3, 7, 24, 3]).mode == "machine"
        assert (
            translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [0x25, 2, 6, 7]).mode
            == "weapon"
        )
        assert (
            translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [0x22, 1, 6, 5, 7]).mode
            == "bow"
        )
        assert (
            translate_dsx_trigger(
                DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [0x23, 1, 8, 2, 5, 10]
            ).mode
            == "galloping"
        )
        mach_custom = translate_dsx_trigger(
            DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [0x27, 0, 7, 2, 6, 20, 4]
        )
        assert mach_custom.mode == "machine" and mach_custom.position == 0

        # CRITICAL: Dangerous 0xFC-0xFE and deprecated 0x01/0x02 blocked via Custom mode!
        for bad_opcode in (0xFC, 0xFD, 0xFE, 0x01, 0x02, 0x06):
            with pytest.raises(UnsafeTriggerOpcodeError):
                translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [bad_opcode, 1, 2, 3])

    def test_all_instruction_types_0_through_11(self) -> None:
        engine, mock = _make_engine()
        packet = {
            "instructions": [
                {"type": int(DsxInstructionType.INVALID), "parameters": []},
                {
                    "type": int(DsxInstructionType.TRIGGER_UPDATE),
                    "parameters": [0, 2, int(DsxTriggerMode.SEMI_AUTOMATIC_GUN), 2, 5, 8],
                },
                {"type": int(DsxInstructionType.RGB_UPDATE), "parameters": [0, 128, 64, 255]},
                {"type": int(DsxInstructionType.PLAYER_LED), "parameters": [0, 1, 0, 1, 0, 1]},
                {"type": int(DsxInstructionType.TRIGGER_THRESHOLD), "parameters": [0, 1, 140]},
                {
                    "type": int(DsxInstructionType.MIC_LED),
                    "parameters": [0, 0],
                },  # DSX 0=On -> MuteLedMode.ON
                {
                    "type": int(DsxInstructionType.PLAYER_LED_NEW_REVISION),
                    "parameters": [0, 2],
                },  # Three LEDs = 0x15
                {"type": int(DsxInstructionType.RUMBLE_UPDATE), "parameters": [0, 180, 90]},
                {"type": int(DsxInstructionType.HAPTIC_FEEDBACK), "parameters": [0, 120, 80]},
                {
                    "type": int(DsxInstructionType.AUDIO_PLAY_BASE64),
                    "parameters": [0, _make_test_wav_b64()],
                },
                {"type": int(DsxInstructionType.GET_CONTROLLER_STATUS), "parameters": [0]},
            ]
        }
        res = process_dsx_packet(json.dumps(packet).encode("utf-8"), engine)
        assert res.applied_count == 10
        assert res.blocked_opcodes == 0
        assert res.errors == ()
        assert res.status_reply is not None
        assert res.status_reply["ActiveSource"] == "MOD_UDP"

        snap = engine.get_snapshot()
        assert snap["output"]["lightbar_rgb"] == [128, 64, 255]
        assert snap["output"]["mute_led"] == int(MuteLedMode.ON)
        assert snap["output"]["player_leds"] == 0x15
        assert snap["output"]["motor_left"] == 180
        # Verify last USB report respected rumble/haptics coexistence guard
        last_wire = mock.sent_reports[-1].raw_bytes
        assert (last_wire[1] & 0x03) == 0x03 and (last_wire[39] & 0x04) == 0x04
        assert last_wire[11] == TriggerOpcode.WEAPON

        # Type 7 resets MOD_UDP override immediately
        reset_res = process_dsx_packet(
            json.dumps({"instructions": [{"type": 7, "parameters": [0]}]}).encode("utf-8"),
            engine,
        )
        assert reset_res.applied_count == 1
        assert engine.get_snapshot()["arbitration"]["active_source"] == "DEFAULT"

    def test_firewall_and_malformed_packets_rejected_safely(self) -> None:
        engine, _ = _make_engine()
        bad_opcode_pkt = json.dumps(
            {"instructions": [{"type": 1, "parameters": [0, 2, 12, 0xFE, 1, 2]}]}
        ).encode("utf-8")
        res = process_dsx_packet(bad_opcode_pkt, engine)
        assert res.blocked_opcodes == 1 and res.applied_count == 0
        assert "0xFE" in res.errors[0]

        malformed = process_dsx_packet(b"{not-json", engine)
        assert malformed.applied_count == 0 and len(malformed.errors) == 1

        oversized = process_dsx_packet(b"x" * 70_000, engine)
        assert oversized.applied_count == 0 and "64 KiB" in oversized.errors[0]

    def test_pascal_case_dsx_json_rumble_stop_and_mixed_batch(self) -> None:
        engine, mock = _make_engine()
        # Real C# DSX game mods send PascalCase keys (Instructions/Type/Parameters)
        pascal_pkt = json.dumps(
            {
                "Instructions": [
                    {"Type": 2, "Parameters": [0, 10, 200, 30]},
                    {"Type": 8, "Parameters": [0, 220, 140]},
                    {"Type": 1, "Parameters": [0, 2, 12, 0xFE, 1, 2]},  # Blocked in same batch!
                    {"Type": 11, "Parameters": [0]},
                ]
            }
        ).encode("utf-8")
        res = process_dsx_packet(pascal_pkt, engine)
        assert res.applied_count == 3
        assert res.blocked_opcodes == 1
        assert res.status_reply is not None
        assert res.status_reply["isControllerConnected"] is True
        assert len(res.status_reply["Devices"]) == 1
        assert engine.get_snapshot()["output"]["motor_left"] == 220

        # Sending RUMBLE_UPDATE(0, 0) MUST actually stop the spinning motors!
        stop_pkt = json.dumps({"Instructions": [{"Type": 8, "Parameters": [0, 0, 0]}]}).encode(
            "utf-8"
        )
        res_stop = process_dsx_packet(stop_pkt, engine)
        assert res_stop.applied_count == 1
        assert engine.get_snapshot()["output"]["motor_left"] == 0
        assert engine.get_snapshot()["output"]["motor_right"] == 0
        stop_wire = mock.sent_reports[-1].raw_bytes
        assert (stop_wire[1] & 0x03) == 0x03
        assert stop_wire[3] == 0 and stop_wire[4] == 0

    def test_dsx_udp_rejects_non_loopback_host(self) -> None:
        engine, _ = _make_engine()
        with pytest.raises(ValueError, match="loopback"):
            DsxUdpServer(engine, host="0.0.0.0", port=0)

    def test_csharp_null_parameters_and_invalid_trigger_id_rejected(self) -> None:
        engine, _ = _make_engine()
        # C# JsonSerializer emits "Parameters": null when omitted on Type 11 / Type 7
        null_params_pkt = json.dumps(
            {"Instructions": [{"Type": 11, "Parameters": None}]}
        ).encode("utf-8")
        res = process_dsx_packet(null_params_pkt, engine)
        assert res.applied_count == 1
        assert res.errors == ()
        assert res.status_reply is not None and res.status_reply["Status"] == "Connected"

        # DSX Trigger.Invalid (0) must NOT silently overwrite R2
        bad_trig = json.dumps(
            {"Instructions": [{"Type": 1, "Parameters": [0, 0, 16, 2, 5, 7]}]}
        ).encode("utf-8")
        res_bad = process_dsx_packet(bad_trig, engine)
        assert res_bad.applied_count == 0
        assert len(res_bad.errors) == 1
        assert "Invalid DSX trigger id" in res_bad.errors[0]
        assert engine.get_snapshot()["output"]["right_trigger"]["mode"] == "off"

    def test_hid_oserror_caught_cleanly_in_dsx_udp(self, monkeypatch: pytest.MonkeyPatch) -> None:
        engine, mock = _make_engine()

        def _boom(_cmd: object) -> bytes:
            raise OSError("HID write failed (WinError 1167)")

        monkeypatch.setattr(mock, "send_output", _boom)
        pkt = json.dumps(
            {
                "Instructions": [
                    {"Type": 2, "Parameters": [0, 255, 0, 128]},
                    {"Type": 3, "Parameters": [0, True, False, True, False, False]},
                ]
            }
        ).encode("utf-8")
        res = process_dsx_packet(pkt, engine)
        assert res.applied_count == 0
        assert len(res.errors) == 2
        assert all("HID I/O error" in err for err in res.errors)

        server = DsxUdpServer(engine, host="127.0.0.1", port=0)
        reply = server.handle_datagram(pkt, ("127.0.0.1", 55555))
        assert reply is None
        stats = server.get_stats()
        assert stats["packets_received"] == 1
        assert stats["packets_rejected"] == 1


@pytest.mark.integration
def test_dsx_udp_rapid_burst_150_packets() -> None:
    async def _run() -> None:
        engine, _ = _make_engine()
        server = DsxUdpServer(engine, host="127.0.0.1", port=0)
        port = await server.start()
        try:
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                for i in range(150):
                    pkt = json.dumps(
                        {"Instructions": [{"Type": 2, "Parameters": [0, i % 256, 64, 128]}]}
                    ).encode("utf-8")
                    client.sendto(pkt, ("127.0.0.1", port))
                await asyncio.sleep(0.15)
                stats = server.get_stats()
                assert stats["packets_received"] == 150
                assert stats["packets_rejected"] == 0
            finally:
                client.close()
        finally:
            await server.stop()

    asyncio.run(_run())


@pytest.mark.integration
def test_dsx_udp_server_live_localhost_roundtrip() -> None:
    async def _run() -> None:
        engine, _ = _make_engine()
        server = DsxUdpServer(engine, host="127.0.0.1", port=0)
        port = await server.start()
        try:
            assert port > 0 and server.is_running
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client.settimeout(1.0)
            try:
                # 1. Send weapon trigger + status ping over real UDP
                pkt = json.dumps(
                    {
                        "instructions": [
                            {"type": 1, "parameters": [0, 2, 16, 2, 5, 7]},
                            {"type": 11, "parameters": [0]},
                        ]
                    }
                ).encode("utf-8")
                client.sendto(pkt, ("127.0.0.1", port))
                await asyncio.sleep(0.05)
                reply_bytes, _ = client.recvfrom(4096)
                reply = json.loads(reply_bytes.decode("utf-8"))
                assert reply["Status"] == "Connected"
                assert reply["ActiveSource"] == "MOD_UDP"

                # 2. Send blocked 0xFE opcode over real UDP -> counted in blocked_opcodes
                evil = json.dumps(
                    {"instructions": [{"type": 1, "parameters": [0, 2, 12, 0xFE, 0, 0]}]}
                ).encode("utf-8")
                client.sendto(evil, ("127.0.0.1", port))
                await asyncio.sleep(0.05)
                stats = server.get_stats()
                assert stats["packets_received"] == 2
                assert stats["blocked_opcodes"] == 1
            finally:
                client.close()
        finally:
            await server.stop()

    asyncio.run(_run())


@pytest.mark.unit
class TestDsxUdpTorture:
    def test_all_19_trigger_modes_and_custom_opcodes_and_firewall(self) -> None:
        # Every single DsxTriggerMode 0..18 produces a valid, encodable 11-byte TriggerEffect
        for mode in DsxTriggerMode:
            extra: list[object]
            if mode == DsxTriggerMode.CUSTOM_TRIGGER_VALUE:
                extra = [0x21, 2, 6]
            else:
                extra = [1, 6, 4, 7, 15, 3]
            eff = translate_dsx_trigger(int(mode), extra)
            block = eff.encode(allow_unofficial=True)
            assert len(block) == 11

        # Empty extra uses safe defaults for every parameterized mode
        for mode in (
            DsxTriggerMode.RESISTANCE,
            DsxTriggerMode.BOW,
            DsxTriggerMode.GALLOPING,
            DsxTriggerMode.SEMI_AUTOMATIC_GUN,
            DsxTriggerMode.AUTOMATIC_GUN,
            DsxTriggerMode.VIBRATE_TRIGGER,
            DsxTriggerMode.MACHINE,
            DsxTriggerMode.CUSTOM_TRIGGER_VALUE,
        ):
            eff_def = translate_dsx_trigger(int(mode), [])
            assert len(eff_def.encode(allow_unofficial=True)) == 11

        # Extreme out-of-range parameters are clamped safely without TriggerEffect ValueError
        for extreme in ([-999, -999, -999, -999, -999, -999], [999, 999, 999, 999, 999, 999]):
            for mode in (
                DsxTriggerMode.RESISTANCE,
                DsxTriggerMode.BOW,
                DsxTriggerMode.GALLOPING,
                DsxTriggerMode.SEMI_AUTOMATIC_GUN,
                DsxTriggerMode.AUTOMATIC_GUN,
                DsxTriggerMode.MACHINE,
            ):
                eff_cl = translate_dsx_trigger(int(mode), extreme)
                assert len(eff_cl.encode(allow_unofficial=True)) == 11

        # All 7 allowed custom opcodes via CUSTOM_TRIGGER_VALUE
        custom_cases = [
            ([], "off"),
            ([0x05], "off"),
            ([0x21, 3, 7], "feedback"),
            ([0x22, 1, 5, 4, 6], "bow"),
            ([0x23, 1, 8, 2, 6, 12], "galloping"),
            ([0x25, 2, 6, 7], "weapon"),
            ([0x26, 3, 6, 35], "vibration"),
            ([0x27, 1, 7, 2, 6, 25, 4], "machine"),
        ]
        for arr, expected_mode in custom_cases:
            eff_c = translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, arr)
            assert eff_c.mode == expected_mode
            assert len(eff_c.encode(allow_unofficial=True)) == 11

        # ALL dangerous, ALL deprecated, unknown, and out-of-range opcodes strictly rejected
        blocked_opcodes = (
            set(DANGEROUS_TRIGGER_OPCODES)
            | set(DEPRECATED_TRIGGER_OPCODES)
            | {0x00, 0x03, 0x20, 0x24, 0x28, 0x99, 0xFF, -1, 256}
        )
        for bad_op in sorted(blocked_opcodes):
            with pytest.raises(UnsafeTriggerOpcodeError):
                translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [bad_op, 1, 2, 3])

        # Unsupported DsxTriggerMode raises ValueError
        for bad_mode in (-1, 19, 999):
            with pytest.raises(ValueError, match="Unsupported DSX TriggerMode"):
                translate_dsx_trigger(bad_mode, [])

    def test_all_instructions_variants_leds_status_edge_and_disconnected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine, _ = _make_engine()

        # Left trigger update + left trigger threshold + all MIC_LED modes + all NEW_REV player LEDs
        mic_cases = (
            (0, MuteLedMode.ON),
            (1, MuteLedMode.PULSE),
            (2, MuteLedMode.OFF),
            (99, MuteLedMode.OFF),
        )
        for dsx_mic, expected_led in mic_cases:
            res = process_dsx_packet(
                json.dumps({"Instructions": [{"Type": 5, "Parameters": [0, dsx_mic]}]}).encode(),
                engine,
            )
            assert res.applied_count == 1
            assert engine.get_snapshot()["output"]["mute_led"] == int(expected_led)

        led_cases = (
            (0, 0x04),
            (1, 0x0A),
            (2, 0x15),
            (3, 0x1B),
            (4, 0x1F),
            (5, 0x00),
            (99, 0x04),
        )
        for idx, mask in led_cases:
            res = process_dsx_packet(
                json.dumps({"instructions": [{"type": 6, "parameters": [0, idx]}]}).encode(),
                engine,
            )
            assert res.applied_count == 1
            assert engine.get_snapshot()["output"]["player_leds"] == mask

        # Left trigger update + threshold boundaries + invalid trigger id on threshold
        pkt = json.dumps(
            {
                "Instructions": [
                    {"Type": 1, "Parameters": [0, 1, int(DsxTriggerMode.RIGID)]},
                    {"Type": 4, "Parameters": [0, 2, 255]},
                    {"Type": 4, "Parameters": [0, 0, 128]},  # Invalid trigger id 0
                    {"Type": 9, "Parameters": [0]},  # Haptic defaults (128, 128)
                    {"Type": 10, "Parameters": [0]},  # Empty base64 audio -> error caught
                    {"Type": 10, "Parameters": [0, "!!!not-base64!!!"]},
                ]
            }
        ).encode()
        res_mix = process_dsx_packet(pkt, engine)
        assert res_mix.applied_count == 3
        assert len(res_mix.errors) == 3

        # Status reply for DualSense Edge (PID 0x0DF2)
        edge_mock = MockDualSenseTransport(wire_mode="bluetooth")
        monkeypatch.setattr(
            edge_mock,
            "_info",
            replace(edge_mock.device_info, pid=DUALSENSE_EDGE_PID, connection_mode="bluetooth"),
        )
        edge_mock.open()
        edge_engine = DualSenseWorkbenchEngine(edge_mock, os_build=19045)
        res_edge = process_dsx_packet(
            json.dumps({"instructions": [{"type": 11, "parameters": None}]}).encode(),
            edge_engine,
        )
        assert res_edge.status_reply is not None
        assert res_edge.status_reply["Devices"][0]["DeviceType"] == "DUALSENSE_EDGE"
        assert res_edge.status_reply["Devices"][0]["ConnectionType"] == "BLUETOOTH"

        # Status reply when controller disconnected
        edge_mock.close()
        res_disc = process_dsx_packet(
            json.dumps({"Instructions": [{"Type": 11}]}).encode(),
            edge_engine,
        )
        assert res_disc.status_reply is not None
        assert res_disc.status_reply["Status"] == "Disconnected"
        assert res_disc.status_reply["isControllerConnected"] is False
        assert res_disc.status_reply["Devices"] == []

    def test_malformed_adversarial_packets_and_non_finite_float_regression(self) -> None:
        engine, _ = _make_engine()

        # Valid empty / missing instructions envelopes
        for raw_ok in (b"{}", b'{"instructions": null}', b'{"Instructions": null}'):
            res_ok = process_dsx_packet(raw_ok, engine)
            assert res_ok.applied_count == 0 and res_ok.errors == ()

        # Invalid encodings, non-dict roots, non-list instructions, non-dict items, schema bounds
        invalid_payloads = [
            b"\xff\xfe\x00",
            b"[]",
            b"123",
            b'"hello"',
            b"null",
            b'{"instructions": "not-a-list"}',
            b'{"Instructions": {}}',
            b'{"instructions": [42]}',
            json.dumps({"instructions": [{"type": -1, "parameters": []}]}).encode(),
            json.dumps({"instructions": [{"type": 12, "parameters": []}]}).encode(),
            json.dumps({"instructions": [{"type": 2, "parameters": [0] * 33}]}).encode(),
            json.dumps({"instructions": [{"type": 0, "parameters": []}] * 65}).encode(),
            # Non-standard JSON constants (Infinity / -Infinity / NaN) rejected cleanly!
            b'{"instructions": [{"type": 2, "parameters": [0, Infinity, 0, 0]}]}',
            b'{"instructions": [{"type": 2, "parameters": [0, -Infinity, 0, 0]}]}',
            b'{"instructions": [{"type": 2, "parameters": [0, NaN, 0, 0]}]}',
        ]
        for raw in invalid_payloads:
            res = process_dsx_packet(raw, engine)
            assert res.applied_count == 0 and len(res.errors) == 1

        # Regression: valid JSON overflow float 1e400 / -1e400 & bad param types never crash!
        for raw_param_err in (
            b'{"instructions": [{"type": 2, "parameters": [0, 1e400, 0, 0]}]}',
            b'{"instructions": [{"type": 2, "parameters": [0, -1e400, 0, 0]}]}',
            b'{"instructions": [{"type": 2, "parameters": [0, "bad", 0, 0]}]}',
            b'{"instructions": [{"type": 2, "parameters": [0, null, 0, 0]}]}',
            b'{"instructions": [{"type": 2, "parameters": [0, {}, 0, 0]}]}',
        ):
            res_p = process_dsx_packet(raw_param_err, engine)
            assert res_p.applied_count == 0 and len(res_p.errors) == 1

        # Exact 65_535 byte packet accepted vs 65_536 byte packet rejected
        prefix = b'{"instructions":[]}'
        exact_max = prefix + b" " * (MAX_UDP_PACKET_BYTES - len(prefix))
        assert len(exact_max) == MAX_UDP_PACKET_BYTES
        assert process_dsx_packet(exact_max, engine).errors == ()
        over_max = exact_max + b" "
        assert "64 KiB" in process_dsx_packet(over_max, engine).errors[0]

    def test_server_loopback_validation_sendto_oserror_and_recent_events_cap(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        engine, _ = _make_engine()
        for host in ("127.0.0.1", "localhost", "::1"):
            srv = DsxUdpServer(engine, host=host, port=0)
            assert srv.bound_port is None and not srv.is_running
            # stop() before start() is a clean no-op
            asyncio.run(srv.stop())

        for bad_host in ("0.0.0.0", "::", "192.168.1.10", "example.com"):
            with pytest.raises(ValueError, match="loopback"):
                DsxUdpServer(engine, host=bad_host, port=0)

        # _DsxDatagramProtocol handles sendto OSError cleanly without crashing
        server = DsxUdpServer(engine, host="127.0.0.1", port=0)
        proto = _DsxDatagramProtocol(server)

        class _BrokenTransport:
            def __init__(self) -> None:
                self.calls = 0

            def sendto(self, _data: bytes, _addr: tuple[str, int]) -> None:
                self.calls += 1
                raise OSError("network unreachable")

        broken = _BrokenTransport()
        proto.connection_made(broken)  # type: ignore[arg-type]
        status_pkt = json.dumps({"instructions": [{"type": 11, "parameters": [0]}]}).encode()
        with caplog.at_level("WARNING"):
            proto.datagram_received(status_pkt, ("127.0.0.1", 40000))
        assert broken.calls == 1
        assert "Failed sending DSX UDP status reply" in caplog.text

        # Non-status packet produces None reply (sendto not called)
        rgb_pkt = json.dumps({"instructions": [{"type": 2, "parameters": [0, 1, 2, 3]}]}).encode()
        proto.datagram_received(rgb_pkt, ("127.0.0.1", 40001))
        assert broken.calls == 1

        # recent_events deque caps at 25 entries
        for i in range(30):
            server.handle_datagram(rgb_pkt, ("127.0.0.1", 41000 + i))
        stats = server.get_stats()
        assert stats["packets_received"] == 32
        assert len(stats["recent_events"]) == 25

    def test_dsx_recursion_wav_crash_and_path_scrubbing_regressions(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine, mock = _make_engine()

        # 1. Deeply nested JSON (depth 3000 < 64 KiB) caught cleanly (no RecursionError crash)
        deep_pkt = b"[" * 3000 + b"]" * 3000
        res_deep = process_dsx_packet(deep_pkt, engine)
        assert res_deep.applied_count == 0 and len(res_deep.errors) == 1

        # 2. Crafted RIFF/WAVE sub-chunk in DSX Type 10 caught cleanly (no RuntimeError crash)
        wav_crash_pkt = (
            b'{"instructions":[{"type":10,"parameters":[0,"UklGRhAAAABXQVZFYWJjZP///38="]}]}'
        )
        res_wav = process_dsx_packet(wav_crash_pkt, engine)
        assert res_wav.applied_count == 0 and len(res_wav.errors) == 1
        assert "Invalid WAV audio payload" in res_wav.errors[0]

        # 3. Windows paths in HID OSError messages are scrubbed in errors & recent_events
        def _path_boom(_cmd: object) -> bytes:
            raise OSError(r"Write failed on C:\Users\Secret\device.hid")

        monkeypatch.setattr(mock, "send_output", _path_boom)
        srv = DsxUdpServer(engine, host="127.0.0.1", port=0)
        pkt = json.dumps({"instructions": [{"type": 2, "parameters": [0, 10, 20, 30]}]}).encode()
        srv.handle_datagram(pkt, ("127.0.0.1", 51234))
        ev_errors = srv.get_stats()["recent_events"][0]["errors"]
        assert len(ev_errors) == 1
        assert "Secret" not in ev_errors[0] and "<path>" in ev_errors[0]


@pytest.mark.integration
def test_dsx_udp_live_loopback_bound_port_and_overflow_resilience() -> None:
    async def _run() -> None:
        engine, _ = _make_engine()
        server = DsxUdpServer(engine, host="127.0.0.1", port=0)
        assert server.bound_port is None
        port = await server.start()
        assert server.bound_port == port and port > 0
        try:
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client.settimeout(1.0)
            try:
                # Send adversarial 1e400 float packet, then status query -> server stays alive!
                client.sendto(
                    b'{"instructions":[{"type":2,"parameters":[0,1e400,0,0]}]}',
                    ("127.0.0.1", port),
                )
                client.sendto(
                    json.dumps({"instructions": [{"type": 11, "parameters": [0]}]}).encode(),
                    ("127.0.0.1", port),
                )
                await asyncio.sleep(0.05)
                reply_bytes, _ = client.recvfrom(4096)
                reply = json.loads(reply_bytes.decode("utf-8"))
                assert reply["Status"] == "Connected"
                stats = server.get_stats()
                assert stats["packets_received"] == 2
                assert stats["packets_rejected"] == 1
            finally:
                client.close()
        finally:
            await server.stop()
            await server.stop()  # Idempotent second stop
            assert server.bound_port is None and not server.is_running

    asyncio.run(_run())


@pytest.mark.integration
def test_dsx_udp_server_offloads_type10_audio_off_event_loop_and_coalesces() -> None:
    import time

    def _make_large_u8_mono_wav_b64(num_samples: int = 32_000) -> str:
        buf = io.BytesIO()
        with wave.open(buf, "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(1)
            wf.setframerate(48_000)
            wf.writeframes(bytes([128 + ((i * 7) % 100 - 50) for i in range(num_samples)]))
        return base64.b64encode(buf.getvalue()).decode("ascii")

    async def _run() -> None:
        engine, _ = _make_engine()
        server = DsxUdpServer(engine, host="127.0.0.1", port=0)
        await server.start()
        try:
            large_b64 = _make_large_u8_mono_wav_b64(32_000)
            pkt = json.dumps(
                {"Instructions": [{"Type": 10, "Parameters": [0, large_b64]}]}
            ).encode("utf-8")
            assert len(pkt) <= MAX_UDP_PACKET_BYTES

            # Enqueue burst of 3 large Type 10 packets: handle_datagram MUST return in <20ms!
            t0 = time.perf_counter()
            for _ in range(3):
                server.handle_datagram(pkt, ("127.0.0.1", 55000))
            loop_block_ms = (time.perf_counter() - t0) * 1000.0
            assert loop_block_ms < 25.0

            # Wait for background worker to finish processing DSP
            for _ in range(50):
                rms = engine.get_snapshot()["audio"]["vcm_rms"]
                if rms[0] > 0.0 or rms[1] > 0.0:
                    break
                await asyncio.sleep(0.01)
            assert engine.get_snapshot()["audio"]["vcm_rms"][0] > 0.0

            # Malformed Type 10 payload over live server is caught cleanly inside worker
            bad_pkt = json.dumps(
                {"Instructions": [{"Type": 10, "Parameters": [0, "!!!bad-base64!!!"]}]}
            ).encode("utf-8")
            server.handle_datagram(bad_pkt, ("127.0.0.1", 55001))
            if server._audio_worker_task is not None:
                await server._audio_worker_task
            assert server.is_running is True

            # Empty Type 10 payload fails fast synchronously
            empty_pkt = json.dumps({"Instructions": [{"Type": 10, "Parameters": [0, ""]}]}).encode()
            server.handle_datagram(empty_pkt, ("127.0.0.1", 55002))
            assert server.get_stats()["packets_rejected"] >= 1

            # Stop while an audio worker task is in flight cancels cleanly
            server.handle_datagram(pkt, ("127.0.0.1", 55003))
        finally:
            await server.stop()
            assert server._audio_worker_task is None

    asyncio.run(_run())

    # Synchronous handle_datagram (no running event loop) processes Type 10 synchronously
    sync_eng, _ = _make_engine()
    sync_srv = DsxUdpServer(sync_eng, host="127.0.0.1", port=0)
    sync_pkt = json.dumps(
        {"Instructions": [{"Type": 10, "Parameters": [0, _make_test_wav_b64()]}]}
    ).encode("utf-8")
    sync_srv.handle_datagram(sync_pkt, ("127.0.0.1", 55004))
    assert sync_eng.get_snapshot()["audio"]["vcm_rms"][0] > 0.0
