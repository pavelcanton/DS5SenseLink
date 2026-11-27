"""Unit & live localhost socket tests for DSX v2 + v3.1+ Legacy UDP 6969 bridge."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import socket
import struct
import wave

import pytest

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.dsx_udp import (
    DsxInstructionType,
    DsxTriggerMode,
    DsxUdpServer,
    process_dsx_packet,
    translate_dsx_trigger,
)
from dualsense_bridge.protocol.constants import MuteLedMode, TriggerOpcode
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
