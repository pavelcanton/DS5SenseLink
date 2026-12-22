"""Red-team DSX Legacy UDP v2/v3 protocol, latency & adversarial network/JSON stress tests."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import math
import socket
import struct
import sys
import time
import wave
from dataclasses import replace
from typing import Any

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.dsx_udp import (
    MAX_UDP_PACKET_BYTES,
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

# =============================================================================
# INDEPENDENT DSX LEGACY UDP v2/v3 WIRE JSON & WAV BUILDERS
# =============================================================================


def _make_engine(
    *, wire_mode: str = "usb", edge: bool = False
) -> tuple[DualSenseWorkbenchEngine, MockDualSenseTransport]:
    mock = MockDualSenseTransport(wire_mode="bluetooth" if wire_mode == "bluetooth" else "usb")
    if edge:
        mock._info = replace(
            mock.device_info, pid=DUALSENSE_EDGE_PID, connection_mode="bluetooth"
        )
    mock.open()
    engine = DualSenseWorkbenchEngine(mock, os_build=19045)
    return engine, mock


def encode_dsx_wire(
    instructions: list[dict[str, Any]], *, pascal_case: bool = False
) -> bytes:
    """Encode an independent DSX Legacy UDP JSON packet (v2 snake_case or C# PascalCase)."""
    if pascal_case:
        converted: list[dict[str, Any]] = []
        for inst in instructions:
            entry: dict[str, Any] = {"Type": inst["type"]}
            if "parameters" in inst:
                entry["Parameters"] = inst["parameters"]
            converted.append(entry)
        return json.dumps({"Instructions": converted}).encode("utf-8")
    return json.dumps({"instructions": instructions}).encode("utf-8")


def encode_pcm_wav_b64(
    *,
    num_frames: int = 64,
    channels: int = 2,
    sampwidth: int = 2,
    sample_rate: int = 48_000,
    tone_hz: float = 80.0,
) -> str:
    """Build a real RIFF/WAVE bass-band PCM payload and return its base64 encoding."""
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(sampwidth)
        wf.setframerate(sample_rate)
        omega = 2.0 * math.pi * tone_hz / sample_rate
        if sampwidth == 1:
            samples = bytearray()
            for i in range(num_frames):
                v = int(128 + 90 * math.sin(omega * i))
                samples.extend([v] * channels)
            wf.writeframes(bytes(samples))
        elif sampwidth == 2:
            vals: list[int] = []
            for i in range(num_frames):
                s = int(20_000 * math.sin(omega * i))
                vals.extend([s] * channels)
            wf.writeframes(struct.pack(f"<{len(vals)}h", *vals))
        else:
            raw24 = bytearray()
            for i in range(num_frames):
                s24 = struct.pack("<i", int(5_000_000 * math.sin(omega * i)))[:3]
                for _ in range(channels):
                    raw24.extend(s24)
            wf.writeframes(bytes(raw24))
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _build_raw_wav_header(
    *,
    riff_size: int,
    fmt_tag: int = 1,
    channels: int = 2,
    sample_rate: int = 48_000,
    bits_per_sample: int = 16,
    data_size: int = 0,
    data_body: bytes = b"",
) -> bytes:
    """Build a raw hand-crafted RIFF/WAVE binary for adversarial WAV header torture."""
    block_align = channels * (bits_per_sample // 8)
    byte_rate = sample_rate * block_align
    return (
        b"RIFF"
        + struct.pack("<I", riff_size)
        + b"WAVEfmt "
        + struct.pack(
            "<IHHIIHH",
            16,
            fmt_tag,
            channels,
            sample_rate,
            byte_rate,
            block_align,
            bits_per_sample,
        )
        + b"data"
        + struct.pack("<I", data_size)
        + data_body
    )


# =============================================================================
# 1. COMPLETE DSX WIRE PROTOCOL SPEC & OPCODE FIREWALL TESTS
# =============================================================================


@pytest.mark.unit
class TestDsxWireProtocolOracle:
    def test_all_19_trigger_modes_custom_opcodes_clamping_and_firewall(self) -> None:
        # Every defined DSX TriggerMode 0..18 encodes to a valid 11-byte hardware block
        for mode in DsxTriggerMode:
            params: list[Any] = [0x21, 2, 6] if mode == DsxTriggerMode.CUSTOM_TRIGGER_VALUE else [
                1, 6, 4, 7, 18, 3
            ]
            eff = translate_dsx_trigger(int(mode), params)
            wire = eff.encode(allow_unofficial=True)
            assert len(wire) == 11
            assert wire[0] not in DANGEROUS_TRIGGER_OPCODES
            assert wire[0] not in DEPRECATED_TRIGGER_OPCODES

        # Empty extra parameters use safe defaults without raising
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
            assert len(translate_dsx_trigger(int(mode), []).encode(allow_unofficial=True)) == 11

        # Out-of-range force/position values clamp cleanly into valid DualSense firmware ranges
        for extreme in ([-500, -500, -500, -500, -500, -500], [500, 500, 500, 500, 500, 500]):
            for mode in (
                DsxTriggerMode.RESISTANCE,
                DsxTriggerMode.BOW,
                DsxTriggerMode.GALLOPING,
                DsxTriggerMode.SEMI_AUTOMATIC_GUN,
                DsxTriggerMode.AUTOMATIC_GUN,
                DsxTriggerMode.MACHINE,
            ):
                eff_clamped = translate_dsx_trigger(int(mode), extreme)
                assert len(eff_clamped.encode(allow_unofficial=True)) == 11

        # CustomTriggerValue (Mode 12) for Paliverse enum + all allowed raw DualSense opcodes
        custom_expected = [
            ([], "off", TriggerOpcode.OFF),
            ([0], "off", TriggerOpcode.OFF),
            ([5, 2, 7, 4], "weapon", TriggerOpcode.WEAPON),
            ([0x21, 3, 7], "feedback", TriggerOpcode.FEEDBACK),
            ([0x22, 1, 5, 4, 6], "bow", TriggerOpcode.BOW),
            ([0x23, 1, 8, 2, 6, 12], "galloping", TriggerOpcode.GALLOPING),
            ([0x25, 2, 6, 7], "weapon", TriggerOpcode.WEAPON),
            ([0x26, 3, 6, 35], "vibration", TriggerOpcode.VIBRATION),
            ([0x27, 1, 7, 2, 6, 25, 4], "machine", TriggerOpcode.MACHINE),
        ]
        for extra, exp_mode, exp_opcode in custom_expected:
            eff = translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, extra)
            assert eff.mode == exp_mode
            assert eff.encode(allow_unofficial=True)[0] == exp_opcode

        # Strict Opcode Firewall: EVERY dangerous (0xFC-0xFE), deprecated (>16), unknown, OOB
        forbidden = (
            set(DANGEROUS_TRIGGER_OPCODES)
            | {0x11, 0x12, 0x20, 0x24, 0x28, 0x7F, 0xF6, 0xFA, 0xFB, 0xFF, -1, 256, 10**20}
        )
        for bad_op in sorted(forbidden):
            with pytest.raises(UnsafeTriggerOpcodeError):
                translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [bad_op, 1, 2, 3])

        # Unsupported TriggerMode raises ValueError
        for bad_mode in (-1, 19, 255):
            with pytest.raises(ValueError, match="Unsupported DSX TriggerMode"):
                translate_dsx_trigger(bad_mode, [])

    def test_every_instruction_type_0_through_11_snake_and_pascal_wire_formats(self) -> None:
        engine, mock = _make_engine()
        wav_b64 = encode_pcm_wav_b64(num_frames=32, channels=2, sampwidth=2)

        # Full batch exercising Types 0..11 in snake_case
        raw = encode_dsx_wire(
            [
                {"type": 0, "parameters": []},  # Invalid (no-op)
                {"type": 1, "parameters": [0, 1, 13, 2, 7]},  # Left Resistance
                {"type": 1, "parameters": [0, 2, 16, 2, 5, 8]},  # Right SemiAutoGun (Weapon)
                {"type": 2, "parameters": [0, 300, -10, 128]},  # RGB clamped -> (255, 0, 128)
                {"type": 3, "parameters": [0, True, False, True, False, True]},  # PlayerLED 0x15
                {"type": 4, "parameters": [0, 1, 255]},  # Left TriggerThreshold -> pos 9
                {"type": 5, "parameters": [0, 0]},  # MicLED 0 -> hardware MuteLedMode.ON
                {"type": 6, "parameters": [0, 3]},  # PlayerLEDNewRev 3 -> 0x1B (Four LEDs)
                {"type": 8, "parameters": [0, 210, 95]},  # RumbleUpdate
                {"type": 9, "parameters": [0, 140, 70]},  # HapticFeedback
                {"type": 10, "parameters": [0, wav_b64]},  # AudioPlayBase64
                {"type": 11, "parameters": [0]},  # GetControllerStatus
            ]
        )
        res = process_dsx_packet(raw, engine)
        # PROTO-002: Type 4 TriggerThreshold is explicitly reported as unsupported no-op
        assert res.applied_count == 10
        assert res.blocked_opcodes == 0
        assert len(res.errors) == 1 and "threshold" in res.errors[0].lower()
        assert res.status_reply is not None
        assert res.status_reply["Status"] == "Connected"
        assert res.status_reply["ActiveSource"] == "MOD_UDP"
        assert res.status_reply["Devices"][0]["DeviceType"] == "DUALSENSE"

        snap = engine.get_snapshot()
        assert snap["output"]["lightbar_rgb"] == [255, 0, 128]
        assert snap["output"]["mute_led"] == int(MuteLedMode.ON)
        assert snap["output"]["player_leds"] == 0x1B
        assert snap["output"]["motor_left"] == 210 and snap["output"]["motor_right"] == 95
        # PROTO-004: Type 4 TriggerThreshold does not clobber active Resistance (position=2)
        assert snap["output"]["left_trigger"]["mode"] == "feedback"
        assert snap["output"]["left_trigger"]["position"] == 2
        assert snap["output"]["right_trigger"]["mode"] == "weapon"
        last_wire = mock.sent_reports[-1].raw_bytes
        assert last_wire[11] == TriggerOpcode.WEAPON
        assert (last_wire[1] & 0x03) == 0x02 and (last_wire[39] & 0x04) == 0x04

        # C# PascalCase + RumbleUpdate(0, 0) stops spinning motors + blocked 0xFE in mixed batch
        pascal_raw = encode_dsx_wire(
            [
                {"type": 8, "parameters": [0, 0, 0]},
                {"type": 1, "parameters": [0, 2, 12, 0xFE, 0, 0]},  # Blocked!
                {"type": 9, "parameters": [0]},  # Haptic defaults (128, 128)
                {"type": 11, "parameters": None},  # C# null Parameters
            ],
            pascal_case=True,
        )
        res2 = process_dsx_packet(pascal_raw, engine)
        assert res2.applied_count == 3
        assert res2.blocked_opcodes == 1
        assert "0xFE" in res2.errors[0]
        assert engine.get_snapshot()["output"]["motor_left"] == 0
        stop_wire = mock.sent_reports[-1].raw_bytes
        # PROTO-001: explicit RumbleUpdate(0, 0) emits DualSense v2 zero-stop (0x02 + 0x04, 0, 0)
        assert (
            (stop_wire[1] & 0x03) == 0x02
            and (stop_wire[39] & 0x04) == 0x04
            and stop_wire[3] == 0
            and stop_wire[4] == 0
        )

        # Type 7 ResetToUserSettings clears MOD_UDP immediately
        res_rst = process_dsx_packet(
            encode_dsx_wire([{"type": 7, "parameters": [0]}], pascal_case=True), engine
        )
        assert res_rst.applied_count == 1
        assert engine.get_snapshot()["arbitration"]["active_source"] == "DEFAULT"

    def test_all_mic_led_player_led_threshold_trigger_id_and_device_status_variants(self) -> None:
        engine, _ = _make_engine()

        # MicLED enum: 0=On, 1=Pulse, 2=Off, unknown -> Off
        for dsx_val, expected in (
            (0, MuteLedMode.ON),
            (1, MuteLedMode.PULSE),
            (2, MuteLedMode.OFF),
            (42, MuteLedMode.OFF),
        ):
            r = process_dsx_packet(
                encode_dsx_wire([{"type": 5, "parameters": [0, dsx_val]}]), engine
            )
            assert r.applied_count == 1
            assert engine.get_snapshot()["output"]["mute_led"] == int(expected)

        # PlayerLEDNewRevision enum 0..5 + unknown -> 0x04
        led_patterns = (
            (0, 0x04),
            (1, 0x0A),
            (2, 0x15),
            (3, 0x1B),
            (4, 0x1F),
            (5, 0x00),
            (77, 0x04),
        )
        for idx, mask in led_patterns:
            r = process_dsx_packet(encode_dsx_wire([{"type": 6, "parameters": [0, idx]}]), engine)
            assert r.applied_count == 1
            assert engine.get_snapshot()["output"]["player_leds"] == mask

        # Invalid trigger IDs (0, 3, -1) rejected on both TriggerUpdate (1) and TriggerThreshold (4)
        for bad_trig in (0, 3, -1):
            r1 = process_dsx_packet(
                encode_dsx_wire([{"type": 1, "parameters": [0, bad_trig, 16, 2, 5, 7]}]), engine
            )
            r4 = process_dsx_packet(
                encode_dsx_wire([{"type": 4, "parameters": [0, bad_trig, 128]}]), engine
            )
            assert r1.applied_count == 0 and "Invalid DSX trigger id" in r1.errors[0]
            assert r4.applied_count == 0 and "Invalid DSX trigger id" in r4.errors[0]

        # DualSense Edge over Bluetooth + Disconnected controller status replies
        edge_engine, edge_mock = _make_engine(wire_mode="bluetooth", edge=True)
        r_edge = process_dsx_packet(encode_dsx_wire([{"type": 11, "parameters": [0]}]), edge_engine)
        assert r_edge.status_reply is not None
        assert r_edge.status_reply["Devices"][0]["DeviceType"] == "DUALSENSE_EDGE"
        assert r_edge.status_reply["Devices"][0]["ConnectionType"] == "BLUETOOTH"

        edge_mock.close()
        r_disc = process_dsx_packet(
            encode_dsx_wire([{"type": 11}], pascal_case=True), edge_engine
        )
        assert r_disc.status_reply is not None
        assert r_disc.status_reply["Status"] == "Disconnected"
        assert r_disc.status_reply["isControllerConnected"] is False
        assert r_disc.status_reply["Devices"] == []


# =============================================================================
# 2. LIVE EVENT-LOOP NON-BLOCKING LATENCY & BOUNDED AUDIO QUEUE ORACLE
# =============================================================================


@pytest.mark.integration
class TestDsxEventLoopLatencyOracle:
    def test_live_udp_36kb_wav_does_not_block_event_loop_and_bounds_workers(self) -> None:
        # Build real >36 KiB PCM WAV (9,600 stereo 16-bit frames = 38,444 raw bytes, ~51.3 KiB b64)
        large_wav_b64 = encode_pcm_wav_b64(num_frames=9_600, channels=2, sampwidth=2, tone_hz=80.0)
        raw_wav_bytes = base64.b64decode(large_wav_b64)
        assert len(raw_wav_bytes) >= 36_864
        pkt = encode_dsx_wire([{"type": 10, "parameters": [0, large_wav_b64]}], pascal_case=True)
        assert len(pkt) <= 65_507  # Fits inside single IPv4 UDP loopback datagram

        async def _run() -> tuple[float, int, float]:
            engine, _ = _make_engine()
            server = DsxUdpServer(engine, host="127.0.0.1", port=0)
            port = await server.start()
            baseline_tasks = len(asyncio.all_tasks())
            max_tick_lag_ms = 0.0
            max_extra_tasks = 0
            stop_canary = False

            async def _tick_canary() -> None:
                nonlocal max_tick_lag_ms, max_extra_tasks
                while not stop_canary:
                    t0 = time.perf_counter()
                    await asyncio.sleep(0.005)
                    lag_ms = (time.perf_counter() - t0 - 0.005) * 1000.0
                    if lag_ms > max_tick_lag_ms:
                        max_tick_lag_ms = lag_ms
                    extra = len(asyncio.all_tasks()) - baseline_tasks
                    if extra > max_extra_tasks:
                        max_extra_tasks = extra

            canary_task = asyncio.create_task(_tick_canary())
            try:
                client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    # Flood 12 consecutive 38KB WAV datagrams over live loopback UDP
                    t_send0 = time.perf_counter()
                    for _ in range(12):
                        client.sendto(pkt, ("127.0.0.1", port))
                        await asyncio.sleep(0.002)
                    send_elapsed_ms = (time.perf_counter() - t_send0) * 1000.0
                    mon = getattr(sys, "monitoring", None)
                    cov_active = sys.gettrace() is not None or (
                        mon is not None and mon.get_tool(mon.COVERAGE_ID) is not None
                    )
                    assert send_elapsed_ms < (1200.0 if cov_active else 500.0)

                    # Wait for coalesced background worker to finish processing DSP
                    for _ in range(80):
                        rms = engine.get_snapshot()["audio"]["vcm_rms"]
                        if rms[0] > 0.0 or rms[1] > 0.0:
                            break
                        await asyncio.sleep(0.01)
                finally:
                    client.close()

                # Trigger another burst and immediately stop() while audio worker is active!
                server.handle_datagram(pkt, ("127.0.0.1", 54321))
                vcm_rms = float(engine.get_snapshot()["audio"]["vcm_rms"][0])
                stop_canary = True
                await canary_task
            finally:
                stop_canary = True
                if not canary_task.done():
                    canary_task.cancel()
                await server.stop()
                assert server._audio_worker_task is None
                assert server.is_running is False
            return max_tick_lag_ms, max_extra_tasks, vcm_rms

        max_lag_ms, max_extra_tasks, vcm_rms = asyncio.run(_run())
        assert vcm_rms > 0.0
        # Event-loop must remain responsive (no synchronous 38KB WAV DSP blocking loop!)
        mon = getattr(sys, "monitoring", None)
        cov_active = sys.gettrace() is not None or (
            mon is not None and mon.get_tool(mon.COVERAGE_ID) is not None
        )
        assert max_lag_ms < (300.0 if cov_active else 150.0)
        # Bounded worker model: canary + at most 1 single coalesced audio worker task
        assert max_extra_tasks <= 2

        # Synchronous fallback (outside running event loop) still decodes Type 10 directly
        sync_eng, _ = _make_engine()
        sync_srv = DsxUdpServer(sync_eng, host="127.0.0.1", port=0)
        empty_audio = encode_dsx_wire([{"type": 10, "parameters": [0, "   "]}])
        sync_srv.handle_datagram(empty_audio, ("127.0.0.1", 55009))
        assert sync_srv.get_stats()["packets_rejected"] == 1

        small_pkt = encode_dsx_wire(
            [{"type": 10, "parameters": [0, encode_pcm_wav_b64(num_frames=512, tone_hz=80.0)]}]
        )
        sync_srv.handle_datagram(small_pkt, ("127.0.0.1", 55010))
        assert sync_eng.get_snapshot()["audio"]["vcm_rms"][0] > 0.0


# =============================================================================
# 3. ADVERSARIAL UDP, JSON, WAV & SECURITY TORTURE SUITE
# =============================================================================


@pytest.mark.unit
class TestDsxAdversarialTorture:
    def test_deeply_nested_json_invalid_utf8_empty_oversized_and_schema_bounds(self) -> None:
        engine, _ = _make_engine()

        # Empty envelopes accepted as clean 0-op packets
        for empty_ok in (b"{}", b'{"instructions": null}', b'{"Instructions": null}'):
            r_ok = process_dsx_packet(empty_ok, engine)
            assert r_ok.applied_count == 0 and r_ok.errors == ()

        # Adversarial payloads: deep nesting (500 AND 2500 -> RecursionError), bad UTF-8,
        # empty/truncated, non-object JSON, non-standard NaN/Inf, >64 instructions, >32 params
        adversarial = [
            b"",
            b"   ",
            b'{"instructions": [',
            b"\xff\xfe\x80\x00",
            b"[" * 500 + b"]" * 500,
            b"[" * 2500 + b"]" * 2500,
            b'{"instructions":' + b"[" * 2500 + b"]" * 2500 + b"}",
            b"[]",
            b"123",
            b'"raw-string"',
            b"null",
            b'{"instructions": "bad"}',
            b'{"Instructions": {}}',
            b'{"instructions": [99]}',
            encode_dsx_wire([{"type": -1, "parameters": []}]),
            encode_dsx_wire([{"type": 12, "parameters": []}]),
            encode_dsx_wire([{"type": 2, "parameters": [0] * 33}]),
            encode_dsx_wire([{"type": 0, "parameters": []}] * 65),
            b'{"instructions": [{"type": 2, "parameters": [0, NaN, 0, 0]}]}',
            b'{"instructions": [{"type": 2, "parameters": [0, Infinity, 0, 0]}]}',
            b'{"instructions": [{"type": 2, "parameters": [0, -Infinity, 0, 0]}]}',
            # Huge integer string exceeding Python 4300-digit conversion limit
            b'{"instructions": [{"type": 2, "parameters": [0, ' + b"9" * 4500 + b", 0, 0]}]}",
        ]
        for payload in adversarial:
            res = process_dsx_packet(payload, engine)
            assert res.applied_count == 0 and len(res.errors) == 1

        # Overflow IEEE floats (1e400 -> inf) and bad parameter types caught per-instruction
        for bad_param in (
            b'{"instructions": [{"type": 2, "parameters": [0, 1e400, 0, 0]}]}',
            b'{"instructions": [{"type": 2, "parameters": [0, -1e400, 0, 0]}]}',
            b'{"instructions": [{"type": 2, "parameters": [0, "nan-str", 0, 0]}]}',
            b'{"instructions": [{"type": 2, "parameters": [0, null, 0, 0]}]}',
            b'{"instructions": [{"type": 2, "parameters": [0, {}, 0, 0]}]}',
        ):
            res_p = process_dsx_packet(bad_param, engine)
            assert res_p.applied_count == 0 and len(res_p.errors) == 1

        # Exact 64 KiB - 1 (65,535B) accepted; 65,536B rejected
        prefix = b'{"instructions":[]}'
        exact_cap = prefix + b" " * (MAX_UDP_PACKET_BYTES - len(prefix))
        assert process_dsx_packet(exact_cap, engine).errors == ()
        over_cap = exact_cap + b" "
        assert "64 KiB" in process_dsx_packet(over_cap, engine).errors[0]

    def test_malformed_base64_wav_zip_bombs_and_corrupt_headers(self) -> None:
        engine, _ = _make_engine()

        # Malformed base64 & corrupt WAV headers MUST fail cleanly with ValueError -> error tuple
        bad_audio_b64 = [
            "",
            "   ",
            "!!!not-valid-base64!!!",
            base64.b64encode(b"RIFF\x10\x00\x00\x00WAVE").decode("ascii"),
            base64.b64encode(b"RIFF\x10\x00\x00\x00WAVEJUNK\xff\xff\xff\xff").decode("ascii"),
            base64.b64encode(
                _build_raw_wav_header(riff_size=36, channels=0, bits_per_sample=16)
            ).decode("ascii"),
            base64.b64encode(
                _build_raw_wav_header(riff_size=36, channels=2, bits_per_sample=0)
            ).decode("ascii"),
            base64.b64encode(
                _build_raw_wav_header(
                    riff_size=40, fmt_tag=6, bits_per_sample=8, data_size=4, data_body=b"\x00" * 4
                )
            ).decode("ascii"),
            base64.b64encode(
                _build_raw_wav_header(
                    riff_size=44, bits_per_sample=12, data_size=8, data_body=b"\x00" * 8
                )
            ).decode("ascii"),
            base64.b64encode(
                _build_raw_wav_header(
                    riff_size=52,
                    fmt_tag=3,
                    bits_per_sample=64,
                    data_size=16,
                    data_body=b"\x00" * 16,
                )
            ).decode("ascii"),
            base64.b64encode(
                _build_raw_wav_header(
                    riff_size=40,
                    fmt_tag=0xFFFE,
                    bits_per_sample=16,
                    data_size=4,
                    data_body=b"\x00" * 4,
                )
            ).decode("ascii"),
            base64.b64encode(
                _build_raw_wav_header(riff_size=40, sample_rate=0, data_size=4,
                                      data_body=b"\x00" * 4)
            ).decode("ascii"),
        ]
        for bad_b64 in bad_audio_b64:
            res = process_dsx_packet(
                encode_dsx_wire([{"type": 10, "parameters": [0, bad_b64]}]), engine
            )
            assert res.applied_count == 0 and len(res.errors) == 1

        # WAV zip-bomb: header claims 2 GiB / 4 GiB data chunk with 0 actual bytes -> MUST NOT OOM!
        for fake_size in (0x7FFF_FFFF, 0xFFFF_FFFF):
            bomb_raw = _build_raw_wav_header(
                riff_size=fake_size, channels=2, bits_per_sample=16, data_size=fake_size
            )
            bomb_b64 = base64.b64encode(bomb_raw).decode("ascii")
            res_bomb = process_dsx_packet(
                encode_dsx_wire([{"type": 10, "parameters": [0, bomb_b64]}]), engine
            )
            assert res_bomb.blocked_opcodes == 0  # Completed instantaneously without MemoryError

    def test_type10_accepts_valid_float32_int32_pcm_and_multichannel_wavs(self) -> None:
        """DSX Type 10 must decode & dispatch valid IEEE float32, 32-bit PCM, and 6ch WAVs."""
        num_frames = 512
        omega = 2.0 * math.pi * 80.0 / 48_000.0

        f32_samples = [
            v for i in range(num_frames) for v in (0.7 * math.sin(omega * i),) * 2
        ]
        f32_body = struct.pack(f"<{len(f32_samples)}f", *f32_samples)
        f32_wav = _build_raw_wav_header(
            riff_size=36 + len(f32_body),
            fmt_tag=3,
            channels=2,
            bits_per_sample=32,
            data_size=len(f32_body),
            data_body=f32_body,
        )

        i32_samples = [
            v
            for i in range(num_frames)
            for v in (int(1_500_000_000 * math.sin(omega * i)),) * 2
        ]
        i32_body = struct.pack(f"<{len(i32_samples)}i", *i32_samples)
        i32_wav = _build_raw_wav_header(
            riff_size=36 + len(i32_body),
            fmt_tag=1,
            channels=2,
            bits_per_sample=32,
            data_size=len(i32_body),
            data_body=i32_body,
        )

        ch6_samples = [
            v for i in range(num_frames) for v in (int(20_000 * math.sin(omega * i)),) * 6
        ]
        ch6_body = struct.pack(f"<{len(ch6_samples)}h", *ch6_samples)
        ch6_wav = _build_raw_wav_header(
            riff_size=36 + len(ch6_body),
            fmt_tag=1,
            channels=6,
            bits_per_sample=16,
            data_size=len(ch6_body),
            data_body=ch6_body,
        )

        for valid_wav in (f32_wav, i32_wav, ch6_wav):
            engine, _ = _make_engine()
            wav_b64 = base64.b64encode(valid_wav).decode("ascii")
            res = process_dsx_packet(
                encode_dsx_wire([{"type": 10, "parameters": [0, wav_b64]}]), engine
            )
            assert res.applied_count == 1
            assert res.blocked_opcodes == 0
            assert res.errors == ()
            vcm_rms = engine.get_snapshot()["audio"]["vcm_rms"]
            assert vcm_rms[0] > 0.0 and vcm_rms[1] > 0.0

    @allow_mock("WAIVER-004")
    def test_loopback_bind_validation_path_scrubbing_sendto_error_and_stats(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        engine, mock = _make_engine()
        for good_host in ("127.0.0.1", "localhost", "::1"):
            srv = DsxUdpServer(engine, host=good_host, port=0)
            assert srv.bound_port is None and not srv.is_running
            asyncio.run(srv.stop())

        for bad_host in ("0.0.0.0", "::", "192.168.1.10", "example.com"):
            with pytest.raises(ValueError, match="loopback"):
                DsxUdpServer(engine, host=bad_host, port=0)

        # HID OSError with Windows path scrubbed in both result.errors and recent_events
        def _hid_fault(_cmd: object) -> bytes:
            raise OSError(r"Write failed at C:\Example\App\device.hid")

        monkeypatch.setattr(mock, "send_output", _hid_fault)
        srv = DsxUdpServer(engine, host="127.0.0.1", port=0)
        rgb_pkt = encode_dsx_wire([{"type": 2, "parameters": [0, 10, 20, 30]}])
        assert srv.handle_datagram(rgb_pkt, ("127.0.0.1", 51000)) is None
        stats_err = srv.get_stats()
        assert stats_err["packets_received"] == 1 and stats_err["packets_rejected"] == 1
        err_text = stats_err["recent_events"][0]["errors"][0]
        assert "Example" not in err_text and "<path>" in err_text
        monkeypatch.undo()

        # _DsxDatagramProtocol handles sendto OSError cleanly without crashing
        proto = _DsxDatagramProtocol(srv)

        class _BrokenTransport:
            def __init__(self) -> None:
                self.calls = 0

            def sendto(self, _data: bytes, _addr: tuple[str, int]) -> None:
                self.calls += 1
                raise OSError("WSAENETUNREACH")

        broken = _BrokenTransport()
        proto.connection_made(broken)  # type: ignore[arg-type]
        status_pkt = encode_dsx_wire([{"type": 11, "parameters": [0]}])
        with caplog.at_level("WARNING"):
            proto.datagram_received(status_pkt, ("127.0.0.1", 51001))
        assert broken.calls == 1
        assert "Failed sending DSX UDP status reply" in caplog.text

        # Non-status packet skips sendto; recent_events caps strictly at 25
        proto.datagram_received(rgb_pkt, ("127.0.0.1", 51002))
        assert broken.calls == 1
        for i in range(30):
            srv.handle_datagram(rgb_pkt, ("127.0.0.1", 52000 + i))
        final_stats = srv.get_stats()
        assert final_stats["packets_received"] == 33
        assert len(final_stats["recent_events"]) == 25

    def test_live_udp_server_survives_deep_nesting_and_malformed_burst(self) -> None:
        async def _run() -> None:
            engine, _ = _make_engine()
            server = DsxUdpServer(engine, host="127.0.0.1", port=0)
            port = await server.start()
            assert server.bound_port == port and server.is_running
            try:
                client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                client.settimeout(1.0)
                try:
                    # Torture live server with deep nesting (500 & 2500), bad UTF-8, 1e400, 0xFE
                    client.sendto(b"[" * 500 + b"]" * 500, ("127.0.0.1", port))
                    client.sendto(b"[" * 2500 + b"]" * 2500, ("127.0.0.1", port))
                    client.sendto(b"\xff\xfe\x00", ("127.0.0.1", port))
                    client.sendto(
                        b'{"instructions":[{"type":2,"parameters":[0,1e400,0,0]}]}',
                        ("127.0.0.1", port),
                    )
                    client.sendto(
                        encode_dsx_wire([{"type": 1, "parameters": [0, 2, 12, 0xFE, 0, 0]}]),
                        ("127.0.0.1", port),
                    )
                    # Server MUST stay alive and answer a valid status query
                    client.sendto(
                        encode_dsx_wire([{"type": 11, "parameters": [0]}]), ("127.0.0.1", port)
                    )
                    await asyncio.sleep(0.08)
                    reply_raw, _ = client.recvfrom(4096)
                    reply = json.loads(reply_raw.decode("utf-8"))
                    assert reply["Status"] == "Connected"

                    stats = server.get_stats()
                    assert stats["packets_received"] == 6
                    assert stats["packets_rejected"] == 5
                    assert stats["blocked_opcodes"] == 1
                finally:
                    client.close()
            finally:
                await server.stop()
                await server.stop()
                assert server.bound_port is None and not server.is_running

        asyncio.run(_run())

    # -------------------------------------------------------------------------
    # RED-TEAM BUG ORACLES (STRICT FAILING TESTS FOR UNCOVERED SRC BUGS)
    # -------------------------------------------------------------------------

    def test_bug_non_loopback_peer_address_must_be_rejected(self) -> None:
        """REAL BUG ORACLE: handle_datagram() never verifies addr[0] is loopback.

        A datagram claiming a remote LAN/WAN peer IP must be rejected without mutating
        controller state or returning a status reply!
        """
        engine, _ = _make_engine()
        server = DsxUdpServer(engine, host="127.0.0.1", port=0)
        pkt = encode_dsx_wire(
            [
                {"type": 2, "parameters": [0, 255, 1, 2]},
                {"type": 11, "parameters": [0]},
            ]
        )
        reply = server.handle_datagram(pkt, ("192.168.1.50", 44444))
        assert reply is None
        assert engine.get_snapshot()["output"]["lightbar_rgb"] != [255, 1, 2]
        assert server.get_stats()["packets_rejected"] == 1

    def test_bug_out_of_range_controller_index_must_not_mutate_controller_0(self) -> None:
        """REAL BUG ORACLE: DSX Parameters[0] (controllerIndex) is completely ignored.

        Instructions addressed to controller -1 or 99 must be rejected, not applied to index 0!
        """
        engine, _ = _make_engine()
        for bad_ctrl in (-1, 1, 99, "bad_index"):
            pkt = encode_dsx_wire([{"type": 2, "parameters": [bad_ctrl, 250, 10, 20]}])
            res = process_dsx_packet(pkt, engine)
            assert res.applied_count == 0
            assert len(res.errors) == 1
            assert engine.get_snapshot()["output"]["lightbar_rgb"] != [250, 10, 20]

    def test_bug_type10_non_string_audio_parameter_must_be_rejected(self) -> None:
        """REAL BUG ORACLE: dsx_udp.py does `str(p[1])` for Type 10 AUDIO_PLAY_BASE64.

        JSON null/true/1234 coerce to 'None'/'True'/'1234' which are valid 4-char base64 strings!
        """
        engine, _ = _make_engine()
        for bad_val in (None, True, 1234):
            pkt = encode_dsx_wire([{"type": 10, "parameters": [0, bad_val]}])
            res = process_dsx_packet(pkt, engine)
            assert res.applied_count == 0
            assert len(res.errors) == 1

    def test_bug_async_type10_corrupt_audio_must_increment_packets_rejected(self) -> None:
        """REAL BUG ORACLE: _drain_base64_audio_worker catches corrupt base64/WAV at DEBUG
        without incrementing server.get_stats()['packets_rejected'].
        """
        async def _run() -> dict[str, Any]:
            engine, _ = _make_engine()
            server = DsxUdpServer(engine, host="127.0.0.1", port=0)
            await server.start()
            try:
                bad_pkt = encode_dsx_wire([{"type": 10, "parameters": [0, "!!!bad-base64!!!"]}])
                server.handle_datagram(bad_pkt, ("127.0.0.1", 55100))
                if server._audio_worker_task is not None:
                    await server._audio_worker_task
                return server.get_stats()
            finally:
                await server.stop()

        stats = asyncio.run(_run())
        assert stats["packets_received"] == 1
        assert stats["packets_rejected"] == 1

    def test_bug_double_start_must_be_idempotent_without_leaking_udp_socket(self) -> None:
        """REAL BUG ORACLE: Calling await server.start() twice overwrites self._transport
        and permanently leaks the first open UDP socket.
        """
        async def _run() -> None:
            engine, _ = _make_engine()
            server = DsxUdpServer(engine, host="127.0.0.1", port=0)
            port1 = await server.start()
            transport1 = server._transport
            try:
                port2 = await server.start()
                assert port2 == port1
                assert server._transport is transport1
            finally:
                if transport1 is not None and server._transport is not transport1:
                    transport1.close()
                await server.stop()

        asyncio.run(_run())


# =============================================================================
# 4. WAVE 2 ADVERSARIAL HARDENING ORACLES (A7..A16)
# =============================================================================


@pytest.mark.unit
class TestDsxW2HardeningOracles:
    """Hard oracles verifying Wave 2 lifecycle, concurrency, DoS, firewall & PII fixes."""

    @allow_mock("WAIVER-004")
    def test_a7_stop_yield_point_race_leaves_zero_orphan_audio_tasks(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        wav_b64 = encode_pcm_wav_b64(num_frames=32, tone_hz=80.0)
        pkt = encode_dsx_wire([{"type": 10, "parameters": [0, wav_b64]}])

        @allow_mock("WAIVER-004")
        async def _run() -> None:
            engine, _ = _make_engine()
            entered = asyncio.Event()
            release_cleanup = asyncio.Event()

            async def _stub_to_thread(_fn: Any, *_args: Any) -> None:
                entered.set()
                try:
                    await asyncio.sleep(5.0)
                finally:
                    # Simulate non-instant cancellation cleanup so stop() is suspended mid-await
                    await release_cleanup.wait()

            monkeypatch.setattr(asyncio, "to_thread", _stub_to_thread)
            srv = DsxUdpServer(engine, host="127.0.0.1", port=0)
            await srv.start()
            srv.handle_datagram(pkt, ("127.0.0.1", 51234))
            await asyncio.wait_for(entered.wait(), timeout=2.0)

            stop_task = asyncio.create_task(srv.stop())
            await asyncio.sleep(0.02)
            # Transport is ALREADY closed and enqueues during stop() MUST be rejected
            assert srv.is_running is False
            assert srv._stopping is True
            with pytest.raises(ValueError, match="stopping"):
                srv._enqueue_base64_audio(wav_b64)

            release_cleanup.set()
            await stop_task

            assert srv.is_running is False
            assert srv.bound_port is None
            assert srv._audio_worker_task is None
            assert srv._pending_audio_b64 is None
            assert srv._stopping is False

        asyncio.run(_run())

    def test_a8_thread_safety_concurrent_datagrams_stats_and_offloop_type10(self) -> None:
        import threading

        wav_b64 = encode_pcm_wav_b64(num_frames=128, tone_hz=80.0)
        rgb_pkt = encode_dsx_wire([{"type": 2, "parameters": [0, 10, 20, 30]}])
        audio_pkt = encode_dsx_wire([{"type": 10, "parameters": [0, wav_b64]}])

        async def _run() -> None:
            engine, _ = _make_engine()
            srv = DsxUdpServer(
                engine, host="127.0.0.1", port=0, max_packets_per_sec=10_000.0, burst_capacity=1000
            )
            await srv.start()
            errors: list[Exception] = []

            def _worker(tid: int) -> None:
                try:
                    for i in range(40):
                        pkt = audio_pkt if (i % 10 == 0) else rgb_pkt
                        srv.handle_datagram(pkt, ("127.0.0.1", 52000 + tid))
                        stats = srv.get_stats()
                        assert isinstance(stats["recent_events"], list)
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_worker, args=(t,)) for t in range(4)]
            for th in threads:
                th.start()
            for th in threads:
                th.join()
            await asyncio.sleep(0.05)
            await srv.stop()
            assert errors == []
            assert srv.get_stats()["packets_received"] == 160

        asyncio.run(_run())

    @allow_mock("WAIVER-004")
    def test_a9_dos_upfront_caps_coalescing_recent_errors_and_rate_limiter(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge.mods.dsx_udp import MAX_BASE64_AUDIO_CHARS, _normalize_dsx_json

        engine, _ = _make_engine()

        # Upfront length caps before iterating large instruction/parameter lists
        with pytest.raises(ValueError, match="maximum of 64"):
            _normalize_dsx_json({"instructions": [{}] * 21_800})
        with pytest.raises(ValueError, match="maximum of 32"):
            _normalize_dsx_json({"instructions": [{"type": 2, "parameters": [0] * 100}]})

        # NUL, UTF-16 surrogates, >256 non-Type-10 string, oversized/invalid Type 10 base64
        oversized_b64 = "A" * (MAX_BASE64_AUDIO_CHARS + 4)
        for bad_raw in (
            json.dumps({"instructions": [{"type": 0, "parameters": ["bad\x00str"]}]}).encode(),
            b'{"instructions": [{"type": 0, "parameters": ["\\ud800"]}]}',
            json.dumps({"instructions": [{"type": 0, "parameters": ["x" * 257]}]}).encode(),
            json.dumps({"instructions": [{"type": 10, "parameters": [0, oversized_b64]}]}).encode(),
            json.dumps({"instructions": [{"type": 10, "parameters": [0, "ABC"]}]}).encode(),
            json.dumps({"instructions": [{"type": 10, "parameters": [0, "A\u2603AA"]}]}).encode(),
        ):
            r = process_dsx_packet(bad_raw, engine)
            assert r.applied_count == 0 and len(r.errors) == 1

        # 64x Type 11 calls get_snapshot() EXACTLY ONCE; 64x Type 9 calls run_haptics_pipeline ONCE
        snap_calls = 0
        orig_snap = engine.get_snapshot

        def _count_snap() -> dict[str, Any]:
            nonlocal snap_calls
            snap_calls += 1
            return orig_snap()

        hap_calls: list[tuple[int, int]] = []
        orig_hap = engine.run_haptics_pipeline

        def _count_hap(
            frames: list[tuple[float, float]], *, rumble_left: int = 0, rumble_right: int = 0
        ) -> Any:
            hap_calls.append((rumble_left, rumble_right))
            return orig_hap(frames, rumble_left=rumble_left, rumble_right=rumble_right)

        monkeypatch.setattr(engine, "get_snapshot", _count_snap)
        monkeypatch.setattr(engine, "run_haptics_pipeline", _count_hap)

        burst_status = encode_dsx_wire([{"type": 11, "parameters": [0]}] * 64)
        res_st = process_dsx_packet(burst_status, engine)
        assert res_st.applied_count == 64 and res_st.status_reply is not None
        assert snap_calls == 1

        burst_hap = encode_dsx_wire(
            [{"type": 9, "parameters": [0, i, i + 1]} for i in range(64)]
        )
        res_hap = process_dsx_packet(burst_hap, engine)
        assert res_hap.applied_count == 64
        assert hap_calls == [(63, 64)]
        monkeypatch.undo()

        # _recent_events caps stored errors at 4 + (+N more), each <= 200 chars
        srv = DsxUdpServer(
            engine, host="127.0.0.1", port=0, max_packets_per_sec=10.0, burst_capacity=3
        )
        many_err_pkt = encode_dsx_wire([{"type": 1, "parameters": [0, 99, 0]}] * 10)
        srv.handle_datagram(many_err_pkt, ("127.0.0.1", 55001))
        stored_errs = srv.get_stats()["recent_events"][0]["errors"]
        assert len(stored_errs) == 5
        assert stored_errs[-1] == "(+6 more)"
        assert all(len(e) <= 200 for e in stored_errs[:-1])

        # Token-bucket rate limiter allows burst (2 remaining) then sheds excess
        ok_pkt = encode_dsx_wire([{"type": 2, "parameters": [0, 1, 2, 3]}])
        srv.handle_datagram(ok_pkt, ("127.0.0.1", 55002))
        srv.handle_datagram(ok_pkt, ("127.0.0.1", 55003))
        rej_before = srv.get_stats()["packets_rejected"]
        assert srv.handle_datagram(ok_pkt, ("127.0.0.1", 55004)) is None
        assert srv.get_stats()["packets_rejected"] == rej_before + 1

    @allow_mock("WAIVER-004")
    def test_a10_a16_strict_types_custom_opcode_firewall_and_0x21_zero_strength(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge.mods import _dsx_codec

        engine, _ = _make_engine()

        # Bool / string / float instruction types rejected
        for raw_bad_type in (
            b'{"instructions": [{"type": true, "parameters": [0]}]}',
            b'{"instructions": [{"type": "2", "parameters": [0, 1, 2, 3]}]}',
            b'{"instructions": [{"type": 2.0, "parameters": [0, 1, 2, 3]}]}',
        ):
            r = process_dsx_packet(raw_bad_type, engine)
            assert r.applied_count == 0 and len(r.errors) == 1

        # _as_int rejects bool, float, Arabic-Indic Unicode digits
        for raw_bad_param in (
            b'{"instructions": [{"type": 2, "parameters": [0, true, 0, 0]}]}',
            b'{"instructions": [{"type": 2, "parameters": [0, 33.9, 0, 0]}]}',
            json.dumps(
                {"instructions": [{"type": 2, "parameters": [0, "\u0662\u0665\u0665", 0, 0]}]}
            ).encode(),
        ):
            r = process_dsx_packet(raw_bad_param, engine)
            assert r.applied_count == 0 and len(r.errors) == 1

        # Type 3 PLAYER_LED accepts bool and int, rejects string/float
        r_led_ok = process_dsx_packet(
            encode_dsx_wire([{"type": 3, "parameters": [0, True, 0, 1, False, True]}]), engine
        )
        assert r_led_ok.applied_count == 1
        assert engine.get_snapshot()["output"]["player_leds"] == 0x15
        r_led_bad = process_dsx_packet(
            encode_dsx_wire([{"type": 3, "parameters": [0, "yes"]}]), engine
        )
        assert r_led_bad.applied_count == 0 and len(r_led_bad.errors) == 1

        # translate_dsx_trigger rejects bool/float mode
        with pytest.raises(ValueError, match="Unsupported DSX TriggerMode"):
            translate_dsx_trigger(True, [])
        with pytest.raises(ValueError, match="Unsupported DSX TriggerMode"):
            translate_dsx_trigger(1.5, [])  # type: ignore[arg-type]

        # Custom trigger opcode rejects bool/float/str with UnsafeTriggerOpcodeError
        for bad_op in (True, 33.9, "33"):
            with pytest.raises(UnsafeTriggerOpcodeError):
                translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [bad_op, 1, 5])

        # Fail-closed guard if validate_trigger_opcode somehow permitted an unknown opcode
        monkeypatch.setattr(_dsx_codec, "validate_trigger_opcode", lambda *_a, **_kw: None)
        with pytest.raises(UnsafeTriggerOpcodeError, match="Unhandled custom trigger opcode"):
            translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [0x99, 1, 2])
        monkeypatch.undo()

        # A16: Custom 0x21 allows strength=0 (not clamped to 1)
        eff_zero = translate_dsx_trigger(DsxTriggerMode.CUSTOM_TRIGGER_VALUE, [0x21, 2, 0])
        assert eff_zero.mode == "feedback" and eff_zero.strength == 0

    @allow_mock("WAIVER-004")
    def test_a11_a12_concurrent_start_protocol_callbacks_and_audio_worker_resilience(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        wav_b64 = encode_pcm_wav_b64(num_frames=64, tone_hz=80.0)

        @allow_mock("WAIVER-004")
        async def _run() -> None:
            engine, _ = _make_engine()
            srv = DsxUdpServer(engine, host="127.0.0.1", port=0)
            ports = await asyncio.gather(srv.start(), srv.start(), srv.start())
            assert len(set(ports)) == 1
            transport = srv._transport
            assert transport is not None and srv.is_running is True

            # External transport.close() flips is_running to False immediately
            transport.close()
            assert srv.is_running is False
            await srv.stop()

            # Protocol error_received (WinError 10054 at DEBUG, other OSError at WARNING)
            proto = _DsxDatagramProtocol(srv)
            with caplog.at_level("DEBUG"):
                proto.error_received(ConnectionResetError("peer reset"))
                proto.error_received(OSError(r"socket fault C:\Users\Alice\sock"))
            assert "transient peer reset" in caplog.text
            assert "Alice" not in caplog.text and "<path>" in caplog.text

            # connection_lost clears server transport state
            await srv.start()
            live_tr = srv._transport
            proto.connection_made(live_tr)
            proto.connection_lost(None)
            assert srv._transport is None and srv.is_running is False
            if live_tr is not None:
                live_tr.close()

            # A12: RuntimeError in audio worker increments packets_rejected & drains next payload
            await srv.start()
            calls = 0

            def _flaky_audio(_payload: str) -> None:
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise RuntimeError("DSP backend hiccup")

            monkeypatch.setattr(engine, "process_base64_haptic_audio", _flaky_audio)
            srv._enqueue_base64_audio(wav_b64)
            await asyncio.sleep(0.05)
            srv._enqueue_base64_audio(wav_b64)
            if srv._audio_worker_task is not None:
                await srv._audio_worker_task
            assert calls == 2
            assert srv.get_stats()["packets_rejected"] == 1
            await srv.stop()

        asyncio.run(_run())

    @allow_mock("WAIVER-004")
    def test_a13_a14_a15_ttl_port_3240_pii_free_status_and_ipv6_zone_scrubbing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge.mods.dsx_udp import _format_peer, _is_loopback_peer

        engine, _ = _make_engine()

        # A13: Port validation including strict rejection of port 3240 (RuDesktop/USB-IP)
        for bad_port in (-1, 65536, 3240, True, "6969"):
            with pytest.raises(ValueError):
                DsxUdpServer(engine, host="127.0.0.1", port=bad_port)  # type: ignore[arg-type]

        # A13 / QWF-03: ttl_seconds validation (0.0=sticky; negatives/NaN/inf rejected)
        assert DsxUdpServer(engine, host="127.0.0.1", port=0, ttl_seconds=0.0).ttl_seconds == 0.0
        for bad_ttl in (-5.0, float("nan"), float("inf"), True, 86_401.0):
            with pytest.raises(ValueError, match="ttl_seconds"):
                DsxUdpServer(engine, host="127.0.0.1", port=0, ttl_seconds=bad_ttl)
            with pytest.raises(ValueError, match="ttl_seconds"):
                process_dsx_packet(b"{}", engine, ttl_seconds=bad_ttl)

        # A14: Type 11 NEVER exposes hardware MAC/serial and survives partial snapshots
        monkeypatch.setattr(
            engine,
            "get_snapshot",
            lambda: {
                "connected": True,
                "device": {"mac_address": "AA:BB:CC:DD:EE:FF", "serial": "SN123456"},
            },
        )
        r_status = process_dsx_packet(encode_dsx_wire([{"type": 11, "parameters": [0]}]), engine)
        assert r_status.status_reply is not None
        assert r_status.status_reply["Devices"][0]["MacAddress"] == ""
        assert r_status.status_reply["BatteryLevel"] == 0
        monkeypatch.undo()

        # A15: _is_loopback_peer zone rules, CRLF/C1 scrubbing, IPv6 4-tuple formatting
        assert _is_loopback_peer("127.0.0.1") is True
        assert _is_loopback_peer("::1") is True
        assert _is_loopback_peer("::1%lo0") is True
        assert _is_loopback_peer("::ffff:127.0.0.1") is True
        for bad_peer in (
            "",
            "127.0.0.1%eth0",
            "127.0.0.1%evil\r\n",
            "::1%bad\r\n",
            "::1%" + "a" * 33,
            "192.168.1.50",
        ):
            assert _is_loopback_peer(bad_peer) is False

        assert _format_peer(("::1", 50385, 0, 0)) == "[::1]:50385"
        srv = DsxUdpServer(engine, host="127.0.0.1", port=0)
        srv.handle_datagram(b"{}", ("192.168.1.50\r\n\x85\u2028FAKE", 9999))
        ev = srv.get_stats()["recent_events"][0]
        assert "\r" not in ev["peer"] and "\n" not in ev["peer"] and "\x85" not in ev["peer"]
        assert "\u2028" not in ev["peer"] and "\r" not in ev["errors"][0]
        assert srv.handle_datagram(
            encode_dsx_wire([{"type": 11, "parameters": [0]}]), ("::1", 50385, 0, 0)
        ) is not None
        assert srv.get_stats()["recent_events"][0]["peer"] == "[::1]:50385"

    @allow_mock("WAIVER-004")
    def test_r3_a1_a2_a3_a4_a7_step3_debate_regressions(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        engine, _ = _make_engine()

        # R3-A1: Cross-event-loop reuse of a single DsxUdpServer instance succeeds cleanly
        reusable_srv = DsxUdpServer(engine, host="127.0.0.1", port=0)

        async def _cycle() -> int:
            ports = await asyncio.gather(reusable_srv.start(), reusable_srv.start())
            assert ports[0] == ports[1]
            await reusable_srv.stop()
            return ports[0]

        assert asyncio.run(_cycle()) > 0
        assert asyncio.run(_cycle()) > 0

        # R3-A2: Valid Type 11 followed by invalid Type 11 still produces status_reply
        mixed_status = encode_dsx_wire(
            [{"type": 11, "parameters": [0]}, {"type": 11, "parameters": [99]}]
        )
        res_st = process_dsx_packet(mixed_status, engine)
        assert res_st.applied_count == 1
        assert len(res_st.errors) == 1
        assert res_st.status_reply is not None
        assert res_st.status_reply["Status"] == "Connected"

        # R3-A3: Type 7 RESET_TO_USER_SETTINGS cancels prior pending Type 8/9 coalesced haptics
        hap_calls: list[tuple[int, int]] = []
        monkeypatch.setattr(
            engine,
            "run_haptics_pipeline",
            lambda _f, *, rumble_left=0, rumble_right=0: hap_calls.append(
                (rumble_left, rumble_right)
            ),
        )
        reset_pkt = encode_dsx_wire(
            [{"type": 8, "parameters": [0, 255, 255]}, {"type": 7, "parameters": [0]}]
        )
        res_rst = process_dsx_packet(reset_pkt, engine)
        assert res_rst.applied_count == 2 and res_rst.errors == ()
        assert hap_calls == []
        monkeypatch.undo()

        # R3-A4: Nested list/dict container params rejected upfront (depth >= 2 bypass closed)
        for bad_container in (
            json.dumps({"instructions": [{"type": 0, "parameters": [[["A" * 60000]]]}]}).encode(),
            b'{"instructions":[{"type":0,"parameters":[{"a":{"b":"\\ud800"}}]}]}',
            json.dumps({"instructions": [{"type": 0, "parameters": [[["a\x00b"]]]}]}).encode(),
            json.dumps({"instructions": [{"type": 0, "parameters": [[1, 2]]}]}).encode(),
        ):
            r_c = process_dsx_packet(bad_container, engine)
            assert r_c.applied_count == 0 and len(r_c.errors) == 1
            assert "scalar" in r_c.errors[0]

        # R3-A7: Non-dict snapshot & bool/None battery_percent safe; OSError logs scrubbed
        for weird_snap in (
            "not-a-dict",
            {"connected": True, "input": {"battery_percent": None}},
            {"connected": True, "input": {"battery_percent": True}},
        ):
            monkeypatch.setattr(engine, "get_snapshot", lambda s=weird_snap: s)
            r_w = process_dsx_packet(encode_dsx_wire([{"type": 11, "parameters": [0]}]), engine)
            assert r_w.status_reply is not None and r_w.status_reply["BatteryLevel"] == 0
        monkeypatch.undo()

        monkeypatch.setattr(
            engine,
            "run_haptics_pipeline",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError(r"HID C:\Users\Secret\dev.hid")),
        )
        with caplog.at_level("WARNING"):
            process_dsx_packet(encode_dsx_wire([{"type": 9, "parameters": [0, 50, 50]}]), engine)
        assert "Secret" not in caplog.text and "<path>" in caplog.text
        monkeypatch.undo()

        # R3-A7: Unexpected exception (struct.error) in audio worker caught, rejected, logged;
        # done failed task exception consumed cleanly during stop()
        wav_b64 = encode_pcm_wav_b64(num_frames=32, tone_hz=80.0)

        @allow_mock("WAIVER-004")
        async def _run_worker_exc() -> None:
            srv = DsxUdpServer(engine, host="127.0.0.1", port=0)
            await srv.start()
            monkeypatch.setattr(
                engine,
                "process_base64_haptic_audio",
                lambda _p: (_ for _ in ()).throw(struct.error("corrupt unpack")),
            )
            with caplog.at_level("WARNING"):
                srv._enqueue_base64_audio(wav_b64)
                if srv._audio_worker_task is not None:
                    await srv._audio_worker_task
            assert srv.get_stats()["packets_rejected"] == 1
            assert "Unexpected error in DSX Type 10 audio worker" in caplog.text

            # Done failed task in _audio_worker_task has its exception retrieved cleanly on stop()
            async def _boom() -> None:
                raise ZeroDivisionError("boom")

            bad_task = asyncio.create_task(_boom())
            await asyncio.sleep(0.01)
            srv._audio_worker_task = bad_task
            await srv.stop()
            assert srv._audio_worker_task is None

        asyncio.run(_run_worker_exc())
