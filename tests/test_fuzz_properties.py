# ruff: noqa: S311
"""Fast deterministic property-based fuzz suite (<1.5s) for backend invariants."""

from __future__ import annotations

import base64
import io
import json
import math
import pathlib
import random
import struct
import time
import zipfile
from typing import Any

import pytest
from pydantic import ValidationError

from dualsense_bridge.audio.dsp import ClickProofMicDsp, MicDspConfig
from dualsense_bridge.audio.haptics import (
    AudioToHapticsProcessor,
    HapticsConfig,
    encode_bt_haptics_tlv,
    resample_16_to_15,
)
from dualsense_bridge.audio.live_stream import resample_stereo_linear
from dualsense_bridge.audio.playback import decode_base64_audio
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.recorder import RecordingFrame, TriggerRecording
from dualsense_bridge.mods.catalog import validate_download_url
from dualsense_bridge.mods.downloader import scrub_windows_paths
from dualsense_bridge.mods.dsx_udp import process_dsx_packet
from dualsense_bridge.mods.installer import _BLOCKED_ZIP_EXTENSIONS, inspect_zip_members
from dualsense_bridge.protocol.constants import (
    ALLOWED_TRIGGER_OPCODES,
    BT_CRC_SEED_FEATURE_GET,
    BT_CRC_SEED_FEATURE_SET,
    BT_CRC_SEED_INPUT,
    BT_CRC_SEED_OUTPUT,
    DANGEROUS_TRIGGER_OPCODES,
    DEPRECATED_TRIGGER_OPCODES,
)
from dualsense_bridge.protocol.crc32 import append_bt_crc32, verify_bt_crc32
from dualsense_bridge.protocol.reports import (
    BtMicPacket,
    InputState,
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
    parse_bt_input_report,
    parse_usb_input_report,
)
from dualsense_bridge.protocol.triggers import (
    TriggerEffect,
    UnsafeTriggerOpcodeError,
    validate_trigger_opcode,
)
from dualsense_bridge.telemetry.models import TelemetryFrame, map_telemetry_to_output
from dualsense_bridge.telemetry.parsers import (
    F1TelemetryAssembler,
    parse_ac_evo_physics,
    parse_ac_physics,
    parse_beamng_outgauge,
    parse_forza_packet,
)
from dualsense_bridge.transport.mock import MockDualSenseTransport

_EDGE_FLOATS: tuple[float, ...] = (
    0.0,
    -0.0,
    1.0,
    -1.0,
    0.5,
    -0.5,
    1e-300,
    1e200,
    -1e200,
    1e308,
    -1e308,
    float("nan"),
    float("inf"),
    float("-inf"),
)


def _rand_float(rng: random.Random) -> float:
    if rng.random() < 0.35:
        return rng.choice(_EDGE_FLOATS)
    return rng.uniform(-2.0, 2.0)


def _make_zip(entries: dict[str, bytes]) -> zipfile.ZipFile:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    buf.seek(0)
    return zipfile.ZipFile(buf, "r")


@pytest.mark.unit
class TestProtocolAndTelemetryFuzzProperties:
    def test_trigger_opcode_firewall_and_crc32_single_bit_avalanche(self) -> None:
        # Exhaustive byte range 0..255 + out-of-range bounds
        for op in (-1, *range(256), 256):
            if op in ALLOWED_TRIGGER_OPCODES:
                validate_trigger_opcode(op, allow_unofficial=True)
            else:
                with pytest.raises(UnsafeTriggerOpcodeError):
                    validate_trigger_opcode(op, allow_unofficial=True)
        for bad in DANGEROUS_TRIGGER_OPCODES | DEPRECATED_TRIGGER_OPCODES:
            with pytest.raises(UnsafeTriggerOpcodeError):
                validate_trigger_opcode(bad, allow_unofficial=True)

        # Deterministic CRC-32 1-bit flip detection across all 4 BT seeds
        rng = random.Random(20261127)
        seeds = (
            BT_CRC_SEED_OUTPUT,
            BT_CRC_SEED_INPUT,
            BT_CRC_SEED_FEATURE_SET,
            BT_CRC_SEED_FEATURE_GET,
        )
        for i in range(120):
            seed = seeds[i % len(seeds)]
            payload = rng.randbytes(rng.randint(8, 138))
            framed = append_bt_crc32(payload, seed=seed)
            assert verify_bt_crc32(framed, seed=seed) is True
            flipped = bytearray(framed)
            byte_idx = rng.randrange(len(flipped))
            flipped[byte_idx] ^= 1 << rng.randrange(8)
            assert verify_bt_crc32(bytes(flipped), seed=seed) is False

        # Random input report buffers never raise uncaught errors
        for _ in range(120):
            usb_buf = rng.randbytes(64)
            if usb_buf[0] == 0x01:
                st = parse_usb_input_report(usb_buf)
                assert 0 <= st.lx <= 255 and 0 <= st.r2 <= 255
            else:
                with pytest.raises(ValueError):
                    parse_usb_input_report(usb_buf)
            bt_raw = bytearray(rng.randbytes(74))
            bt_raw[0] = 0x31
            bt_good = append_bt_crc32(bt_raw, seed=BT_CRC_SEED_INPUT)
            subtype = bt_raw[1] & 0x0F
            if subtype in (0x00, 0x01, 0x02):
                st_bt = parse_bt_input_report(bt_good, verify_crc=True)
                if isinstance(st_bt, InputState):
                    assert 0 <= st_bt.battery_percent <= 100
                else:
                    assert isinstance(st_bt, BtMicPacket) and st_bt.crc_valid is True
            else:
                with pytest.raises(ValueError, match="Unknown Bluetooth 0x31"):
                    parse_bt_input_report(bt_good, verify_crc=True)

    def test_telemetry_parsers_and_mapper_never_crash_or_emit_unsafe_wire(self) -> None:
        rng = random.Random(20261128)
        f1 = F1TelemetryAssembler()

        for _ in range(100):
            for size in (232, 311, 324, 331):
                frame = parse_forza_packet(rng.randbytes(size))
                assert frame is None or (
                    0.0 <= frame.throttle <= 1.0 and 0.0 <= frame.brake <= 1.0
                )
            f1_frame = f1.ingest(rng.randbytes(rng.choice((29, 130, 1352))))
            assert f1_frame is None or math.isfinite(f1_frame.speed_kmh)
            ac_frame = parse_ac_physics(rng.randbytes(rng.choice((256, 800))))
            assert ac_frame is None or (0.0 <= ac_frame.throttle <= 1.0)
            evo_frame = parse_ac_evo_physics(rng.randbytes(256))
            assert evo_frame is None or math.isfinite(evo_frame.speed_kmh)
            bng = parse_beamng_outgauge(rng.randbytes(96))
            assert bng is None or (0.0 <= bng.brake <= 1.0)

        # Direct extreme/NaN/Inf TelemetryFrame -> wire output stays safe & finite
        for _ in range(60):
            tf = TelemetryFrame(
                source=rng.choice(("forza", "f1", "ac_acc", "ac_evo", "beamng")),
                is_race_on=rng.choice((True, False)),
                speed_kmh=_rand_float(rng),
                rpm=_rand_float(rng),
                max_rpm=_rand_float(rng),
                gear=rng.randint(-5, 12),
                throttle=_rand_float(rng),
                brake=_rand_float(rng),
                brake_pressure=_rand_float(rng),
                abs_active=rng.choice((True, False)),
                tc_active=rng.choice((True, False)),
                handbrake=rng.choice((True, False)),
                shift_light=rng.choice((True, False)),
                wheel_slip_front=_rand_float(rng),
                wheel_slip_rear=_rand_float(rng),
                kerb_vibration=_rand_float(rng),
                abs_vibration=_rand_float(rng),
                impact_g=_rand_float(rng),
            )
            cmd = map_telemetry_to_output(tf)
            usb_wire = build_usb_output_report(cmd)
            bt_wire = build_bt_output_report(cmd)
            assert len(usb_wire) == 48 and len(bt_wire) == 78
            assert verify_bt_crc32(bt_wire, seed=BT_CRC_SEED_OUTPUT) is True


@pytest.mark.unit
class TestAudioAndModFuzzProperties:
    def test_audio_resamplers_dsp_haptics_and_wav_decoder_invariants(self) -> None:
        rng = random.Random(20261129)
        proc = AudioToHapticsProcessor(HapticsConfig())
        dsp_on = ClickProofMicDsp(MicDspConfig(enabled=True, lookahead_ms=0.0))
        dsp_off = ClickProofMicDsp(MicDspConfig(enabled=False))

        for _ in range(25):
            frames_512 = [(_rand_float(rng), _rand_float(rng)) for _ in range(512)]
            res15 = resample_16_to_15(frames_512)
            assert len(res15) == 480
            assert all(
                math.isfinite(lv) and math.isfinite(rv) and -1.0 <= lv <= 1.0 and -1.0 <= rv <= 1.0
                for lv, rv in res15
            )
            for src_r, dst_r in ((48_000, 48_000), (48_000, 44_100), (48_000, 96_000), (0, 48_000)):
                lin = resample_stereo_linear(frames_512[:32], src_r, dst_r)
                assert all(
                    math.isfinite(lv)
                    and math.isfinite(rv)
                    and -1.0 <= lv <= 1.0
                    and -1.0 <= rv <= 1.0
                    for lv, rv in lin
                )

            vcm = proc.process_to_vcm_stereo(frames_512)
            assert len(vcm) == 512
            assert all(math.isfinite(lv) and math.isfinite(rv) for lv, rv in vcm)
            assert len(encode_bt_haptics_tlv(vcm)) == 64

            mono = [_rand_float(rng) for _ in range(64)]
            out_on, tel_on = dsp_on.process(mono)
            out_off, tel_off = dsp_off.process(mono)
            assert all(math.isfinite(v) and -1.0 <= v <= 1.0 for v in out_on)
            assert all(math.isfinite(v) and -1.0 <= v <= 1.0 for v in out_off)
            assert math.isfinite(tel_on.input_rms_db) and math.isfinite(tel_off.input_rms_db)

        # Crafted/random RIFF/WAVE payloads only ever decode cleanly or raise ValueError
        for raw_wav in (
            b"RIFF\x10\x00\x00\x00WAVEabcd\xff\xff\xff\x7f",
            b"RIFF\x04\x00\x00\x00WAVE",
            *(
                b"RIFF" + struct.pack("<I", 20) + b"WAVE" + rng.randbytes(24)
                for _ in range(60)
            ),
        ):
            b64 = base64.b64encode(raw_wav).decode("ascii")
            try:
                buf = decode_base64_audio(b64)
                assert all(math.isfinite(a) and math.isfinite(b) for a, b in buf.stereo_frames)
            except ValueError:
                pass

    def test_dsx_udp_zip_collisions_url_allowlist_redos_and_monotonic_recorder(
        self, tmp_path: pathlib.Path
    ) -> None:
        rng = random.Random(20261130)
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "pf", os_build=19045)

        # DSX UDP adversarial JSON (RecursionError, Type 10 WAV crash, random bytes, firewall)
        adversarial_packets: list[bytes] = [
            b"[" * 3000 + b"]" * 3000,
            b'{"instructions":[{"type":10,"parameters":[0,"UklGRhAAAABXQVZFYWJjZP///38="]}]}',
            b'{"instructions":[{"type":1,"parameters":[0,2,12,254,1,2]}]}',
            *(rng.randbytes(rng.randint(1, 256)) for _ in range(60)),
        ]
        for pkt in adversarial_packets:
            res = process_dsx_packet(pkt, engine)
            assert isinstance(res.applied_count, int)

        # ZIP blocked extensions, illegal chars, and file/dir collisions
        for ext in sorted(_BLOCKED_ZIP_EXTENSIONS):
            with _make_zip({f"sub/mod{ext}": b"x"}) as zf, pytest.raises(ValueError):
                inspect_zip_members(zf, tmp_path)
        for bad_pair in (
            {"a": b"1", "a/b.ini": b"2"},
            {"a/b.ini": b"2", "A": b"1"},
            {"bad<name>.ini": b"1"},
        ):
            with _make_zip(bad_pair) as zf, pytest.raises(ValueError):
                inspect_zip_members(zf, tmp_path)

        # URL allowlist rejects non-HTTPS/evil hosts deterministically
        for bad_url in (
            "http://github.com/a/b",
            "https://github.com.evil.test/a/b",
            "https://user:pass@github.com/a/b",
            "https://127.0.0.1/a/b",
            "https://github.com:8443/a/b",
        ):
            with pytest.raises(ValueError):
                validate_download_url(bad_url, allow_nexus_api=True, allow_nexus_cdn=True)

        # Path scrubbing ReDoS guard: 16 KB pathological string completes in < 20 ms
        t0 = time.perf_counter()
        pathological = r"C:\a" + (" " * 16_000) + r"D:\Users\Secret\file.txt"
        scrubbed = scrub_windows_paths(pathological)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 20.0
        assert "Secret" not in scrubbed

        # Monotonic recording property across 50 random timelines
        for i in range(50):
            offsets = [rng.randint(0, 10_000) for _ in range(rng.randint(2, 12))]
            is_mono = all(offsets[j] >= offsets[j - 1] for j in range(1, len(offsets)))
            frames = tuple(RecordingFrame(offset_ms=o) for o in offsets)
            if is_mono:
                rec = TriggerRecording(name=f"r_{i}", frames=frames)
                assert TriggerRecording.from_json(rec.to_json()) == rec
            else:
                with pytest.raises(ValidationError):
                    TriggerRecording(name=f"r_{i}", frames=frames)

        # Quick sanity check on OutputCommand wire encoding with random valid triggers
        eff = TriggerEffect(mode="weapon", position=2, end_position=6, strength=7)
        assert len(build_usb_output_report(OutputCommand(right_trigger=eff))) == 48
        _: Any = json.loads(TriggerRecording(name="ok", frames=()).to_json())
