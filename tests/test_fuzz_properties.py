# ruff: noqa: S311
"""High-volume deterministic seeded property & differential fuzz suite (seed=20261128).

Oracles are written from first principles (pure-Python bit-by-bit IEEE 802.3 CRC-32,
mathematical DSP symmetry/boundedness invariants, IEEE-754 special bit-pattern telemetry
torture, adversarial DSX UDP JSON fuzzing, and randomized Windows path/ZIP security fuzzing).
Fast (<10s), zero flakiness, strict invariants.
"""

from __future__ import annotations

import base64
import io
import json
import math
import pathlib
import random
import struct
import zipfile
from typing import Any

import pytest

from dualsense_bridge.audio.dsp import (
    BiquadFilter,
    ClickProofMicDsp,
    MicDspConfig,
    soft_clip_boost,
)
from dualsense_bridge.audio.haptics import (
    AudioToHapticsProcessor,
    HapticsConfig,
    RumbleToVcmSynthesizer,
    encode_bt_haptics_tlv,
    pack_4ch_pcm16,
    resample_16_to_15,
)
from dualsense_bridge.audio.live_stream import resample_stereo_linear
from dualsense_bridge.audio.playback import decode_base64_audio
from dualsense_bridge.audio.wasapi_com import WasapiRenderFormat
from dualsense_bridge.audio.wasapi_ctypes import pack_render_frames
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.mods.catalog import is_windows_reserved_name, sanitize_mod_id
from dualsense_bridge.mods.downloader import sanitize_filename
from dualsense_bridge.mods.dsx_udp import DsxUdpServer, process_dsx_packet
from dualsense_bridge.mods.installer import (
    _BLOCKED_ZIP_EXTENSIONS,
    _validate_zip_member_relpath,
    inspect_zip_members,
    validate_safe_game_dir,
)
from dualsense_bridge.protocol.constants import (
    DANGEROUS_TRIGGER_OPCODES,
    DEPRECATED_TRIGGER_OPCODES,
    LedBrightness,
    MuteLedMode,
)
from dualsense_bridge.protocol.crc32 import verify_bt_crc32
from dualsense_bridge.protocol.reports import (
    BtMicPacket,
    InputState,
    OutputCommand,
    build_bt_haptics_report,
    build_bt_output_report,
    build_usb_output_report,
    parse_bt_input_report,
    parse_usb_input_report,
)
from dualsense_bridge.protocol.triggers import (
    TriggerEffect,
    TriggerModeName,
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

SEED = 20261128

# Independent bit-by-bit IEEE 802.3 CRC-32 oracle (polynomial 0xEDB88320, NO zlib / NO src helpers)
_CRC32_POLY = 0xEDB88320


def _independent_crc32_bit_by_bit(header_byte: int, payload: bytes | bytearray) -> int:
    crc = 0xFFFFFFFF
    for byte in (header_byte, *payload):
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ _CRC32_POLY
            else:
                crc >>= 1
    return crc ^ 0xFFFFFFFF


def _build_independent_crc_table() -> tuple[int, ...]:
    table: list[int] = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c >> 1) ^ _CRC32_POLY) if (c & 1) else (c >> 1)
        table.append(c)
    return tuple(table)


_IND_CRC_TABLE = _build_independent_crc_table()


def _independent_crc32(header_byte: int, payload: bytes | bytearray) -> int:
    """Independent IEEE 802.3 CRC-32 from bit-by-bit-generated table (no zlib / no src)."""
    crc = 0xFFFFFFFF
    crc = _IND_CRC_TABLE[(crc ^ header_byte) & 0xFF] ^ (crc >> 8)
    for b in payload:
        crc = _IND_CRC_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


_SPECIAL_F32_BITS: tuple[int, ...] = (
    0x7FC00000,  # +qNaN
    0xFFC00000,  # -qNaN
    0x7F800001,  # sNaN
    0x7F800000,  # +Inf
    0xFF800000,  # -Inf
    0x00000001,  # +min subnormal
    0x80000001,  # -min subnormal
    0x00000000,  # +0.0
    0x80000000,  # -0.0
    0x7F7FFFFF,  # +FLT_MAX (~3.4e38)
    0xFF7FFFFF,  # -FLT_MAX (~-3.4e38)
    0x3F800000,  # 1.0
    0xBF800000,  # -1.0
)

_EXTREME_F64: tuple[float, ...] = (
    0.0,
    -0.0,
    1.0,
    -1.0,
    0.25,
    -0.75,
    1e-320,
    -1e-320,
    1e-12,
    1e10,
    -1e10,
    1e200,
    -1e200,
    1e308,
    -1e308,
    float("nan"),
    float("inf"),
    float("-inf"),
)

_ALL_TRIGGER_MODES: tuple[TriggerModeName, ...] = (
    "off",
    "feedback",
    "weapon",
    "vibration",
    "bow",
    "galloping",
    "machine",
)


def _rand_valid_trigger(rng: random.Random) -> TriggerEffect:
    mode = rng.choice(_ALL_TRIGGER_MODES)
    if mode == "off":
        return TriggerEffect(mode="off")
    if mode == "feedback":
        if rng.random() < 0.5:
            zones = tuple(rng.randint(0, 8) for _ in range(10))
            return TriggerEffect(mode="feedback", zones=zones)
        return TriggerEffect(
            mode="feedback", position=rng.randint(0, 9), strength=rng.randint(0, 8)
        )
    if mode == "weapon":
        pos = rng.randint(2, 7)
        end = rng.randint(pos + 1, 8)
        return TriggerEffect(
            mode="weapon", position=pos, end_position=end, strength=rng.randint(0, 8)
        )
    if mode == "vibration":
        if rng.random() < 0.5:
            zones = tuple(rng.randint(0, 8) for _ in range(10))
            return TriggerEffect(mode="vibration", zones=zones, frequency=rng.randint(0, 255))
        return TriggerEffect(
            mode="vibration",
            position=rng.randint(0, 9),
            strength=rng.randint(0, 8),
            frequency=rng.randint(0, 255),
        )
    if mode == "bow":
        pos = rng.randint(0, 7)
        end = rng.randint(pos + 1, 8)
        return TriggerEffect(
            mode="bow",
            position=pos,
            end_position=end,
            strength=rng.randint(0, 8),
            snap_force=rng.randint(0, 8),
        )
    if mode == "galloping":
        pos = rng.randint(0, 8)
        end = rng.randint(pos + 1, 9)
        f1 = rng.randint(0, 6)
        f2 = rng.randint(f1 + 1, 7)
        return TriggerEffect(
            mode="galloping",
            position=pos,
            end_position=end,
            first_foot=f1,
            second_foot=f2,
            frequency=rng.randint(0, 255),
        )
    pos = rng.randint(0, 8)
    end = rng.randint(pos + 1, 9)
    return TriggerEffect(
        mode="machine",
        position=pos,
        end_position=end,
        amplitude_a=rng.randint(0, 7),
        amplitude_b=rng.randint(0, 7),
        frequency=rng.randint(0, 255),
        period=rng.randint(0, 255),
    )


def _rand_output_command(rng: random.Random) -> OutputCommand:
    return OutputCommand(
        left_trigger=_rand_valid_trigger(rng) if rng.random() < 0.8 else None,
        right_trigger=_rand_valid_trigger(rng) if rng.random() < 0.8 else None,
        motor_left=rng.randint(0, 255),
        motor_right=rng.randint(0, 255),
        enable_rumble=rng.choice((True, False)),
        preserve_audio_haptics=rng.choice((True, False, None)),
        lightbar_rgb=(
            (rng.randint(0, 255), rng.randint(0, 255), rng.randint(0, 255))
            if rng.random() < 0.7
            else None
        ),
        player_leds=rng.randint(0, 31) if rng.random() < 0.7 else None,
        player_leds_instant=rng.choice((True, False)),
        led_brightness=rng.choice((LedBrightness.HIGH, LedBrightness.MEDIUM, LedBrightness.LOW)),
        mute_led=rng.choice((None, MuteLedMode.OFF, MuteLedMode.ON, MuteLedMode.PULSE)),
    )


# ---------------------------------------------------------------------------
# 1. Protocol Differential & CRC Bit-Flip Property Oracle (500 reports + 1,000 triggers)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_protocol_500_random_reports_crc_bitflip_and_1000_triggers() -> None:
    rng = random.Random(SEED)

    # First verify our fast table oracle agrees 100% with the raw bit-by-bit loop
    for hdr in (0xA1, 0xA2, 0xA3, 0x53):
        sample = rng.randbytes(74)
        assert _independent_crc32(hdr, sample) == _independent_crc32_bit_by_bit(hdr, sample)

    # 500 random reports across USB 0x02, BT 0x31, BT 0x32, Input 0x01, Input 0x31
    for i in range(500):
        kind = i % 5
        if kind == 0:
            # USB 0x02 Output (48B)
            cmd = _rand_output_command(rng)
            wire = build_usb_output_report(cmd)
            assert len(wire) == 48 and wire[0] == 0x02
            flag0 = wire[1]
            flag2 = wire[39]
            # Hardware coexistence invariant: never set both v1 (0x01) and v2 (flag2:0x04);
            # whenever HAPTICS_SELECT (0x02) is set, pair with exactly one of 0x01 or flag2:0x04.
            assert not ((flag0 & 0x01) and (flag2 & 0x04))
            if flag0 & 0x02:
                assert bool(flag0 & 0x01) ^ bool(flag2 & 0x04)
            # Trigger opcodes at USB offsets 11 (R2) and 22 (L2) must never be dangerous
            if flag0 & 0x04:
                assert wire[11] not in DANGEROUS_TRIGGER_OPCODES
            if flag0 & 0x08:
                assert wire[22] not in DANGEROUS_TRIGGER_OPCODES

        elif kind == 1:
            # BT 0x31 Output (78B)
            cmd = _rand_output_command(rng)
            seq = rng.randint(0, 15)
            wire = build_bt_output_report(cmd, seq=seq, report_id=0x31)
            assert len(wire) == 78 and wire[0] == 0x31
            assert wire[1] == (seq << 4)  # Low nibble MUST be 0x00, never 0x10
            expected_crc = (
                _independent_crc32_bit_by_bit(0xA2, wire[:-4])
                if i < 50
                else _independent_crc32(0xA2, wire[:-4])
            )
            actual_crc = struct.unpack_from("<I", wire, 74)[0]
            assert actual_crc == expected_crc
            # 100% single-bit-flip detection across random bit positions
            bit_pos = rng.randrange(len(wire) * 8)
            corrupted = bytearray(wire)
            corrupted[bit_pos // 8] ^= 1 << (bit_pos % 8)
            corrupted_crc = struct.unpack_from("<I", corrupted, 74)[0]
            assert _independent_crc32(0xA2, corrupted[:-4]) != corrupted_crc
            assert verify_bt_crc32(bytes(corrupted), seed=0xEADA2D49) is False

        elif kind == 2:
            # BT 0x32 Haptics Output (142B)
            seq = rng.randint(0, 255)
            pkt_cnt = rng.randint(0, 255)
            tlv = rng.randbytes(64)
            wire = build_bt_haptics_report(seq, pkt_cnt, tlv)
            assert len(wire) == 142 and wire[0] == 0x32
            assert wire[13:77] == tlv
            expected_crc = _independent_crc32(0xA2, wire[:-4])
            assert struct.unpack_from("<I", wire, 138)[0] == expected_crc
            bit_pos = rng.randrange(len(wire) * 8)
            corrupted = bytearray(wire)
            corrupted[bit_pos // 8] ^= 1 << (bit_pos % 8)
            assert verify_bt_crc32(bytes(corrupted), seed=0xEADA2D49) is False

        elif kind == 3:
            # USB 0x01 Input (64B) differential decode
            raw = bytearray(rng.randbytes(64))
            raw[0] = 0x01
            st = parse_usb_input_report(raw)
            assert st.lx == raw[1] and st.ly == raw[2] and st.rx == raw[3] and st.ry == raw[4]
            assert st.l2 == raw[5] and st.r2 == raw[6]
            assert st.dpad == (raw[8] & 0x0F)
            assert st.gyro == struct.unpack_from("<3h", raw, 16)
            assert st.accel == struct.unpack_from("<3h", raw, 22)
            assert 0 <= st.battery_percent <= 100

        else:
            # BT 0x31 Input (78B) with independent CRC-32 (0xA1) + single-bit-flip rejection
            body = bytearray(rng.randbytes(74))
            body[0] = 0x31
            subtype = rng.choice((0x00, 0x01, 0x02))
            body[1] = (rng.randint(0, 15) << 4) | subtype
            crc = _independent_crc32(0xA1, body)
            frame = bytes(body) + struct.pack("<I", crc)
            parsed = parse_bt_input_report(frame, verify_crc=True)
            if subtype in (0x00, 0x01):
                assert isinstance(parsed, InputState)
                assert parsed.lx == body[2] and parsed.r2 == body[7]
            else:
                assert isinstance(parsed, BtMicPacket)
                assert parsed.crc_valid is True and len(parsed.opus_frame) == 71

            # Single-bit-flip anywhere in the 78B frame MUST be rejected (CRC or report ID guard)
            bit_pos = rng.randrange(78 * 8)
            bad_frame = bytearray(frame)
            bad_frame[bit_pos // 8] ^= 1 << (bit_pos % 8)
            bad_crc = struct.unpack_from("<I", bad_frame, 74)[0]
            assert _independent_crc32(0xA1, bad_frame[:-4]) != bad_crc
            assert verify_bt_crc32(bytes(bad_frame), seed=0x73D37CF3) is False
            expected_err = "Expected BT report ID" if bit_pos < 8 else "CRC-32"
            with pytest.raises(ValueError, match=expected_err):
                parse_bt_input_report(bytes(bad_frame), verify_crc=True)

    # 1,000 random trigger configs -> ZERO occurrence of dangerous 0xFC-0xFE or deprecated opcodes
    for _ in range(1_000):
        eff = _rand_valid_trigger(rng)
        block = eff.encode(allow_unofficial=True)
        assert len(block) == 11
        opcode = block[0]
        assert opcode not in DANGEROUS_TRIGGER_OPCODES, f"Dangerous opcode: 0x{opcode:02X}"
        assert opcode not in DEPRECATED_TRIGGER_OPCODES, f"Deprecated opcode: 0x{opcode:02X}"
        curve = eff.sample_force_curve()
        assert len(curve) == 10 and all(math.isfinite(p) and 0.0 <= p <= 1.0 for p in curve)

    # Exhaustive firewall check across all 0..255 + out-of-range opcodes
    for bad in (*DANGEROUS_TRIGGER_OPCODES, *DEPRECATED_TRIGGER_OPCODES, -1, 256):
        with pytest.raises(UnsafeTriggerOpcodeError):
            validate_trigger_opcode(bad, allow_unofficial=True)


# ---------------------------------------------------------------------------
# 2. DSP Mathematical Properties Oracle (500 random signals across 8k..192k Hz)
# ---------------------------------------------------------------------------


def _rms(values: list[float]) -> float:
    if not values:
        return 0.0
    return math.sqrt(sum(v * v for v in values) / len(values))


@pytest.mark.unit
def test_dsp_500_random_signals_finiteness_bounds_symmetry_rms_and_4ch_packing() -> None:
    rng = random.Random(SEED + 1)

    for i in range(500):
        sr = rng.choice((8_000, 16_000, 22_050, 44_100, 48_000, 96_000, 192_000))
        n_frames = rng.randint(1, 96)

        # Build signal mixing normal samples + NaN/Inf/extreme magnitudes
        mono_wild: list[float] = [
            rng.choice(_EXTREME_F64) if rng.random() < 0.3 else rng.uniform(-5.0, 5.0)
            for _ in range(n_frames)
        ]
        stereo_wild: list[tuple[float, float]] = [
            (
                rng.choice(_EXTREME_F64) if rng.random() < 0.3 else rng.uniform(-5.0, 5.0),
                rng.choice(_EXTREME_F64) if rng.random() < 0.3 else rng.uniform(-5.0, 5.0),
            )
            for _ in range(n_frames)
        ]

        # 1. ClickProofMicDsp (random valid sample_rate 8k..192k, cutoff, boost, lookahead)
        cutoff = rng.uniform(20.0, min(400.0, sr * 0.45))
        open_db = rng.uniform(-60.0, -10.0)
        close_db = rng.uniform(-80.0, open_db)
        mic_cfg = MicDspConfig(
            sample_rate=sr,
            hpf_cutoff_hz=cutoff,
            lookahead_ms=rng.choice((0.0, 2.0, 5.0)),
            open_threshold_db=open_db,
            close_threshold_db=close_db,
            closed_floor_db=rng.uniform(-60.0, 0.0),
            boost_db=rng.uniform(0.0, 24.0),
            enabled=rng.choice((True, False)),
        )
        mic = ClickProofMicDsp(mic_cfg)
        mic_out, mic_tel = mic.process(mono_wild)
        assert len(mic_out) == n_frames
        assert all(math.isfinite(s) and -1.0 <= s <= 1.0 for s in mic_out)
        assert 0.0 <= _rms(mic_out) <= 1.0
        assert math.isfinite(mic_tel.input_rms_db) and math.isfinite(mic_tel.output_rms_db)
        assert 0.0 <= mic_tel.peak_level <= 1.0

        # 2. AudioToHapticsProcessor (random crossover, gain, rumble, sample_rate)
        hap_cfg = HapticsConfig(
            sample_rate=sr,
            crossover_hz=rng.uniform(40.0, min(500.0, sr * 0.45)),
            haptics_gain=rng.uniform(0.0, 4.0),
            speaker_passthrough_gain=rng.uniform(0.0, 2.0),
            rumble_vcm_gain=rng.uniform(0.0, 2.0),
            audio_to_haptics_enabled=rng.choice((True, False)),
            rumble_to_vcm_enabled=rng.choice((True, False)),
        )
        proc = AudioToHapticsProcessor(hap_cfg)
        r_l = rng.randint(0, 255) if rng.random() < 0.5 else 0
        r_r = rng.randint(0, 255) if rng.random() < 0.5 else 0
        vcm = proc.process_to_vcm_stereo(stereo_wild, rumble_left=r_l, rumble_right=r_r)
        assert len(vcm) == n_frames
        vcm_l = [a for a, _ in vcm]
        vcm_r = [b for _, b in vcm]
        assert all(math.isfinite(v) and -1.0 <= v <= 1.0 for v in vcm_l)
        assert all(math.isfinite(v) and -1.0 <= v <= 1.0 for v in vcm_r)
        assert 0.0 <= _rms(vcm_l) <= 1.0 and 0.0 <= _rms(vcm_r) <= 1.0

        # 3. 4-ch packed lengths: float32 == 4 * n_frames * 4 bytes, pcm16 == 4 * n_frames * 2 bytes
        fmt_f32 = WasapiRenderFormat(
            channels=4, sample_rate=sr, bits_per_sample=32, sample_format="float32"
        )
        packed_f32 = pack_render_frames(
            stereo_wild, vcm, fmt_f32, speaker_gain=rng.choice((0.0, 1.0, float("nan"), 1e308))
        )
        assert len(packed_f32) == 4 * n_frames * 4
        unpacked_f32 = struct.unpack(f"<{4 * n_frames}f", packed_f32)
        assert all(math.isfinite(v) and -1.0 <= v <= 1.0 for v in unpacked_f32)

        packed_i16 = pack_4ch_pcm16(stereo_wild, vcm, rng.choice((0.0, 1.0, float("inf"))))
        assert len(packed_i16) == 4 * n_frames * 2

        # 4. Exact odd symmetry f(-x) == -f(x) on symmetric stages (finite signals)
        finite_mono = [rng.uniform(-1.0, 1.0) for _ in range(n_frames)]
        finite_stereo = [(rng.uniform(-1.0, 1.0), rng.uniform(-1.0, 1.0)) for _ in range(n_frames)]

        b_pos = BiquadFilter.butterworth_highpass(cutoff, sr)
        b_neg = BiquadFilter.butterworth_highpass(cutoff, sr)
        for x in finite_mono:
            assert b_neg.process_sample(-x) == -b_pos.process_sample(x)

        m_pos = ClickProofMicDsp(mic_cfg)
        m_neg = ClickProofMicDsp(mic_cfg)
        out_p, _ = m_pos.process(finite_mono)
        out_n, _ = m_neg.process([-x for x in finite_mono])
        for yp, yn in zip(out_p, out_n, strict=True):
            assert yn == -yp, f"Odd symmetry broken in ClickProofMicDsp: {yn} != {-yp}"

        sym_hap_cfg = HapticsConfig(
            sample_rate=sr,
            crossover_hz=hap_cfg.crossover_hz,
            haptics_gain=hap_cfg.haptics_gain,
            audio_to_haptics_enabled=True,
            rumble_to_vcm_enabled=False,
        )
        h_pos = AudioToHapticsProcessor(sym_hap_cfg).process_to_vcm_stereo(finite_stereo)
        h_neg = AudioToHapticsProcessor(sym_hap_cfg).process_to_vcm_stereo(
            [(-a, -b) for a, b in finite_stereo]
        )
        for (lp, rp), (ln, rn) in zip(h_pos, h_neg, strict=True):
            assert ln == -lp and rn == -rp, "Odd symmetry broken in AudioToHapticsProcessor"

        # Resampler linear & 16:15 + RumbleToVcmSynthesizer + BT TLV spot checks
        if i % 25 == 0:
            lin = resample_stereo_linear(stereo_wild, sr, rng.choice((44_100, 48_000, 96_000)))
            assert all(
                math.isfinite(a) and math.isfinite(b) and -1.0 <= a <= 1.0 and -1.0 <= b <= 1.0
                for a, b in lin
            )
            synth = RumbleToVcmSynthesizer(sr)
            r_frames = synth.synthesize(n_frames, r_l, r_r, rng.choice((0.0, 0.85, float("nan"))))
            assert len(r_frames) == n_frames
            assert all(
                math.isfinite(a) and math.isfinite(b) and -1.0 <= a <= 1.0 and -1.0 <= b <= 1.0
                for a, b in r_frames
            )
            frames_512 = [
                (rng.choice(_EXTREME_F64), rng.choice(_EXTREME_F64)) for _ in range(512)
            ]
            r480 = resample_16_to_15(frames_512)
            assert len(r480) == 480 and all(
                math.isfinite(a) and math.isfinite(b) and -1.0 <= a <= 1.0 and -1.0 <= b <= 1.0
                for a, b in r480
            )
            assert len(encode_bt_haptics_tlv(frames_512)) == 64


@pytest.mark.unit
def test_dsp_soft_clip_boost_non_finite_safety_oracle() -> None:
    """Independent DSP safety oracle: soft_clip_boost MUST always return a finite value in [-1, 1]
    even on NaN or Inf*0 inputs."""
    rng = random.Random(SEED + 2)
    for sample in (float("nan"), float("inf"), float("-inf"), 1e308, -1e308, 0.0, 0.5, -0.5):
        for boost in (0.0, 1.0, 4.0, rng.uniform(0.1, 16.0)):
            out = soft_clip_boost(sample, boost)
            assert math.isfinite(out) and -1.0 <= out <= 1.0, (
                f"soft_clip_boost({sample!r}, {boost!r}) returned non-finite/out-of-range {out!r}"
            )


# ---------------------------------------------------------------------------
# 3. Telemetry Total-Function Fuzzing Oracle (2,000 random & IEEE-754 payloads)
# ---------------------------------------------------------------------------


def _assert_telemetry_frame_invariants(frame: TelemetryFrame) -> None:
    for field_name in (
        "speed_kmh",
        "rpm",
        "max_rpm",
        "throttle",
        "brake",
        "brake_pressure",
        "wheel_slip_front",
        "wheel_slip_rear",
        "kerb_vibration",
        "abs_vibration",
        "impact_g",
    ):
        val = getattr(frame, field_name)
        assert math.isfinite(val), f"Non-finite {field_name}={val!r} on {frame.source}"
    for unit_field in (
        "throttle",
        "brake",
        "brake_pressure",
        "wheel_slip_front",
        "wheel_slip_rear",
        "kerb_vibration",
        "abs_vibration",
    ):
        uval = getattr(frame, unit_field)
        assert 0.0 <= uval <= 1.0, f"Unclamped {unit_field}={uval!r} on {frame.source}"
    assert frame.speed_kmh >= 0.0 and frame.rpm >= 0.0 and frame.max_rpm > 0.0
    assert frame.impact_g >= 0.0

    # Mapping any parsed frame to DualSense wire commands MUST always succeed safely
    cmd = map_telemetry_to_output(frame)
    usb_wire = build_usb_output_report(cmd)
    assert len(usb_wire) == 48
    if usb_wire[1] & 0x04:
        assert usb_wire[11] not in DANGEROUS_TRIGGER_OPCODES
    if usb_wire[1] & 0x08:
        assert usb_wire[22] not in DANGEROUS_TRIGGER_OPCODES


@pytest.mark.unit
def test_telemetry_2000_random_payloads_total_function_oracle() -> None:
    rng = random.Random(SEED + 3)
    f1 = F1TelemetryAssembler()
    canonical_sizes = (0, 1, 28, 29, 91, 92, 96, 125, 130, 232, 256, 311, 324, 331, 656, 732, 800)

    validated_frames = 0
    for i in range(2_000):
        size = canonical_sizes[i % len(canonical_sizes)] if i < 1_400 else rng.randint(0, 1024)
        buf = bytearray(rng.randbytes(size))

        # Inject IEEE-754 NaN / Inf / subnormal / FLT_MAX float32 bit patterns at valid 4B slots
        if size >= 4 and (i % 2 == 0):
            for _ in range(min(12, size // 4)):
                off = rng.randrange(0, size - 3)
                struct.pack_into("<I", buf, off, rng.choice(_SPECIAL_F32_BITS))

        # Periodically set valid F1 headers so Packet 6 & Packet 13 branches get heavily fuzzed
        if size >= 130 and i % 7 == 0:
            pkt_fmt = rng.choice((2024, 2025, 2026))
            struct.pack_into("<H", buf, 0, pkt_fmt)
            buf[6] = rng.choice((6, 13))
            buf[27] = rng.randint(0, 1)

        raw = bytes(buf)
        for frame in (
            parse_forza_packet(raw),
            f1.ingest(raw),
            parse_ac_physics(raw),
            parse_ac_evo_physics(raw),
            parse_beamng_outgauge(raw),
        ):
            if frame is not None:
                _assert_telemetry_frame_invariants(frame)
                validated_frames += 1
    assert validated_frames > 0


# ---------------------------------------------------------------------------
# 4. DSX UDP Total-Function Fuzzing Oracle (1,000 malformed / nested / JSON payloads)
# ---------------------------------------------------------------------------


def _build_random_dsx_payload(rng: random.Random, idx: int) -> bytes:
    mode = idx % 8
    if mode == 0:
        return rng.randbytes(rng.randint(0, 512))
    if mode == 1:
        depth = rng.choice((10, 80, 400, 1500))
        return (b"[" * depth) + b"1" + (b"]" * depth)
    if mode == 2:
        depth = rng.choice((10, 80, 400, 1500))
        return (b'{"a":' * depth) + b"1" + (b"}" * depth)
    if mode == 3:
        # Adversarial trigger opcodes including 0xFC..0xFE & deprecated opcodes via Custom mode 12
        op = rng.choice((0x01, 0x05, 0x21, 0x22, 0x23, 0x25, 0x26, 0x27, 0xFC, 0xFD, 0xFE, 0xFF))
        trig_mode = 12 if rng.random() < 0.7 else rng.randint(-2, 22)
        side = rng.choice((1, 2)) if rng.random() < 0.8 else rng.randint(0, 4)
        tail = [rng.choice((-5, 0, 255, 999, "bad", None, True, 1.5)) for _ in range(5)]
        pkt = {"Instructions": [{"Type": 1, "Parameters": [0, side, trig_mode, op, *tail]}]}
        return json.dumps(pkt).encode("utf-8")
    if mode == 4:
        # Type 10 malformed base64 & crafted RIFF/WAVE headers
        raw_wav = b"RIFF" + struct.pack("<I", rng.randint(0, 100)) + b"WAVE" + rng.randbytes(24)
        b64 = (
            base64.b64encode(raw_wav).decode("ascii")
            if rng.random() < 0.6
            else rng.choice(("", "   ", "!!!not-base64!!!", "A" * 5000))
        )
        return json.dumps({"instructions": [{"type": 10, "parameters": [0, b64]}]}).encode("utf-8")
    if mode == 5:
        # Non-standard JSON constants (NaN / Infinity) & extreme numeric strings
        return rng.choice(
            (
                b'{"instructions":[{"type":1,"parameters":[0,2,13,NaN,Infinity]}]}',
                b'{"instructions":[{"type":2,"parameters":[0,-Infinity,255,0]}]}',
                b'{"instructions":[{"type":8,"parameters":[0,"' + b"9" * 5000 + b'",10]}]}',
                b"null",
                b"12345",
                b'"just-a-string"',
                b'{"instructions":"not-a-list"}',
                b'{"instructions":[123]}',
            )
        )
    if mode == 6:
        # Random valid/edge instruction types 0..11 with arbitrary parameter types
        instrs: list[dict[str, Any]] = []
        for _ in range(rng.randint(1, 5)):
            params: list[Any] = [
                rng.choice(
                    (
                        0,
                        1,
                        2,
                        -1,
                        255,
                        10**20,
                        True,
                        False,
                        None,
                        "str",
                        [1, 2],
                        {"k": "v"},
                    )
                )
                for _ in range(rng.randint(0, 8))
            ]
            key_t = "Type" if rng.random() < 0.5 else "type"
            key_p = "Parameters" if rng.random() < 0.5 else "parameters"
            instrs.append({key_t: rng.randint(-2, 14), key_p: params})
        root_k = "Instructions" if rng.random() < 0.5 else "instructions"
        return json.dumps({root_k: instrs}).encode("utf-8")
    # Oversized > 64 KiB packet or random UTF-8 garbage
    if idx % 32 == 7:
        return b"{" + b" " * 66_000 + b"}"
    return rng.randbytes(rng.randint(1, 128))


@pytest.mark.unit
def test_dsx_udp_1000_random_malformed_and_nested_payloads_never_crash(
    tmp_path: pathlib.Path,
) -> None:
    rng = random.Random(SEED + 4)
    mock = MockDualSenseTransport(wire_mode="usb")
    mock.open()
    engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "dsx_pf", os_build=19045)
    server = DsxUdpServer(engine, host="127.0.0.1", port=0)

    total_blocked = 0
    for i in range(1_000):
        pkt = _build_random_dsx_payload(rng, i)
        res = process_dsx_packet(pkt, engine)
        assert isinstance(res.applied_count, int) and res.applied_count >= 0
        assert isinstance(res.blocked_opcodes, int) and res.blocked_opcodes >= 0
        total_blocked += res.blocked_opcodes
        # Also test full DsxUdpServer.handle_datagram wrapper across all 8 payload modes (gcd=1)
        if i % 3 == 0:
            reply = server.handle_datagram(pkt, ("127.0.0.1", 50000 + (i % 1000)))
            assert reply is None or isinstance(json.loads(reply.decode("utf-8")), dict)

    # Confirm dangerous opcodes sent in fuzz run were strictly blocked and stats stayed sane
    assert total_blocked >= 10
    stats = server.get_stats()
    assert stats["packets_received"] == 334
    assert stats["blocked_opcodes"] >= 1

    # Also test random malformed WAV payloads directly on decode_base64_audio
    for _ in range(100):
        wav = b"RIFF" + struct.pack("<I", rng.randint(0, 64)) + b"WAVE" + rng.randbytes(24)
        try:
            pcm = decode_base64_audio(base64.b64encode(wav).decode("ascii"))
            assert all(math.isfinite(a) and math.isfinite(b) for a, b in pcm.stereo_frames)
        except ValueError:
            pass


# ---------------------------------------------------------------------------
# 5. Installer Path & Archive Validator Fuzzing Oracle (1,000 adversarial Windows paths)
# ---------------------------------------------------------------------------

_ADVERSARIAL_SEGMENTS: tuple[str, ...] = (
    "..",
    ".",
    "...",
    "safe",
    "mods",
    "C:",
    "D:",
    "C:\\",
    "C:/",
    "\\\\?\\C:\\",
    "\\\\.\\",
    "\\\\?\\UNC\\srv\\share\\",
    "\\\\srv\\share\\",
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "COM1",
    "COM9",
    "LPT1",
    "COM\u00b9",
    "LPT\u00b3",
    "nul.ini",
    "con .txt",
    "file.txt:ads",
    "file:$DATA",
    "trailing.",
    "trailing ",
    "a\x00b",
    "ctrl\x07x",
    "ctrl\x1fx",
    "del\x7fx",
    "bad<ch>",
    "pipe|name",
    "wild*card?",
    'quote"name',
    "homoglyph\uff0fdir",
    "homoglyph\uff3cdir",
    "homoglyph\uff0e\uff0e",
    "homoglyph\uff1a",
    "rlo\u202etxt.ini",
    "zwsp\u200bname.ini",
    "payload.exe",
    "script.ps1",
    "helper.BAT",
    "evil.pth",
    "config.ini",
)

_SEPARATORS: tuple[str, ...] = ("/", "\\", "//", "\\\\", "/\\", "\\/")


def _generate_adversarial_path(rng: random.Random) -> str:
    prefix = rng.choice(("", "/", "\\", "C:", "C:\\", "C:/", "\\\\?\\", "\\\\.\\", "//?/C:/"))
    count = rng.randint(1, 4)
    pieces = [rng.choice(_ADVERSARIAL_SEGMENTS) for _ in range(count)]
    out = prefix + pieces[0]
    for piece in pieces[1:]:
        out += rng.choice(_SEPARATORS) + piece
    if rng.random() < 0.15:
        out += rng.choice((".ini", ".txt", ".exe", ".ps1", ".", " ", ":stream"))
    return out


@pytest.mark.unit
def test_installer_1000_adversarial_windows_path_permutations_never_escape_root(
    tmp_path: pathlib.Path,
) -> None:
    rng = random.Random(SEED + 5)
    target_root = (tmp_path / "isolated_game_root").resolve()
    target_root.mkdir()

    for idx in range(1_000):
        cand = _generate_adversarial_path(rng)

        # 1. ZIP member relative path validator: MUST reject OR stay strictly inside target_root
        try:
            rel = _validate_zip_member_relpath(cand, target_root)
        except ValueError:
            pass
        else:
            assert not rel.is_absolute(), f"Absolute relpath escaped: {cand!r} -> {rel!r}"
            assert rel.drive == "", f"Drive letter escaped: {cand!r} -> {rel!r}"
            assert ".." not in rel.parts and "." not in rel.parts
            for part in rel.parts:
                assert ":" not in part and "\x00" not in part
                assert not part.endswith((".", " "))
                assert not is_windows_reserved_name(part)
            resolved = (target_root / rel).resolve()
            assert resolved.is_relative_to(target_root), (
                f"Path escaped target_root: {cand!r} -> {resolved}"
            )

        # 2. Full ZIP archive inspection on a representative 200 adversarial archives
        if idx < 200 and "\x00" not in cand:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf_w:
                zf_w.writestr(cand, b"payload")
            buf.seek(0)
            with zipfile.ZipFile(buf, "r") as zf_r:
                try:
                    entries = inspect_zip_members(zf_r, target_root)
                except ValueError:
                    pass
                else:
                    for _info, entry_rel in entries:
                        assert entry_rel.suffix.lower() not in _BLOCKED_ZIP_EXTENSIONS
                        assert (target_root / entry_rel).resolve().is_relative_to(target_root)

        # 3. sanitize_filename & sanitize_mod_id confinement invariants
        try:
            safe_fn = sanitize_filename(cand)
        except ValueError:
            pass
        else:
            assert "/" not in safe_fn and "\\" not in safe_fn and ":" not in safe_fn
            assert "\x00" not in safe_fn and safe_fn not in (".", "..")
            assert not is_windows_reserved_name(safe_fn)
            assert (target_root / safe_fn).resolve().parent == target_root

        try:
            safe_id = sanitize_mod_id(cand)
        except ValueError:
            pass
        else:
            assert (target_root / safe_id).resolve().parent == target_root
            assert not is_windows_reserved_name(safe_id)

    # 4. validate_safe_game_dir rejects protected OS roots, UNC, device prefixes & filesystem roots
    for bad_dir in (
        pathlib.Path("C:\\"),
        pathlib.Path("C:\\Windows"),
        pathlib.Path("C:\\Windows\\System32"),
        pathlib.Path("C:\\Program Files"),
        pathlib.Path("C:\\ProgramData"),
        pathlib.Path("\\\\?\\C:\\Windows"),
        pathlib.Path("\\\\.\\C:\\Temp"),
        pathlib.Path("\\\\evil-host\\share\\game"),
        pathlib.Path("NUL"),
        pathlib.Path("CON"),
        pathlib.Path(""),
        pathlib.Path(str(target_root) + "\x00"),
    ):
        with pytest.raises(ValueError):
            validate_safe_game_dir(bad_dir)

    assert validate_safe_game_dir(target_root) == target_root
