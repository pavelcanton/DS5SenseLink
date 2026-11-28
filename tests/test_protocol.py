"""Unit tests for Layer 0: DualSense HID protocol, CRC-32, trigger firewall & reports."""

from __future__ import annotations

import struct
import zlib
from typing import Any, cast

import pytest

from dualsense_bridge.protocol.constants import (
    ALLOWED_TRIGGER_OPCODES,
    AUDIO_CONTROL2_DEFAULT,
    AUDIO_CONTROL_SPEAKER_AND_HP,
    AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
    AUDIO_CONTROL_SPEAKER_ONLY,
    BT_CRC_HEADER_FEATURE_GET,
    BT_CRC_HEADER_FEATURE_SET,
    BT_CRC_HEADER_INPUT,
    BT_CRC_HEADER_OUTPUT,
    BT_CRC_SEED_FEATURE_GET,
    BT_CRC_SEED_FEATURE_SET,
    BT_CRC_SEED_INPUT,
    BT_CRC_SEED_OUTPUT,
    BT_INPUT_REPORT_SIZE,
    BT_OUTPUT_REPORT_SIZES,
    DANGEROUS_TRIGGER_OPCODES,
    DEPRECATED_TRIGGER_OPCODES,
    LIGHTBAR_SETUP_LIGHT_OUT,
    OFFICIAL_TRIGGER_OPCODES,
    UNOFFICIAL_EXTENDED_TRIGGER_OPCODES,
    USB_INPUT_REPORT_SIZE,
    USB_OUTPUT_REPORT_SIZE,
    BtTlvTag,
    LedBrightness,
    MuteLedMode,
    TriggerOpcode,
    ValidFlag0,
    ValidFlag1,
    ValidFlag2,
)
from dualsense_bridge.protocol.crc32 import (
    append_bt_crc32,
    compute_bt_crc32,
    compute_bt_feature_get_crc32,
    compute_bt_feature_set_crc32,
    compute_bt_input_crc32,
    compute_bt_output_crc32,
    verify_bt_crc32,
    write_bt_crc32_into,
)
from dualsense_bridge.protocol.reports import (
    BtMicPacket,
    FirmwareInfo,
    InputState,
    OutputCommand,
    PairingInfo,
    _append_sized_tlv,
    _decode_battery,
    build_bt_audio_sync,
    build_bt_haptics_report,
    build_bt_output_report,
    build_common_output_payload,
    build_usb_output_report,
    parse_bt_compat_input_report,
    parse_bt_input_report,
    parse_feature_firmware_info,
    parse_feature_pairing_info,
    parse_usb_input_report,
)
from dualsense_bridge.protocol.triggers import (
    TRIGGER_PRESETS,
    TriggerEffect,
    UnsafeTriggerOpcodeError,
    validate_raw_trigger_block,
    validate_trigger_opcode,
)


@pytest.mark.unit
class TestBtCrc32:
    def test_preseeds_match_hidp_header_bytes(self) -> None:
        assert zlib.crc32(bytes([BT_CRC_HEADER_INPUT])) == BT_CRC_SEED_INPUT
        assert zlib.crc32(bytes([BT_CRC_HEADER_OUTPUT])) == BT_CRC_SEED_OUTPUT
        assert zlib.crc32(bytes([BT_CRC_HEADER_FEATURE_GET])) == BT_CRC_SEED_FEATURE_GET
        assert zlib.crc32(bytes([BT_CRC_HEADER_FEATURE_SET])) == BT_CRC_SEED_FEATURE_SET

    def test_crc_matches_prefixed_zlib(self) -> None:
        body = bytes([0x31, 0x00, 0x10]) + bytes(range(16))
        assert compute_bt_output_crc32(body) == zlib.crc32(bytes([0xA2]) + body)
        assert compute_bt_input_crc32(body) == zlib.crc32(bytes([0xA1]) + body)
        assert compute_bt_feature_set_crc32(body) == zlib.crc32(bytes([0x53]) + body)
        assert compute_bt_feature_get_crc32(body) == zlib.crc32(bytes([0xA3]) + body)

    def test_append_and_verify_detects_bit_flip(self) -> None:
        raw = bytes([0x31, 0x01]) + bytes(72)
        signed = append_bt_crc32(raw, seed=BT_CRC_SEED_INPUT)
        assert len(signed) == BT_INPUT_REPORT_SIZE
        assert verify_bt_crc32(signed, seed=BT_CRC_SEED_INPUT) is True

        corrupted = bytearray(signed)
        corrupted[10] ^= 0x01
        assert verify_bt_crc32(corrupted, seed=BT_CRC_SEED_INPUT) is False
        assert verify_bt_crc32(b"\x31\x01", seed=BT_CRC_SEED_INPUT) is False


@pytest.mark.unit
class TestTriggerFirewallAndEncoders:
    @pytest.mark.parametrize("opcode", sorted(DANGEROUS_TRIGGER_OPCODES))
    def test_dangerous_debug_opcodes_strictly_blocked(self, opcode: int) -> None:
        with pytest.raises(UnsafeTriggerOpcodeError, match="dangerous debug"):
            validate_trigger_opcode(opcode)
        with pytest.raises(UnsafeTriggerOpcodeError):
            validate_raw_trigger_block(bytes([opcode] + [0] * 10))

    @pytest.mark.parametrize("opcode", sorted(DEPRECATED_TRIGGER_OPCODES))
    def test_deprecated_legacy_opcodes_strictly_blocked(self, opcode: int) -> None:
        with pytest.raises(UnsafeTriggerOpcodeError, match="deprecated legacy"):
            validate_trigger_opcode(opcode)

    def test_unofficial_policy_toggle(self) -> None:
        bow = TriggerEffect(mode="bow", position=1, end_position=6, strength=5, snap_force=6)
        assert bow.encode(allow_unofficial=True)[0] == TriggerOpcode.BOW
        with pytest.raises(UnsafeTriggerOpcodeError):
            bow.encode(allow_unofficial=False)

    def test_all_presets_encode_cleanly_to_11_bytes(self) -> None:
        for name, preset in TRIGGER_PRESETS.items():
            encoded = preset.encode()
            assert len(encoded) == 11, f"preset {name} length"
            validate_raw_trigger_block(encoded)
            curve = preset.sample_force_curve()
            assert len(curve) == 10
            assert all(0.0 <= p <= 1.0 for p in curve)

    def test_feedback_10_zone_packing(self) -> None:
        # Zones 0..9: only zone 0 = strength 8 (force=7) and zone 9 = strength 1 (force=0)
        eff = TriggerEffect(mode="feedback", zones=(8, 0, 0, 0, 0, 0, 0, 0, 0, 1))
        raw = eff.encode()
        assert raw[0] == TriggerOpcode.FEEDBACK
        mask = raw[1] | (raw[2] << 8)
        assert mask == ((1 << 0) | (1 << 9))
        forces = struct.unpack_from("<I", raw, 3)[0]
        assert (forces & 0x07) == 7  # zone 0 force = 8-1 = 7
        assert ((forces >> 27) & 0x07) == 0  # zone 9 force = 1-1 = 0

    def test_zero_strength_falls_back_to_off(self) -> None:
        assert (
            TriggerEffect(mode="feedback", position=2, strength=0).encode()[0] == TriggerOpcode.OFF
        )
        assert (
            TriggerEffect(mode="weapon", position=2, end_position=5, strength=0).encode()[0]
            == TriggerOpcode.OFF
        )
        assert (
            TriggerEffect(mode="vibration", position=2, strength=5, frequency=0).encode()[0]
            == TriggerOpcode.OFF
        )
        assert (
            TriggerEffect(mode="bow", position=1, end_position=5, strength=0).encode()[0]
            == TriggerOpcode.OFF
        )
        assert (
            TriggerEffect(mode="galloping", position=1, end_position=5, frequency=0).encode()[0]
            == TriggerOpcode.OFF
        )
        assert (
            TriggerEffect(
                mode="machine",
                position=1,
                end_position=5,
                amplitude_a=0,
                amplitude_b=0,
                frequency=10,
            ).encode()[0]
            == TriggerOpcode.OFF
        )

    def test_weapon_vibration_galloping_machine_wire_bytes(self) -> None:
        weapon = TriggerEffect(mode="weapon", position=2, end_position=6, strength=8).encode()
        assert weapon[0] == TriggerOpcode.WEAPON
        assert (weapon[1] | (weapon[2] << 8)) == ((1 << 2) | (1 << 6))
        assert weapon[3] == 7

        vib = TriggerEffect(mode="vibration", position=3, strength=5, frequency=42).encode()
        assert vib[0] == TriggerOpcode.VIBRATION
        assert vib[9] == 42

        gal = TriggerEffect(
            mode="galloping", position=1, end_position=8, first_foot=2, second_foot=6, frequency=10
        ).encode()
        assert gal[0] == TriggerOpcode.GALLOPING
        assert gal[3] == ((6 & 0x07) | ((2 & 0x07) << 3))
        assert gal[4] == 10

        mach = TriggerEffect(
            mode="machine",
            position=2,
            end_position=9,
            amplitude_a=3,
            amplitude_b=7,
            frequency=30,
            period=5,
        ).encode()
        assert mach[0] == TriggerOpcode.MACHINE
        assert mach[3] == (3 | (7 << 3))
        assert mach[4] == 30
        assert mach[5] == 5

    def test_invalid_bounds_raise_value_error(self) -> None:
        with pytest.raises(ValueError):
            TriggerEffect(mode="weapon", position=1, end_position=5, strength=5)  # pos < 2
        with pytest.raises(ValueError):
            TriggerEffect(mode="weapon", position=5, end_position=5, strength=5)  # end <= pos
        with pytest.raises(ValueError):
            TriggerEffect(mode="feedback", zones=(1, 2, 3))  # not 10 zones
        with pytest.raises(ValueError):
            validate_raw_trigger_block(b"\x05\x00")

    def test_bow_curve_clamped_and_machine_zone_zero_allowed(self) -> None:
        # Regression: bow with strength=8 and short span must never exceed 1.0
        bow_max = TriggerEffect(mode="bow", position=1, end_position=2, strength=8, snap_force=8)
        curve = bow_max.sample_force_curve()
        assert all(0.0 <= pt <= 1.0 for pt in curve)
        assert max(curve) == 1.0

        # Bow with snap_force=0 cleanly falls back to Off (0x05) per Nielk1 spec
        bow_zero_snap = TriggerEffect(
            mode="bow", position=1, end_position=5, strength=6, snap_force=0
        )
        assert bow_zero_snap.encode()[0] == TriggerOpcode.OFF
        assert bow_zero_snap.sample_force_curve() == [0.0] * 10

        # Machine allows start position=0 per Nielk1 spec
        mach0 = TriggerEffect(
            mode="machine", position=0, end_position=6, amplitude_a=2, amplitude_b=6, frequency=20
        )
        raw = mach0.encode()
        assert raw[0] == TriggerOpcode.MACHINE
        assert (raw[1] | (raw[2] << 8)) == ((1 << 0) | (1 << 6))

        # Regression: frequency=0 encodes OFF (0x05) -> curve MUST also be all 0.0
        for zero_eff in (
            TriggerEffect(mode="vibration", position=2, strength=6, frequency=0),
            TriggerEffect(mode="galloping", position=2, end_position=8, frequency=0),
            TriggerEffect(
                mode="machine", position=2, end_position=8, amplitude_a=4, amplitude_b=7,
                frequency=0,
            ),
        ):
            assert zero_eff.encode()[0] == TriggerOpcode.OFF
            assert zero_eff.sample_force_curve() == [0.0] * 10


@pytest.mark.unit
class TestInputAndOutputReports:
    def test_usb_input_report_parsing(self) -> None:
        buf = bytearray(USB_INPUT_REPORT_SIZE)
        buf[0] = 0x01
        buf[1:7] = bytes([10, 20, 200, 220, 123, 240])  # lx,ly,rx,ry,l2,r2
        buf[7] = 77
        buf[8] = 0x20 | 0x02  # Cross + DPad East
        buf[9] = 0x03  # L1 + R1
        buf[10] = 0x01  # PS
        struct.pack_into("<6h", buf, 16, -100, 200, -300, 1000, -2000, 8192)
        struct.pack_into("<I", buf, 28, 1234567)
        struct.pack_into("<b", buf, 32, 31)
        # Touch 0 active at x=1000, y=500
        buf[33] = 5  # active (bit7=0), id=5
        buf[34] = 1000 & 0xFF
        buf[35] = ((1000 >> 8) & 0x0F) | ((500 & 0x0F) << 4)
        buf[36] = (500 >> 4) & 0xFF
        buf[37] = 0x80  # touch 1 inactive
        buf[53] = (0x1 << 4) | 7  # charging, raw 7 -> 75% (Linux hid-playstation.c)
        buf[54] = 0x19  # headphones + usb_data + usb_power

        state = parse_usb_input_report(buf)
        assert state.lx == 10 and state.r2 == 240
        assert state.dpad == 2 and state.buttons_0 == 0x20
        assert state.gyro == (-100, 200, -300)
        assert state.accel == (1000, -2000, 8192)
        assert state.sensor_timestamp == 1234567
        assert state.temperature == 31
        assert state.touch_0.active is True and state.touch_0.x == 1000 and state.touch_0.y == 500
        assert state.touch_1.active is False
        assert state.battery_status == "charging" and state.battery_percent == 75
        assert state.headphones_connected is True and state.usb_data is True

    def test_bt_input_gameplay_and_mic_packets(self) -> None:
        # Gameplay subtype 0x01
        gp = bytearray(BT_INPUT_REPORT_SIZE - 4)
        gp[0] = 0x31
        gp[1] = 0x41  # seq=4, subtype=0x01
        gp[2] = 64  # lx
        gp[7] = 255  # r2
        gp[54] = 0x20  # full battery
        signed_gp = append_bt_crc32(gp, seed=BT_CRC_SEED_INPUT)
        parsed_gp = parse_bt_input_report(signed_gp)
        assert isinstance(parsed_gp, InputState)
        assert parsed_gp.lx == 64 and parsed_gp.r2 == 255 and parsed_gp.battery_status == "full"

        # Mic subtype 0x02 (71B mono Opus)
        mic = bytearray(BT_INPUT_REPORT_SIZE - 4)
        mic[0] = 0x31
        mic[1] = 0x32  # subtype 0x02
        mic[2] = 0x05
        mic[3:74] = bytes([0xAA] * 71)
        signed_mic = append_bt_crc32(mic, seed=BT_CRC_SEED_INPUT)
        parsed_mic = parse_bt_input_report(signed_mic)
        assert isinstance(parsed_mic, BtMicPacket)
        assert parsed_mic.crc_valid is True
        assert len(parsed_mic.opus_frame) == 71
        assert parsed_mic.opus_frame == bytes([0xAA] * 71)

        # Bad CRC rejected
        bad = bytearray(signed_gp)
        bad[5] ^= 0xFF
        with pytest.raises(ValueError, match="CRC-32"):
            parse_bt_input_report(bad, verify_crc=True)

    def test_usb_output_rumble_haptics_coexistence_guard(self) -> None:
        cmd = OutputCommand(
            left_trigger=TriggerEffect(mode="feedback", position=2, strength=5),
            right_trigger=TriggerEffect(mode="weapon", position=2, end_position=5, strength=7),
            motor_left=200,
            motor_right=100,
            enable_rumble=True,
            preserve_audio_haptics=True,
            lightbar_rgb=(10, 20, 30),
            player_leds=0x0A,
            mute_led=MuteLedMode.PULSE,
        )
        raw = build_usb_output_report(cmd)
        assert len(raw) == USB_OUTPUT_REPORT_SIZE
        assert raw[0] == 0x02
        flag0 = raw[1]
        flag1 = raw[2]
        flag2 = raw[39]
        # CRITICAL INVARIANT: bit 1 (0x02) NEVER set without bit 0 (0x01)
        assert (flag0 & (ValidFlag0.COMPATIBLE_VIBRATION | ValidFlag0.HAPTICS_SELECT)) == 0x03
        assert (flag2 & ValidFlag2.COMPATIBLE_VIBRATION2) == ValidFlag2.COMPATIBLE_VIBRATION2
        assert (flag0 & ValidFlag0.RIGHT_TRIGGER) and (flag0 & ValidFlag0.LEFT_TRIGGER)
        assert raw[3] == 100 and raw[4] == 200  # right, left motors
        assert raw[11] == TriggerOpcode.WEAPON  # R2 block at common[10] -> USB[11]
        assert raw[22] == TriggerOpcode.FEEDBACK  # L2 block at common[21] -> USB[22]
        assert (flag1 & ValidFlag1.LIGHTBAR) and raw[45:48] == bytes([10, 20, 30])
        # Normal RGB updates MUST NOT re-trigger lightbar boot fade-in animation (0x01)
        assert (flag2 & ValidFlag2.LIGHTBAR_SETUP_CONTROL) == 0
        assert raw[42] == 0x00
        assert (flag1 & ValidFlag1.MUTE_LED) and raw[9] == int(MuteLedMode.PULSE)
        assert (flag1 & ValidFlag1.PLAYER_INDICATORS) and raw[44] == (0x0A | 0x20)

        # Explicit one-shot lightbar_fade_out sets LIGHT_OUT (0x02) per Linux hid-playstation.c
        fade_raw = build_usb_output_report(OutputCommand(lightbar_fade_out=True))
        assert (fade_raw[39] & ValidFlag2.LIGHTBAR_SETUP_CONTROL) != 0
        assert fade_raw[42] == LIGHTBAR_SETUP_LIGHT_OUT

    def test_dualsense_edge_buttons_battery_error_and_bt_compat_report(self) -> None:
        buf = bytearray(USB_INPUT_REPORT_SIZE)
        buf[0] = 0x01
        buf[10] = 0xF5  # PS + Mute + Edge FnL/FnR/BLP/BRP
        buf[53] = 0xA4  # Battery error status (0xA)
        st = parse_usb_input_report(buf)
        assert st.buttons_2 == 0xF5
        assert st.battery_status == "error"
        assert st.battery_percent == 0

        # 10-byte BT 0x01 compatibility report before Feature 0x05 switch
        compat = bytes([0x01, 10, 20, 30, 40, 0x28, 0x03, 0x15, 111, 222])
        st_compat = parse_bt_compat_input_report(compat)
        assert st_compat.lx == 10 and st_compat.l2 == 111 and st_compat.r2 == 222
        assert st_compat.buttons_0 == 0x20 and st_compat.dpad == 0x08

    def test_bt_output_reports_tlv_and_crc32(self) -> None:
        cmd = OutputCommand(lightbar_rgb=(255, 0, 128))
        # Standard 0x31 state-only uses unsized tag 0x10 + 47B common
        r31 = build_bt_output_report(cmd, seq=5, report_id=0x31)
        assert len(r31) == BT_OUTPUT_REPORT_SIZES[0x31]
        assert r31[0] == 0x31 and r31[1] == (5 << 4) and r31[2] == BtTlvTag.STATE
        assert verify_bt_crc32(r31, seed=BT_CRC_SEED_OUTPUT) is True

        # Report 0x32 carrying sized TLV state (0x90 0x3F + 63B) + haptics (0x92 0x40 + 64B)
        hap_tlv = bytes([12] * 64)
        r32 = build_bt_output_report(cmd, seq=2, report_id=0x32, haptics_tlv_64b=hap_tlv)
        assert len(r32) == BT_OUTPUT_REPORT_SIZES[0x32]
        assert r32[2] == 0x90 and r32[3] == 0x3F
        assert r32[67] == 0x92 and r32[68] == 0x40
        assert r32[69:133] == hap_tlv
        assert verify_bt_crc32(r32, seed=BT_CRC_SEED_OUTPUT) is True

        # Report 0x36 matching OpenDS build_combined_report offsets byte-for-byte:
        # [2..11] 0x91 0x07 audio_sync | [11..76] 0x90 0x3F state |
        # [76..142] 0x92 0x40 haptics | [142..344] 0x93 0xC8 speaker Opus
        sync = build_bt_audio_sync(7)
        opus = bytes([0x55] * 200)
        r36 = build_bt_output_report(
            cmd,
            seq=3,
            report_id=0x36,
            audio_sync=sync,
            haptics_tlv_64b=hap_tlv,
            speaker_opus_200b=opus,
        )
        assert len(r36) == BT_OUTPUT_REPORT_SIZES[0x36]
        assert r36[2:4] == bytes([0x91, 0x07]) and r36[4:11] == sync
        assert r36[11:13] == bytes([0x90, 0x3F])
        assert r36[76:78] == bytes([0x92, 0x40]) and r36[78:142] == hap_tlv
        assert r36[142:144] == bytes([0x93, 0xC8]) and r36[144:344] == opus
        assert verify_bt_crc32(r36, seed=BT_CRC_SEED_OUTPUT) is True

        # Report 0x36 with headset Opus (0x96 0xC8)
        r36_hs = build_bt_output_report(cmd, report_id=0x36, headset_opus_200b=opus)
        assert r36_hs[67:69] == bytes([0x96, 0xC8])
        assert verify_bt_crc32(r36_hs, seed=BT_CRC_SEED_OUTPUT) is True

        # Overflowing 0x31 with haptics raises ValueError
        with pytest.raises(ValueError, match="capacity"):
            build_bt_output_report(cmd, report_id=0x31, haptics_tlv_64b=hap_tlv)
        with pytest.raises(ValueError, match="Unsupported BT"):
            build_bt_output_report(cmd, report_id=0x99)
        with pytest.raises(ValueError, match="7 bytes"):
            build_bt_output_report(cmd, report_id=0x32, audio_sync=b"\x01\x02\x03")
        with pytest.raises(ValueError, match="64 bytes"):
            build_bt_output_report(cmd, report_id=0x32, haptics_tlv_64b=b"\x00" * 10)
        with pytest.raises(ValueError, match="200 bytes"):
            build_bt_output_report(cmd, report_id=0x36, speaker_opus_200b=b"\x00" * 50)
        with pytest.raises(ValueError, match="200 bytes"):
            build_bt_output_report(cmd, report_id=0x36, headset_opus_200b=b"\x00" * 50)

        # Report 0x31 with include_state=False must not emit unsized 0x10 state block
        r31_no_state = build_bt_output_report(cmd, report_id=0x31, include_state=False)
        assert len(r31_no_state) == BT_OUTPUT_REPORT_SIZES[0x31]
        assert r31_no_state[2] == 0x00
        assert verify_bt_crc32(r31_no_state, seed=BT_CRC_SEED_OUTPUT) is True

    def test_report_validation_error_paths(self) -> None:
        with pytest.raises(ValueError, match="64 bytes"):
            parse_usb_input_report(b"\x01\x00")
        with pytest.raises(ValueError, match="0x01"):
            parse_usb_input_report(bytes([0x02] + [0] * 63))
        with pytest.raises(ValueError, match="78 bytes"):
            parse_bt_input_report(b"\x31\x01")
        with pytest.raises(ValueError, match="0x31"):
            parse_bt_input_report(bytes([0x32] + [0] * 77))

        unknown_sub = append_bt_crc32(bytes([0x31, 0x09] + [0] * 72), seed=BT_CRC_SEED_INPUT)
        with pytest.raises(ValueError, match="subtype"):
            parse_bt_input_report(unknown_sub)

        with pytest.raises(ValueError, match="motor_left"):
            OutputCommand(motor_left=300)
        with pytest.raises(ValueError, match="RGB"):
            OutputCommand(lightbar_rgb=(256, 0, 0))
        with pytest.raises(ValueError, match="player_leds"):
            OutputCommand(player_leds=0x40)
        with pytest.raises(ValueError, match="headphone_volume"):
            OutputCommand(headphone_volume=200)
        with pytest.raises(ValueError, match="speaker_volume"):
            OutputCommand(speaker_volume=300)
        with pytest.raises(ValueError, match="mic_volume"):
            OutputCommand(mic_volume=100)
        assert int(ValidFlag1.HAPTIC_LPF) == 0x20


@pytest.mark.unit
class TestProtocolTortureSuite:
    """Exhaustive boundary, firewall, bit-packing, and error-injection tests for protocol/."""

    def test_crc32_edge_cases_empty_slices_and_short_buffers(self) -> None:
        # Empty payload leaves seed unchanged (masked to u32)
        for seed in (
            0,
            0xFFFFFFFF,
            BT_CRC_SEED_INPUT,
            BT_CRC_SEED_OUTPUT,
            BT_CRC_SEED_FEATURE_GET,
            BT_CRC_SEED_FEATURE_SET,
        ):
            assert compute_bt_crc32(b"", seed) == (seed & 0xFFFFFFFF)

        # Memoryview slice and bytearray produce identical CRC and do not mutate caller buffer
        backing = bytearray(b"HEADER" + bytes(range(64)) + b"TAIL")
        mv = memoryview(backing)[6:-4]
        expected_crc = compute_bt_output_crc32(bytes(range(64)))
        assert compute_bt_output_crc32(mv) == expected_crc
        snap = bytes(backing)
        signed = append_bt_crc32(backing, seed=BT_CRC_SEED_OUTPUT)
        assert isinstance(signed, bytes)
        assert bytes(backing) == snap
        assert len(signed) == len(backing) + 4
        assert verify_bt_crc32(signed, seed=BT_CRC_SEED_OUTPUT) is True

        # Length boundary: 0..4 bytes always fail verification; 5 bytes (1B body + 4B CRC) works
        for bad_len in range(5):
            assert verify_bt_crc32(b"\x00" * bad_len, seed=BT_CRC_SEED_INPUT) is False
        min_signed = append_bt_crc32(b"\x31", seed=BT_CRC_SEED_INPUT)
        assert len(min_signed) == 5
        assert verify_bt_crc32(min_signed, seed=BT_CRC_SEED_INPUT) is True
        # Flipping any bit in the trailing CRC itself must fail verification
        for bit_idx in range(4):
            corrupted = bytearray(min_signed)
            corrupted[1 + bit_idx] ^= 0x80
            assert verify_bt_crc32(corrupted, seed=BT_CRC_SEED_INPUT) is False

    def test_trigger_opcode_firewall_all_256_opcodes_and_out_of_range(self) -> None:
        # Disjointness invariants on opcode sets
        assert OFFICIAL_TRIGGER_OPCODES.isdisjoint(UNOFFICIAL_EXTENDED_TRIGGER_OPCODES)
        assert ALLOWED_TRIGGER_OPCODES.isdisjoint(DEPRECATED_TRIGGER_OPCODES)
        assert ALLOWED_TRIGGER_OPCODES.isdisjoint(DANGEROUS_TRIGGER_OPCODES)
        assert DEPRECATED_TRIGGER_OPCODES.isdisjoint(DANGEROUS_TRIGGER_OPCODES)

        # Out-of-byte-range values must always be rejected
        for bad_op in (-256, -1, 256, 0x1000):
            with pytest.raises(UnsafeTriggerOpcodeError, match="out of byte range"):
                validate_trigger_opcode(bad_op, allow_unofficial=True)
            with pytest.raises(UnsafeTriggerOpcodeError, match="out of byte range"):
                validate_trigger_opcode(bad_op, allow_unofficial=False)

        # Exhaustive scan of every single byte opcode 0x00..0xFF
        for opcode in range(256):
            raw_block = bytes([opcode] + [0] * 10)
            if opcode in DANGEROUS_TRIGGER_OPCODES:
                with pytest.raises(UnsafeTriggerOpcodeError, match="dangerous debug"):
                    validate_trigger_opcode(opcode, allow_unofficial=True)
                with pytest.raises(UnsafeTriggerOpcodeError, match="dangerous debug"):
                    validate_raw_trigger_block(raw_block, allow_unofficial=False)
            elif opcode in DEPRECATED_TRIGGER_OPCODES:
                with pytest.raises(UnsafeTriggerOpcodeError, match="deprecated legacy"):
                    validate_trigger_opcode(opcode, allow_unofficial=True)
                with pytest.raises(UnsafeTriggerOpcodeError, match="deprecated legacy"):
                    validate_raw_trigger_block(raw_block, allow_unofficial=False)
            elif opcode in OFFICIAL_TRIGGER_OPCODES:
                validate_trigger_opcode(opcode, allow_unofficial=True)
                validate_trigger_opcode(opcode, allow_unofficial=False)
                assert validate_raw_trigger_block(raw_block, allow_unofficial=False) == raw_block
            elif opcode in UNOFFICIAL_EXTENDED_TRIGGER_OPCODES:
                validate_trigger_opcode(opcode, allow_unofficial=True)
                assert validate_raw_trigger_block(raw_block, allow_unofficial=True) == raw_block
                with pytest.raises(UnsafeTriggerOpcodeError, match="not permitted"):
                    validate_trigger_opcode(opcode, allow_unofficial=False)
            else:
                with pytest.raises(UnsafeTriggerOpcodeError, match="not permitted"):
                    validate_trigger_opcode(opcode, allow_unofficial=True)
                with pytest.raises(UnsafeTriggerOpcodeError, match="not permitted"):
                    validate_raw_trigger_block(raw_block, allow_unofficial=True)

        # Invalid block lengths (empty, 10B, 12B)
        for bad_len in (0, 1, 10, 12, 20):
            with pytest.raises(ValueError, match="11 bytes"):
                validate_raw_trigger_block(bytes([TriggerOpcode.OFF]) + bytes(max(0, bad_len - 1))
                                           if bad_len > 0 else b"")

    def test_trigger_effect_exhaustive_boundaries_and_invalid_params(self) -> None:
        # Zones validation: empty, short (9), long (11), negative, >8
        for bad_zones in ((), (1,) * 9, (1,) * 11, (-1,) + (0,) * 9, (0,) * 9 + (9,)):
            with pytest.raises(ValueError):
                TriggerEffect(mode="feedback", zones=bad_zones)

        # All-10 zones at max force (8) and min active force (1)
        all_max = TriggerEffect(mode="feedback", zones=(8,) * 10).encode()
        assert all_max[0] == TriggerOpcode.FEEDBACK
        assert all_max[1] == 0xFF and all_max[2] == 0x03
        assert struct.unpack_from("<I", all_max, 3)[0] == 0x3FFFFFFF
        all_one = TriggerEffect(mode="feedback", zones=(1,) * 10).encode()
        assert all_one[1] == 0xFF and all_one[2] == 0x03
        assert struct.unpack_from("<I", all_one, 3)[0] == 0x00000000

        # Parameter scalar range violations (negative and above max)
        bad_kwargs: list[dict[str, Any]] = [
            {"position": -1},
            {"position": 10},
            {"end_position": -1},
            {"end_position": 10},
            {"strength": -1},
            {"strength": 9},
            {"snap_force": -1},
            {"snap_force": 9},
            {"frequency": -1},
            {"frequency": 256},
            {"first_foot": -1},
            {"first_foot": 8},
            {"second_foot": -1},
            {"second_foot": 8},
            {"amplitude_a": -1},
            {"amplitude_a": 8},
            {"amplitude_b": -1},
            {"amplitude_b": 8},
            {"period": -1},
            {"period": 256},
            # Mode-specific bounds
            {"mode": "weapon", "position": 8, "end_position": 9, "strength": 1},
            {"mode": "weapon", "position": 7, "end_position": 9, "strength": 1},
            {"mode": "bow", "position": 8, "end_position": 9, "strength": 1, "snap_force": 1},
            {"mode": "bow", "position": 5, "end_position": 5, "strength": 1, "snap_force": 1},
            {"mode": "bow", "position": 5, "end_position": 9, "strength": 1, "snap_force": 1},
            {"mode": "galloping", "position": 9, "end_position": 9, "frequency": 1},
            {"mode": "galloping", "position": 5, "end_position": 5, "frequency": 1},
            {
                "mode": "galloping",
                "position": 1,
                "end_position": 5,
                "first_foot": 7,
                "second_foot": 7,
                "frequency": 1,
            },
            {
                "mode": "galloping",
                "position": 1,
                "end_position": 5,
                "first_foot": 4,
                "second_foot": 4,
                "frequency": 1,
            },
            {"mode": "machine", "position": 9, "end_position": 9, "frequency": 1},
            {"mode": "machine", "position": 4, "end_position": 4, "frequency": 1},
        ]
        for kw in bad_kwargs:
            with pytest.raises(ValueError):
                TriggerEffect(**kw)

        # Extreme VALID boundaries for every single allowed opcode
        w_min = TriggerEffect(mode="weapon", position=2, end_position=3, strength=1)
        w_max = TriggerEffect(mode="weapon", position=7, end_position=8, strength=8)
        assert w_min.encode()[0:4] == bytes([TriggerOpcode.WEAPON, 0x0C, 0x00, 0])
        assert w_max.encode()[0:4] == bytes([TriggerOpcode.WEAPON, 0x80, 0x01, 7])

        b_min = TriggerEffect(mode="bow", position=0, end_position=1, strength=1, snap_force=1)
        b_max = TriggerEffect(mode="bow", position=7, end_position=8, strength=8, snap_force=8)
        assert b_min.encode()[0:4] == bytes([TriggerOpcode.BOW, 0x03, 0x00, 0x00])
        assert b_max.encode()[0:4] == bytes([TriggerOpcode.BOW, 0x80, 0x01, 7 | (7 << 3)])

        g_max = TriggerEffect(
            mode="galloping",
            position=8,
            end_position=9,
            first_foot=6,
            second_foot=7,
            frequency=255,
        )
        assert g_max.encode()[0:5] == bytes(
            [TriggerOpcode.GALLOPING, 0x00, 0x03, 7 | (6 << 3), 255]
        )

        # Machine with one amplitude zero and the other non-zero is valid and active
        m_a = TriggerEffect(
            mode="machine", position=8, end_position=9, amplitude_a=7, amplitude_b=0,
            frequency=255, period=255,
        )
        m_b = TriggerEffect(
            mode="machine", position=0, end_position=1, amplitude_a=0, amplitude_b=7,
            frequency=1, period=0,
        )
        assert m_a.encode()[0:6] == bytes([TriggerOpcode.MACHINE, 0x00, 0x03, 7, 255, 255])
        assert m_b.encode()[0:6] == bytes([TriggerOpcode.MACHINE, 0x03, 0x00, 7 << 3, 1, 0])

        # Vibration with all-zero custom zones falls back to OFF even when frequency > 0
        vib_zero_zones = TriggerEffect(mode="vibration", zones=(0,) * 10, frequency=40)
        assert vib_zero_zones.encode()[0] == TriggerOpcode.OFF
        assert vib_zero_zones.sample_force_curve() == [0.0] * 10

        # Unsupported runtime mode must be rejected by firewall (never fall through to machine!)
        with pytest.raises(UnsafeTriggerOpcodeError, match="Unsupported trigger mode"):
            TriggerEffect(mode=cast(Any, "unknown_mode"))

    def test_sample_force_curve_all_modes_and_edge_cases(self) -> None:
        assert TriggerEffect(mode="off").sample_force_curve() == [0.0] * 10

        fb = TriggerEffect(mode="feedback", position=8, strength=4)
        assert fb.sample_force_curve() == [0.0] * 8 + [0.5, 0.5]

        vib = TriggerEffect(mode="vibration", position=9, strength=8, frequency=255)
        assert vib.sample_force_curve() == [0.0] * 9 + [1.0]

        wpn = TriggerEffect(mode="weapon", position=2, end_position=5, strength=4)
        assert wpn.sample_force_curve() == [0.0, 0.0, 0.5, 0.5, 0.5, 0.0, 0.0, 0.0, 0.0, 0.0]
        assert TriggerEffect(mode="weapon", strength=0).sample_force_curve() == [0.0] * 10

        bow = TriggerEffect(mode="bow", position=2, end_position=5, strength=8, snap_force=4)
        assert bow.sample_force_curve() == [0.0, 0.0, 0.25, 0.5, 0.75, 1.0, 0.0, 0.0, 0.0, 0.0]
        bow_zero = TriggerEffect(mode="bow", strength=0, snap_force=4)
        assert bow_zero.sample_force_curve() == [0.0] * 10

        gal = TriggerEffect(mode="galloping", position=3, end_position=5, frequency=5)
        assert gal.sample_force_curve() == [0.0, 0.0, 0.0, 0.75, 0.75, 0.75, 0.0, 0.0, 0.0, 0.0]

        mach = TriggerEffect(
            mode="machine", position=1, end_position=3, amplitude_a=0, amplitude_b=7, frequency=10
        )
        assert mach.sample_force_curve() == [0.0, 1.0, 1.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
        mach_zero_amp = TriggerEffect(
            mode="machine", position=1, end_position=3, amplitude_a=0, amplitude_b=0, frequency=10
        )
        assert mach_zero_amp.sample_force_curve() == [0.0] * 10

    def test_output_command_all_audio_led_rumble_flags_and_validation(self) -> None:
        # Full audio control, speaker mute, volumes, motor power reduction, smooth player LEDs
        cmd = OutputCommand(
            headphone_volume=127,
            speaker_volume=0,
            mic_volume=64,
            audio_control=AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS,
            audio_control2=AUDIO_CONTROL2_DEFAULT,
            motor_power_reduction=0x34,
            player_leds=0x1F,
            player_leds_instant=False,
            led_brightness=LedBrightness.LOW,
            mute_led=MuteLedMode.ON,
            lightbar_rgb=(0, 128, 255),
        )
        common = build_common_output_payload(cmd)
        assert len(common) == 47
        flag0, flag1, flag2 = common[0], common[1], common[38]
        assert flag0 & ValidFlag0.HEADPHONE_VOLUME and common[4] == 127
        assert flag0 & ValidFlag0.SPEAKER_VOLUME and common[5] == 0
        assert flag0 & ValidFlag0.MIC_VOLUME and common[6] == 64
        assert flag0 & ValidFlag0.AUDIO_CONTROL and common[7] == AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS
        assert flag1 & ValidFlag1.MUTE_LED and common[8] == int(MuteLedMode.ON)
        assert flag1 & ValidFlag1.MOTOR_POWER_REDUCTION and common[36] == 0x34
        assert flag1 & ValidFlag1.AUDIO_CONTROL2 and common[37] == AUDIO_CONTROL2_DEFAULT
        assert flag1 & ValidFlag1.PLAYER_INDICATORS
        assert common[42] == int(LedBrightness.LOW)
        assert common[43] == 0x1F  # instant=False -> bit 0x20 NOT set
        assert flag1 & ValidFlag1.LIGHTBAR and common[44:47] == bytes([0, 128, 255])
        # Rumble was not requested -> rumble flags must be clear
        assert (flag0 & (ValidFlag0.COMPATIBLE_VIBRATION | ValidFlag0.HAPTICS_SELECT)) == 0
        assert (flag2 & ValidFlag2.COMPATIBLE_VIBRATION2) == 0

        # Speaker routing constants smoke-check
        for route in (AUDIO_CONTROL_SPEAKER_AND_HP, AUDIO_CONTROL_SPEAKER_ONLY):
            c = build_common_output_payload(OutputCommand(audio_control=route))
            assert (c[0] & ValidFlag0.AUDIO_CONTROL) and c[7] == route

        # preserve_audio_haptics: None -> flag2 set; True -> flag2 set; False -> flag2 clear
        for preserve, expect_v2 in ((None, True), (True, True), (False, False)):
            raw = build_usb_output_report(
                OutputCommand(
                    motor_left=50,
                    motor_right=25,
                    enable_rumble=False,
                    preserve_audio_haptics=preserve,
                )
            )
            assert (raw[1] & 0x03) == 0x03  # 0x01 | 0x02 ALWAYS paired
            assert bool(raw[39] & ValidFlag2.COMPATIBLE_VIBRATION2) is expect_v2
            assert raw[3] == 25 and raw[4] == 50

        # Explicit enable_rumble=True with 0 motors still sends 0x01|0x02 + 0x04
        stop_rumble = build_usb_output_report(OutputCommand(enable_rumble=True))
        assert (stop_rumble[1] & 0x03) == 0x03
        assert (stop_rumble[39] & ValidFlag2.COMPATIBLE_VIBRATION2) != 0
        assert stop_rumble[3] == 0 and stop_rumble[4] == 0

        # Validation error paths including audio_control, audio_control2, motor_power_reduction,
        # negative values, and wrong lightbar_rgb tuple length
        invalid_cmds: list[dict[str, Any]] = [
            {"motor_left": -1},
            {"motor_right": -1},
            {"motor_right": 256},
            {"lightbar_rgb": (-1, 0, 0)},
            {"lightbar_rgb": (0, 0, 256)},
            {"lightbar_rgb": (10, 20)},
            {"lightbar_rgb": (10, 20, 30, 40)},
            {"player_leds": -1},
            {"player_leds": 32},
            {"speaker_volume": -1},
            {"speaker_volume": 256},
            {"headphone_volume": -1},
            {"headphone_volume": 128},
            {"mic_volume": -1},
            {"mic_volume": 65},
            {"audio_control": -1},
            {"audio_control": 256},
            {"audio_control2": -1},
            {"audio_control2": 256},
            {"motor_power_reduction": -1},
            {"motor_power_reduction": 256},
        ]
        for kw in invalid_cmds:
            with pytest.raises(ValueError):
                OutputCommand(**kw)

    def test_bt_output_reports_0x39_seq_wraparound_and_tlv_limits(self) -> None:
        cmd = OutputCommand(lightbar_rgb=(1, 2, 3))
        # Verify full 0..255 sequence wraparound for BT output report seq nibble AND audio_sync byte
        for seq in range(256):
            r = build_bt_output_report(cmd, seq=seq, report_id=0x31)
            assert r[1] == ((seq & 0x0F) << 4)
            assert verify_bt_crc32(r, seed=BT_CRC_SEED_OUTPUT) is True
            sync = build_bt_audio_sync(seq)
            assert sync == bytes([0xFE, 0x40, 0x40, 0x40, 0x40, 0x40, seq])
        assert build_bt_audio_sync(256)[-1] == 0x00

        # 0x32 with include_state=False and no extra TLVs -> clean zero body + valid CRC
        r32_empty = build_bt_output_report(cmd, report_id=0x32, include_state=False)
        assert len(r32_empty) == BT_OUTPUT_REPORT_SIZES[0x32]
        assert r32_empty[2:138] == bytes(136)
        assert verify_bt_crc32(r32_empty, seed=BT_CRC_SEED_OUTPUT) is True

        # 0x32 with audio_sync + state + haptics overflows 138B body (2+9+65+66 = 142 > 138)
        sync = build_bt_audio_sync(1)
        hap = bytes([0x7F] * 64)
        opus = bytes([0x33] * 200)
        with pytest.raises(ValueError, match="capacity"):
            build_bt_output_report(
                cmd, report_id=0x32, audio_sync=sync, haptics_tlv_64b=hap, include_state=True
            )

        # 0x39 (547B -> 543B body) fits sync + haptics + speaker_opus + headset_opus (no state)
        r39 = build_bt_output_report(
            cmd,
            seq=15,
            report_id=0x39,
            audio_sync=sync,
            haptics_tlv_64b=hap,
            speaker_opus_200b=opus,
            headset_opus_200b=opus,
            include_state=False,
        )
        assert len(r39) == BT_OUTPUT_REPORT_SIZES[0x39]
        assert r39[0] == 0x39 and r39[1] == 0xF0
        assert verify_bt_crc32(r39, seed=BT_CRC_SEED_OUTPUT) is True

        # 0x39 with ALL five TLVs (2+9+65+66+202+202 = 546 > 543) overflows cleanly
        with pytest.raises(ValueError, match="capacity"):
            build_bt_output_report(
                cmd,
                report_id=0x39,
                audio_sync=sync,
                haptics_tlv_64b=hap,
                speaker_opus_200b=opus,
                headset_opus_200b=opus,
                include_state=True,
            )

        # Direct _append_sized_tlv > 255B payload guard
        with pytest.raises(ValueError, match="exceeds 255 bytes"):
            _append_sized_tlv(bytearray(300), 2, BtTlvTag.SPEAKER_OPUS, bytes(256), 300)

    def test_input_report_parsing_exhaustive_battery_touch_sensors_and_errors(self) -> None:
        # Exhaustive battery status nibbles 0x0..0xF across raw values 0, 5, 10, 15
        for status_nibble in range(16):
            for raw_level in (0, 5, 10, 15):
                buf = bytearray(USB_INPUT_REPORT_SIZE)
                buf[0] = 0x01
                buf[53] = (status_nibble << 4) | raw_level
                st = parse_usb_input_report(buf)
                assert st.battery_raw == raw_level
                if status_nibble in (0xA, 0xB, 0xF):
                    assert st.battery_status == "error" and st.battery_percent == 0
                elif status_nibble == 0x2:
                    assert st.battery_status == "full" and st.battery_percent == 100
                elif status_nibble in (0x0, 0x1):
                    expected_status = "discharging" if status_nibble == 0x0 else "charging"
                    assert st.battery_status == expected_status
                    assert st.battery_percent == min(raw_level * 10 + 5, 100)
                else:
                    assert st.battery_status == "unknown" and st.battery_percent == 0

        # Signed extremes for gyro, accel, negative temperature, max u32 timestamp, dual touches,
        # feedback status bytes, and all 5 plug_byte flags individually
        buf = bytearray(USB_INPUT_REPORT_SIZE + 14)  # Oversized buffer accepted
        buf[0] = 0x01
        struct.pack_into("<6h", buf, 16, -32768, 32767, -1, 32767, -32768, 0)
        struct.pack_into("<I", buf, 28, 0xFFFFFFFF)
        struct.pack_into("<b", buf, 32, -40)
        # Touch 0 active max 12-bit coords (4095, 4095), id=127
        buf[33:37] = bytes([0x7F, 0xFF, 0xFF, 0xFF])
        # Touch 1 active min coords (0, 0), id=0
        buf[37:41] = bytes([0x00, 0x00, 0x00, 0x00])
        buf[42] = 0xA5  # r2_feedback_status (payload[41])
        buf[43] = 0x5A  # l2_feedback_status (payload[42])
        buf[54] = 0x1F  # all 5 plug bits
        st = parse_usb_input_report(buf)
        assert st.gyro == (-32768, 32767, -1)
        assert st.accel == (32767, -32768, 0)
        assert st.sensor_timestamp == 0xFFFFFFFF
        assert st.temperature == -40
        assert st.touch_0.active is True and st.touch_0.contact_id == 127
        assert st.touch_0.x == 4095 and st.touch_0.y == 4095
        assert st.touch_1.active is True and st.touch_1.x == 0 and st.touch_1.y == 0
        assert st.r2_feedback_status == 0xA5 and st.l2_feedback_status == 0x5A
        assert (
            st.headphones_connected
            and st.mic_connected
            and st.mic_muted
            and st.usb_data
            and st.usb_power
        )

        # BT compat 0x01 error paths (truncated & wrong ID) and seq/buttons_2 decoding
        with pytest.raises(ValueError, match=">= 10 bytes"):
            parse_bt_compat_input_report(bytes([0x01] + [0] * 8))
        with pytest.raises(ValueError, match="0x01"):
            parse_bt_compat_input_report(bytes([0x31] + [0] * 9))
        compat_full = bytes([0x01, 1, 2, 3, 4, 0xF7, 0xAB, 0xFF, 88, 99])
        st_c = parse_bt_compat_input_report(compat_full)
        assert st_c.seq == 0x3F and st_c.buttons_2 == 0x03
        assert st_c.usb_data is False and st_c.usb_power is False

        # BT 0x31 with verify_crc=False returns BtMicPacket(crc_valid=False) and 12-bit max seq
        bad_mic = bytearray(BT_INPUT_REPORT_SIZE)
        bad_mic[0] = 0x31
        bad_mic[1] = 0xF2  # high nibble 0xF, subtype 0x02
        bad_mic[2] = 0xFF  # upper 8 bits -> sequence = 0xFFF = 4095
        parsed_mic = parse_bt_input_report(bad_mic, verify_crc=False)
        assert isinstance(parsed_mic, BtMicPacket)
        assert parsed_mic.sequence == 0xFFF and parsed_mic.crc_valid is False

        # BT 0x31 gameplay with verify_crc=False & bad CRC still parses cleanly
        bad_gp = bytearray(BT_INPUT_REPORT_SIZE)
        bad_gp[0] = 0x31
        bad_gp[1] = 0x01
        bad_gp[2] = 177
        parsed_gp = parse_bt_input_report(bad_gp, verify_crc=False)
        assert isinstance(parsed_gp, InputState) and parsed_gp.lx == 177

    def test_bt_subtype_0x00_led_brightness_flag_feature_0x09_0x20_and_fast_haptics(self) -> None:
        # 1. BT 0x31 subtype 0x00 (common real Sony BT firmware when mic inactive) parses gameplay
        for seq_hi in (0x00, 0x10, 0xF0):
            gp0 = bytearray(BT_INPUT_REPORT_SIZE - 4)
            gp0[0] = 0x31
            gp0[1] = seq_hi  # low nibble 0x00
            gp0[2] = 42
            gp0[54] = 0x05  # discharging, raw 5 -> 55%
            signed = append_bt_crc32(gp0, seed=BT_CRC_SEED_INPUT)
            st = parse_bt_input_report(signed, verify_crc=True)
            assert isinstance(st, InputState)
            assert st.lx == 42 and st.battery_status == "discharging" and st.battery_percent == 55

        for bad_sub in range(0x03, 0x10):
            bad_pkt = append_bt_crc32(
                bytes([0x31, bad_sub] + [0] * 72), seed=BT_CRC_SEED_INPUT
            )
            with pytest.raises(ValueError, match="Unknown Bluetooth 0x31"):
                parse_bt_input_report(bad_pkt, verify_crc=True)

        # 2. ValidFlag2.LED_BRIGHTNESS_CONTROL (0x01) set for player_leds OR non-HIGH brightness
        assert int(ValidFlag2.LED_BRIGHTNESS_CONTROL) == 0x01
        default_raw = build_usb_output_report(OutputCommand())
        assert (default_raw[39] & ValidFlag2.LED_BRIGHTNESS_CONTROL) == 0

        leds_raw = build_usb_output_report(OutputCommand(player_leds=0x04))
        assert (leds_raw[39] & ValidFlag2.LED_BRIGHTNESS_CONTROL) != 0
        assert leds_raw[43] == int(LedBrightness.HIGH)

        dim_only = build_usb_output_report(OutputCommand(led_brightness=LedBrightness.MEDIUM))
        assert (dim_only[39] & ValidFlag2.LED_BRIGHTNESS_CONTROL) != 0
        assert (dim_only[2] & ValidFlag1.PLAYER_INDICATORS) == 0
        assert dim_only[43] == int(LedBrightness.MEDIUM)

        # 3. Feature 0x20 firmware info & Feature 0x09 pairing info parsers
        fw_buf = bytearray(64)
        fw_buf[0] = 0x20
        fw_buf[1:12] = b"Feb 10 2026"
        fw_buf[12:20] = b"11:22:33"
        struct.pack_into("<HHII", fw_buf, 20, 0x0003, 0x0001, 0x00000604, 0x01020304)
        struct.pack_into("<H", fw_buf, 44, 0x0520)
        fw = parse_feature_firmware_info(fw_buf)
        assert isinstance(fw, FirmwareInfo)
        assert fw.build_date == "Feb 10 2026" and fw.build_time == "11:22:33"
        assert fw.fw_type == 3 and fw.sw_series == 1
        assert fw.hardware_info_hex == "0x00000604"
        assert fw.firmware_version_hex == "0x01020304"
        assert fw.update_version_str == "0x0520"
        with pytest.raises(ValueError, match="64 bytes"):
            parse_feature_firmware_info(b"\x20" * 10)
        with pytest.raises(ValueError, match="0x20"):
            parse_feature_firmware_info(bytes([0x05] + [0] * 63))

        pair_buf = bytearray(20)
        pair_buf[0] = 0x09
        pair_buf[1:7] = bytes([0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
        pair_buf[10:16] = bytes([0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA])
        pair = parse_feature_pairing_info(pair_buf)
        assert isinstance(pair, PairingInfo)
        assert pair.mac_address == "11:22:33:44:55:66"
        assert pair.host_mac_address == "AA:BB:CC:DD:EE:FF"
        with pytest.raises(ValueError, match="20 bytes"):
            parse_feature_pairing_info(b"\x09" * 10)
        with pytest.raises(ValueError, match="0x09"):
            parse_feature_pairing_info(bytes([0x05] + [0] * 19))

        # 4. Fast build_bt_haptics_report exact wire parity + validation + helpers
        for idx in (0, 1, 15, 16, 255):
            tlv = bytes([(idx + j) & 0xFF for j in range(64)])
            fast = build_bt_haptics_report(idx, idx, tlv)
            ref = build_bt_output_report(
                OutputCommand(),
                seq=idx,
                report_id=0x32,
                audio_sync=build_bt_audio_sync(idx),
                haptics_tlv_64b=tlv,
                include_state=False,
            )
            assert fast == ref
            assert verify_bt_crc32(fast, seed=BT_CRC_SEED_OUTPUT) is True
        with pytest.raises(ValueError, match="64 bytes"):
            build_bt_haptics_report(0, 0, bytes(10))
        with pytest.raises(ValueError, match=">= 5 bytes"):
            write_bt_crc32_into(bytearray(4))
        assert _decode_battery(0x00) == (0, 5, "discharging")
        assert _decode_battery(0x37) == (7, 0, "unknown")
