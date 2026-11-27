"""Unit tests for Layer 0: DualSense HID protocol, CRC-32, trigger firewall & reports."""

from __future__ import annotations

import struct
import zlib

import pytest

from dualsense_bridge.protocol.constants import (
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
    USB_INPUT_REPORT_SIZE,
    USB_OUTPUT_REPORT_SIZE,
    BtTlvTag,
    MuteLedMode,
    TriggerOpcode,
    ValidFlag0,
    ValidFlag1,
    ValidFlag2,
)
from dualsense_bridge.protocol.crc32 import (
    append_bt_crc32,
    compute_bt_feature_get_crc32,
    compute_bt_feature_set_crc32,
    compute_bt_input_crc32,
    compute_bt_output_crc32,
    verify_bt_crc32,
)
from dualsense_bridge.protocol.reports import (
    BtMicPacket,
    InputState,
    OutputCommand,
    build_bt_audio_sync,
    build_bt_output_report,
    build_usb_output_report,
    parse_bt_compat_input_report,
    parse_bt_input_report,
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
        buf[53] = (0x1 << 4) | 7  # charging, raw 7 -> 80%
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
        assert state.battery_status == "charging" and state.battery_percent == 80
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
