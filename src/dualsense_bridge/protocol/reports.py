"""DualSense USB (0x01/0x02) and Bluetooth (0x31..0x39) HID report encoders and decoders."""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Literal

from dualsense_bridge.protocol.constants import (
    BT_AUDIO_SYNC_TLV_PAYLOAD_SIZE,
    BT_HAPTICS_TLV_PAYLOAD_SIZE,
    BT_INPUT_REPORT_ID,
    BT_INPUT_REPORT_SIZE,
    BT_INPUT_SUBTYPE_GAMEPLAY,
    BT_INPUT_SUBTYPE_MIC,
    BT_MIC_OPUS_LENGTH,
    BT_MIC_OPUS_OFFSET,
    BT_OUTPUT_REPORT_SIZES,
    BT_SPEAKER_OPUS_PAYLOAD_SIZE,
    BT_STATE_TLV_PAYLOAD_SIZE,
    BT_TLV_SIZED_FLAG,
    COMMON_OUTPUT_PAYLOAD_SIZE,
    LIGHTBAR_SETUP_LIGHT_OUT,
    USB_INPUT_REPORT_ID,
    USB_INPUT_REPORT_SIZE,
    USB_OUTPUT_REPORT_ID,
    USB_OUTPUT_REPORT_SIZE,
    BtTlvTag,
    LedBrightness,
    MuteLedMode,
    ValidFlag0,
    ValidFlag1,
    ValidFlag2,
)
from dualsense_bridge.protocol.crc32 import (
    append_bt_crc32,
    verify_bt_crc32,
)
from dualsense_bridge.protocol.triggers import TriggerEffect

BatteryStatus = Literal["discharging", "charging", "full", "error", "unknown"]

_BATTERY_STATUS_MAP: dict[int, BatteryStatus] = {
    0x0: "discharging",
    0x1: "charging",
    0x2: "full",
    0xA: "error",
    0xB: "error",
    0xF: "error",
}


@dataclass(frozen=True, slots=True)
class TouchPoint:
    """Single DualSense touchpad finger contact."""

    active: bool = False
    contact_id: int = 0
    x: int = 0
    y: int = 0


@dataclass(frozen=True, slots=True)
class InputState:
    """Parsed DualSense gameplay input state (shared between USB 0x01 and BT 0x31)."""

    lx: int = 128
    ly: int = 128
    rx: int = 128
    ry: int = 128
    l2: int = 0
    r2: int = 0
    seq: int = 0
    dpad: int = 8
    buttons_0: int = 0
    buttons_1: int = 0
    buttons_2: int = 0
    gyro: tuple[int, int, int] = (0, 0, 0)
    accel: tuple[int, int, int] = (0, 0, 0)
    sensor_timestamp: int = 0
    temperature: int = 25
    touch_0: TouchPoint = field(default_factory=TouchPoint)
    touch_1: TouchPoint = field(default_factory=TouchPoint)
    r2_feedback_status: int = 0
    l2_feedback_status: int = 0
    battery_raw: int = 10
    battery_percent: int = 100
    battery_status: BatteryStatus = "full"
    headphones_connected: bool = False
    mic_connected: bool = False
    mic_muted: bool = False
    usb_data: bool = True
    usb_power: bool = True


@dataclass(frozen=True, slots=True)
class BtMicPacket:
    """Parsed Bluetooth 0x31 (subtype 0x02) 10ms mono Opus microphone packet."""

    sequence: int
    opus_frame: bytes  # 71 bytes mono Opus @ 48 kHz (480 samples)
    crc_valid: bool


@dataclass(frozen=True, slots=True)
class OutputCommand:
    """Declarative DualSense output command with automatic rumble/haptics coexistence guard."""

    left_trigger: TriggerEffect | None = None
    right_trigger: TriggerEffect | None = None
    motor_left: int = 0
    motor_right: int = 0
    enable_rumble: bool = False
    # CRITICAL: When True or None (default), sets valid_flag0 = 0x01|0x02 + valid_flag2 = 0x04
    # so rumble NEVER silences USB/BT audio haptics; None inherits lower layers during arbitration.
    preserve_audio_haptics: bool | None = None
    lightbar_rgb: tuple[int, int, int] | None = None
    lightbar_fade_out: bool = False  # One-shot BT boot animation clear (LIGHT_OUT = 0x02)
    player_leds: int | None = None
    player_leds_instant: bool = True
    led_brightness: LedBrightness = LedBrightness.HIGH
    mute_led: MuteLedMode | None = None
    speaker_volume: int | None = None
    headphone_volume: int | None = None
    mic_volume: int | None = None
    audio_control: int | None = None
    audio_control2: int | None = None
    motor_power_reduction: int | None = None
    allow_unofficial_triggers: bool = True

    def __post_init__(self) -> None:
        for name, val, hi in (
            ("motor_left", self.motor_left, 255),
            ("motor_right", self.motor_right, 255),
        ):
            if not 0 <= val <= hi:
                raise ValueError(f"{name} must be in [0, {hi}], got {val}")
        if self.lightbar_rgb is not None:
            if len(self.lightbar_rgb) != 3:
                raise ValueError(
                    f"lightbar_rgb must have 3 channels (R, G, B), got {len(self.lightbar_rgb)}"
                )
            for ch in self.lightbar_rgb:
                if not 0 <= ch <= 255:
                    raise ValueError(f"RGB channel must be in [0, 255], got {ch}")
        if self.player_leds is not None and not 0 <= self.player_leds <= 0x1F:
            raise ValueError(f"player_leds must be 5-bit mask [0..31], got {self.player_leds}")
        if self.speaker_volume is not None and not 0 <= self.speaker_volume <= 255:
            raise ValueError(f"speaker_volume must be in [0, 255], got {self.speaker_volume}")
        if self.headphone_volume is not None and not 0 <= self.headphone_volume <= 127:
            raise ValueError(f"headphone_volume must be in [0, 127], got {self.headphone_volume}")
        if self.mic_volume is not None and not 0 <= self.mic_volume <= 64:
            raise ValueError(f"mic_volume must be in [0, 64], got {self.mic_volume}")
        if self.audio_control is not None and not 0 <= self.audio_control <= 255:
            raise ValueError(f"audio_control must be in [0, 255], got {self.audio_control}")
        if self.audio_control2 is not None and not 0 <= self.audio_control2 <= 255:
            raise ValueError(f"audio_control2 must be in [0, 255], got {self.audio_control2}")
        if self.motor_power_reduction is not None and not 0 <= self.motor_power_reduction <= 255:
            raise ValueError(
                f"motor_power_reduction must be in [0, 255], got {self.motor_power_reduction}"
            )


def _parse_touch(buf: memoryview, offset: int) -> TouchPoint:
    b0, b1, b2, b3 = buf[offset : offset + 4]
    active = (b0 & 0x80) == 0
    contact_id = b0 & 0x7F
    x = b1 | ((b2 & 0x0F) << 8)
    y = (b2 >> 4) | (b3 << 4)
    return TouchPoint(active=active, contact_id=contact_id, x=x, y=y)


def _decode_battery(bat_byte: int) -> tuple[int, int, BatteryStatus]:
    bat_raw = bat_byte & 0x0F
    bat_status = _BATTERY_STATUS_MAP.get((bat_byte >> 4) & 0x0F, "unknown")
    if bat_status == "error":
        return bat_raw, 0, bat_status
    if bat_status == "full":
        return bat_raw, 100, bat_status
    return bat_raw, min((bat_raw + 1) * 10, 100), bat_status


def _parse_common_input(payload: memoryview) -> InputState:
    """Parse 63-byte common DualSense input body (USB bytes 1..63 or BT bytes 2..64)."""
    lx, ly, rx, ry, l2, r2, seq, b0, b1, b2 = struct.unpack_from("<10B", payload, 0)
    gx, gy, gz, ax, ay, az = struct.unpack_from("<6h", payload, 15)
    sensor_ts: int = struct.unpack_from("<I", payload, 27)[0]
    temp: int = struct.unpack_from("<b", payload, 31)[0]
    bat_raw, bat_pct, bat_status = _decode_battery(payload[52])
    plug_byte = payload[53]
    return InputState(
        lx=lx,
        ly=ly,
        rx=rx,
        ry=ry,
        l2=l2,
        r2=r2,
        seq=seq,
        dpad=b0 & 0x0F,
        buttons_0=b0 & 0xF0,
        buttons_1=b1,
        buttons_2=b2,  # Preserves PS/Touch/Mute (0..2) + DualSense Edge FnL/FnR/BLP/BRP (4..7)
        gyro=(gx, gy, gz),
        accel=(ax, ay, az),
        sensor_timestamp=sensor_ts,
        temperature=temp,
        touch_0=_parse_touch(payload, 32),
        touch_1=_parse_touch(payload, 36),
        r2_feedback_status=payload[41],
        l2_feedback_status=payload[42],
        battery_raw=bat_raw,
        battery_percent=bat_pct,
        battery_status=bat_status,
        headphones_connected=bool(plug_byte & 0x01),
        mic_connected=bool(plug_byte & 0x02),
        mic_muted=bool(plug_byte & 0x04),
        usb_data=bool(plug_byte & 0x08),
        usb_power=bool(plug_byte & 0x10),
    )


def parse_usb_input_report(report: bytes | bytearray) -> InputState:
    """Parse a 64-byte USB Input Report (0x01)."""
    if len(report) < USB_INPUT_REPORT_SIZE:
        raise ValueError(
            f"USB input report requires {USB_INPUT_REPORT_SIZE} bytes, got {len(report)}"
        )
    if report[0] != USB_INPUT_REPORT_ID:
        raise ValueError(f"Expected USB report ID 0x01, got 0x{report[0]:02X}")
    return _parse_common_input(memoryview(report)[1:USB_INPUT_REPORT_SIZE])


def parse_bt_compat_input_report(report: bytes | bytearray) -> InputState:
    """Parse a 10-byte Bluetooth compatibility Input Report (0x01) before Feature 0x05 switch."""
    if len(report) < 10:
        raise ValueError(f"BT compat input report requires >= 10 bytes, got {len(report)}")
    if report[0] != USB_INPUT_REPORT_ID:
        raise ValueError(f"Expected BT compat report ID 0x01, got 0x{report[0]:02X}")
    b0 = report[5]
    return InputState(
        lx=report[1],
        ly=report[2],
        rx=report[3],
        ry=report[4],
        l2=report[8],
        r2=report[9],
        seq=report[7] >> 2,
        dpad=b0 & 0x0F,
        buttons_0=b0 & 0xF0,
        buttons_1=report[6],
        buttons_2=report[7] & 0x03,
        usb_data=False,
        usb_power=False,
    )


def parse_bt_input_report(
    report: bytes | bytearray, *, verify_crc: bool = True
) -> InputState | BtMicPacket:
    """Parse a 78-byte Bluetooth Input Report (0x31) into InputState or BtMicPacket."""
    if len(report) < BT_INPUT_REPORT_SIZE:
        raise ValueError(
            f"BT input report requires {BT_INPUT_REPORT_SIZE} bytes, got {len(report)}"
        )
    if report[0] != BT_INPUT_REPORT_ID:
        raise ValueError(f"Expected BT report ID 0x31, got 0x{report[0]:02X}")

    crc_ok = verify_bt_crc32(report[:BT_INPUT_REPORT_SIZE])
    if verify_crc and not crc_ok:
        raise ValueError("Bluetooth input report 0x31 failed IEEE CRC-32 verification (seed 0xA1)")

    subtype = report[1] & 0x0F
    if subtype == BT_INPUT_SUBTYPE_GAMEPLAY:
        return _parse_common_input(memoryview(report)[2:65])
    if subtype == BT_INPUT_SUBTYPE_MIC:
        opus_end = BT_MIC_OPUS_OFFSET + BT_MIC_OPUS_LENGTH
        return BtMicPacket(
            sequence=(report[1] >> 4) | (report[2] << 4),
            opus_frame=bytes(report[BT_MIC_OPUS_OFFSET:opus_end]),
            crc_valid=crc_ok,
        )
    raise ValueError(f"Unknown Bluetooth 0x31 input subtype: 0x{subtype:02X}")


def _apply_audio_and_led_fields(
    buf: bytearray, cmd: OutputCommand, flag0: ValidFlag0, flag1: ValidFlag1, flag2: ValidFlag2
) -> tuple[ValidFlag0, ValidFlag1, ValidFlag2]:
    if cmd.headphone_volume is not None:
        flag0 |= ValidFlag0.HEADPHONE_VOLUME
        buf[4] = cmd.headphone_volume
    if cmd.speaker_volume is not None:
        flag0 |= ValidFlag0.SPEAKER_VOLUME
        buf[5] = cmd.speaker_volume
    if cmd.mic_volume is not None:
        flag0 |= ValidFlag0.MIC_VOLUME
        buf[6] = cmd.mic_volume
    if cmd.audio_control is not None:
        flag0 |= ValidFlag0.AUDIO_CONTROL
        buf[7] = cmd.audio_control
    if cmd.mute_led is not None:
        flag1 |= ValidFlag1.MUTE_LED
        buf[8] = int(cmd.mute_led)
    if cmd.motor_power_reduction is not None:
        flag1 |= ValidFlag1.MOTOR_POWER_REDUCTION
        buf[36] = cmd.motor_power_reduction & 0xFF
    if cmd.audio_control2 is not None:
        flag1 |= ValidFlag1.AUDIO_CONTROL2
        buf[37] = cmd.audio_control2
    if cmd.player_leds is not None:
        flag1 |= ValidFlag1.PLAYER_INDICATORS
        buf[42] = int(cmd.led_brightness)
        buf[43] = cmd.player_leds | (0x20 if cmd.player_leds_instant else 0x00)
    if cmd.lightbar_fade_out:
        flag2 |= ValidFlag2.LIGHTBAR_SETUP_CONTROL
        buf[41] = LIGHTBAR_SETUP_LIGHT_OUT
    if cmd.lightbar_rgb is not None:
        flag1 |= ValidFlag1.LIGHTBAR
        buf[44], buf[45], buf[46] = cmd.lightbar_rgb
    return flag0, flag1, flag2


def build_common_output_payload(cmd: OutputCommand) -> bytes:
    """Build the 47-byte common DualSense output payload with firmware safety guards."""
    buf = bytearray(COMMON_OUTPUT_PAYLOAD_SIZE)
    flag0 = ValidFlag0(0)
    flag1 = ValidFlag1(0)
    flag2 = ValidFlag2(0)

    if cmd.enable_rumble or cmd.motor_left > 0 or cmd.motor_right > 0:
        # Guard against firmware pitfall: NEVER set HAPTICS_SELECT (0x02) without
        # COMPATIBLE_VIBRATION (0x01), which would silence USB/BT audio haptics.
        flag0 |= ValidFlag0.COMPATIBLE_VIBRATION | ValidFlag0.HAPTICS_SELECT
        if cmd.preserve_audio_haptics is not False:
            flag2 |= ValidFlag2.COMPATIBLE_VIBRATION2
        buf[2] = cmd.motor_right
        buf[3] = cmd.motor_left

    if cmd.right_trigger is not None:
        flag0 |= ValidFlag0.RIGHT_TRIGGER
        buf[10:21] = cmd.right_trigger.encode(allow_unofficial=cmd.allow_unofficial_triggers)

    if cmd.left_trigger is not None:
        flag0 |= ValidFlag0.LEFT_TRIGGER
        buf[21:32] = cmd.left_trigger.encode(allow_unofficial=cmd.allow_unofficial_triggers)

    flag0, flag1, flag2 = _apply_audio_and_led_fields(buf, cmd, flag0, flag1, flag2)
    buf[0] = int(flag0)
    buf[1] = int(flag1)
    buf[38] = int(flag2)
    return bytes(buf)


def build_usb_output_report(cmd: OutputCommand) -> bytes:
    """Build a complete 48-byte USB Output Report (0x02)."""
    report = bytes([USB_OUTPUT_REPORT_ID]) + build_common_output_payload(cmd)
    if len(report) != USB_OUTPUT_REPORT_SIZE:
        raise RuntimeError(
            f"USB output report length invariant violated: expected {USB_OUTPUT_REPORT_SIZE}, "
            f"got {len(report)}"
        )
    return report


def build_bt_audio_sync(packet_counter: int) -> bytes:
    """Build the 7-byte Bluetooth audio sync TLV (0x11) payload."""
    return bytes([0xFE, 0x40, 0x40, 0x40, 0x40, 0x40, packet_counter & 0xFF])


def _validate_bt_tlv_payloads(
    audio_sync: bytes | None,
    haptics_tlv_64b: bytes | None,
    speaker_opus_200b: bytes | None,
    headset_opus_200b: bytes | None,
) -> None:
    if audio_sync is not None and len(audio_sync) != BT_AUDIO_SYNC_TLV_PAYLOAD_SIZE:
        raise ValueError(
            f"BT audio sync TLV 0x11 payload must be {BT_AUDIO_SYNC_TLV_PAYLOAD_SIZE} bytes, "
            f"got {len(audio_sync)}"
        )
    if haptics_tlv_64b is not None and len(haptics_tlv_64b) != BT_HAPTICS_TLV_PAYLOAD_SIZE:
        raise ValueError(
            f"BT haptics TLV 0x12 payload must be {BT_HAPTICS_TLV_PAYLOAD_SIZE} bytes, "
            f"got {len(haptics_tlv_64b)}"
        )
    if speaker_opus_200b is not None and len(speaker_opus_200b) != BT_SPEAKER_OPUS_PAYLOAD_SIZE:
        raise ValueError(
            f"BT speaker Opus TLV 0x13 payload must be {BT_SPEAKER_OPUS_PAYLOAD_SIZE} bytes, "
            f"got {len(speaker_opus_200b)}"
        )
    if headset_opus_200b is not None and len(headset_opus_200b) != BT_SPEAKER_OPUS_PAYLOAD_SIZE:
        raise ValueError(
            f"BT headset Opus TLV 0x16 payload must be {BT_SPEAKER_OPUS_PAYLOAD_SIZE} bytes, "
            f"got {len(headset_opus_200b)}"
        )


def build_bt_output_report(
    cmd: OutputCommand,
    *,
    seq: int = 0,
    report_id: int = 0x31,
    haptics_tlv_64b: bytes | None = None,
    speaker_opus_200b: bytes | None = None,
    headset_opus_200b: bytes | None = None,
    audio_sync: bytes | None = None,
    include_state: bool = True,
) -> bytes:
    """Build a CRC-32 Bluetooth Output Report (unsized 0x31 state or sized 0x32/0x36/0x39 TLV)."""
    if report_id not in BT_OUTPUT_REPORT_SIZES:
        raise ValueError(f"Unsupported BT output report ID: 0x{report_id:02X}")
    _validate_bt_tlv_payloads(audio_sync, haptics_tlv_64b, speaker_opus_200b, headset_opus_200b)

    body_limit = BT_OUTPUT_REPORT_SIZES[report_id] - 4  # Reserve trailing 4B CRC-32
    buf = bytearray(body_limit)
    buf[0] = report_id
    buf[1] = (seq & 0x0F) << 4

    has_extra_tlv = any(
        p is not None for p in (audio_sync, haptics_tlv_64b, speaker_opus_200b, headset_opus_200b)
    )
    if report_id == 0x31 and not has_extra_tlv:
        if include_state:
            common = build_common_output_payload(cmd)
            buf[2] = int(BtTlvTag.STATE)
            buf[3 : 3 + len(common)] = common
        return append_bt_crc32(buf)

    cursor = 2
    if audio_sync is not None:
        cursor = _append_sized_tlv(buf, cursor, BtTlvTag.AUDIO_SYNC, audio_sync, body_limit)
    if include_state:
        pad = bytes(BT_STATE_TLV_PAYLOAD_SIZE - COMMON_OUTPUT_PAYLOAD_SIZE)
        cursor = _append_sized_tlv(
            buf, cursor, BtTlvTag.STATE, build_common_output_payload(cmd) + pad, body_limit
        )
    if haptics_tlv_64b is not None:
        cursor = _append_sized_tlv(buf, cursor, BtTlvTag.HAPTICS_3KHZ, haptics_tlv_64b, body_limit)
    if speaker_opus_200b is not None:
        cursor = _append_sized_tlv(
            buf, cursor, BtTlvTag.SPEAKER_OPUS, speaker_opus_200b, body_limit
        )
    if headset_opus_200b is not None:
        cursor = _append_sized_tlv(buf, cursor, BtTlvTag.HEADSET, headset_opus_200b, body_limit)
    return append_bt_crc32(buf)


def _append_sized_tlv(
    buf: bytearray, cursor: int, tag: BtTlvTag, payload: bytes, limit: int
) -> int:
    if len(payload) > 0xFF:
        raise ValueError(f"TLV 0x{int(tag):02X} payload exceeds 255 bytes: {len(payload)}")
    needed = 2 + len(payload)
    if cursor + needed > limit:
        raise ValueError(
            f"BT report capacity ({limit}B body) exceeded while appending sized TLV "
            f"0x{int(tag) | BT_TLV_SIZED_FLAG:02X} ({needed}B needed at offset {cursor}); "
            "select a larger report ID (0x32/0x36/0x39)."
        )
    buf[cursor] = int(tag) | BT_TLV_SIZED_FLAG
    buf[cursor + 1] = len(payload)
    buf[cursor + 2 : cursor + needed] = payload
    return cursor + needed
