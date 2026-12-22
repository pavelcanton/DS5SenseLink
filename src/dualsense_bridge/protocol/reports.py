"""DualSense USB (0x01/0x02) and Bluetooth (0x31..0x39) HID report encoders and decoders."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Literal

from dualsense_bridge.protocol._validation import (
    check_range,
    mask_mac_address,
    require_bool,
    require_int,
    require_non_negative_int,
    snapshot_byte_buffer,
    strip_control_chars,
)
from dualsense_bridge.protocol.constants import (
    BT_AUDIO_SYNC_TLV_PAYLOAD_SIZE,
    BT_CRC_SEED_INPUT,
    BT_CRC_SEED_OUTPUT,
    BT_HAPTICS_TLV_PAYLOAD_SIZE,
    BT_INPUT_REPORT_ID,
    BT_INPUT_REPORT_SIZE,
    BT_INPUT_SUBTYPE_MIC,
    BT_MIC_OPUS_LENGTH,
    BT_MIC_OPUS_OFFSET,
    BT_OUTPUT_REPORT_SIZES,
    BT_OUTPUT_STATE_ONLY_REPORT_ID,
    BT_SPEAKER_OPUS_PAYLOAD_SIZE,
    BT_STATE_TLV_PAYLOAD_SIZE,
    BT_TLV_SIZED_FLAG,
    COMMON_OUTPUT_PAYLOAD_SIZE,
    DUALSENSE_EDGE_PID,
    FEATURE_REPORT_DS5_DONGLE_CONFIG_ID,
    FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID,
    FEATURE_REPORT_DS5_DONGLE_VERSION_ID,
    FEATURE_REPORT_FIRMWARE_ID,
    FEATURE_REPORT_FIRMWARE_SIZE,
    FEATURE_REPORT_PAIRING_ID,
    FEATURE_REPORT_PAIRING_SIZE,
    LIGHTBAR_SETUP_LIGHT_OUT,
    USB_INPUT_REPORT_ID,
    USB_INPUT_REPORT_SIZE,
    USB_OUTPUT_REPORT_ID,
    USB_OUTPUT_REPORT_SIZE,
    BtTlvTag,
    LedBrightness,
    MuteControl,
    MuteLedMode,
    ValidFlag0,
    ValidFlag1,
    ValidFlag2,
)
from dualsense_bridge.protocol.crc32 import (
    extract_bt_feature_report,
    verify_bt_frame_crc32,
    write_bt_crc32_into,
)
from dualsense_bridge.protocol.triggers import TriggerEffect, validate_raw_trigger_block

BatteryStatus = Literal["discharging", "charging", "full", "error", "unknown"]


def _build_battery_lut() -> tuple[tuple[int, int, BatteryStatus], ...]:
    """Build 256-entry Linux hid-playstation.c battery lookup table."""
    status_map: dict[int, BatteryStatus] = {
        0x0: "discharging",
        0x1: "charging",
        0x2: "full",
        0xA: "error",
        0xB: "error",
        0xF: "error",
    }
    entries: list[tuple[int, int, BatteryStatus]] = []
    for bat_byte in range(256):
        bat_raw = bat_byte & 0x0F
        status = status_map.get((bat_byte >> 4) & 0x0F, "unknown")
        if status in ("discharging", "charging"):
            pct = min(bat_raw * 10 + 5, 100)
        elif status == "full":
            pct = 100
        else:
            pct = 0
        entries.append((bat_raw, pct, status))
    return tuple(entries)


_BAT_LUT: tuple[tuple[int, int, BatteryStatus], ...] = _build_battery_lut()

# Precompiled common input body struct (55 bytes inside 63B payload):
# [0..9] sticks/triggers/seq/buttons (10B), [10..14] pad (5x), [15..26] gyro+accel (6h),
# [27..30] sensor_ts (I), [31] temp (b), [32..39] touch0+touch1 (8B), [40] pad (x),
# [41..42] r2/l2 feedback (2B), [43..51] pad (9x), [52..54] battery+plug+status2 (3B).
_COMMON_INPUT_STRUCT = struct.Struct("<10B5x6hIb8Bx2B9x3B")
_FIRMWARE_NUMS_STRUCT = struct.Struct("<HHII12xH")

# Plain int ValidFlag bitmasks (avoids Python enum.IntFlag.__or__ overhead on hot path)
_F0_RUMBLE_V1: int = int(ValidFlag0.COMPATIBLE_VIBRATION | ValidFlag0.HAPTICS_SELECT)
_F0_HAPTICS_SELECT: int = int(ValidFlag0.HAPTICS_SELECT)
_F0_RIGHT_TRIGGER: int = int(ValidFlag0.RIGHT_TRIGGER)
_F0_LEFT_TRIGGER: int = int(ValidFlag0.LEFT_TRIGGER)
_F0_HEADPHONE_VOL: int = int(ValidFlag0.HEADPHONE_VOLUME)
_F0_SPEAKER_VOL: int = int(ValidFlag0.SPEAKER_VOLUME)
_F0_MIC_VOL: int = int(ValidFlag0.MIC_VOLUME)
_F0_AUDIO_CTRL: int = int(ValidFlag0.AUDIO_CONTROL)

_F1_MUTE_LED: int = int(ValidFlag1.MUTE_LED)
_F1_POWER_SAVE_MUTE: int = int(ValidFlag1.POWER_SAVE_MUTE)
_F1_LIGHTBAR: int = int(ValidFlag1.LIGHTBAR)
_F1_PLAYER_LEDS: int = int(ValidFlag1.PLAYER_INDICATORS)
_F1_HAPTIC_LPF: int = int(ValidFlag1.HAPTIC_LPF)
_F1_MOTOR_POWER_RED: int = int(ValidFlag1.MOTOR_POWER_REDUCTION)
_F1_AUDIO_CTRL2: int = int(ValidFlag1.AUDIO_CONTROL2)

_F2_LED_BRIGHTNESS: int = int(ValidFlag2.LED_BRIGHTNESS_CONTROL)
_F2_LIGHTBAR_SETUP: int = int(ValidFlag2.LIGHTBAR_SETUP_CONTROL)
_F2_COMPAT_VIB2: int = int(ValidFlag2.COMPATIBLE_VIBRATION2)

_BT_TAG_STATE: int = int(BtTlvTag.STATE)
_BT_TAG_AUDIO_SYNC_SIZED: int = int(BtTlvTag.AUDIO_SYNC) | BT_TLV_SIZED_FLAG
_BT_TAG_HAPTICS_SIZED: int = int(BtTlvTag.HAPTICS_3KHZ) | BT_TLV_SIZED_FLAG
_BT_STATE_ZERO_PAD: bytes = bytes(BT_STATE_TLV_PAYLOAD_SIZE - COMMON_OUTPUT_PAYLOAD_SIZE)


def _make_bt_haptics_template() -> bytes:
    tpl = bytearray(BT_OUTPUT_REPORT_SIZES[0x32])
    tpl[0] = 0x32
    tpl[2] = _BT_TAG_AUDIO_SYNC_SIZED
    tpl[3] = BT_AUDIO_SYNC_TLV_PAYLOAD_SIZE
    tpl[4] = 0xFE
    tpl[5:10] = b"\x40\x40\x40\x40\x40"
    tpl[11] = _BT_TAG_HAPTICS_SIZED
    tpl[12] = BT_HAPTICS_TLV_PAYLOAD_SIZE
    return bytes(tpl)


_BT_HAPTICS_TEMPLATE: bytes = _make_bt_haptics_template()


@dataclass(frozen=True, slots=True)
class TouchPoint:
    """Single DualSense touchpad finger contact."""

    active: bool = False
    contact_id: int = 0
    x: int = 0
    y: int = 0


_INACTIVE_TP: TouchPoint = TouchPoint(False, 0, 0, 0)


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
    touch_0: TouchPoint = _INACTIVE_TP
    touch_1: TouchPoint = _INACTIVE_TP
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
    usb_power_on_bt: bool = False
    dock_detected: bool = False
    external_mic_active: bool = False
    haptic_lpf_active: bool = False


@dataclass(frozen=True, slots=True)
class BtMicPacket:
    """Parsed Bluetooth 0x31 (subtype 0x02) 10ms mono Opus microphone packet."""

    sequence: int
    opus_frame: bytes  # 71 bytes mono Opus @ 48 kHz (480 samples)
    crc_valid: bool


@dataclass(frozen=True, slots=True)
class FirmwareInfo:
    """Parsed DualSense Feature Report 0x20 hardware and firmware metadata."""

    build_date: str
    build_time: str
    fw_type: int
    sw_series: int
    hardware_info: int
    firmware_version: int
    update_version: int

    @property
    def hardware_info_hex(self) -> str:
        return f"0x{self.hardware_info:08X}"

    @property
    def firmware_version_hex(self) -> str:
        return f"0x{self.firmware_version:08X}"

    @property
    def update_version_str(self) -> str:
        return f"0x{self.update_version:04X}"


@dataclass(frozen=True, slots=True)
class PairingInfo:
    """Parsed DualSense Feature Report 0x09 controller and host Bluetooth MAC addresses."""

    mac_address: str
    host_mac_address: str

    def __repr__(self) -> str:
        """Zero-PII repr masking raw controller and host Bluetooth MAC addresses."""
        return (
            f"PairingInfo(mac_address={mask_mac_address(self.mac_address)!r}, "
            f"host_mac_address={mask_mac_address(self.host_mac_address)!r})"
        )


def _check_optional_range(name: str, value: int | None, low: int, high: int) -> None:
    if value is not None:
        check_range(name, value, low, high)


def _require_tlv_buffer(
    payload: bytes | bytearray | memoryview, label: str, expected_size: int
) -> bytes:
    buf = snapshot_byte_buffer(payload, label)
    if len(buf) != expected_size:
        raise ValueError(f"{label} must be {expected_size} bytes, got {len(buf)}")
    return buf


@dataclass(frozen=True, slots=True)
class OutputCommand:
    """Declarative DualSense output command with automatic rumble/haptics coexistence guard."""

    left_trigger: TriggerEffect | None = None
    right_trigger: TriggerEffect | None = None
    motor_left: int = 0
    motor_right: int = 0
    enable_rumble: bool = False
    # CRITICAL: When True or None (default), active motors use v2 rumble (flag0=0x02 + flag2=0x04)
    # and idle motors (0, 0) clear emulated rumble bits to restore USB/BT audio haptics;
    # None inherits lower layers during arbitration. False selects legacy v1 (flag0=0x03).
    preserve_audio_haptics: bool | None = None
    lightbar_rgb: tuple[int, int, int] | None = None
    lightbar_fade_out: bool = False  # One-shot BT boot animation clear (LIGHT_OUT = 0x02)
    player_leds: int | None = None
    player_leds_instant: bool = True
    led_brightness: LedBrightness = LedBrightness.HIGH
    explicit_led_brightness: bool = False
    mute_led: MuteLedMode | None = None
    mute_control: MuteControl | int | None = None
    speaker_volume: int | None = None
    headphone_volume: int | None = None
    mic_volume: int | None = None
    audio_control: int | None = None
    audio_control2: int | None = None
    motor_power_reduction: int | None = None
    haptic_lpf: bool | None = None
    allow_unofficial_triggers: bool = True

    def __post_init__(self) -> None:
        if self.left_trigger is not None and not isinstance(self.left_trigger, TriggerEffect):
            raise TypeError(
                "left_trigger must be TriggerEffect or None, "
                f"got {type(self.left_trigger).__name__}"
            )
        if self.right_trigger is not None and not isinstance(self.right_trigger, TriggerEffect):
            raise TypeError(
                "right_trigger must be TriggerEffect or None, "
                f"got {type(self.right_trigger).__name__}"
            )
        require_bool("enable_rumble", self.enable_rumble)
        require_bool("lightbar_fade_out", self.lightbar_fade_out)
        require_bool("player_leds_instant", self.player_leds_instant)
        require_bool("explicit_led_brightness", self.explicit_led_brightness)
        if self.haptic_lpf is not None:
            require_bool("haptic_lpf", self.haptic_lpf)
        require_bool("allow_unofficial_triggers", self.allow_unofficial_triggers)
        if self.preserve_audio_haptics is not None:
            require_bool("preserve_audio_haptics", self.preserve_audio_haptics)
        if not isinstance(self.led_brightness, LedBrightness):
            raise TypeError(
                f"led_brightness must be LedBrightness, got {type(self.led_brightness).__name__}"
            )
        if self.mute_led is not None and not isinstance(self.mute_led, MuteLedMode):
            raise TypeError(
                f"mute_led must be MuteLedMode or None, got {type(self.mute_led).__name__}"
            )
        self._validate_numeric_fields()

    def _validate_numeric_fields(self) -> None:
        check_range("motor_left", self.motor_left, 0, 255)
        check_range("motor_right", self.motor_right, 0, 255)
        if self.lightbar_rgb is not None:
            if not isinstance(self.lightbar_rgb, tuple):
                raise TypeError(
                    "lightbar_rgb must be a 3-tuple of ints, "
                    f"got {type(self.lightbar_rgb).__name__}"
                )
            if len(self.lightbar_rgb) != 3:
                raise ValueError(
                    f"lightbar_rgb must have 3 channels (R, G, B), got {len(self.lightbar_rgb)}"
                )
            for idx, channel in enumerate(self.lightbar_rgb):
                check_range(f"RGB channel[{idx}]", channel, 0, 255)
        _check_optional_range("player_leds", self.player_leds, 0, 0x1F)
        _check_optional_range("speaker_volume", self.speaker_volume, 0, 255)
        _check_optional_range("headphone_volume", self.headphone_volume, 0, 127)
        _check_optional_range("mic_volume", self.mic_volume, 0, 64)
        _check_optional_range("audio_control", self.audio_control, 0, 255)
        _check_optional_range("audio_control2", self.audio_control2, 0, 255)
        _check_optional_range("mute_control", self.mute_control, 0, 255)
        _check_optional_range("motor_power_reduction", self.motor_power_reduction, 0, 255)


def _decode_battery(bat_byte: int) -> tuple[int, int, BatteryStatus]:
    check_range("bat_byte", bat_byte, 0, 255)
    return _BAT_LUT[bat_byte]


def _parse_common_input(payload: bytes | bytearray | memoryview, offset: int = 0) -> InputState:
    """Parse 63-byte common DualSense input body (USB bytes 1..63 or BT bytes 2..64)."""
    (
        lx, ly, rx, ry, l2, r2, seq, b0, b1, b2,
        gx, gy, gz, ax, ay, az,
        sensor_ts, temp,
        t0_0, t0_1, t0_2, t0_3,
        t1_0, t1_1, t1_2, t1_3,
        r2_fb, l2_fb,
        bat_byte, plug_byte, status2_byte,
    ) = _COMMON_INPUT_STRUCT.unpack_from(payload, offset)
    bat_raw, bat_pct, bat_status = _BAT_LUT[bat_byte]
    t0 = (
        _INACTIVE_TP
        if t0_0 == 0x80 and not (t0_1 | t0_2 | t0_3)
        else TouchPoint(
            (t0_0 & 0x80) == 0,
            t0_0 & 0x7F,
            t0_1 | ((t0_2 & 0x0F) << 8),
            (t0_2 >> 4) | (t0_3 << 4),
        )
    )
    t1 = (
        _INACTIVE_TP
        if t1_0 == 0x80 and not (t1_1 | t1_2 | t1_3)
        else TouchPoint(
            (t1_0 & 0x80) == 0,
            t1_0 & 0x7F,
            t1_1 | ((t1_2 & 0x0F) << 8),
            (t1_2 >> 4) | (t1_3 << 4),
        )
    )
    return InputState(
        lx, ly, rx, ry, l2, r2, seq,
        b0 & 0x0F, b0 & 0xF0, b1, b2,
        (gx, gy, gz), (ax, ay, az),
        sensor_ts, temp, t0, t1, r2_fb, l2_fb,
        bat_raw, bat_pct, bat_status,
        bool(plug_byte & 0x01), bool(plug_byte & 0x02), bool(plug_byte & 0x04),
        bool(plug_byte & 0x08), bool(plug_byte & 0x10),
        bool(plug_byte & 0x20), bool(plug_byte & 0x40),
        bool(status2_byte & 0x01), bool(status2_byte & 0x02),
    )


def parse_usb_input_report(report: bytes | bytearray | memoryview) -> InputState:
    """Parse a 64-byte USB Input Report (0x01)."""
    buf = report if type(report) is bytes else snapshot_byte_buffer(report, "report")
    if len(buf) < USB_INPUT_REPORT_SIZE:
        raise ValueError(
            f"USB input report requires {USB_INPUT_REPORT_SIZE} bytes, got {len(buf)}"
        )
    if buf[0] != USB_INPUT_REPORT_ID:
        raise ValueError(f"Expected USB report ID 0x01, got 0x{buf[0]:02X}")
    return _parse_common_input(buf, 1)


def parse_bt_compat_input_report(report: bytes | bytearray | memoryview) -> InputState:
    """Parse a 10-byte Bluetooth compatibility Input Report (0x01) before Feature 0x05 switch."""
    buf = snapshot_byte_buffer(report, "report")
    if len(buf) < 10:
        raise ValueError(f"BT compat input report requires >= 10 bytes, got {len(buf)}")
    if buf[0] != USB_INPUT_REPORT_ID:
        raise ValueError(f"Expected BT compat report ID 0x01, got 0x{buf[0]:02X}")
    b0 = buf[5]
    return InputState(
        lx=buf[1], ly=buf[2], rx=buf[3], ry=buf[4], l2=buf[8], r2=buf[9],
        seq=buf[7] >> 2, dpad=b0 & 0x0F, buttons_0=b0 & 0xF0,
        buttons_1=buf[6], buttons_2=buf[7] & 0x03, temperature=0,
        battery_raw=0, battery_percent=0, battery_status="unknown",
        usb_data=False, usb_power=False,
    )


def parse_bt_input_report(
    report: bytes | bytearray | memoryview, *, verify_crc: bool = True
) -> InputState | BtMicPacket:
    """Parse a 78-byte Bluetooth Input Report (0x31) into InputState or BtMicPacket.

    Aligns with mainline Linux hid-playstation.c & DS5Dongle: after length and IEEE
    CRC-32 (0xA1) validation, bit 1 (BT_INPUT_SUBTYPE_MIC = 0x02) yields BtMicPacket
    and all other flag values parse the 63-byte common gameplay payload at buf[2:65].
    """
    if type(verify_crc) is not bool:
        require_bool("verify_crc", verify_crc)
    buf = report if type(report) is bytes else snapshot_byte_buffer(report, "report")
    if len(buf) < BT_INPUT_REPORT_SIZE:
        raise ValueError(
            f"BT input report requires {BT_INPUT_REPORT_SIZE} bytes, got {len(buf)}"
        )
    if buf[0] != BT_INPUT_REPORT_ID:
        raise ValueError(f"Expected BT report ID 0x31, got 0x{buf[0]:02X}")

    if verify_crc and not verify_bt_frame_crc32(buf, BT_INPUT_REPORT_SIZE, seed=BT_CRC_SEED_INPUT):
        raise ValueError("Bluetooth input report 0x31 failed IEEE CRC-32 verification (seed 0xA1)")

    if (buf[1] & BT_INPUT_SUBTYPE_MIC) != 0:
        mic_crc_ok = (
            True
            if verify_crc
            else verify_bt_frame_crc32(buf, BT_INPUT_REPORT_SIZE, seed=BT_CRC_SEED_INPUT)
        )
        opus_end = BT_MIC_OPUS_OFFSET + BT_MIC_OPUS_LENGTH
        return BtMicPacket(
            sequence=(buf[1] >> 4) | (buf[2] << 4),
            opus_frame=buf[BT_MIC_OPUS_OFFSET:opus_end],
            crc_valid=mic_crc_ok,
        )
    return _parse_common_input(buf, 2)


def parse_feature_firmware_info(
    raw: bytes | bytearray | memoryview,
    *,
    verify_bt_crc: bool = False,
) -> FirmwareInfo:
    """Parse a 64-byte DualSense Feature Report 0x20 (firmware/hardware info)."""
    require_bool("verify_bt_crc", verify_bt_crc)
    buf = snapshot_byte_buffer(raw, "raw")
    if len(buf) < FEATURE_REPORT_FIRMWARE_SIZE:
        raise ValueError(
            f"Feature 0x20 firmware report requires {FEATURE_REPORT_FIRMWARE_SIZE} bytes, "
            f"got {len(buf)}"
        )
    if buf[0] != FEATURE_REPORT_FIRMWARE_ID:
        raise ValueError(f"Expected Feature report ID 0x20, got 0x{buf[0]:02X}")
    if verify_bt_crc and extract_bt_feature_report(buf, FEATURE_REPORT_FIRMWARE_SIZE) is None:
        raise ValueError("Feature 0x20 firmware report failed Bluetooth CRC-32 verification")
    raw_date = buf[1:12].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    raw_time = buf[12:20].split(b"\x00", 1)[0].decode("ascii", errors="replace")
    build_date = strip_control_chars(raw_date).strip()
    build_time = strip_control_chars(raw_time).strip()
    fw_type, sw_series, hw_info, fw_ver, upd_ver = _FIRMWARE_NUMS_STRUCT.unpack_from(buf, 20)
    return FirmwareInfo(
        build_date=build_date,
        build_time=build_time,
        fw_type=fw_type,
        sw_series=sw_series,
        hardware_info=hw_info,
        firmware_version=fw_ver,
        update_version=upd_ver,
    )


def parse_feature_pairing_info(
    raw: bytes | bytearray | memoryview,
    *,
    verify_bt_crc: bool = False,
) -> PairingInfo:
    """Parse a 20-byte DualSense Feature Report 0x09 (controller & host MAC addresses)."""
    require_bool("verify_bt_crc", verify_bt_crc)
    buf = snapshot_byte_buffer(raw, "raw")
    if len(buf) < FEATURE_REPORT_PAIRING_SIZE:
        raise ValueError(
            f"Feature 0x09 pairing report requires {FEATURE_REPORT_PAIRING_SIZE} bytes, "
            f"got {len(buf)}"
        )
    if buf[0] != FEATURE_REPORT_PAIRING_ID:
        raise ValueError(f"Expected Feature report ID 0x09, got 0x{buf[0]:02X}")
    if verify_bt_crc and extract_bt_feature_report(buf, FEATURE_REPORT_PAIRING_SIZE) is None:
        raise ValueError("Feature 0x09 pairing report failed Bluetooth CRC-32 verification")
    mac = ":".join(f"{b:02X}" for b in reversed(buf[1:7]))
    host_mac = ":".join(f"{b:02X}" for b in reversed(buf[10:16]))
    return PairingInfo(mac_address=mac, host_mac_address=host_mac)


def _apply_audio_and_led_fields(
    buf: bytearray, offset: int, cmd: OutputCommand, flag0: int, flag1: int, flag2: int
) -> tuple[int, int, int]:
    if cmd.headphone_volume is not None:
        flag0 |= _F0_HEADPHONE_VOL
        buf[offset + 4] = cmd.headphone_volume
    if cmd.speaker_volume is not None:
        flag0 |= _F0_SPEAKER_VOL
        buf[offset + 5] = cmd.speaker_volume
    if cmd.mic_volume is not None:
        flag0 |= _F0_MIC_VOL
        buf[offset + 6] = cmd.mic_volume
    if cmd.audio_control is not None:
        flag0 |= _F0_AUDIO_CTRL
        buf[offset + 7] = cmd.audio_control
    if cmd.mute_led is not None:
        flag1 |= _F1_MUTE_LED
        buf[offset + 8] = int(cmd.mute_led)
    if cmd.mute_control is not None:
        flag1 |= _F1_POWER_SAVE_MUTE
        buf[offset + 9] = int(cmd.mute_control)
    if cmd.haptic_lpf is not None:
        flag1 |= _F1_HAPTIC_LPF
        buf[offset + 39] = 0x01 if cmd.haptic_lpf else 0x00
    if cmd.motor_power_reduction is not None:
        flag1 |= _F1_MOTOR_POWER_RED
        buf[offset + 36] = cmd.motor_power_reduction
    if cmd.audio_control2 is not None:
        flag1 |= _F1_AUDIO_CTRL2
        buf[offset + 37] = cmd.audio_control2
    if cmd.player_leds is not None:
        flag1 |= _F1_PLAYER_LEDS
        flag2 |= _F2_LED_BRIGHTNESS
        buf[offset + 42] = int(cmd.led_brightness)
        buf[offset + 43] = cmd.player_leds | (0x20 if cmd.player_leds_instant else 0x00)
    elif cmd.explicit_led_brightness or cmd.led_brightness != LedBrightness.HIGH:
        flag2 |= _F2_LED_BRIGHTNESS
        buf[offset + 42] = int(cmd.led_brightness)
    if cmd.lightbar_fade_out:
        flag2 |= _F2_LIGHTBAR_SETUP
        buf[offset + 41] = LIGHTBAR_SETUP_LIGHT_OUT
    if cmd.lightbar_rgb is not None:
        flag1 |= _F1_LIGHTBAR
        buf[offset + 44], buf[offset + 45], buf[offset + 46] = cmd.lightbar_rgb
    return flag0, flag1, flag2


def _write_common_output_payload(buf: bytearray, offset: int, cmd: OutputCommand) -> None:
    """Write the 47-byte common DualSense output payload into buf[offset : offset + 47]."""
    if not isinstance(cmd, OutputCommand):
        raise TypeError(f"cmd must be OutputCommand, got {type(cmd).__name__}")
    flag0 = 0
    flag1 = 0
    flag2 = 0

    has_motors = cmd.motor_left > 0 or cmd.motor_right > 0
    if cmd.preserve_audio_haptics is not False:
        if cmd.enable_rumble or has_motors:
            # DualSense v2 rumble (Linux hid-playstation / SDL3): HAPTICS_SELECT (0x02) paired
            # exclusively with ValidFlag2.COMPATIBLE_VIBRATION2 (0x04), never legacy 0x01.
            # Steady-state idle (enable_rumble=False, 0, 0) clears bits to restore audio haptics;
            # explicit stop-rumble / suspend disarm (enable_rumble=True, 0, 0) emits v2 zero stop.
            flag0 |= _F0_HAPTICS_SELECT
            flag2 |= _F2_COMPAT_VIB2
            buf[offset + 2] = cmd.motor_right
            buf[offset + 3] = cmd.motor_left
    elif cmd.enable_rumble or has_motors:
        # Legacy v1 rumble: HAPTICS_SELECT (0x02) paired exclusively with COMPATIBLE_VIBRATION.
        flag0 |= _F0_RUMBLE_V1
        buf[offset + 2] = cmd.motor_right
        buf[offset + 3] = cmd.motor_left

    if cmd.right_trigger is not None:
        flag0 |= _F0_RIGHT_TRIGGER
        buf[offset + 10 : offset + 21] = validate_raw_trigger_block(
            cmd.right_trigger.encode(allow_unofficial=cmd.allow_unofficial_triggers),
            allow_unofficial=cmd.allow_unofficial_triggers,
        )

    if cmd.left_trigger is not None:
        flag0 |= _F0_LEFT_TRIGGER
        buf[offset + 21 : offset + 32] = validate_raw_trigger_block(
            cmd.left_trigger.encode(allow_unofficial=cmd.allow_unofficial_triggers),
            allow_unofficial=cmd.allow_unofficial_triggers,
        )

    flag0, flag1, flag2 = _apply_audio_and_led_fields(buf, offset, cmd, flag0, flag1, flag2)
    buf[offset] = flag0
    buf[offset + 1] = flag1
    buf[offset + 38] = flag2


def build_common_output_payload(cmd: OutputCommand) -> bytes:
    """Build the 47-byte common DualSense output payload with firmware safety guards."""
    buf = bytearray(COMMON_OUTPUT_PAYLOAD_SIZE)
    _write_common_output_payload(buf, 0, cmd)
    return bytes(buf)


def build_usb_output_report(cmd: OutputCommand) -> bytes:
    """Build a complete 48-byte USB Output Report (0x02)."""
    buf = bytearray(USB_OUTPUT_REPORT_SIZE)
    buf[0] = USB_OUTPUT_REPORT_ID
    _write_common_output_payload(buf, 1, cmd)
    return bytes(buf)


def build_bt_audio_sync(packet_counter: int) -> bytes:
    """Build the 7-byte Bluetooth audio sync TLV (0x11) payload."""
    counter = require_non_negative_int("packet_counter", packet_counter)
    return bytes([0xFE, 0x40, 0x40, 0x40, 0x40, 0x40, counter & 0xFF])


def build_bt_haptics_report(
    seq: int, pkt_counter: int, tlv_64b: bytes | bytearray | memoryview
) -> bytes:
    """Fast-path builder for 142-byte BT 0x32 haptics report (0x91 0x07 + 0x92 0x40 + CRC32)."""
    seq_val = require_non_negative_int("seq", seq)
    pkt_val = require_non_negative_int("pkt_counter", pkt_counter)
    tlv_buf = _require_tlv_buffer(
        tlv_64b, "BT haptics TLV 0x12 payload", BT_HAPTICS_TLV_PAYLOAD_SIZE
    )
    buf = bytearray(_BT_HAPTICS_TEMPLATE)
    buf[1] = (seq_val & 0x0F) << 4
    buf[10] = pkt_val & 0xFF
    buf[13:77] = tlv_buf
    return write_bt_crc32_into(buf, BT_CRC_SEED_OUTPUT)


def _opt_tlv(
    payload: bytes | bytearray | memoryview | None, label: str, expected_size: int
) -> bytes | None:
    return _require_tlv_buffer(payload, label, expected_size) if payload is not None else None


def _validate_bt_tlv_payloads(
    audio_sync: bytes | bytearray | memoryview | None,
    haptics_tlv_64b: bytes | bytearray | memoryview | None,
    speaker_opus_200b: bytes | bytearray | memoryview | None,
    headset_opus_200b: bytes | bytearray | memoryview | None,
) -> tuple[bytes | None, bytes | None, bytes | None, bytes | None]:
    opus_sz = BT_SPEAKER_OPUS_PAYLOAD_SIZE
    return (
        _opt_tlv(audio_sync, "BT audio sync TLV 0x11 payload", BT_AUDIO_SYNC_TLV_PAYLOAD_SIZE),
        _opt_tlv(haptics_tlv_64b, "BT haptics TLV 0x12 payload", BT_HAPTICS_TLV_PAYLOAD_SIZE),
        _opt_tlv(speaker_opus_200b, "BT speaker Opus TLV 0x13 payload", opus_sz),
        _opt_tlv(headset_opus_200b, "BT headset Opus TLV 0x16 payload", opus_sz),
    )


def _append_bt_report_tlvs(
    buf: bytearray,
    cmd: OutputCommand,
    body_limit: int,
    *,
    include_state: bool,
    audio_sync: bytes | None,
    haptics_tlv_64b: bytes | None,
    speaker_opus_200b: bytes | None,
    headset_opus_200b: bytes | None,
) -> None:
    cursor = 2
    if audio_sync is not None:
        cursor = _append_sized_tlv(buf, cursor, BtTlvTag.AUDIO_SYNC, audio_sync, body_limit)
    if include_state:
        state_payload = build_common_output_payload(cmd) + _BT_STATE_ZERO_PAD
        cursor = _append_sized_tlv(buf, cursor, BtTlvTag.STATE, state_payload, body_limit)
    if haptics_tlv_64b is not None:
        cursor = _append_sized_tlv(buf, cursor, BtTlvTag.HAPTICS_3KHZ, haptics_tlv_64b, body_limit)
    if speaker_opus_200b is not None:
        cursor = _append_sized_tlv(
            buf, cursor, BtTlvTag.SPEAKER_OPUS, speaker_opus_200b, body_limit
        )
    if headset_opus_200b is not None:
        _append_sized_tlv(buf, cursor, BtTlvTag.HEADSET, headset_opus_200b, body_limit)


def _validate_bt_report_header(
    cmd: OutputCommand, seq: int, report_id: int, include_state: bool
) -> tuple[int, int, int]:
    if not isinstance(cmd, OutputCommand):
        raise TypeError(f"cmd must be OutputCommand, got {type(cmd).__name__}")
    seq_val = require_non_negative_int("seq", seq)
    rid_val = require_int("report_id", report_id)
    require_bool("include_state", include_state)
    total_size = BT_OUTPUT_REPORT_SIZES.get(rid_val)
    if total_size is None:
        raise ValueError(f"Unsupported BT output report ID: 0x{rid_val:02X}")
    return seq_val, rid_val, total_size


def build_bt_output_report(
    cmd: OutputCommand,
    *,
    seq: int = 0,
    report_id: int = 0x31,
    haptics_tlv_64b: bytes | bytearray | memoryview | None = None,
    speaker_opus_200b: bytes | bytearray | memoryview | None = None,
    headset_opus_200b: bytes | bytearray | memoryview | None = None,
    audio_sync: bytes | bytearray | memoryview | None = None,
    include_state: bool = True,
) -> bytes:
    """Build a CRC-32 Bluetooth Output Report (unsized 0x31 state or sized 0x32/0x36/0x39 TLV)."""
    seq_val, rid_val, total_size = _validate_bt_report_header(cmd, seq, report_id, include_state)
    sync_v, hap_v, spk_v, hs_v = _validate_bt_tlv_payloads(
        audio_sync, haptics_tlv_64b, speaker_opus_200b, headset_opus_200b
    )

    body_limit = total_size - 4  # Reserve trailing 4B CRC-32
    buf = bytearray(total_size)
    buf[0] = rid_val
    buf[1] = (seq_val & 0x0F) << 4

    has_extra_tlv = (
        sync_v is not None or hap_v is not None or spk_v is not None or hs_v is not None
    )
    if rid_val == BT_OUTPUT_STATE_ONLY_REPORT_ID:
        if has_extra_tlv:
            raise ValueError(
                "BT output report 0x31 is state-only and does not support sized "
                "audio/haptics/sync TLVs; use report_id 0x32, 0x36, or 0x39."
            )
        if include_state:
            buf[2] = _BT_TAG_STATE
            _write_common_output_payload(buf, 3, cmd)
        return write_bt_crc32_into(buf, BT_CRC_SEED_OUTPUT)

    _append_bt_report_tlvs(
        buf,
        cmd,
        body_limit,
        include_state=include_state,
        audio_sync=sync_v,
        haptics_tlv_64b=hap_v,
        speaker_opus_200b=spk_v,
        headset_opus_200b=hs_v,
    )
    return write_bt_crc32_into(buf, BT_CRC_SEED_OUTPUT)


def _append_sized_tlv(
    buf: bytearray,
    cursor: int,
    tag: BtTlvTag,
    payload: bytes | bytearray | memoryview,
    limit: int,
) -> int:
    if not isinstance(buf, bytearray):
        raise TypeError(f"buf must be bytearray, got {type(buf).__name__}")
    if not isinstance(tag, BtTlvTag):
        raise TypeError(f"tag must be BtTlvTag, got {type(tag).__name__}")
    cur = require_non_negative_int("cursor", cursor)
    lim = require_non_negative_int("limit", limit)
    buf_len = bytearray.__len__(buf)
    if lim > buf_len:
        raise ValueError(f"limit ({lim}) exceeds buffer size ({buf_len})")
    data = snapshot_byte_buffer(payload, "payload")
    data_len = len(data)
    if data_len > 0xFF:
        raise ValueError(f"TLV 0x{int(tag):02X} payload exceeds 255 bytes: {data_len}")
    needed = 2 + data_len
    if cur + needed > lim:
        raise ValueError(
            f"BT report capacity ({lim}B body) exceeded while appending sized TLV "
            f"0x{int(tag) | BT_TLV_SIZED_FLAG:02X} ({needed}B needed at offset {cur}); "
            "select a larger report ID (0x32/0x36/0x39)."
        )
    buf[cur] = int(tag) | BT_TLV_SIZED_FLAG
    buf[cur + 1] = data_len
    buf[cur + 2 : cur + needed] = data
    return cur + needed


_DS5_DONGLE_CONFIG_VERSION: int = 5
_DS5_DONGLE_CONFIG_MIN_BODY: int = 24
_DS5_DONGLE_MIN_FW_TUPLE: tuple[int, int, int] = (0, 8, 0)
_DS5_DONGLE_WEAK_RSSI_DBM: int = -78

_BDM_REVISION_MAP: dict[int, str] = {
    0x03: "BDM-010",
    0x04: "BDM-020",
    0x05: "BDM-030",
    0x06: "BDM-040",
    0x07: "BDM-050",
    0x08: "BDM-050",
    0x09: "BDM-060R",
    0x11: "BDM-060M",
    0x13: "BDM-060X",
}
_MIRRORED_LED_HW_CODES: frozenset[int] = frozenset({0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x11, 0x13})


@dataclass(frozen=True, slots=True)
class DS5DongleSnapshot:
    """Read-only awalol/DS5Dongle telemetry snapshot (0xF8/0xF7/0xF9; zero flash writes)."""

    detected: bool = False
    feature_0xf8_supported: bool = False
    feature_0xf7_supported: bool = False
    feature_0xf9_supported: bool = False
    firmware_version: str = ""
    config_version: int | None = None
    rssi_dbm: int | None = None
    lock_volume: int | None = None
    trigger_reduce: int | None = None
    mic_select: int | None = None
    speaker_select: int | None = None
    mic_active: bool = False
    speaker_active: bool = False
    warnings: tuple[str, ...] = ()

    def to_public_dict(self) -> dict[str, object]:
        return {
            "detected": self.detected, "feature_0xf8_supported": self.feature_0xf8_supported,
            "feature_0xf7_supported": self.feature_0xf7_supported,
            "feature_0xf9_supported": self.feature_0xf9_supported,
            "firmware_version": self.firmware_version, "config_version": self.config_version,
            "rssi_dbm": self.rssi_dbm, "lock_volume": self.lock_volume,
            "trigger_reduce": self.trigger_reduce, "mic_select": self.mic_select,
            "speaker_select": self.speaker_select, "mic_active": self.mic_active,
            "speaker_active": self.speaker_active, "warnings": list(self.warnings),
        }


@dataclass(frozen=True, slots=True)
class BoardRevisionInfo:
    """Pure zero-I/O DualSense board revision & firmware advisory decoded from Feature 0x20."""

    bdm_revision: str
    hw_rev_code: int
    is_edge: bool
    player_led_layout: Literal["full", "mirrored"]
    supports_improved_rumble: bool
    firmware_advisory: str | None

    def to_public_dict(self) -> dict[str, object]:
        return {
            "bdm_revision": self.bdm_revision, "hw_rev_code": self.hw_rev_code,
            "is_edge": self.is_edge, "player_led_layout": self.player_led_layout,
            "supports_improved_rumble": self.supports_improved_rumble,
            "firmware_advisory": self.firmware_advisory,
        }


_MAX_SEMVER_PART_DIGITS: int = 9


def _parse_semver_prefix(version: str) -> tuple[int, int, int, int] | None:
    cleaned = version.strip()
    if cleaned[:1] in ("v", "V"):
        cleaned = cleaned[1:]
    if not cleaned or any(ch.isspace() for ch in cleaned):
        return None
    without_build, plus, build_meta = cleaned.partition("+")
    if plus and (not build_meta or "+" in build_meta):
        return None
    core, dash, prerelease = without_build.partition("-")
    if dash and not prerelease:
        return None
    parts = core.split(".")
    if not (1 <= len(parts) <= 3):
        return None
    nums: list[int] = []
    for part in parts:
        ok = part and len(part) <= _MAX_SEMVER_PART_DIGITS and part.isascii() and part.isdigit()
        if not ok:
            return None
        nums.append(int(part))
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2], 0 if dash else 1)


def _opt_int(name: str, value: int | None) -> int | None:
    return None if value is None else require_int(name, value)


def compute_ds5_dongle_warnings(
    *,
    firmware_version: str = "",
    rssi_dbm: int | None = None,
    lock_volume: int | None = None,
    trigger_reduce: int | None = None,
    mic_select: int | None = None,
    speaker_select: int | None = None,
) -> tuple[str, ...]:
    """Compute allowlisted conflict warning codes for DS5Dongle read-only telemetry."""
    if not isinstance(firmware_version, str):
        raise TypeError(f"firmware_version must be str, got {type(firmware_version).__name__}")
    rssi_val = _opt_int("rssi_dbm", rssi_dbm)
    lock_val = _opt_int("lock_volume", lock_volume)
    trig_val = _opt_int("trigger_reduce", trigger_reduce)
    mic_val = _opt_int("mic_select", mic_select)
    spk_val = _opt_int("speaker_select", speaker_select)
    warns: list[str] = []
    if lock_val is not None and lock_val > 0:
        warns.append("DONGLE_LOCK_VOLUME")
    if trig_val is not None and trig_val > 0:
        warns.append("DONGLE_TRIGGER_REDUCE")
    if mic_val is not None and mic_val != 0:
        warns.append("DONGLE_FORCED_MIC")
    if spk_val is not None and spk_val != 0:
        warns.append("DONGLE_FORCED_SPEAKER")
    parsed_fw = _parse_semver_prefix(firmware_version)
    if parsed_fw is not None and parsed_fw < (*_DS5_DONGLE_MIN_FW_TUPLE, 1):
        warns.append("DONGLE_OUTDATED_FW")
    if rssi_val is not None and -127 <= rssi_val < _DS5_DONGLE_WEAK_RSSI_DBM:
        warns.append("DONGLE_WEAK_RSSI")
    return tuple(warns)


def parse_ds5_dongle_version(raw: bytes | bytearray | memoryview) -> str:
    """Parse read-only DS5Dongle Feature 0xF8 firmware version string (sanitized ASCII)."""
    buf = snapshot_byte_buffer(raw, "raw")
    if len(buf) < 2:
        raise ValueError(f"DS5Dongle Feature 0xF8 requires >= 2 bytes, got {len(buf)}")
    if buf[0] != FEATURE_REPORT_DS5_DONGLE_VERSION_ID:
        raise ValueError(f"Expected DS5Dongle Feature report ID 0xF8, got 0x{buf[0]:02X}")
    raw_str = buf[1:].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
    cleaned = "".join(ch for ch in strip_control_chars(raw_str) if 0x20 <= ord(ch) <= 0x7E)
    return cleaned.strip()[:32]


def parse_ds5_dongle_config(raw: bytes | bytearray | memoryview) -> dict[str, int | None]:
    """Parse read-only DS5Dongle Feature 0xF7 Config_body (strict v5 & >= 24B body)."""
    buf = snapshot_byte_buffer(raw, "raw")
    if len(buf) < 2:
        raise ValueError(f"DS5Dongle Feature 0xF7 requires >= 2 bytes, got {len(buf)}")
    if buf[0] != FEATURE_REPORT_DS5_DONGLE_CONFIG_ID:
        raise ValueError(f"Expected DS5Dongle Feature report ID 0xF7, got 0x{buf[0]:02X}")
    body = buf[1:]
    cfg_ver = int(body[0])
    if cfg_ver != _DS5_DONGLE_CONFIG_VERSION or len(body) < _DS5_DONGLE_CONFIG_MIN_BODY:
        return {
            "config_version": cfg_ver, "lock_volume": None, "trigger_reduce": None,
            "mic_select": None, "speaker_select": None,
        }
    return {
        "config_version": cfg_ver, "mic_select": int(body[15]), "speaker_select": int(body[16]),
        "trigger_reduce": int(body[18]), "lock_volume": int(body[19]),
    }


def parse_ds5_dongle_telemetry(raw: bytes | bytearray | memoryview) -> tuple[int, bool, bool]:
    """Parse read-only DS5Dongle Feature 0xF9 live telemetry -> (rssi_dbm, mic_act, spk_act)."""
    buf = snapshot_byte_buffer(raw, "raw")
    if len(buf) < 2:
        raise ValueError(f"DS5Dongle Feature 0xF9 requires >= 2 bytes, got {len(buf)}")
    if buf[0] != FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID:
        raise ValueError(f"Expected DS5Dongle Feature report ID 0xF9, got 0x{buf[0]:02X}")
    rssi_dbm = int(struct.unpack_from("<b", buf, 1)[0])
    flags = int(buf[2]) if len(buf) >= 3 else 0
    valid = (flags & 0x80) != 0
    return rssi_dbm, bool(flags & 0x01) if valid else False, bool(flags & 0x02) if valid else False


def decode_board_revision(
    hardware_info: int, pid: int, update_version: int = 0
) -> BoardRevisionInfo:
    """Decode DualSense board revision (BDM-010..060R/M/X or Edge) from Feature 0x20."""
    hw_info, pid_val = require_int("hardware_info", hardware_info), require_int("pid", pid)
    upd_val = require_int("update_version", update_version)
    hw_rev_code = (hw_info >> 8) & 0xFF
    is_edge = pid_val == DUALSENSE_EDGE_PID
    bdm = (
        "DualSense Edge" if is_edge
        else _BDM_REVISION_MAP.get(hw_rev_code, f"Unknown (0x{hw_rev_code:02X})")
    )
    led_layout: Literal["full", "mirrored"] = (
        "mirrored" if (not is_edge and hw_rev_code in _MIRRORED_LED_HW_CODES) else "full"
    )
    advisory = (
        f"Доступна более новая прошивка контроллера (текущая 0x{upd_val:04X}). "
        "Обновление через официальное приложение PlayStation Accessories улучшает вибрацию."
        if (not is_edge and 0 < upd_val < 0x0224) else None
    )
    return BoardRevisionInfo(
        bdm_revision=bdm, hw_rev_code=hw_rev_code, is_edge=is_edge, player_led_layout=led_layout,
        supports_improved_rumble=(True if is_edge else upd_val >= 0x0224),
        firmware_advisory=advisory,
    )
