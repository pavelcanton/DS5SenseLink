"""Byte-level constants for Sony DualSense and DualSense Edge HID protocols."""

from __future__ import annotations

from collections.abc import Mapping
from enum import IntEnum, IntFlag
from types import MappingProxyType

SONY_VID: int = 0x054C
DUALSENSE_PID: int = 0x0CE6
DUALSENSE_EDGE_PID: int = 0x0DF2
SUPPORTED_PIDS: frozenset[int] = frozenset({DUALSENSE_PID, DUALSENSE_EDGE_PID})

# Report IDs and exact wire sizes (bytes, including report ID byte)
USB_INPUT_REPORT_ID: int = 0x01
USB_INPUT_REPORT_SIZE: int = 64
USB_OUTPUT_REPORT_ID: int = 0x02
USB_OUTPUT_REPORT_SIZE: int = 48

BT_INPUT_REPORT_ID: int = 0x31
BT_INPUT_REPORT_SIZE: int = 78
BT_INPUT_SUBTYPE_GAMEPLAY_ALT: int = 0x00
BT_INPUT_SUBTYPE_GAMEPLAY: int = 0x01
BT_INPUT_SUBTYPE_MIC: int = 0x02
BT_MIC_OPUS_OFFSET: int = 3
BT_MIC_OPUS_LENGTH: int = 71

FEATURE_REPORT_CALIBRATION_ID: int = 0x05
FEATURE_REPORT_CALIBRATION_SIZE: int = 41
FEATURE_REPORT_PAIRING_ID: int = 0x09
FEATURE_REPORT_PAIRING_SIZE: int = 20
FEATURE_REPORT_FIRMWARE_ID: int = 0x20
FEATURE_REPORT_FIRMWARE_SIZE: int = 64
# Read-only awalol/DS5Dongle vendor feature report IDs (ZERO flash write IDs 0xF6/0xFA/0xFB!)
FEATURE_REPORT_DS5_DONGLE_CONFIG_ID: int = 0xF7
FEATURE_REPORT_DS5_DONGLE_VERSION_ID: int = 0xF8
FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID: int = 0xF9

BT_OUTPUT_STATE_ONLY_REPORT_ID: int = 0x31
BT_OUTPUT_REPORT_SIZES: Mapping[int, int] = MappingProxyType(
    {
        0x31: 78,
        0x32: 142,
        0x36: 398,
        0x39: 547,
    }
)


# Bluetooth TLV subpacket tags inside output reports 0x31..0x39
class BtTlvTag(IntEnum):
    """Bluetooth output report TLV subpacket tags."""

    STATE = 0x10
    AUDIO_SYNC = 0x11
    HAPTICS_3KHZ = 0x12
    SPEAKER_OPUS = 0x13
    HEADSET = 0x16


BT_TLV_SIZED_FLAG: int = 0x80
BT_TLV_DUAL_FRAME_FLAG: int = 0x40
BT_STATE_TLV_PAYLOAD_SIZE: int = 63  # 47-byte common payload + 16-byte zero padding
BT_AUDIO_SYNC_TLV_PAYLOAD_SIZE: int = 7  # [0xFE, 0x40*5, packet_counter]
BT_HAPTICS_TLV_PAYLOAD_SIZE: int = 64  # 32 stereo signed int8 samples @ 3 kHz
BT_SPEAKER_OPUS_PAYLOAD_SIZE: int = 200  # 200-byte CBR Opus frame

# Lightbar setup animation commands (common[41], gated by ValidFlag2.LIGHTBAR_SETUP_CONTROL)
LIGHTBAR_SETUP_LIGHT_ON: int = 0x01
LIGHTBAR_SETUP_LIGHT_OUT: int = 0x02

# Audio control routing flags (common[7], gated by ValidFlag0.AUDIO_CONTROL)
# Bit 3 (0x08) enables mic noise cancellation and prevents ~50% Sony FW speaker/headset attenuation.
AUDIO_CONTROL_NOISE_CANCEL_ENABLE: int = 0x08
AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS: int = 0x08  # Route ch1-2 to headphones; mono speaker off
AUDIO_CONTROL_SPEAKER_AND_HP: int = 0x28
AUDIO_CONTROL_SPEAKER_ONLY: int = 0x38
AUDIO_CONTROL2_DEFAULT: int = 0x00

# USB Audio interface specification
USB_AUDIO_SAMPLE_RATE: int = 48_000
USB_AUDIO_OUT_CHANNELS: int = 4
USB_AUDIO_CHANNEL_MASK: int = 0x0033  # FL | FR | BL | BR
USB_AUDIO_IN_CHANNELS: int = 2

# Bluetooth HIDP transaction header bytes & IEEE 802.3 CRC-32 pre-seeds
BT_CRC_HEADER_INPUT: int = 0xA1  # DATA | INPUT
BT_CRC_HEADER_OUTPUT: int = 0xA2  # DATA | OUTPUT
BT_CRC_HEADER_FEATURE_GET: int = 0xA3  # DATA | FEATURE (response)
BT_CRC_HEADER_FEATURE_SET: int = 0x53  # SET_REPORT | FEATURE (request)

BT_CRC_SEED_INPUT: int = 0x73D37CF3
BT_CRC_SEED_OUTPUT: int = 0xEADA2D49
BT_CRC_SEED_FEATURE_GET: int = 0x9DDD1DDF
BT_CRC_SEED_FEATURE_SET: int = 0x2060EFC3

COMMON_OUTPUT_PAYLOAD_SIZE: int = 47
TRIGGER_BLOCK_SIZE: int = 11


class ValidFlag0(IntFlag):
    """Bitmask for common[0] (USB byte 1)."""

    COMPATIBLE_VIBRATION = 0x01
    HAPTICS_SELECT = 0x02
    RIGHT_TRIGGER = 0x04
    LEFT_TRIGGER = 0x08
    HEADPHONE_VOLUME = 0x10
    SPEAKER_VOLUME = 0x20
    MIC_VOLUME = 0x40
    AUDIO_CONTROL = 0x80


class ValidFlag1(IntFlag):
    """Bitmask for common[1] (USB byte 2)."""

    MUTE_LED = 0x01
    POWER_SAVE_MUTE = 0x02
    LIGHTBAR = 0x04
    RELEASE_LEDS = 0x08
    PLAYER_INDICATORS = 0x10
    HAPTIC_LPF = 0x20
    MOTOR_POWER_REDUCTION = 0x40
    AUDIO_CONTROL2 = 0x80


class ValidFlag2(IntFlag):
    """Bitmask for common[38] (USB byte 39)."""

    LED_BRIGHTNESS_CONTROL = 0x01
    LIGHTBAR_SETUP_CONTROL = 0x02
    COMPATIBLE_VIBRATION2 = 0x04


class MuteControl(IntFlag):
    """Power-save / audio mute control bitmask for output common[9] (ValidFlag1.POWER_SAVE_MUTE)."""

    NONE = 0x00
    TOUCH_POWER_SAVE = 0x01
    MOTION_POWER_SAVE = 0x02
    HAPTIC_POWER_SAVE = 0x04
    AUDIO_POWER_SAVE = 0x08
    # Non-conflicting legacy aliases for power-save bits 0, 1, 3
    TOUCH_MUTE = 0x01
    MOTION_MUTE = 0x02
    AUDIO_MUTE = 0x08
    MIC_MUTE = 0x10
    SPEAKER_MUTE = 0x20
    HEADPHONE_MUTE = 0x40
    HAPTIC_MUTE = 0x80


class MuteLedMode(IntEnum):
    """Hardware mute button LED state."""

    OFF = 0x00
    ON = 0x01
    PULSE = 0x02


class LedBrightness(IntEnum):
    """Player LED brightness levels."""

    HIGH = 0x00
    MEDIUM = 0x01
    LOW = 0x02


class TriggerOpcode(IntEnum):
    """Adaptive trigger opcodes (Nielk1 / Sony DualSense firmware)."""

    OFF = 0x05
    FEEDBACK = 0x21
    BOW = 0x22
    GALLOPING = 0x23
    WEAPON = 0x25
    VIBRATION = 0x26
    MACHINE = 0x27


OFFICIAL_TRIGGER_OPCODES: frozenset[int] = frozenset(
    {
        TriggerOpcode.OFF,
        TriggerOpcode.FEEDBACK,
        TriggerOpcode.WEAPON,
        TriggerOpcode.VIBRATION,
    }
)

UNOFFICIAL_EXTENDED_TRIGGER_OPCODES: frozenset[int] = frozenset(
    {
        TriggerOpcode.BOW,
        TriggerOpcode.GALLOPING,
        TriggerOpcode.MACHINE,
    }
)

ALLOWED_TRIGGER_OPCODES: frozenset[int] = (
    OFFICIAL_TRIGGER_OPCODES | UNOFFICIAL_EXTENDED_TRIGGER_OPCODES
)

# Deprecated legacy opcodes: never emit and block in raw trigger firewall
DEPRECATED_TRIGGER_OPCODES: frozenset[int] = frozenset({0x01, 0x02, 0x06, 0x11, 0x12})

# Dangerous factory/debug opcodes: can wedge trigger MCU until physical pinhole reset
DANGEROUS_TRIGGER_OPCODES: frozenset[int] = frozenset({0xFC, 0xFD, 0xFE})
