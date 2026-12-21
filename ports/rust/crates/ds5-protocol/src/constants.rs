pub const SONY_VID: u16 = 0x054C;
pub const DUALSENSE_PID: u16 = 0x0CE6;
pub const DUALSENSE_EDGE_PID: u16 = 0x0DF2;
pub const DS5_DONGLE_PICO_VID: u16 = 0x2E8A;

pub const USB_INPUT_REPORT_ID: u8 = 0x01;
pub const USB_INPUT_REPORT_SIZE: usize = 64;
pub const USB_OUTPUT_REPORT_ID: u8 = 0x02;
pub const USB_OUTPUT_REPORT_SIZE: usize = 48;

pub const BT_INPUT_REPORT_ID: u8 = 0x31;
pub const BT_INPUT_REPORT_SIZE: usize = 78;
pub const BT_INPUT_SUBTYPE_GAMEPLAY_ALT: u8 = 0x00;
pub const BT_INPUT_SUBTYPE_GAMEPLAY: u8 = 0x01;
pub const BT_INPUT_SUBTYPE_MIC: u8 = 0x02;
pub const BT_MIC_OPUS_OFFSET: usize = 3;
pub const BT_MIC_OPUS_LENGTH: usize = 71;

pub const FEATURE_REPORT_CALIBRATION_ID: u8 = 0x05;
pub const FEATURE_REPORT_CALIBRATION_SIZE: usize = 41;
pub const FEATURE_REPORT_PAIRING_ID: u8 = 0x09;
pub const FEATURE_REPORT_PAIRING_SIZE: usize = 20;
pub const FEATURE_REPORT_FIRMWARE_ID: u8 = 0x20;
pub const FEATURE_REPORT_FIRMWARE_SIZE: usize = 64;

/// Read-only awalol/DS5Dongle vendor feature report IDs (ZERO flash write IDs 0xF6/0xFA/0xFB).
pub const FEATURE_REPORT_DS5_DONGLE_CONFIG_ID: u8 = 0xF7;
pub const FEATURE_REPORT_DS5_DONGLE_VERSION_ID: u8 = 0xF8;
pub const FEATURE_REPORT_DS5_DONGLE_TELEMETRY_ID: u8 = 0xF9;
pub const FORBIDDEN_DS5_DONGLE_FLASH_IDS: [u8; 3] = [0xF6, 0xFA, 0xFB];

pub const BT_OUTPUT_STATE_ONLY_REPORT_ID: u8 = 0x31;
pub const BT_TLV_SIZED_FLAG: u8 = 0x80;
pub const BT_STATE_TLV_PAYLOAD_SIZE: usize = 63;
pub const BT_AUDIO_SYNC_TLV_PAYLOAD_SIZE: usize = 7;
pub const BT_HAPTICS_TLV_PAYLOAD_SIZE: usize = 64;
pub const BT_SPEAKER_OPUS_PAYLOAD_SIZE: usize = 200;

pub const LIGHTBAR_SETUP_LIGHT_ON: u8 = 0x01;
pub const LIGHTBAR_SETUP_LIGHT_OUT: u8 = 0x02;

pub const AUDIO_CONTROL_NOISE_CANCEL_ENABLE: u8 = 0x08;
pub const AUDIO_CONTROL_SPEAKER_MUTE_HAPTICS: u8 = 0x08;
pub const AUDIO_CONTROL_SPEAKER_AND_HP: u8 = 0x28;
pub const AUDIO_CONTROL_SPEAKER_ONLY: u8 = 0x38;
pub const AUDIO_CONTROL2_DEFAULT: u8 = 0x00;

pub const USB_AUDIO_SAMPLE_RATE: u32 = 48_000;
pub const USB_AUDIO_OUT_CHANNELS: u16 = 4;
pub const USB_AUDIO_CHANNEL_MASK: u32 = 0x0033;
pub const USB_AUDIO_IN_CHANNELS: u16 = 2;

pub const BT_CRC_SEED_INPUT: u32 = 0x73D3_7CF3;
pub const BT_CRC_SEED_OUTPUT: u32 = 0xEADA_2D49;
pub const BT_CRC_SEED_FEATURE_GET: u32 = 0x9DDD_1DDF;
pub const BT_CRC_SEED_FEATURE_SET: u32 = 0x2060_EFC3;

pub const COMMON_OUTPUT_PAYLOAD_SIZE: usize = 47;
pub const TRIGGER_BLOCK_SIZE: usize = 11;

pub const DANGEROUS_TRIGGER_OPCODES: [u8; 3] = [0xFC, 0xFD, 0xFE];
pub const DEPRECATED_TRIGGER_OPCODES: [u8; 5] = [0x01, 0x02, 0x06, 0x11, 0x12];

pub fn bt_output_report_size(report_id: u8) -> Option<usize> {
    match report_id {
        0x31 => Some(78),
        0x32 => Some(142),
        0x36 => Some(398),
        0x39 => Some(547),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BtTlvTag {
    State = 0x10,
    AudioSync = 0x11,
    Haptics3kHz = 0x12,
    SpeakerOpus = 0x13,
    Headset = 0x16,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum MuteLedMode {
    #[default]
    Off = 0x00,
    On = 0x01,
    Pulse = 0x02,
}

impl MuteLedMode {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Off),
            0x01 => Some(Self::On),
            0x02 => Some(Self::Pulse),
            _ => None,
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum LedBrightness {
    #[default]
    High = 0x00,
    Medium = 0x01,
    Low = 0x02,
}

impl LedBrightness {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::High),
            0x01 => Some(Self::Medium),
            0x02 => Some(Self::Low),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TriggerOpcode {
    Off = 0x05,
    Feedback = 0x21,
    Bow = 0x22,
    Galloping = 0x23,
    Weapon = 0x25,
    Vibration = 0x26,
    Machine = 0x27,
}

pub mod valid_flag0 {
    pub const COMPATIBLE_VIBRATION: u8 = 0x01;
    pub const HAPTICS_SELECT: u8 = 0x02;
    pub const RIGHT_TRIGGER: u8 = 0x04;
    pub const LEFT_TRIGGER: u8 = 0x08;
    pub const HEADPHONE_VOLUME: u8 = 0x10;
    pub const SPEAKER_VOLUME: u8 = 0x20;
    pub const MIC_VOLUME: u8 = 0x40;
    pub const AUDIO_CONTROL: u8 = 0x80;
}

pub mod valid_flag1 {
    pub const MUTE_LED: u8 = 0x01;
    pub const POWER_SAVE_MUTE: u8 = 0x02;
    pub const LIGHTBAR: u8 = 0x04;
    pub const RELEASE_LEDS: u8 = 0x08;
    pub const PLAYER_INDICATORS: u8 = 0x10;
    pub const HAPTIC_LPF: u8 = 0x20;
    pub const MOTOR_POWER_REDUCTION: u8 = 0x40;
    pub const AUDIO_CONTROL2: u8 = 0x80;
}

pub mod valid_flag2 {
    pub const LED_BRIGHTNESS_CONTROL: u8 = 0x01;
    pub const LIGHTBAR_SETUP_CONTROL: u8 = 0x02;
    pub const COMPATIBLE_VIBRATION2: u8 = 0x04;
}

pub mod mute_control {
    pub const NONE: u8 = 0x00;
    pub const TOUCH_POWER_SAVE: u8 = 0x01;
    pub const MOTION_POWER_SAVE: u8 = 0x02;
    pub const HAPTIC_POWER_SAVE: u8 = 0x04;
    pub const AUDIO_POWER_SAVE: u8 = 0x08;
    pub const MIC_MUTE: u8 = 0x10;
    pub const SPEAKER_MUTE: u8 = 0x20;
    pub const HEADPHONE_MUTE: u8 = 0x40;
    pub const HAPTIC_MUTE: u8 = 0x80;
}
