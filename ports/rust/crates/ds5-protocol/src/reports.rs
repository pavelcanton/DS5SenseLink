//! DualSense USB (0x01/0x02) and Bluetooth (0x31..0x39) HID report encoders and decoders.

use serde::{Deserialize, Serialize};

use crate::constants::{
    BT_AUDIO_SYNC_TLV_PAYLOAD_SIZE, BT_CRC_SEED_FEATURE_GET, BT_CRC_SEED_INPUT, BT_CRC_SEED_OUTPUT,
    BT_HAPTICS_TLV_PAYLOAD_SIZE, BT_INPUT_REPORT_ID, BT_INPUT_REPORT_SIZE, BT_INPUT_SUBTYPE_MIC,
    BT_MIC_OPUS_LENGTH, BT_MIC_OPUS_OFFSET, BT_OUTPUT_STATE_ONLY_REPORT_ID,
    BT_SPEAKER_OPUS_PAYLOAD_SIZE, BT_STATE_TLV_PAYLOAD_SIZE, BT_TLV_SIZED_FLAG, BtTlvTag,
    COMMON_OUTPUT_PAYLOAD_SIZE, FEATURE_REPORT_FIRMWARE_ID, FEATURE_REPORT_FIRMWARE_SIZE,
    FEATURE_REPORT_PAIRING_ID, FEATURE_REPORT_PAIRING_SIZE, LIGHTBAR_SETUP_LIGHT_OUT,
    LedBrightness, MuteLedMode, USB_INPUT_REPORT_ID, USB_INPUT_REPORT_SIZE, USB_OUTPUT_REPORT_ID,
    USB_OUTPUT_REPORT_SIZE, bt_output_report_size, valid_flag0, valid_flag1, valid_flag2,
};
use crate::crc32::{extract_bt_feature_report, verify_bt_frame_crc32, write_bt_crc32_into};
use crate::error::ProtocolError;
use crate::triggers::TriggerEffect;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatteryStatus {
    Discharging,
    Charging,
    #[default]
    Full,
    Error,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TouchPoint {
    pub active: bool,
    pub contact_id: u8,
    pub x: u16,
    pub y: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputState {
    pub lx: u8,
    pub ly: u8,
    pub rx: u8,
    pub ry: u8,
    pub l2: u8,
    pub r2: u8,
    pub seq: u8,
    pub dpad: u8,
    pub buttons_0: u8,
    pub buttons_1: u8,
    pub buttons_2: u8,
    pub gyro: [i16; 3],
    pub accel: [i16; 3],
    pub sensor_timestamp: u32,
    pub temperature: i8,
    pub touch_0: TouchPoint,
    pub touch_1: TouchPoint,
    pub r2_feedback_status: u8,
    pub l2_feedback_status: u8,
    pub battery_raw: u8,
    pub battery_percent: u8,
    pub battery_status: BatteryStatus,
    pub headphones_connected: bool,
    pub mic_connected: bool,
    pub mic_muted: bool,
    pub usb_data: bool,
    pub usb_power: bool,
    pub usb_power_on_bt: bool,
    pub dock_detected: bool,
    pub external_mic_active: bool,
    pub haptic_lpf_active: bool,
}

impl Default for InputState {
    fn default() -> Self {
        Self {
            lx: 128,
            ly: 128,
            rx: 128,
            ry: 128,
            l2: 0,
            r2: 0,
            seq: 0,
            dpad: 8,
            buttons_0: 0,
            buttons_1: 0,
            buttons_2: 0,
            gyro: [0; 3],
            accel: [0; 3],
            sensor_timestamp: 0,
            temperature: 25,
            touch_0: TouchPoint::default(),
            touch_1: TouchPoint::default(),
            r2_feedback_status: 0,
            l2_feedback_status: 0,
            battery_raw: 10,
            battery_percent: 100,
            battery_status: BatteryStatus::Full,
            headphones_connected: false,
            mic_connected: false,
            mic_muted: false,
            usb_data: true,
            usb_power: true,
            usb_power_on_bt: false,
            dock_detected: false,
            external_mic_active: false,
            haptic_lpf_active: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BtMicPacket {
    pub sequence: u16,
    pub opus_frame: Vec<u8>,
    pub crc_valid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtInputPacket {
    Gameplay(InputState),
    Mic(BtMicPacket),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareInfo {
    pub build_date: String,
    pub build_time: String,
    pub fw_type: u16,
    pub sw_series: u16,
    pub hardware_info: u32,
    pub firmware_version: u32,
    pub update_version: u16,
}

impl FirmwareInfo {
    pub fn hardware_info_hex(&self) -> String {
        format!("0x{:08X}", self.hardware_info)
    }

    pub fn firmware_version_hex(&self) -> String {
        format!("0x{:08X}", self.firmware_version)
    }

    pub fn update_version_str(&self) -> String {
        format!("0x{:04X}", self.update_version)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PairingInfo {
    pub mac_address: String,
    pub host_mac_address: String,
}

impl std::fmt::Debug for PairingInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingInfo")
            .field("mac_address", &"<redacted>")
            .field("host_mac_address", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputCommand {
    pub left_trigger: Option<TriggerEffect>,
    pub right_trigger: Option<TriggerEffect>,
    pub motor_left: u8,
    pub motor_right: u8,
    pub enable_rumble: bool,
    pub preserve_audio_haptics: Option<bool>,
    pub lightbar_rgb: Option<[u8; 3]>,
    pub lightbar_fade_out: bool,
    pub player_leds: Option<u8>,
    pub player_leds_instant: bool,
    pub led_brightness: LedBrightness,
    pub explicit_led_brightness: bool,
    pub mute_led: Option<MuteLedMode>,
    pub mute_control: Option<u8>,
    pub speaker_volume: Option<u8>,
    pub headphone_volume: Option<u8>,
    pub mic_volume: Option<u8>,
    pub audio_control: Option<u8>,
    pub audio_control2: Option<u8>,
    pub motor_power_reduction: Option<u8>,
    pub haptic_lpf: Option<bool>,
    pub allow_unofficial_triggers: bool,
}

impl Default for OutputCommand {
    fn default() -> Self {
        Self::new()
    }
}

impl OutputCommand {
    pub fn new() -> Self {
        Self {
            left_trigger: None,
            right_trigger: None,
            motor_left: 0,
            motor_right: 0,
            enable_rumble: false,
            preserve_audio_haptics: None,
            lightbar_rgb: None,
            lightbar_fade_out: false,
            player_leds: None,
            player_leds_instant: true,
            led_brightness: LedBrightness::High,
            explicit_led_brightness: false,
            mute_led: None,
            mute_control: None,
            speaker_volume: None,
            headphone_volume: None,
            mic_volume: None,
            audio_control: None,
            audio_control2: None,
            motor_power_reduction: None,
            haptic_lpf: None,
            allow_unofficial_triggers: true,
        }
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if let Some(ref lt) = self.left_trigger {
            lt.encode(self.allow_unofficial_triggers)?;
        }
        if let Some(ref rt) = self.right_trigger {
            rt.encode(self.allow_unofficial_triggers)?;
        }
        if let Some(pl) = self.player_leds
            && pl > 0x1F
        {
            return Err(ProtocolError::OutOfRange {
                field: "player_leds",
                value: i64::from(pl),
                min: 0,
                max: 0x1F,
            });
        }
        if let Some(hp) = self.headphone_volume
            && hp > 127
        {
            return Err(ProtocolError::OutOfRange {
                field: "headphone_volume",
                value: i64::from(hp),
                min: 0,
                max: 127,
            });
        }
        if let Some(mic) = self.mic_volume
            && mic > 64
        {
            return Err(ProtocolError::OutOfRange {
                field: "mic_volume",
                value: i64::from(mic),
                min: 0,
                max: 64,
            });
        }
        Ok(())
    }
}

/// Transition-aware DualSense HID rumble vs VCM audio-haptics arbitrator (PROTO-006).
///
/// Mirrors Linux `hid-playstation.c` one-shot `update_rumble` semantics:
/// - Emits a one-shot HID stop-rumble packet (`motor_left=0, motor_right=0, enable_rumble=true`)
///   whenever active HID rumble transitions to `(0, 0)` or an explicit disarm occurs.
/// - Clears `enable_rumble = false` (`HAPTICS_SELECT = 0x00`) on all subsequent idle reports.
/// - Never asserts `HAPTICS_SELECT (0x02)` while `LiveHapticsWorker` is streaming VCM PCM audio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HidRumbleArbiter {
    hid_motors_active: bool,
}

impl HidRumbleArbiter {
    pub fn is_active(&self) -> bool {
        self.hid_motors_active
    }

    pub fn reset(&mut self) {
        self.hid_motors_active = false;
    }

    /// If HID rumble motors were spinning prior to starting Live VCM audio haptics,
    /// returns a one-shot stop-rumble `OutputCommand` and resets `hid_motors_active`.
    pub fn take_pre_vcm_stop_command(&mut self) -> Option<OutputCommand> {
        if !self.hid_motors_active {
            return None;
        }
        self.hid_motors_active = false;
        let mut stop = OutputCommand::new();
        stop.enable_rumble = true;
        Some(stop)
    }

    /// Arbitrates `cmd` in place and returns `true` iff a one-shot HID stop-rumble write must be flushed.
    pub fn arbitrate(
        &mut self,
        cmd: &mut OutputCommand,
        live_vcm_active: bool,
        force_one_shot_stop: bool,
    ) -> bool {
        if live_vcm_active {
            self.hid_motors_active = false;
            cmd.motor_left = 0;
            cmd.motor_right = 0;
            cmd.enable_rumble = false;
            return false;
        }
        if !force_one_shot_stop && (cmd.motor_left > 0 || cmd.motor_right > 0) {
            cmd.enable_rumble = true;
            self.hid_motors_active = true;
            return false;
        }
        cmd.motor_left = 0;
        cmd.motor_right = 0;
        if self.hid_motors_active || force_one_shot_stop {
            self.hid_motors_active = false;
            cmd.enable_rumble = true;
            true
        } else {
            cmd.enable_rumble = false;
            false
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct BtOutputOptions<'a> {
    pub seq: u8,
    pub report_id: u8,
    pub include_state: bool,
    pub audio_sync: Option<&'a [u8; BT_AUDIO_SYNC_TLV_PAYLOAD_SIZE]>,
    pub haptics_tlv_64b: Option<&'a [u8; BT_HAPTICS_TLV_PAYLOAD_SIZE]>,
    pub speaker_opus_200b: Option<&'a [u8; BT_SPEAKER_OPUS_PAYLOAD_SIZE]>,
    pub headset_opus_200b: Option<&'a [u8; BT_SPEAKER_OPUS_PAYLOAD_SIZE]>,
}

impl Default for BtOutputOptions<'_> {
    fn default() -> Self {
        Self {
            seq: 0,
            report_id: 0x31,
            include_state: true,
            audio_sync: None,
            haptics_tlv_64b: None,
            speaker_opus_200b: None,
            headset_opus_200b: None,
        }
    }
}

fn decode_battery(bat_byte: u8) -> (u8, u8, BatteryStatus) {
    let bat_raw = bat_byte & 0x0F;
    let status = match (bat_byte >> 4) & 0x0F {
        0x0 => BatteryStatus::Discharging,
        0x1 => BatteryStatus::Charging,
        0x2 => BatteryStatus::Full,
        0xA | 0xB | 0xF => BatteryStatus::Error,
        _ => BatteryStatus::Unknown,
    };
    let pct = match status {
        BatteryStatus::Discharging | BatteryStatus::Charging => (bat_raw * 10 + 5).min(100),
        BatteryStatus::Full => 100,
        BatteryStatus::Error | BatteryStatus::Unknown => 0,
    };
    (bat_raw, pct, status)
}

fn decode_touch(b0: u8, b1: u8, b2: u8, b3: u8) -> TouchPoint {
    if b0 == 0x80 && (b1 | b2 | b3) == 0 {
        return TouchPoint::default();
    }
    TouchPoint {
        active: (b0 & 0x80) == 0,
        contact_id: b0 & 0x7F,
        x: u16::from(b1) | (u16::from(b2 & 0x0F) << 8),
        y: u16::from(b2 >> 4) | (u16::from(b3) << 4),
    }
}

fn read_i16_le(slice: &[u8], off: usize) -> i16 {
    i16::from_le_bytes([slice[off], slice[off + 1]])
}

fn read_u16_le(slice: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([slice[off], slice[off + 1]])
}

fn read_u32_le(slice: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([slice[off], slice[off + 1], slice[off + 2], slice[off + 3]])
}

fn parse_common_input(body: &[u8]) -> InputState {
    let b0 = body[7];
    let (bat_raw, bat_pct, bat_status) = decode_battery(body[52]);
    let plug = body[53];
    let status2 = body[54];
    InputState {
        lx: body[0],
        ly: body[1],
        rx: body[2],
        ry: body[3],
        l2: body[4],
        r2: body[5],
        seq: body[6],
        dpad: b0 & 0x0F,
        buttons_0: b0 & 0xF0,
        buttons_1: body[8],
        buttons_2: body[9],
        gyro: [
            read_i16_le(body, 15),
            read_i16_le(body, 17),
            read_i16_le(body, 19),
        ],
        accel: [
            read_i16_le(body, 21),
            read_i16_le(body, 23),
            read_i16_le(body, 25),
        ],
        sensor_timestamp: read_u32_le(body, 27),
        temperature: body[31] as i8,
        touch_0: decode_touch(body[32], body[33], body[34], body[35]),
        touch_1: decode_touch(body[36], body[37], body[38], body[39]),
        r2_feedback_status: body[41],
        l2_feedback_status: body[42],
        battery_raw: bat_raw,
        battery_percent: bat_pct,
        battery_status: bat_status,
        headphones_connected: (plug & 0x01) != 0,
        mic_connected: (plug & 0x02) != 0,
        mic_muted: (plug & 0x04) != 0,
        usb_data: (plug & 0x08) != 0,
        usb_power: (plug & 0x10) != 0,
        usb_power_on_bt: (plug & 0x20) != 0,
        dock_detected: (plug & 0x40) != 0,
        external_mic_active: (status2 & 0x01) != 0,
        haptic_lpf_active: (status2 & 0x02) != 0,
    }
}

pub fn parse_usb_input_report(report: &[u8]) -> Result<InputState, ProtocolError> {
    if report.len() < USB_INPUT_REPORT_SIZE {
        return Err(ProtocolError::InvalidLength {
            kind: "usb_input",
            expected: USB_INPUT_REPORT_SIZE,
            actual: report.len(),
        });
    }
    if report[0] != USB_INPUT_REPORT_ID {
        return Err(ProtocolError::UnexpectedReportId {
            expected: USB_INPUT_REPORT_ID,
            actual: report[0],
        });
    }
    Ok(parse_common_input(&report[1..]))
}

pub fn parse_bt_compat_input_report(report: &[u8]) -> Result<InputState, ProtocolError> {
    if report.len() < 10 {
        return Err(ProtocolError::InvalidLength {
            kind: "bt_compat_input",
            expected: 10,
            actual: report.len(),
        });
    }
    if report[0] != USB_INPUT_REPORT_ID {
        return Err(ProtocolError::UnexpectedReportId {
            expected: USB_INPUT_REPORT_ID,
            actual: report[0],
        });
    }
    let b0 = report[5];
    Ok(InputState {
        lx: report[1],
        ly: report[2],
        rx: report[3],
        ry: report[4],
        l2: report[8],
        r2: report[9],
        seq: report[7] >> 2,
        dpad: b0 & 0x0F,
        buttons_0: b0 & 0xF0,
        buttons_1: report[6],
        buttons_2: report[7] & 0x03,
        temperature: 0,
        battery_raw: 0,
        battery_percent: 0,
        battery_status: BatteryStatus::Unknown,
        usb_data: false,
        usb_power: false,
        ..InputState::default()
    })
}

pub fn parse_bt_input_report(
    report: &[u8],
    verify_crc: bool,
) -> Result<BtInputPacket, ProtocolError> {
    if report.len() < BT_INPUT_REPORT_SIZE {
        return Err(ProtocolError::InvalidLength {
            kind: "bt_input",
            expected: BT_INPUT_REPORT_SIZE,
            actual: report.len(),
        });
    }
    if report[0] != BT_INPUT_REPORT_ID {
        return Err(ProtocolError::UnexpectedReportId {
            expected: BT_INPUT_REPORT_ID,
            actual: report[0],
        });
    }
    if verify_crc && !verify_bt_frame_crc32(report, BT_INPUT_REPORT_SIZE, BT_CRC_SEED_INPUT) {
        return Err(ProtocolError::CrcMismatch("bt_input_0x31"));
    }
    // Bit-1 flag test detects BT 0x31 mic packets even when extra low-nibble bits are set (PROTO-004).
    let subtype = report[1] & 0x0F;
    if (subtype & BT_INPUT_SUBTYPE_MIC) != 0 {
        let crc_valid =
            verify_crc || verify_bt_frame_crc32(report, BT_INPUT_REPORT_SIZE, BT_CRC_SEED_INPUT);
        let opus_end = BT_MIC_OPUS_OFFSET + BT_MIC_OPUS_LENGTH;
        return Ok(BtInputPacket::Mic(BtMicPacket {
            sequence: u16::from(report[1] >> 4) | (u16::from(report[2]) << 4),
            opus_frame: report[BT_MIC_OPUS_OFFSET..opus_end].to_vec(),
            crc_valid,
        }));
    }
    Ok(BtInputPacket::Gameplay(parse_common_input(&report[2..])))
}

pub(crate) fn decode_clean_ascii_field(raw: &[u8]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let slice = &raw[..end];
    let mut out = String::with_capacity(slice.len());
    let mut i = 0usize;
    while i < slice.len() {
        let b = slice[i];
        if b == 0x1B {
            i += 1;
            if i >= slice.len() {
                break;
            }
            match slice[i] {
                b'[' => {
                    i += 1;
                    while i < slice.len() && (0x30..=0x3F).contains(&slice[i]) {
                        i += 1;
                    }
                    while i < slice.len() && (0x20..=0x2F).contains(&slice[i]) {
                        i += 1;
                    }
                    if i < slice.len() && (0x40..=0x7E).contains(&slice[i]) {
                        i += 1;
                    }
                }
                b']' | b'P' | b'X' | b'^' | b'_' => {
                    i += 1;
                    while i < slice.len() {
                        if slice[i] == 0x07 || slice[i] == 0x9C {
                            i += 1;
                            break;
                        }
                        if slice[i] == 0x1B && slice.get(i + 1) == Some(&b'\\') {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                0x20..=0x2F => {
                    while i < slice.len() && (0x20..=0x2F).contains(&slice[i]) {
                        i += 1;
                    }
                    if i < slice.len() && (0x30..=0x7E).contains(&slice[i]) {
                        i += 1;
                    }
                }
                0x30..=0x7E => {
                    i += 1;
                }
                _ => {}
            }
            continue;
        }
        if b == 0x9B {
            i += 1;
            while i < slice.len() && (0x30..=0x3F).contains(&slice[i]) {
                i += 1;
            }
            while i < slice.len() && (0x20..=0x2F).contains(&slice[i]) {
                i += 1;
            }
            if i < slice.len() && (0x40..=0x7E).contains(&slice[i]) {
                i += 1;
            }
            continue;
        }
        if b == 0x9D {
            i += 1;
            while i < slice.len() {
                if slice[i] == 0x07 || slice[i] == 0x9C {
                    i += 1;
                    break;
                }
                if slice[i] == 0x1B && slice.get(i + 1) == Some(&b'\\') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if (0x20..=0x7E).contains(&b) {
            out.push(char::from(b));
        }
        i += 1;
    }
    out.trim().to_string()
}

pub fn parse_feature_firmware_info(
    raw: &[u8],
    verify_bt_crc: bool,
) -> Result<FirmwareInfo, ProtocolError> {
    if raw.len() < FEATURE_REPORT_FIRMWARE_SIZE {
        return Err(ProtocolError::InvalidLength {
            kind: "feature_0x20",
            expected: FEATURE_REPORT_FIRMWARE_SIZE,
            actual: raw.len(),
        });
    }
    if raw[0] != FEATURE_REPORT_FIRMWARE_ID {
        return Err(ProtocolError::UnexpectedReportId {
            expected: FEATURE_REPORT_FIRMWARE_ID,
            actual: raw[0],
        });
    }
    if verify_bt_crc
        && extract_bt_feature_report(raw, FEATURE_REPORT_FIRMWARE_SIZE, BT_CRC_SEED_FEATURE_GET)
            .is_none()
    {
        return Err(ProtocolError::CrcMismatch("feature_0x20"));
    }
    Ok(FirmwareInfo {
        build_date: decode_clean_ascii_field(&raw[1..12]),
        build_time: decode_clean_ascii_field(&raw[12..20]),
        fw_type: read_u16_le(raw, 20),
        sw_series: read_u16_le(raw, 22),
        hardware_info: read_u32_le(raw, 24),
        firmware_version: read_u32_le(raw, 28),
        update_version: read_u16_le(raw, 44),
    })
}

fn format_reversed_mac(bytes: &[u8]) -> String {
    bytes
        .iter()
        .rev()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn parse_feature_pairing_info(
    raw: &[u8],
    verify_bt_crc: bool,
) -> Result<PairingInfo, ProtocolError> {
    if raw.len() < FEATURE_REPORT_PAIRING_SIZE {
        return Err(ProtocolError::InvalidLength {
            kind: "feature_0x09",
            expected: FEATURE_REPORT_PAIRING_SIZE,
            actual: raw.len(),
        });
    }
    if raw[0] != FEATURE_REPORT_PAIRING_ID {
        return Err(ProtocolError::UnexpectedReportId {
            expected: FEATURE_REPORT_PAIRING_ID,
            actual: raw[0],
        });
    }
    if verify_bt_crc
        && extract_bt_feature_report(raw, FEATURE_REPORT_PAIRING_SIZE, BT_CRC_SEED_FEATURE_GET)
            .is_none()
    {
        return Err(ProtocolError::CrcMismatch("feature_0x09"));
    }
    Ok(PairingInfo {
        mac_address: format_reversed_mac(&raw[1..7]),
        host_mac_address: format_reversed_mac(&raw[10..16]),
    })
}

fn write_common_output_payload(
    buf: &mut [u8],
    offset: usize,
    cmd: &OutputCommand,
) -> Result<(), ProtocolError> {
    cmd.validate()?;
    let mut f0: u8 = 0;
    let mut f1: u8 = 0;
    let mut f2: u8 = 0;

    let has_motors = cmd.motor_left > 0 || cmd.motor_right > 0;
    if cmd.preserve_audio_haptics != Some(false) {
        if cmd.enable_rumble || has_motors {
            f0 |= valid_flag0::HAPTICS_SELECT;
            f2 |= valid_flag2::COMPATIBLE_VIBRATION2;
            buf[offset + 2] = cmd.motor_right;
            buf[offset + 3] = cmd.motor_left;
        }
    } else if cmd.enable_rumble || has_motors {
        f0 |= valid_flag0::COMPATIBLE_VIBRATION | valid_flag0::HAPTICS_SELECT;
        buf[offset + 2] = cmd.motor_right;
        buf[offset + 3] = cmd.motor_left;
    }

    if let Some(ref rt) = cmd.right_trigger {
        f0 |= valid_flag0::RIGHT_TRIGGER;
        let encoded = rt.encode(cmd.allow_unofficial_triggers)?;
        buf[offset + 10..offset + 21].copy_from_slice(&encoded);
    }
    if let Some(ref lt) = cmd.left_trigger {
        f0 |= valid_flag0::LEFT_TRIGGER;
        let encoded = lt.encode(cmd.allow_unofficial_triggers)?;
        buf[offset + 21..offset + 32].copy_from_slice(&encoded);
    }

    if let Some(v) = cmd.headphone_volume {
        f0 |= valid_flag0::HEADPHONE_VOLUME;
        buf[offset + 4] = v;
    }
    if let Some(v) = cmd.speaker_volume {
        f0 |= valid_flag0::SPEAKER_VOLUME;
        buf[offset + 5] = v;
    }
    if let Some(v) = cmd.mic_volume {
        f0 |= valid_flag0::MIC_VOLUME;
        buf[offset + 6] = v;
    }
    if let Some(v) = cmd.audio_control {
        f0 |= valid_flag0::AUDIO_CONTROL;
        buf[offset + 7] = v;
    }
    if let Some(m) = cmd.mute_led {
        f1 |= valid_flag1::MUTE_LED;
        buf[offset + 8] = m as u8;
    }
    if let Some(mc) = cmd.mute_control {
        f1 |= valid_flag1::POWER_SAVE_MUTE;
        buf[offset + 9] = mc;
    }
    if let Some(lpf) = cmd.haptic_lpf {
        f1 |= valid_flag1::HAPTIC_LPF;
        buf[offset + 39] = u8::from(lpf);
    }
    if let Some(mpr) = cmd.motor_power_reduction {
        f1 |= valid_flag1::MOTOR_POWER_REDUCTION;
        buf[offset + 36] = mpr;
    }
    if let Some(ac2) = cmd.audio_control2 {
        f1 |= valid_flag1::AUDIO_CONTROL2;
        buf[offset + 37] = ac2;
    }
    if let Some(pl) = cmd.player_leds {
        f1 |= valid_flag1::PLAYER_INDICATORS;
        f2 |= valid_flag2::LED_BRIGHTNESS_CONTROL;
        buf[offset + 42] = cmd.led_brightness as u8;
        buf[offset + 43] = pl | if cmd.player_leds_instant { 0x20 } else { 0x00 };
    } else if cmd.explicit_led_brightness || cmd.led_brightness != LedBrightness::High {
        f2 |= valid_flag2::LED_BRIGHTNESS_CONTROL;
        buf[offset + 42] = cmd.led_brightness as u8;
    }
    if cmd.lightbar_fade_out {
        f2 |= valid_flag2::LIGHTBAR_SETUP_CONTROL;
        buf[offset + 41] = LIGHTBAR_SETUP_LIGHT_OUT;
    }
    if let Some([r, g, b]) = cmd.lightbar_rgb {
        f1 |= valid_flag1::LIGHTBAR;
        buf[offset + 44] = r;
        buf[offset + 45] = g;
        buf[offset + 46] = b;
    }

    buf[offset] = f0;
    buf[offset + 1] = f1;
    buf[offset + 38] = f2;
    Ok(())
}

pub fn build_common_output_payload(
    cmd: &OutputCommand,
) -> Result<[u8; COMMON_OUTPUT_PAYLOAD_SIZE], ProtocolError> {
    let mut buf = [0u8; COMMON_OUTPUT_PAYLOAD_SIZE];
    write_common_output_payload(&mut buf, 0, cmd)?;
    Ok(buf)
}

pub fn build_usb_output_report(
    cmd: &OutputCommand,
) -> Result<[u8; USB_OUTPUT_REPORT_SIZE], ProtocolError> {
    let mut buf = [0u8; USB_OUTPUT_REPORT_SIZE];
    buf[0] = USB_OUTPUT_REPORT_ID;
    write_common_output_payload(&mut buf, 1, cmd)?;
    Ok(buf)
}

pub fn build_bt_audio_sync(packet_counter: u8) -> [u8; BT_AUDIO_SYNC_TLV_PAYLOAD_SIZE] {
    [0xFE, 0x40, 0x40, 0x40, 0x40, 0x40, packet_counter]
}

pub fn build_bt_haptics_report(
    seq: u8,
    pkt_counter: u8,
    tlv_64b: &[u8; BT_HAPTICS_TLV_PAYLOAD_SIZE],
) -> Result<[u8; 142], ProtocolError> {
    let mut buf = [0u8; 142];
    buf[0] = 0x32;
    buf[1] = (seq & 0x0F) << 4;
    buf[2] = (BtTlvTag::AudioSync as u8) | BT_TLV_SIZED_FLAG;
    buf[3] = BT_AUDIO_SYNC_TLV_PAYLOAD_SIZE as u8;
    buf[4] = 0xFE;
    buf[5..10].copy_from_slice(&[0x40; 5]);
    buf[10] = pkt_counter;
    buf[11] = (BtTlvTag::Haptics3kHz as u8) | BT_TLV_SIZED_FLAG;
    buf[12] = BT_HAPTICS_TLV_PAYLOAD_SIZE as u8;
    buf[13..77].copy_from_slice(tlv_64b);
    write_bt_crc32_into(&mut buf, BT_CRC_SEED_OUTPUT)?;
    Ok(buf)
}

fn append_sized_tlv<const N: usize>(
    buf: &mut [u8],
    cursor: usize,
    tag: BtTlvTag,
    payload: &[u8; N],
    limit: usize,
) -> Result<usize, ProtocolError> {
    const {
        assert!(N <= 255);
    }
    let needed = 2 + N;
    if cursor + needed > limit {
        return Err(ProtocolError::CapacityExceeded(format!(
            "BT report body capacity ({limit}B) exceeded at offset {cursor}"
        )));
    }
    buf[cursor] = (tag as u8) | BT_TLV_SIZED_FLAG;
    buf[cursor + 1] = N as u8;
    buf[cursor + 2..cursor + needed].copy_from_slice(payload);
    Ok(cursor + needed)
}

pub fn build_bt_output_report(
    cmd: &OutputCommand,
    opts: BtOutputOptions<'_>,
) -> Result<Vec<u8>, ProtocolError> {
    let total_size = bt_output_report_size(opts.report_id)
        .ok_or(ProtocolError::UnsupportedBtReportId(opts.report_id))?;
    let body_limit = total_size - 4;
    let mut buf = vec![0u8; total_size];
    buf[0] = opts.report_id;
    buf[1] = (opts.seq & 0x0F) << 4;

    let has_extra_tlv = opts.audio_sync.is_some()
        || opts.haptics_tlv_64b.is_some()
        || opts.speaker_opus_200b.is_some()
        || opts.headset_opus_200b.is_some();

    if opts.report_id == BT_OUTPUT_STATE_ONLY_REPORT_ID {
        if has_extra_tlv {
            return Err(ProtocolError::CapacityExceeded(
                "BT report 0x31 is state-only; use 0x32/0x36/0x39 for TLVs".into(),
            ));
        }
        if opts.include_state {
            buf[2] = BtTlvTag::State as u8;
            write_common_output_payload(&mut buf, 3, cmd)?;
        }
        write_bt_crc32_into(&mut buf, BT_CRC_SEED_OUTPUT)?;
        return Ok(buf);
    }

    let mut cursor = 2;
    if let Some(sync) = opts.audio_sync {
        cursor = append_sized_tlv(&mut buf, cursor, BtTlvTag::AudioSync, sync, body_limit)?;
    }
    if opts.include_state {
        let mut state_63 = [0u8; BT_STATE_TLV_PAYLOAD_SIZE];
        let common = build_common_output_payload(cmd)?;
        state_63[..COMMON_OUTPUT_PAYLOAD_SIZE].copy_from_slice(&common);
        cursor = append_sized_tlv(&mut buf, cursor, BtTlvTag::State, &state_63, body_limit)?;
    }
    if let Some(hap) = opts.haptics_tlv_64b {
        cursor = append_sized_tlv(&mut buf, cursor, BtTlvTag::Haptics3kHz, hap, body_limit)?;
    }
    if let Some(spk) = opts.speaker_opus_200b {
        cursor = append_sized_tlv(&mut buf, cursor, BtTlvTag::SpeakerOpus, spk, body_limit)?;
    }
    if let Some(hs) = opts.headset_opus_200b {
        let _ = append_sized_tlv(&mut buf, cursor, BtTlvTag::Headset, hs, body_limit)?;
    }
    write_bt_crc32_into(&mut buf, BT_CRC_SEED_OUTPUT)?;
    Ok(buf)
}
