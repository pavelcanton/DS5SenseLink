//! DualSense Bluetooth IEEE 802.3 CRC-32 calculation and verification.

use crc32fast::Hasher;

use crate::constants::{BT_CRC_SEED_FEATURE_GET, BT_CRC_SEED_INPUT, BT_CRC_SEED_OUTPUT};
use crate::error::ProtocolError;

pub fn compute_bt_crc32(payload: &[u8], seed: u32) -> u32 {
    let mut hasher = Hasher::new_with_initial(seed);
    hasher.update(payload);
    hasher.finalize()
}

pub fn compute_bt_output_crc32(report_without_crc: &[u8]) -> u32 {
    compute_bt_crc32(report_without_crc, BT_CRC_SEED_OUTPUT)
}

pub fn compute_bt_input_crc32(report_without_crc: &[u8]) -> u32 {
    compute_bt_crc32(report_without_crc, BT_CRC_SEED_INPUT)
}

pub fn compute_bt_feature_get_crc32(report_without_crc: &[u8]) -> u32 {
    compute_bt_crc32(report_without_crc, BT_CRC_SEED_FEATURE_GET)
}

pub fn write_bt_crc32_into(buf: &mut [u8], seed: u32) -> Result<(), ProtocolError> {
    if buf.len() < 5 {
        return Err(ProtocolError::InvalidLength {
            kind: "bt_crc_frame",
            expected: 5,
            actual: buf.len(),
        });
    }
    let body_len = buf.len() - 4;
    let crc = compute_bt_crc32(&buf[..body_len], seed);
    buf[body_len..].copy_from_slice(&crc.to_le_bytes());
    Ok(())
}

pub fn verify_bt_crc32(full_report: &[u8], seed: u32) -> bool {
    if full_report.len() < 5 {
        return false;
    }
    let body_len = full_report.len() - 4;
    let expected = compute_bt_crc32(&full_report[..body_len], seed);
    let actual = u32::from_le_bytes([
        full_report[body_len],
        full_report[body_len + 1],
        full_report[body_len + 2],
        full_report[body_len + 3],
    ]);
    expected == actual
}

pub fn verify_bt_frame_crc32(data: &[u8], frame_size: usize, seed: u32) -> bool {
    if frame_size < 5 || data.len() < frame_size {
        return false;
    }
    verify_bt_crc32(&data[..frame_size], seed)
}

pub fn extract_bt_feature_report(data: &[u8], min_len: usize, seed: u32) -> Option<&[u8]> {
    if min_len < 5 || data.len() < min_len {
        return None;
    }
    if verify_bt_frame_crc32(data, min_len, seed) {
        return Some(&data[..min_len]);
    }
    if data.len() > min_len && verify_bt_crc32(data, seed) {
        return Some(data);
    }
    None
}
