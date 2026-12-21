use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    #[error("unsafe or disallowed trigger opcode 0x{opcode:02X}: {reason}")]
    UnsafeTriggerOpcode { opcode: u8, reason: &'static str },

    #[error("invalid trigger mode: {0}")]
    InvalidTriggerMode(String),

    #[error("parameter out of range ({field}={value}, expected {min}..={max})")]
    OutOfRange {
        field: &'static str,
        value: i64,
        min: i64,
        max: i64,
    },

    #[error("invalid report length for {kind}: expected {expected}, got {actual}")]
    InvalidLength {
        kind: &'static str,
        expected: usize,
        actual: usize,
    },

    #[error("unexpected report ID: expected 0x{expected:02X}, got 0x{actual:02X}")]
    UnexpectedReportId { expected: u8, actual: u8 },

    #[error("unsupported Bluetooth output report ID: 0x{0:02X}")]
    UnsupportedBtReportId(u8),

    #[error("Bluetooth CRC-32 verification failed ({0})")]
    CrcMismatch(&'static str),

    #[error("BT report capacity exceeded: {0}")]
    CapacityExceeded(String),

    #[error("invalid recipe: {0}")]
    InvalidRecipe(String),

    #[error("invalid IMU calibration/tare: {0}")]
    InvalidCalibration(&'static str),
}
