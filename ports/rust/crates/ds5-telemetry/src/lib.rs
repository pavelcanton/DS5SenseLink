//! Racing telemetry receivers, IMU sensor fusion (Mahony AHRS + 1-Euro), and 4-slot DSU server (Layer 2).

pub mod dsu_server;
pub mod error;
pub mod imu_fusion;
pub mod models;
pub mod parsers;
pub mod receivers;
pub mod shm_win32;

pub use dsu_server::{
    DSU_DEFAULT_PORT, DSU_DEFAULT_SERVER_ID, DSU_MSG_PAD_DATA, DSU_MSG_PORTS_INFO, DSU_MSG_VERSION,
    DSU_PAD_DATA_PACKET_SIZE, DSU_PROTOCOL_VERSION, DSU_VIRTUAL_SLOT_MACS, DsuClientPacket,
    DsuPadFrame, DsuServer, DsuServerStatus, SensorTimestampUnwrapper, build_dsu_packet,
    build_pad_data_packet, build_port_info_packet, parse_dsu_client_packet,
};
pub use error::TelemetryError;
pub use imu_fusion::{
    EulerAngles, GyroActivationGate, ImuFilterConfig, MahonyAhrs, OneEuroFilter3, Quaternion,
    StationaryGyroDriftEstimator, apply_gyro_gate_and_deadzone,
};
pub use models::{DSU_EMULATOR_EXES, TelemetryFrame, TelemetrySource, telemetry_to_output_command};
pub use parsers::{
    F1TelemetryAssembler, parse_ac_physics, parse_beamng_outgauge, parse_codemasters_udp,
    parse_f1_header, parse_forza_packet, parse_scs_telemetry,
};
pub use receivers::{
    FrameCallback, SystemTelemetryClock, TelemetryClock, TelemetryManager, TelemetryStatus,
};
pub use shm_win32::{ShmReader, Win32ShmReader};
