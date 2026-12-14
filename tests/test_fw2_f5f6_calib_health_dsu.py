"""Hard-oracle tests for F5/F6: Feature 0x05 IMU calibration, Health Lab Bench, and DSU UDP."""

from __future__ import annotations

import asyncio
import getpass
import json
import math
import socket
import struct
import threading
import time
import zlib
from typing import Any, cast

import pytest
from tests._waiver_helpers import allow_mock
from tests.test_win32_hid import _make_libs

from dualsense_bridge.core.health_bench import (
    ActuatorBenchStep,
    ControllerHealthBench,
    build_actuator_bench_command,
    format_passport_markdown,
)
from dualsense_bridge.protocol.calibration import (
    DEFAULT_ACCEL_SCALE_G_PER_LSB,
    DEFAULT_GYRO_SCALE_DPS_PER_LSB,
    DEFAULT_IMU_CALIBRATION,
    SENSOR_TIMESTAMP_TICKS_PER_US,
    CalibratedImuSample,
    ImuCalibration,
    build_feature_calibration_report,
    calibrate_input_state,
    parse_feature_calibration,
)
from dualsense_bridge.protocol.constants import (
    DANGEROUS_TRIGGER_OPCODES,
    DUALSENSE_PID,
    FEATURE_REPORT_CALIBRATION_ID,
    FEATURE_REPORT_CALIBRATION_SIZE,
    OFFICIAL_TRIGGER_OPCODES,
    SONY_VID,
    TriggerOpcode,
)
from dualsense_bridge.protocol.reports import (
    InputState,
    TouchPoint,
    build_bt_output_report,
    build_usb_output_report,
)
from dualsense_bridge.telemetry.dsu_server import (
    DSU_DEFAULT_HOST,
    DSU_DEFAULT_PORT,
    DSU_FORBIDDEN_PORT,
    DSU_MSG_PAD_DATA,
    DSU_MSG_PORTS_INFO,
    DSU_MSG_VERSION,
    DSU_PAD_DATA_PACKET_SIZE,
    DSU_PROTOCOL_VERSION,
    DSU_VIRTUAL_SLOT_MAC,
    DsuMotionServer,
    _DsuDatagramProtocol,
    _is_loopback_peer,
    build_dsu_packet,
    parse_dsu_client_packet,
)
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.transport.win32_hid import Win32HidTransport

# =============================================================================
# INDEPENDENT FIRST-PRINCIPLES ORACLES
# =============================================================================


def _oracle_ieee_crc32(data: bytes | bytearray) -> int:
    """Pure bit-by-bit IEEE 802.3 CRC-32 (polynomial 0xEDB88320)."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = ((crc >> 1) ^ 0xEDB88320) if (crc & 1) else (crc >> 1)
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _oracle_bt_feature_get_crc(body: bytes | bytearray) -> int:
    return _oracle_ieee_crc32(bytes([0xA3]) + bytes(body))


def _oracle_linux_imu_calibrate(
    raw_05: bytes,
    raw_gyro: tuple[int, int, int],
    raw_accel: tuple[int, int, int],
) -> tuple[tuple[float, float, float], tuple[float, float, float]]:
    """Independent Linux 6.3+ hid-playstation.c Feature 0x05 calibration oracle (gyro bias=0)."""
    fields = struct.unpack_from("<17h", raw_05, 1)
    speed_2x = fields[9] + fields[10]
    g_out: list[float] = []
    for idx in range(3):
        raw_bias = fields[idx]
        denom = abs(fields[3 + 2 * idx] - raw_bias) + abs(fields[4 + 2 * idx] - raw_bias)
        g_out.append(raw_gyro[idx] * (speed_2x / denom))
    a_out: list[float] = []
    for idx in range(3):
        plus_v, minus_v = fields[11 + 2 * idx], fields[12 + 2 * idx]
        range_2g = plus_v - minus_v
        bias_a = plus_v - (range_2g / 2.0)
        a_out.append((raw_accel[idx] - bias_a) * (2.0 / range_2g))
    return (g_out[0], g_out[1], g_out[2]), (a_out[0], a_out[1], a_out[2])


def _oracle_build_dsuc(msg_type: int, payload: bytes, client_id: int = 0x11223344) -> bytes:
    """Independent CemuHook DSU client packet builder."""
    buf = bytearray(20 + len(payload))
    struct.pack_into(
        "<4sHHIII", buf, 0, b"DSUC", 1001, 4 + len(payload), 0, client_id, msg_type
    )
    buf[20:] = payload
    crc = _oracle_ieee_crc32(buf)
    struct.pack_into("<I", buf, 8, crc)
    return bytes(buf)


def _oracle_verify_dsus(packet: bytes) -> tuple[int, int, int, bytes]:
    """Independent CemuHook DSU server packet validator."""
    assert len(packet) >= 20
    magic, version, length, actual_crc, srv_id, msg_type = struct.unpack_from("<4sHHIII", packet)
    assert magic == b"DSUS"
    assert version == 1001
    assert 16 + length == len(packet)
    zeroed = bytearray(packet)
    zeroed[8:12] = b"\x00\x00\x00\x00"
    assert actual_crc == _oracle_ieee_crc32(zeroed)
    return version, srv_id, msg_type, packet[20:]


def _pick_free_udp_port() -> int:
    for _ in range(32):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
        if port != DSU_FORBIDDEN_PORT and port > 0:
            return port
    raise RuntimeError("Could not allocate a free ephemeral loopback UDP port")


# =============================================================================
# 1. FEATURE 0x05 IMU CALIBRATION (protocol/calibration.py)
# =============================================================================


@pytest.mark.unit
class TestFeature05ImuCalibration:
    def test_build_parse_and_calibrate_match_independent_linux_oracle(self) -> None:
        for size in (41, 64):
            raw = build_feature_calibration_report(
                gyro_bias=(15, -25, 35),
                gyro_pitch_pm=(5415, -5385),
                gyro_yaw_pm=(5375, -5425),
                gyro_roll_pm=(5435, -5365),
                gyro_speed_pm=(540, 540),
                accel_x_pm=(8292, -8092),
                accel_y_pm=(8092, -8292),
                accel_z_pm=(8192, -8192),
                total_size=size,
                sign_bt_crc=True,
            )
            assert len(raw) == size
            assert raw[0] == FEATURE_REPORT_CALIBRATION_ID
            assert raw[35:37] == b"\x00\x00"
            expected_crc = _oracle_bt_feature_get_crc(raw[:-4])
            assert struct.unpack_from("<I", raw, size - 4)[0] == expected_crc

            for buf_in in (raw, bytearray(raw), memoryview(raw)):
                cal = parse_feature_calibration(buf_in, verify_bt_crc=True)
                assert cal.is_valid is True and cal.speed_2x == 1080
                assert cal.to_dict()["is_valid"] is True
                json.dumps(cal.to_dict())

                state = InputState(
                    gyro=(1015, -525, 35),
                    accel=(8292, -100, -8192),
                    sensor_timestamp=300_000,
                )
                sample = calibrate_input_state(state, cal)
                exp_g, exp_a = _oracle_linux_imu_calibrate(raw, state.gyro, state.accel)
                assert isinstance(sample, CalibratedImuSample)
                assert sample.calibrated is True and sample.sensor_timestamp_us == 100_000
                for got, exp in zip(sample.gyro_dps, exp_g, strict=True):
                    assert math.isclose(got, exp, abs_tol=1e-9)
                for got, exp in zip(sample.accel_g, exp_a, strict=True):
                    assert math.isclose(got, exp, abs_tol=1e-9)

        # 41B signed report padded inside 64B Windows buffer (bytes + memoryview)
        raw_41 = build_feature_calibration_report(sign_bt_crc=True)
        padded_64 = raw_41 + bytes(23)
        for view_in in (padded_64, memoryview(padded_64)):
            cal_win = parse_feature_calibration(view_in, verify_bt_crc=True)
            assert cal_win.is_valid is True
            assert cal_win.gyro_scale == (DEFAULT_GYRO_SCALE_DPS_PER_LSB,) * 3
            assert cal_win.accel_scale == (DEFAULT_ACCEL_SCALE_G_PER_LSB,) * 3

        # Bit-flip rejection across every byte (byte 0 rejects ID, bytes 1..40 reject CRC-32)
        for idx in range(41):
            corrupt = bytearray(raw_41)
            corrupt[idx] ^= 0x01
            expected_msg = "0x05" if idx == 0 else "CRC-32"
            with pytest.raises(ValueError, match=expected_msg):
                parse_feature_calibration(corrupt, verify_bt_crc=True)
        corrupt_64 = bytearray(padded_64)
        corrupt_64[10] ^= 0x80
        with pytest.raises(ValueError, match="CRC-32"):
            parse_feature_calibration(corrupt_64, verify_bt_crc=True)

    def test_degenerate_zero_denominators_negative_speed_and_non_finite_guards(self) -> None:
        cases = [
            {"gyro_speed_pm": (0, 0)},
            {"gyro_speed_pm": (-100, -100)},
            {"gyro_pitch_pm": (42, 42)},
            {"gyro_yaw_pm": (0, 0)},
            {"gyro_roll_pm": (-5, -5)},
            {"accel_x_pm": (10, 10)},
            {"accel_y_pm": (0, 0)},
            {"accel_z_pm": (-99, -99)},
        ]
        for kwargs in cases:
            raw = build_feature_calibration_report(**cast(dict[str, Any], kwargs))
            cal = parse_feature_calibration(raw, verify_bt_crc=False)
            assert cal.is_valid is False
            assert all(
                math.isfinite(v)
                for v in (*cal.gyro_bias, *cal.gyro_scale, *cal.accel_bias, *cal.accel_scale)
            )
            sample = calibrate_input_state(
                InputState(gyro=(160, -320, 0), accel=(8192, -8192, 0), sensor_timestamp=9),
                cal,
            )
            assert sample.calibrated is False
            assert sample.sensor_timestamp_us == 9 // SENSOR_TIMESTAMP_TICKS_PER_US
            assert all(math.isfinite(v) for v in (*sample.gyro_dps, *sample.accel_g))

        # Uncalibrated fallback (calibration=None) and NaN/Inf/overflow guard
        fallback = calibrate_input_state(InputState(gyro=(16, 0, -32), accel=(8192, 0, -8192)))
        assert fallback.calibrated is False
        assert fallback.gyro_dps == (1.0, 0.0, -2.0)
        assert fallback.accel_g == (1.0, 0.0, -1.0)
        assert DEFAULT_IMU_CALIBRATION.is_valid is False

        bad_cal = ImuCalibration(
            gyro_bias=(math.nan, math.inf, 0.0),
            gyro_scale=(1.0, 1.0, 1e308),
            accel_bias=(0.0, 0.0, 0.0),
            accel_scale=(1.0, -math.inf, 1.0),
            is_valid=False,
            speed_2x=0,
        )
        guarded = calibrate_input_state(InputState(gyro=(10, 10, 1000), accel=(0, 5, 0)), bad_cal)
        assert guarded.gyro_dps == (0.0, 0.0, 0.0)
        assert guarded.accel_g == (0.0, 0.0, 0.0)

    def test_build_parse_and_calibrate_input_validation(self) -> None:
        with pytest.raises(TypeError, match="total_size"):
            build_feature_calibration_report(total_size=True)
        with pytest.raises(ValueError, match="total_size"):
            build_feature_calibration_report(total_size=40)
        with pytest.raises(TypeError, match="sign_bt_crc"):
            build_feature_calibration_report(sign_bt_crc=cast(Any, 1))
        with pytest.raises(ValueError, match="gyro_bias"):
            build_feature_calibration_report(gyro_bias=cast(Any, (1, 2)))
        with pytest.raises(TypeError, match="gyro_bias"):
            build_feature_calibration_report(gyro_bias=cast(Any, (True, 0, 0)))
        with pytest.raises(ValueError, match="accel_x_pm"):
            build_feature_calibration_report(accel_x_pm=(40000, -40000))

        with pytest.raises(TypeError, match="verify_bt_crc"):
            parse_feature_calibration(bytes(41), verify_bt_crc=cast(Any, "yes"))
        with pytest.raises(ValueError, match="requires >="):
            parse_feature_calibration(b"\x05" * 40)
        with pytest.raises(ValueError, match="0x05"):
            parse_feature_calibration(b"\x09" + bytes(40))
        with pytest.raises(TypeError, match="state"):
            calibrate_input_state(cast(Any, {}))
        with pytest.raises(TypeError, match="calibration"):
            calibrate_input_state(InputState(), cast(Any, "bad"))


# =============================================================================
# 2. TRANSPORT raw_imu_calibration (mock.py + win32_hid.py)
# =============================================================================


@pytest.mark.unit
class TestTransportRawImuCalibration:
    def test_mock_transport_default_override_and_validation(self) -> None:
        mock = MockDualSenseTransport()
        raw = mock.raw_imu_calibration
        assert raw is not None and len(raw) == FEATURE_REPORT_CALIBRATION_SIZE
        cal = parse_feature_calibration(raw, verify_bt_crc=True)
        assert cal.is_valid is True and cal.speed_2x == 1080
        assert cal.gyro_scale == (DEFAULT_GYRO_SCALE_DPS_PER_LSB,) * 3
        assert cal.accel_scale == (DEFAULT_ACCEL_SCALE_G_PER_LSB,) * 3

        custom = build_feature_calibration_report(gyro_bias=(5, -5, 10), sign_bt_crc=True)
        mock_custom = MockDualSenseTransport(raw_imu_calibration=cast(Any, bytearray(custom)))
        assert mock_custom.raw_imu_calibration == custom
        assert type(mock_custom.raw_imu_calibration) is bytes

        mock.set_raw_imu_calibration(None)
        assert mock.raw_imu_calibration is None
        mock.set_raw_imu_calibration(custom)
        assert mock.raw_imu_calibration == custom
        with pytest.raises(TypeError, match="raw_imu_calibration"):
            mock.set_raw_imu_calibration(cast(Any, "not-bytes"))

    @allow_mock("WAIVER-019")
    def test_win32_hid_bt_and_usb_feature_05_retention_and_clear(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dev_bt = DeviceInfo(
            r"\\?\hid#bthenum_vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5 BT", "bluetooth"
        )
        dev_usb = DeviceInfo(
            r"\\?\hid#vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5 USB", "usb"
        )

        # 1. BT 41B signed 0x05 inside 64B buffer retained, cleared on close()
        libs1, _, k32_1 = _make_libs(in_len=78, out_len=547, feature_len=64)
        f05_41 = build_feature_calibration_report(gyro_bias=(7, -8, 9), sign_bt_crc=True)
        k32_1.feature_responses[0x05] = f05_41 + bytes(23)
        tx1 = Win32HidTransport(dev_bt, libs=libs1)
        assert tx1.raw_imu_calibration is None
        tx1.open()
        assert tx1.raw_imu_calibration == f05_41
        assert parse_feature_calibration(tx1.raw_imu_calibration, verify_bt_crc=True).is_valid
        tx1.close()
        assert tx1.raw_imu_calibration is None

        # 2. BT 64B full-buffer CRC 0x05 retained; disconnect clears calibration
        libs2, _, k32_2 = _make_libs(in_len=78, out_len=547, feature_len=64)
        f05_64 = build_feature_calibration_report(
            gyro_bias=(1, 2, 3), total_size=64, sign_bt_crc=True
        )
        k32_2.feature_responses[0x05] = f05_64
        tx2 = Win32HidTransport(dev_bt, libs=libs2)
        tx2.open()
        assert tx2.raw_imu_calibration == f05_64
        k32_2.read_queue.append((b"", 1167))  # ERROR_DEVICE_NOT_CONNECTED
        assert tx2.read_input() is None
        assert tx2.is_connected is False and tx2.raw_imu_calibration is None

        # 3. BT bad CRC, short 0x05, and wrong report ID do NOT break open()
        for bad_resp in (
            bytes([0x05]) + bytes(40),
            bytes([0x05]) * 10,
            bytes([0x99]) + bytes(40),
        ):
            libs_b, _, k32_b = _make_libs(in_len=78, out_len=547, feature_len=64)
            k32_b.feature_responses[0x05] = bad_resp
            tx_b = Win32HidTransport(dev_bt, libs=libs_b)
            tx_b.open()
            assert tx_b.is_connected is True and tx_b.raw_imu_calibration is None
            tx_b.close()

        # 4. BT concurrent close during valid 0x05 does not publish calibration on closed transport
        libs_cc, _, k32_cc = _make_libs(in_len=78, out_len=547, feature_len=64)
        k32_cc.feature_responses[0x05] = f05_41
        tx_cc = Win32HidTransport(dev_bt, libs=libs_cc)
        orig_ioctl = k32_cc.DeviceIoControl
        close_t: list[threading.Thread] = []

        @allow_mock("WAIVER-018")
        def _ioctl_and_close(*args: Any) -> bool:
            res = orig_ioctl(*args)
            if not close_t:
                t = threading.Thread(target=tx_cc.close)
                close_t.append(t)
                t.start()
                time.sleep(0.02)
            return res

        monkeypatch.setattr(k32_cc, "DeviceIoControl", _ioctl_and_close)
        with pytest.raises(OSError):
            tx_cc.open()
        close_t[0].join(timeout=2.0)
        assert tx_cc.raw_imu_calibration is None

        # 5. USB best-effort 0x05 AFTER 0x09 & 0x20, plus wrong-ID/closed guard
        libs_u, _, k32_u = _make_libs(in_len=64, out_len=48, feature_len=64)
        usb_05 = build_feature_calibration_report(gyro_bias=(12, -13, 14), sign_bt_crc=False)
        k32_u.feature_responses[0x05] = usb_05 + bytes(23)
        tx_u = Win32HidTransport(dev_usb, libs=libs_u)
        tx_u.open()
        assert [row[1] for row in k32_u.feature_ioctls] == [0x09, 0x20, 0x05]
        assert tx_u.raw_imu_calibration == usb_05
        k32_u.feature_responses[0x05] = bytes([0x77] * 41)
        tx_u.open()
        assert tx_u.raw_imu_calibration is None
        assert not hasattr(tx_u, "_query_device_metadata")
        tx_u.close()
        assert tx_u.raw_imu_calibration is None


# =============================================================================
# 3. READ-ONLY CONTROLLER HEALTH LAB BENCH (core/health_bench.py)
# =============================================================================


@pytest.mark.unit
class TestControllerHealthBench:
    def test_timestamp_wraparound_rf_drop_vs_os_jitter_and_reset(self) -> None:
        bench = ControllerHealthBench(window_size=64)
        empty = bench.get_metrics()
        assert empty["sample_count"] == 0 and empty["polling"]["effective_hz"] == 0.0

        # 32-bit wraparound across 0xFFFFFFFF -> 0x00000000 at steady 250 Hz (4.0 ms = 12000 ticks)
        ts = 0xFFFFE000
        host_t = 100.0
        for _ in range(10):
            bench.record_sample(
                InputState(sensor_timestamp=ts), host_monotonic_s=host_t, connection_mode="usb"
            )
            ts = (ts + 12_000) & 0xFFFFFFFF
            host_t += 0.004

        # Duplicate timestamp, idle gap >=500ms, and negative host_dt ignored cleanly
        bench.record_sample(
            InputState(sensor_timestamp=(ts - 12_000) & 0xFFFFFFFF), host_monotonic_s=host_t
        )
        bench.record_sample(
            InputState(sensor_timestamp=(ts + 2_000_000) & 0xFFFFFFFF),
            host_monotonic_s=host_t + 0.7,
        )
        bench.record_sample(
            InputState(sensor_timestamp=(ts + 2_012_000) & 0xFFFFFFFF),
            host_monotonic_s=host_t + 0.6,
        )

        m = bench.get_metrics()
        assert math.isclose(m["polling"]["effective_hz"], 250.0, abs_tol=0.5)
        assert math.isclose(m["polling"]["p50_ms"], 4.0, abs_tol=0.05)
        assert m["polling"]["rf_drop_count"] == 0
        assert m["polling"]["os_jitter_p95_ms"] == 0.0

        # RF drops ONLY (hw_dt jumps 12ms & host_dt jumps 12ms => rf_drop=1, os_jitter=0)
        bench.reset()
        ts, host_t = 0, 10.0
        for idx in range(20):
            bench.record_sample(
                InputState(sensor_timestamp=ts),
                host_monotonic_s=host_t,
                connection_mode="bluetooth",
            )
            step_ms = 12.0 if idx == 10 else 4.0
            ts = (ts + int(step_ms * 3000)) & 0xFFFFFFFF
            host_t += step_ms / 1000.0
        m_rf = bench.get_metrics()
        assert m_rf["polling"]["rf_drop_count"] == 1
        assert m_rf["polling"]["rf_drop_pct"] > 4.0
        assert m_rf["polling"]["os_jitter_p95_ms"] == 0.0

        # OS scheduling jitter ONLY (hw_dt steady 4ms, host_dt alternates 1ms/7ms => rf_drop=0)
        bench.reset()
        ts, host_t = 0, 50.0
        for idx in range(20):
            bench.record_sample(
                InputState(sensor_timestamp=ts), host_monotonic_s=host_t, connection_mode="usb"
            )
            ts += 12_000
            host_t += 0.001 if (idx % 2 == 0) else 0.007
        m_jit = bench.get_metrics()
        assert m_jit["polling"]["rf_drop_count"] == 0
        assert math.isclose(m_jit["polling"]["os_jitter_p95_ms"], 3.0, abs_tol=0.05)

        # Duplicate timestamp plateau (40ms) MUST NOT inject bogus OS jitter on next sample
        bench.reset()
        bench.record_sample(InputState(sensor_timestamp=0), host_monotonic_s=10.000)
        bench.record_sample(InputState(sensor_timestamp=12_000), host_monotonic_s=10.004)
        bench.record_sample(InputState(sensor_timestamp=12_000), host_monotonic_s=10.044)
        bench.record_sample(InputState(sensor_timestamp=24_000), host_monotonic_s=10.048)
        assert bench.get_metrics()["polling"]["os_jitter_p95_ms"] == 0.0

        # High RF drop rate (>=50%: 60% 8ms / 40% 4ms) caught via min(p50, p25) baseline
        bench.reset()
        ts, host_t = 0, 1.0
        for idx in range(21):
            bench.record_sample(
                InputState(sensor_timestamp=ts),
                host_monotonic_s=host_t,
                connection_mode="bluetooth",
            )
            step_ms = 8.0 if idx >= 8 else 4.0
            ts += int(step_ms * 3000)
            host_t += step_ms / 1000.0
        m_heavy = bench.get_metrics()
        assert m_heavy["polling"]["rf_drop_count"] == 12
        assert m_heavy["polling"]["rf_drop_pct"] >= 55.0

        # Single interval percentile & default monotonic clock
        bench.reset()
        bench.record_sample(InputState(sensor_timestamp=0))
        bench.record_sample(InputState(sensor_timestamp=12_000))
        assert bench.get_metrics()["polling"]["p50_ms"] == 4.0

    def test_stick_drift_36_sector_circularity_and_snapback_true_and_false_positives(self) -> None:
        bench = ControllerHealthBench(window_size=256)

        # 1. Center drift + rest jitter (<0.25) NEVER pollutes 36-sector circularity
        t = 1.0
        for raw_x in (140, 144, 138, 142):
            bench.record_sample(InputState(lx=raw_x, ly=128), host_monotonic_s=t)
            t += 0.004
        m_rest = bench.get_metrics()["sticks"]["left"]
        assert m_rest["rest_samples"] == 4
        assert m_rest["center_offset"] > 0.08
        assert m_rest["jitter_radius"] > 0.01
        assert m_rest["sectors_covered"] == 0

        # 2. Perfect 36-sector circular sweep on right stick
        for deg in range(0, 360, 5):
            rad = math.radians(deg)
            rx = max(0, min(255, round(128 + 127 * math.cos(rad))))
            ry = max(0, min(255, round(128 + 127 * math.sin(rad))))
            bench.record_sample(InputState(rx=rx, ry=ry), host_monotonic_s=t)
            t += 0.004
        m_circ = bench.get_metrics()["sticks"]["right"]
        assert m_circ["sectors_covered"] == 36
        assert m_circ["circularity_error_pct"] < 1.0

        # 3. Snapback peak tracking across multi-sample 250Hz release without double-counting
        bench.reset()
        bench.record_sample(InputState(lx=255, ly=128), host_monotonic_s=10.000)
        bench.record_sample(InputState(lx=255, ly=128), host_monotonic_s=10.500)
        bench.record_sample(InputState(lx=128, ly=128), host_monotonic_s=10.520)
        bench.record_sample(InputState(lx=112, ly=128), host_monotonic_s=10.528)  # -0.126
        bench.record_sample(InputState(lx=80, ly=128), host_monotonic_s=10.532)  # -0.378 peak!
        bench.record_sample(InputState(lx=110, ly=128), host_monotonic_s=10.536)  # receding
        bench.record_sample(InputState(lx=128, ly=128), host_monotonic_s=10.540)  # disarms!
        bench.record_sample(InputState(lx=95, ly=128), host_monotonic_s=10.548)  # still disarmed!
        left = bench.get_metrics()["sticks"]["left"]
        assert left["snapback_count"] == 1
        assert math.isclose(left["max_snapback_overshoot"], (128 - 80) / 127.0, abs_tol=1e-3)

        # Rapid flick straight to opposite edge (>0.85) triggers once and re-arms cleanly
        bench.reset()
        bench.record_sample(InputState(lx=255, ly=128), host_monotonic_s=12.000)
        bench.record_sample(InputState(lx=0, ly=128), host_monotonic_s=12.030)
        bench.record_sample(InputState(lx=180, ly=128), host_monotonic_s=12.060)
        assert bench.get_metrics()["sticks"]["left"]["snapback_count"] == 2

        # 4. Snapback false positives rejected (incl. curved outer-arc move 102.6 deg!)
        bench.reset()
        bench.record_sample(InputState(lx=255, ly=128), host_monotonic_s=19.000)
        bench.record_sample(InputState(lx=108, ly=217), host_monotonic_s=19.030)  # (-0.157, +0.701)
        bench.record_sample(InputState(lx=255, ly=128), host_monotonic_s=20.000)
        bench.record_sample(InputState(lx=50, ly=128), host_monotonic_s=20.200)  # >120ms
        bench.record_sample(InputState(lx=255, ly=128), host_monotonic_s=21.000)
        bench.record_sample(InputState(lx=118, ly=128), host_monotonic_s=21.040)  # <=0.12
        bench.record_sample(InputState(lx=255, ly=128), host_monotonic_s=22.000)
        bench.record_sample(InputState(lx=128, ly=220), host_monotonic_s=22.040)  # perpendicular
        bench.record_sample(InputState(lx=217, ly=128), host_monotonic_s=23.000)  # <=0.85
        bench.record_sample(InputState(lx=80, ly=128), host_monotonic_s=23.040)
        bench.record_sample(InputState(lx=255, ly=128), host_monotonic_s=24.000)
        bench.record_sample(InputState(lx=50, ly=128), host_monotonic_s=23.950)  # neg elapsed
        assert bench.get_metrics()["sticks"]["left"]["snapback_count"] == 0

    @allow_mock("WAIVER-019")
    def test_actuator_bench_firewall_zero_pii_passport_grades_and_validation(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        steps: tuple[ActuatorBenchStep, ...] = (
            "off", "l2_soft", "r2_soft", "both_medium", "rumble_left", "rumble_right",
        )
        for step in steps:
            cmd = build_actuator_bench_command(step)
            assert cmd.allow_unofficial_triggers is False
            assert cmd.preserve_audio_haptics is True
            assert 0 <= cmd.motor_left <= 160 and 0 <= cmd.motor_right <= 160
            for trig in (cmd.left_trigger, cmd.right_trigger):
                assert trig is not None and trig.strength <= 6
                raw_blk = trig.encode(allow_unofficial=False)
                assert raw_blk[0] in (TriggerOpcode.OFF, TriggerOpcode.FEEDBACK)
                assert raw_blk[0] in OFFICIAL_TRIGGER_OPCODES
                assert raw_blk[0] not in DANGEROUS_TRIGGER_OPCODES
            assert len(build_usb_output_report(cmd)) == 48
            assert len(build_bt_output_report(cmd, seq=1)) == 78

        with pytest.raises(ValueError, match="Unknown actuator bench step"):
            build_actuator_bench_command(cast(Any, "factory_nv_write"))

        # Validation errors on bench & passport
        with pytest.raises(TypeError, match="window_size"):
            ControllerHealthBench(window_size=True)
        with pytest.raises(ValueError, match="window_size"):
            ControllerHealthBench(window_size=2)
        bench = ControllerHealthBench(window_size=256)
        with pytest.raises(TypeError, match="InputState"):
            bench.record_sample(cast(Any, None))
        with pytest.raises(ValueError, match="connection_mode"):
            bench.record_sample(InputState(), connection_mode=cast(Any, "wifi"))
        with pytest.raises(TypeError, match="host_monotonic_s"):
            bench.record_sample(InputState(), host_monotonic_s=cast(Any, True))
        with pytest.raises(ValueError, match="finite"):
            bench.record_sample(InputState(), host_monotonic_s=math.nan)

        valid_cal = parse_feature_calibration(build_feature_calibration_report())
        with pytest.raises(ValueError, match="connection_mode"):
            bench.export_passport(
                device_model="DS5", connection_mode=cast(Any, "lan"), firmware_hex="0x01",
                calibration=valid_cal, battery_percent=80, battery_status="discharging",
            )
        with pytest.raises(TypeError, match="battery_percent"):
            bench.export_passport(
                device_model="DS5",
                connection_mode="usb",
                firmware_hex="0x01",
                calibration=valid_cal,
                battery_percent=cast(Any, True),
                battery_status="discharging",
            )
        with pytest.raises(TypeError, match="calibration"):
            bench.export_passport(
                device_model="DS5", connection_mode="usb", firmware_hex="0x01",
                calibration=cast(Any, {}), battery_percent=80, battery_status="discharging",
            )

        # Grade matrix: insufficient_data (<50 intervals) -> excellent -> good -> warn
        p_ins = bench.export_passport(
            device_model="DualSense Wireless Controller", connection_mode="usb",
            firmware_hex="0x00010203", calibration=valid_cal, battery_percent=95,
            battery_status="full",
        )
        assert p_ins["grade"] == "insufficient_data" and p_ins["read_only"] is True
        ts_e, ht_e = 0, 1.0
        for _ in range(60):
            bench.record_sample(
                InputState(lx=128, ly=128, sensor_timestamp=ts_e), host_monotonic_s=ht_e
            )
            ts_e += int(4.0 * 3000)
            ht_e += 0.004
        p_exc = bench.export_passport(
            device_model="DualSense Wireless Controller", connection_mode="usb",
            firmware_hex="0x00010203", calibration=valid_cal, battery_percent=95,
            battery_status="full",
        )
        assert p_exc["grade"] == "excellent" and p_exc["read_only"] is True
        bench.reset()

        # Minor drop (1/200 = 0.5%) + minor jitter (4ms) + minor drift (0.04) -> good
        ts, ht = 0, 1.0
        for i in range(202):
            step_ms = 12.0 if i == 100 else 4.0
            bench.record_sample(
                InputState(lx=133, ly=128, sensor_timestamp=ts), host_monotonic_s=ht
            )
            ts += int(step_ms * 3000)
            ht += (step_ms + (4.0 if i % 2 == 0 else 0.0)) / 1000.0
        p_good = bench.export_passport(
            device_model="DualSense " + ("X" * 150), connection_mode="bluetooth",
            firmware_hex="0x00010203", calibration=None, battery_percent=80,
            battery_status="discharging",
        )
        assert p_good["grade"] == "good"
        assert p_good["controller"]["model"].endswith("...")
        assert any("Feature 0x05" in tip for tip in p_good["advice"])

        # Moderate RF drops (~2%) + OS jitter >= 8ms + 1 snapback -> warn
        bench.reset()
        ts, ht = 0, 1.0
        for i in range(52):
            step_ms = 12.0 if i == 20 else 4.0
            bench.record_sample(InputState(sensor_timestamp=ts), host_monotonic_s=ht)
            ts += int(step_ms * 3000)
            ht += (step_ms + (10.0 if i % 2 == 0 else 0.0)) / 1000.0
        bench.record_sample(InputState(lx=255, ly=128), host_monotonic_s=5.0)
        bench.record_sample(InputState(lx=90, ly=128), host_monotonic_s=5.04)
        p_warn = bench.export_passport(
            device_model="DualSense", connection_mode="usb", firmware_hex="0x00010203",
            calibration=valid_cal, battery_percent=50, battery_status="discharging",
        )
        assert p_warn["grade"] == "warn"
        assert any("WebHID" in tip for tip in p_warn["advice"])
        assert any("OS scheduling jitter" in tip for tip in p_warn["advice"])
        assert any("Moderate packet drops" in tip for tip in p_warn["advice"])

        # Circularity error >= 12% across >= 18 sectors -> warn grade
        bench.reset()
        for idx, deg in enumerate(range(0, 360, 5)):
            rad = math.radians(deg)
            rx = max(0, min(255, round(128 + 90 * math.cos(rad))))
            ry = max(0, min(255, round(128 + 90 * math.sin(rad))))
            bench.record_sample(
                InputState(rx=rx, ry=ry, sensor_timestamp=idx * 12000),
                host_monotonic_s=1.0 + idx * 0.004,
            )
        p_circ = bench.export_passport(
            device_model="DualSense", connection_mode="usb", firmware_hex="0x00010203",
            calibration=valid_cal, battery_percent=90, battery_status="full",
        )
        assert p_circ["metrics"]["sticks"]["right"]["sectors_covered"] == 36
        assert p_circ["grade"] == "warn"

        # Degraded grade + ZERO-PII torture test (underscores, spaced paths, MD injection, dict)
        bench.reset()
        ts, ht = 0, 1.0
        for i in range(60):
            step_ms = 12.0 if i in (4, 14, 24, 34) else 4.0
            bench.record_sample(
                InputState(lx=150, ly=128, sensor_timestamp=ts),
                host_monotonic_s=ht,
                connection_mode="bluetooth",
            )
            ts += int(step_ms * 3000)
            ht += step_ms / 1000.0

        monkeypatch.setenv("USERNAME", "TestUser")
        monkeypatch.setenv("COMPUTERNAME", "MOCKBOARD-RIG-99")
        monkeypatch.setattr(getpass, "getuser", lambda: "TestUser")
        monkeypatch.setattr(socket, "gethostname", lambda: "MOCKBOARD-RIG-99")

        poisoned_model = (
            r'DualSense "C:\Users\Alex Doe\My Files\diag.log" C:\Program Files\DualSense\app.exe '
            r"hid_C:\Users\TestUser\log.txt ~/secret $HOME/tok ${HOME}/k on MOCKBOARD RIG-99 "
            r"bt_AA:BB:CC:DD:EE:FF dev_serial=SN99887766 mac=AABBCCDDEEFF %USERPROFILE%\app"
        )
        p_deg = bench.export_passport(
            device_model=poisoned_model,
            connection_mode="bluetooth",
            firmware_hex=(
                r"0x01` [pwn](https://evil.test) ` | \\SERVER\share\TestUser\fw.bin S/N:ABCD-1234"
            ),
            calibration=valid_cal,
            battery_percent=120,
            battery_status="charging\n11-22-33-44-55-66",
        )
        assert p_deg["grade"] == "degraded"
        assert p_deg["controller"]["battery_percent"] == 100
        md = format_passport_markdown(p_deg)

        # Crafted non-numeric fields in passport dict MUST NOT leak PII into Markdown
        crafted = {
            "grade": "ok",
            "controller": {"model": "DS5", "battery_percent": "TestUser AA:BB:CC:DD:EE:FF"},
            "metrics": {
                "polling": {"effective_hz": r"C:\Users\TestUser\leak", "rf_drop_count": True},
                "sticks": {"left": {"center_offset": "MOCKBOARD", "snapback_count": "RIG-99"}},
            },
            "advice": ["ok"],
        }
        md_crafted = format_passport_markdown(crafted)

        combined = json.dumps(p_deg) + "\n" + md + "\n" + md_crafted
        for forbidden in (
            "TestUser", "MOCKBOARD", "RIG-99", "AA:BB:CC:DD:EE:FF", "11-22-33-44-55-66",
            "AABBCCDDEEFF", "SN99887766", "ABCD-1234", r"C:\Users", r"C:\Program",
            r"\\SERVER", "%USERPROFILE%", "$HOME", "${HOME}", "~/secret", "My Files",
        ):
            assert forbidden not in combined, f"PII leaked into Passport/Markdown: {forbidden}"
        assert "` [pwn]" not in md and "0x01`" not in p_deg["controller"]["firmware_hex"]
        for forbidden_key in ("mac_address", "serial", "path", "username", "hostname"):
            assert forbidden_key not in p_deg["controller"]
        assert "Read-Only" in md and "Zero-PII" in md


# =============================================================================
# 4. CEMUHOOK / DSU MOTION UDP SERVER (telemetry/dsu_server.py)
# =============================================================================


@pytest.mark.unit
class TestDsuCodecAndSecurityFirewall:
    def test_dsu_packet_build_parse_crc_oracle_and_error_guards(self) -> None:
        pkt = build_dsu_packet(DSU_MSG_VERSION, struct.pack("<H", DSU_PROTOCOL_VERSION))
        ver, srv_id, msg_type, payload = _oracle_verify_dsus(pkt)
        assert ver == 1001 and srv_id > 0 and msg_type == DSU_MSG_VERSION
        assert payload == struct.pack("<H", 1001)

        client_pkt = _oracle_build_dsuc(DSU_MSG_PORTS_INFO, struct.pack("<i4B", 4, 0, 1, 2, 3))
        parsed = parse_dsu_client_packet(client_pkt)
        assert parsed.protocol_version == 1001 and parsed.client_id == 0x11223344
        assert parsed.msg_type == DSU_MSG_PORTS_INFO
        assert parsed.payload == struct.pack("<i4B", 4, 0, 1, 2, 3)

        for idx in range(len(client_pkt)):
            bad = bytearray(client_pkt)
            bad[idx] ^= 0x01
            with pytest.raises(ValueError):
                parse_dsu_client_packet(bytes(bad))

        with pytest.raises(TypeError):
            build_dsu_packet(cast(Any, True), b"")
        with pytest.raises(ValueError):
            build_dsu_packet(-1, b"")
        with pytest.raises(TypeError):
            build_dsu_packet(DSU_MSG_VERSION, cast(Any, "bad"))
        with pytest.raises(ValueError, match="too large"):
            build_dsu_packet(DSU_MSG_VERSION, bytes(70_000))

        with pytest.raises(TypeError):
            parse_dsu_client_packet(cast(Any, "DSUC"))
        with pytest.raises(ValueError, match="bounds"):
            parse_dsu_client_packet(b"short")
        with pytest.raises(ValueError, match="bounds"):
            parse_dsu_client_packet(bytes(1025))
        bad_ver = bytearray(client_pkt)
        struct.pack_into("<H", bad_ver, 4, 1002)
        struct.pack_into("<I", bad_ver, 8, 0)
        struct.pack_into("<I", bad_ver, 8, zlib.crc32(bad_ver) & 0xFFFFFFFF)
        with pytest.raises(ValueError, match="version"):
            parse_dsu_client_packet(bytes(bad_ver))
        bad_len = bytearray(client_pkt)
        struct.pack_into("<H", bad_len, 6, 99)
        with pytest.raises(ValueError, match="mismatch"):
            parse_dsu_client_packet(bytes(bad_len))

    def test_port_3240_firewall_and_loopback_validation(self) -> None:
        srv_default = DsuMotionServer()
        st = srv_default.get_status()
        assert st["host"] == DSU_DEFAULT_HOST == "127.0.0.1"
        assert st["port"] == DSU_DEFAULT_PORT == 26760
        assert st["running"] is False

        for bad_port in (DSU_FORBIDDEN_PORT, 0, -1, 65536, True, False, "26760"):
            with pytest.raises(ValueError):
                DsuMotionServer(port=cast(Any, bad_port))

        for bad_host in ("0.0.0.0", "192.168.1.10", "example.com", ""):
            with pytest.raises(ValueError):
                DsuMotionServer(host=bad_host)
        srv_lan = DsuMotionServer(host="0.0.0.0", allow_non_loopback=True)
        assert srv_lan.get_status()["host"] == "0.0.0.0"

        for good_host in ("127.0.0.1", "localhost", "::1", "::ffff:127.0.0.1"):
            assert DsuMotionServer(host=good_host).get_status()["host"] == good_host

        assert _is_loopback_peer("::1%lo0") is True
        assert _is_loopback_peer("127.0.0.1%bad") is False
        assert _is_loopback_peer("::1%bad zone!") is False
        assert _is_loopback_peer("") is False

        with pytest.raises(TypeError):
            DsuMotionServer(allow_non_loopback=cast(Any, 1))
        with pytest.raises(ValueError):
            DsuMotionServer(max_clients=0)
        with pytest.raises(ValueError):
            DsuMotionServer(client_ttl_s=0.0)
        with pytest.raises(ValueError):
            DsuMotionServer(client_ttl_s=math.nan)


@pytest.mark.integration
class TestDsuMotionServerLiveUdp:
    def test_live_loopback_udp_roundtrip_wire_layout_ttl_cap_and_resilience(self) -> None:
        async def _scenario() -> None:
            port = _pick_free_udp_port()
            server = DsuMotionServer(port=port, max_clients=16, client_ttl_s=0.12)
            bound = await server.start()
            assert bound == port and await server.start() == port
            assert server.get_status()["running"] is True

            class _ClientProto(asyncio.DatagramProtocol):
                def __init__(self) -> None:
                    self.queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=64)

                def datagram_received(self, data: bytes, _addr: Any) -> None:
                    self.queue.put_nowait(data)

            loop = asyncio.get_running_loop()
            c_tx, c_proto = await loop.create_datagram_endpoint(
                _ClientProto, local_addr=("127.0.0.1", 0)
            )
            try:
                # 1. 0x100000 Protocol Version
                c_tx.sendto(_oracle_build_dsuc(DSU_MSG_VERSION, b""), ("127.0.0.1", port))
                ver_resp = await asyncio.wait_for(c_proto.queue.get(), timeout=1.0)
                _, _, msg_t, pay = _oracle_verify_dsus(ver_resp)
                assert (
                    msg_t == DSU_MSG_VERSION
                    and len(pay) == 4
                    and struct.unpack("<H2x", pay)[0] == 1001
                )

                # 2. 0x100001 Ports Info before connect -> all disconnected (slot 9 skipped)
                c_tx.sendto(
                    _oracle_build_dsuc(DSU_MSG_PORTS_INFO, struct.pack("<i3B", 3, 0, 1, 9)),
                    ("127.0.0.1", port),
                )
                p0 = await asyncio.wait_for(c_proto.queue.get(), timeout=1.0)
                p1 = await asyncio.wait_for(c_proto.queue.get(), timeout=1.0)
                _, _, mt0, pay0 = _oracle_verify_dsus(p0)
                _, _, mt1, pay1 = _oracle_verify_dsus(p1)
                assert mt0 == DSU_MSG_PORTS_INFO and mt1 == DSU_MSG_PORTS_INFO
                assert len(p0) == 32 and pay0[:4] == bytes([0, 0, 0, 0]) and pay0[-1] == 0
                assert len(p1) == 32 and pay1[:4] == bytes([1, 0, 0, 0])

                # 3. Prime latest state & subscribe via 0x100002 (immediate push!)
                cal = parse_feature_calibration(
                    build_feature_calibration_report(
                        gyro_bias=(10, -20, 30),
                        gyro_pitch_pm=(5410, -5390),
                        gyro_yaw_pm=(5380, -5420),
                        gyro_roll_pm=(5430, -5370),
                        gyro_speed_pm=(540, 540),
                        accel_x_pm=(8292, -8092),
                        accel_y_pm=(8092, -8292),
                        accel_z_pm=(8192, -8192),
                    )
                )
                st1 = InputState(
                    lx=40, ly=50, rx=200, ry=210, l2=123, r2=234,
                    dpad=1, buttons_0=0xF0, buttons_1=0xFF, buttons_2=0x03,
                    gyro=(1010, -520, 30), accel=(8292, -100, -8192),
                    sensor_timestamp=0xFFFFFD00,
                    touch_0=TouchPoint(active=True, contact_id=5, x=960, y=540),
                    touch_1=TouchPoint(active=False, contact_id=12, x=10, y=20),
                    battery_percent=85, battery_status="discharging",
                )
                assert server.push_input_state(
                    st1, calibration=cal, connection_mode="bluetooth", connected=True
                ) == 0

                # Ports info now shows slot 0 active over BT with virtual MAC!
                c_tx.sendto(
                    _oracle_build_dsuc(DSU_MSG_PORTS_INFO, struct.pack("<i2B", 2, 0, 3)),
                    ("127.0.0.1", port),
                )
                pi0 = await asyncio.wait_for(c_proto.queue.get(), timeout=1.0)
                pi3 = await asyncio.wait_for(c_proto.queue.get(), timeout=1.0)
                _, _, _, pi0_pay = _oracle_verify_dsus(pi0)
                _, _, _, pi3_pay = _oracle_verify_dsus(pi3)
                assert pi0_pay[:4] == bytes([0, 2, 2, 2])
                assert pi0_pay[4:10] == DSU_VIRTUAL_SLOT_MAC and pi0_pay[10] == 0x04
                assert pi3_pay[:4] == bytes([3, 0, 0, 0])

                # Subscribe by slot 0 -> receives immediate 100B pad data packet
                c_tx.sendto(
                    _oracle_build_dsuc(
                        DSU_MSG_PAD_DATA, struct.pack("<BB6s", 1, 0, b"\x00" * 6)
                    ),
                    ("127.0.0.1", port),
                )
                pad1 = await asyncio.wait_for(c_proto.queue.get(), timeout=1.0)
                assert len(pad1) == DSU_PAD_DATA_PACKET_SIZE == 100
                _, _, mt_pad, body1 = _oracle_verify_dsus(pad1)
                assert mt_pad == DSU_MSG_PAD_DATA and len(body1) == 80
                assert body1[0:4] == bytes([0, 2, 2, 2])
                assert body1[4:10] == DSU_VIRTUAL_SLOT_MAC
                assert body1[10] == 0x04 and body1[11] == 1
                cnt1 = struct.unpack_from("<I", body1, 12)[0]
                assert body1[16] == 0x3F and body1[17] == 0xFF
                assert body1[18] == 1 and body1[19] == 1
                assert body1[20:24] == bytes([40, 255 - 50, 200, 255 - 210])
                expected_analog = bytes([0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 234, 123])
                assert body1[24:36] == expected_analog
                assert struct.unpack_from("<BBHH", body1, 36) == (1, 5, 960, 540)
                assert struct.unpack_from("<BBHH", body1, 42) == (0, 12, 10, 20)
                ts1_us = struct.unpack_from("<Q", body1, 48)[0]
                ax, ay, az, gp, gy, gr = struct.unpack_from("<6f", body1, 56)
                assert math.isclose(ax, -1.0, abs_tol=1e-4)
                assert math.isclose(ay, 0.0, abs_tol=1e-4)
                assert math.isclose(az, 1.0, abs_tol=1e-4)
                assert math.isclose(gp, 101.0, abs_tol=1e-3)
                assert math.isclose(gy, 52.0, abs_tol=1e-3)
                assert math.isclose(gr, -3.0, abs_tol=1e-3)

                # 4. Second sample across 32-bit sensor_timestamp wrap (+0x600 ticks = +512 us)
                st2 = InputState(
                    sensor_timestamp=0x00000300, battery_status="charging", dpad=5
                )
                assert server.push_input_state(
                    st2, calibration=cal, connection_mode="usb", connected=True
                ) == 1
                pad2 = await asyncio.wait_for(c_proto.queue.get(), timeout=1.0)
                _, _, _, body2 = _oracle_verify_dsus(pad2)
                cnt2 = struct.unpack_from("<I", body2, 12)[0]
                ts2_us = struct.unpack_from("<Q", body2, 48)[0]
                assert cnt2 == cnt1 + 1 and ts2_us == ts1_us + 512
                assert body2[3] == 1 and body2[10] == 0xEE and body2[16] == 0xC0

                # 5. Bad CRC dropped & counted
                bad_crc = bytearray(_oracle_build_dsuc(DSU_MSG_VERSION, b""))
                bad_crc[-1] ^= 0xFF
                c_tx.sendto(bytes(bad_crc), ("127.0.0.1", port))
                await asyncio.sleep(0.03)
                assert server.get_status()["bad_crc_dropped"] >= 1

                # 6. Cross-thread push_input_state marshals safely onto event loop thread
                sent_before = server.get_status()["packets_sent"]
                thread_res: list[int] = []
                worker = threading.Thread(
                    target=lambda: thread_res.append(
                        server.push_input_state(
                            InputState(lx=99, sensor_timestamp=0x00000900),
                            calibration=cal,
                            connection_mode="usb",
                            connected=True,
                        )
                    )
                )
                worker.start()
                worker.join(timeout=2.0)
                assert not worker.is_alive() and thread_res == [1]
                pad_x = await asyncio.wait_for(c_proto.queue.get(), timeout=1.0)
                _, _, _, body_x = _oracle_verify_dsus(pad_x)
                assert body_x[20] == 99
                assert server.get_status()["packets_sent"] == sent_before + 1

                # 7. TTL expiry evicts inactive client
                await asyncio.sleep(0.16)
                assert server.get_status()["active_clients"] == 0
                assert server.push_input_state(st2) == 0
            finally:
                c_tx.close()
                await server.stop()
                await server.stop()
                assert server.get_status()["running"] is False

            # 8. stop() -> immediate start() on the EXACT same port succeeds without WinError 10048
            for _ in range(3):
                assert await server.start() == port
                await server.stop()
                assert server.get_status()["running"] is False

        asyncio.run(_scenario())

    @allow_mock("WAIVER-019")
    def test_start_bind_firewall_cleanup_and_closed_loop_cross_thread_push(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _FakeEndpointTx:
            def __init__(self, sockname: tuple[str, int]) -> None:
                self._sockname = sockname
                self.closed = False

            def get_extra_info(self, name: str) -> Any:
                return self._sockname if name == "sockname" else None

            def close(self) -> None:
                self.closed = True

            def is_closing(self) -> bool:
                return self.closed

            def sendto(self, _data: bytes, _addr: Any) -> None:
                pass

        @allow_mock("WAIVER-019")
        async def _check_bind_guards() -> None:
            loop = asyncio.get_running_loop()
            for bad_sock, err_re in (
                (("192.168.1.50", 26760), "non-loopback"),
                (("127.0.0.1", DSU_FORBIDDEN_PORT), "forbidden port"),
            ):
                fake_tx = _FakeEndpointTx(bad_sock)

                def _make_ep(tx: Any) -> Any:
                    async def _fake_ep(proto_factory: Any, **_kw: Any) -> Any:
                        return tx, proto_factory()

                    return _fake_ep

                monkeypatch.setattr(loop, "create_datagram_endpoint", _make_ep(fake_tx))
                srv = DsuMotionServer(port=26761)
                with pytest.raises(ValueError, match=err_re):
                    await srv.start()
                assert fake_tx.closed is True

        asyncio.run(_check_bind_guards())

        # Closed loop during cross-thread push returns 0 safely without raising
        closed_loop = asyncio.new_event_loop()
        closed_loop.close()
        srv_closed = DsuMotionServer(port=26762)
        srv_closed._handle_datagram(
            _oracle_build_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0, 0, b"\x00" * 6)),
            ("127.0.0.1", 51000),
        )
        srv_closed._transport = cast(Any, _FakeEndpointTx(("127.0.0.1", 26762)))
        srv_closed._loop = closed_loop
        assert srv_closed.push_input_state(InputState()) == 0
        assert srv_closed.get_status()["packets_sent"] == 0

    def test_client_cap_filters_battery_states_non_loopback_drop_and_winerror_10054(self) -> None:
        server = DsuMotionServer(max_clients=16, client_ttl_s=10.0)
        sub_all = _oracle_build_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0, 0, b"\x00" * 6))
        sub_mac = _oracle_build_dsuc(
            DSU_MSG_PAD_DATA, struct.pack("<BB6s", 2, 3, DSU_VIRTUAL_SLOT_MAC)
        )
        sub_other = _oracle_build_dsuc(
            DSU_MSG_PAD_DATA, struct.pack("<BB6s", 1, 2, b"\x00" * 6)
        )

        # Non-loopback peers (IPv4 & IPv4-mapped IPv6) dropped silently without counting
        assert server._handle_datagram(sub_all, ("203.0.113.5", 40000)) == []
        assert server._handle_datagram(sub_all, ("::ffff:192.168.1.5", 40000)) == []
        assert server.get_status()["packets_received"] == 0

        # Malformed valid-CRC payloads increment malformed_dropped (not bad_crc_dropped or clients)
        for malformed in (
            _oracle_build_dsuc(DSU_MSG_PORTS_INFO, b"\x01\x02"),
            _oracle_build_dsuc(DSU_MSG_PORTS_INFO, struct.pack("<i", 9)),
            _oracle_build_dsuc(DSU_MSG_PAD_DATA, b"\x00" * 4),
            _oracle_build_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0xFF, 0, b"\x00" * 6)),
            _oracle_build_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x04, 0, b"\x00" * 6)),
            _oracle_build_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x01, 4, b"\x00" * 6)),
            _oracle_build_dsuc(DSU_MSG_PAD_DATA, struct.pack("<BB6s", 0x03, 99, b"\x00" * 6)),
        ):
            assert server._handle_datagram(malformed, ("127.0.0.1", 40001)) == []
        assert server.get_status()["malformed_dropped"] == 7
        assert server.get_status()["bad_crc_dropped"] == 0
        assert server.get_status()["active_clients"] == 0
        assert server._handle_datagram(
            _oracle_build_dsuc(0x100099, b""), ("127.0.0.1", 40001)
        ) == []

        # Register 16 distinct clients -> 17th rejected, refreshing existing succeeds
        for i in range(16):
            pkt = sub_mac if i == 0 else (sub_other if i == 1 else sub_all)
            server._handle_datagram(pkt, ("127.0.0.1", 50000 + i))
        assert server.get_status()["active_clients"] == 16
        assert server._handle_datagram(sub_all, ("127.0.0.1", 59999)) == []
        server._handle_datagram(sub_all, ("127.0.0.1", 50000))
        assert server.get_status()["active_clients"] == 16

        class _FlakyTransport:
            def __init__(
                self, exc: OSError | None = None, *, fail_ports: set[int] | None = None
            ) -> None:
                self.exc = exc
                self.fail_ports = fail_ports or set()
                self.sent: list[tuple[bytes, Any]] = []
                self.closed = False

            def is_closing(self) -> bool:
                return self.closed

            def sendto(self, data: bytes, addr: Any) -> None:
                if self.exc is not None and (not self.fail_ports or addr[1] in self.fail_ports):
                    raise self.exc
                self.sent.append((data, addr))

            def close(self) -> None:
                self.closed = True

        proto = _DsuDatagramProtocol(server)
        tx_ok = _FlakyTransport()
        proto.connection_made(cast(Any, tx_ok))
        server._transport = cast(Any, tx_ok)
        proto.error_received(ConnectionResetError(10054, "peer reset"))
        proto.error_received(OSError("generic udp err"))

        # Mixed failing + healthy subscriber isolation (peer 50000 fails, 14 healthy get pkt)
        tx_mixed = _FlakyTransport(ConnectionResetError(10054, "peer 0 dead"), fail_ports={50000})
        server._transport = cast(Any, tx_mixed)
        assert server.push_input_state(InputState()) == 14
        assert len(tx_mixed.sent) == 14 and all(addr[1] != 50000 for _, addr in tx_mixed.sent)

        # Closing transport guard inside _send_to_peer does NOT increment packets_sent
        before_closing = server.get_status()["packets_sent"]
        tx_ok.closed = True
        assert server._send_to_peer(cast(Any, tx_ok), b"x", ("127.0.0.1", 50000)) is False
        assert server.get_status()["packets_sent"] == before_closing
        tx_ok.closed = False
        server._transport = cast(Any, tx_ok)

        # All battery encoding states via push_input_state (15 matching clients; client 1 skipped)
        for bat_pct, bat_stat, usb_pwr in (
            (5, "discharging", False),
            (25, "discharging", False),
            (55, "discharging", False),
            (85, "discharging", False),
            (99, "discharging", False),
            (100, "full", True),
            (100, "full", False),
            (0, "error", False),
            (0, "unknown", False),
        ):
            sent = server.push_input_state(
                InputState(
                    battery_percent=bat_pct,
                    battery_status=cast(Any, bat_stat),
                    usb_power=usb_pwr,
                )
            )
            assert sent == 15

        # Sendto raising ConnectionResetError / OSError returns 0 without crashing
        server._transport = cast(Any, _FlakyTransport(ConnectionResetError(10054, "reset")))
        assert server.push_input_state(InputState()) == 0
        server._transport = cast(Any, _FlakyTransport(OSError("send failed")))
        assert server.push_input_state(InputState()) == 0

        # Protocol datagram_received when closing & connection_lost clears transport
        tx_ok.closed = True
        proto.datagram_received(_oracle_build_dsuc(DSU_MSG_VERSION, b""), ("127.0.0.1", 50000))
        server._transport = cast(Any, tx_ok)
        proto.connection_lost(OSError("closed"))
        assert server.get_status()["running"] is False

        with pytest.raises(TypeError):
            server.push_input_state(cast(Any, {}))
        with pytest.raises(TypeError):
            server.push_input_state(InputState(), calibration=cast(Any, "bad"))
        with pytest.raises(ValueError):
            server.push_input_state(InputState(), connection_mode=cast(Any, "bt"))
        with pytest.raises(TypeError):
            server.push_input_state(InputState(), connected=cast(Any, 1))
