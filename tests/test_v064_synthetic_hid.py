"""Wave 4A Builder 2 — v0.6.4 synthetic HID (USB 64B, BT 78B CRC32, Edge, unplug, DS5Dongle)."""

from __future__ import annotations

import ast
import ctypes
import pathlib
import struct
import zlib
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest
from tests._waiver_helpers import allow_mock

from dualsense_bridge.protocol.constants import (
    BT_CRC_HEADER_INPUT,
    BT_CRC_HEADER_OUTPUT,
    DUALSENSE_EDGE_PID,
    DUALSENSE_PID,
    SONY_VID,
)
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_bt_output_report,
    build_usb_output_report,
    parse_bt_input_report,
    parse_usb_input_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.transport import _win32_api as wapi
from dualsense_bridge.transport import win32_hid as whid
from dualsense_bridge.transport._win32_session import _HidSession
from dualsense_bridge.transport.base import DeviceInfo, decode_device_board_revision


def _bt_input_frame_78b(*, lx: int = 128, ly: int = 128, r2: int = 0) -> bytes:
    """Construct a valid 78-byte Bluetooth DualSense 0x31 input report with trailing CRC-32."""
    buf = bytearray(78)
    buf[0] = 0x31
    buf[1] = 0x00
    buf[2] = lx
    buf[3] = ly
    buf[4] = 128
    buf[5] = 128
    buf[6] = 0
    buf[7] = r2
    crc = zlib.crc32(bytes([BT_CRC_HEADER_INPUT]) + bytes(buf[:74])) & 0xFFFFFFFF
    struct.pack_into("<I", buf, 74, crc)
    return bytes(buf)


def _usb_input_frame_64b(*, lx: int = 128, ly: int = 128, r2: int = 0) -> bytes:
    """Construct a valid 64-byte USB DualSense 0x01 input report."""
    buf = bytearray(64)
    buf[0] = 0x01
    buf[1] = lx
    buf[2] = ly
    buf[3] = 128
    buf[4] = 128
    buf[5] = 0
    buf[6] = r2
    return bytes(buf)


def test_synthetic_usb_64b_and_bt_78b_crc32_frames_and_edge_pid() -> None:
    cmd = OutputCommand(
        right_trigger=TriggerEffect(mode="weapon", position=2, end_position=6, strength=7),
        lightbar_rgb=(10, 120, 255),
    )
    usb_out = build_usb_output_report(cmd)
    assert usb_out[0] == 0x02 and len(usb_out) in (48, 64)

    bt_out = build_bt_output_report(cmd, seq=3)
    assert bt_out[0] == 0x31 and len(bt_out) == 78
    expected_crc = zlib.crc32(bytes([BT_CRC_HEADER_OUTPUT]) + bt_out[:74]) & 0xFFFFFFFF
    actual_crc = struct.unpack_from("<I", bt_out, 74)[0]
    assert actual_crc == expected_crc

    st_usb = parse_usb_input_report(_usb_input_frame_64b(lx=200, ly=50, r2=190))
    assert st_usb.lx == 200 and st_usb.ly == 50 and st_usb.r2 == 190

    bt_in = _bt_input_frame_78b(lx=64, ly=220, r2=240)
    st_bt = parse_bt_input_report(bt_in)
    assert isinstance(st_bt, InputState)
    assert st_bt.lx == 64 and st_bt.ly == 220 and st_bt.r2 == 240

    corrupted = bytearray(bt_in)
    corrupted[-1] ^= 0xFF
    with pytest.raises(ValueError, match="CRC"):
        parse_bt_input_report(bytes(corrupted))

    edge_info = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0df2#edge",
        vid=SONY_VID, pid=DUALSENSE_EDGE_PID,
        product_name="DualSense Edge", connection_mode="usb",
        hardware_info="0x00000400", update_version="0x0240",
    )
    edge_rev = decode_device_board_revision(edge_info)
    assert edge_rev is not None
    assert edge_rev["is_edge"] is True
    assert "Edge" in str(edge_rev["bdm_revision"])
    pub = edge_info.to_public_dict()
    assert pub["bdm_revision"] == edge_rev["bdm_revision"]


@pytest.mark.parametrize(
    ("hw_hex", "expected_bdm", "expected_layout"),
    [
        ("0x00000300", "BDM-010", "full"),
        ("0x00000400", "BDM-020", "mirrored"),
        ("0x00000500", "BDM-030", "mirrored"),
        ("0x00000600", "BDM-040", "mirrored"),
        ("0x00000700", "BDM-050", "mirrored"),
        ("0x00000800", "BDM-050", "mirrored"),
        ("0x00000900", "BDM-060R", "mirrored"),
        ("0x00001100", "BDM-060M", "mirrored"),
        ("0x00001300", "BDM-060X", "mirrored"),
    ],
)
def test_t1_hw03_bdm_010_to_060_board_revision_decoder(
    hw_hex: str, expected_bdm: str, expected_layout: str
) -> None:
    info = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#pad",
        vid=SONY_VID, pid=DUALSENSE_PID,
        product_name="DualSense", connection_mode="usb",
        hardware_info=hw_hex, update_version="0x0402",
    )
    rev = decode_device_board_revision(info)
    assert rev is not None
    assert rev["bdm_revision"] == expected_bdm
    assert rev["player_led_layout"] == expected_layout
    assert rev["supports_improved_rumble"] is True
    assert rev["is_edge"] is False


@allow_mock("WAIVER-075")
def test_cj37_unplug_mid_write_disconnect_codes_and_transient_121_streak() -> None:
    assert {21, 22, 1117}.issubset(wapi._DISCONNECT_ERRORS)
    assert wapi._TRANSIENT_TIMEOUT_ERROR == 121
    assert wapi._TRANSIENT_TIMEOUT_THRESHOLD == 5

    dev = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#unplug",
        vid=SONY_VID, pid=DUALSENSE_PID, product_name="DualSense", connection_mode="usb",
    )
    tx = whid.Win32HidTransport(dev)
    closed: list[Any] = []
    build_pkt = lambda _out_len, _seq: b"\x02" + b"\x00" * 47  # noqa: E731

    def _make_fake_session() -> _HidSession:
        return _HidSession(
            handle=101, read_event=102, write_event=103,
            hid=SimpleNamespace(), kernel32=SimpleNamespace(),
            get_last_error=lambda: 0, published=True,
        )

    for err_code in (1117, 21, 22):
        sess = _make_fake_session()
        tx._session = sess
        closed.clear()
        with (
            patch.object(whid, "_session_write_raw", return_value=(False, err_code, True)),
            patch.object(tx, "_close_session", side_effect=lambda s: closed.append(s)),
            pytest.raises(OSError),
        ):
            tx._execute_write(build_pkt)
        assert closed == [sess]

    sess = _make_fake_session()
    tx._session = sess
    closed.clear()
    with (
        patch.object(whid, "_session_write_raw", return_value=(False, 121, False)),
        patch.object(tx, "_close_session", side_effect=lambda s: closed.append(s)),
    ):
        for attempt in range(4):
            with pytest.raises(OSError):
                tx._execute_write(build_pkt)
            assert closed == [], f"Should not hard-disconnect on transient 121 #{attempt + 1}"
        with pytest.raises(OSError):
            tx._execute_write(build_pkt)
        assert closed == [sess]


def _make_fake_hid_caps(feature_report_ids: tuple[int, ...]) -> Any:
    """Fake hid.dll exposing HidD_GetPreparsedData / HidP_GetCaps / HidP_GetValueCaps."""
    def _get_pp(_handle: int, pp_out: Any) -> int:
        pp_out._obj.value = 0xCAFE
        return 1

    def _free_pp(_pp: Any) -> int:
        return 1

    def _get_caps(_pp: Any, caps_ptr: Any) -> int:
        caps_ptr._obj.NumberFeatureValueCaps = len(feature_report_ids)
        return wapi._HIDP_STATUS_SUCCESS

    def _get_val_caps(
        report_type: int, arr: Any, length_ptr: Any, _pp: Any
    ) -> int:
        assert report_type == wapi._HIDP_FEATURE_REPORT
        n = min(int(length_ptr._obj.value), len(feature_report_ids))
        for i in range(n):
            arr[i].ReportID = feature_report_ids[i]
        length_ptr._obj.value = n
        return wapi._HIDP_STATUS_SUCCESS

    return SimpleNamespace(
        HidD_GetPreparsedData=_get_pp,
        HidD_FreePreparsedData=_free_pp,
        HidP_GetCaps=_get_caps,
        HidP_GetValueCaps=_get_val_caps,
    )


@allow_mock("WAIVER-075")
def test_t1_hw01_zero_transfer_sony_vs_rp2350_ds5dongle_probe_and_1hz_poll() -> None:
    assert ctypes.sizeof(wapi._HidpValueCaps) == 72

    sony_hid = _make_fake_hid_caps((0x05, 0x09, 0x20))
    assert wapi.supports_feature_report_id(42, sony_hid, 0xF8) is False
    dev = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#sony",
        vid=SONY_VID, pid=DUALSENSE_PID, product_name="DualSense", connection_mode="usb",
    )
    tx_sony = whid.Win32HidTransport(dev)
    sess_sony = _HidSession(
        handle=42, read_event=43, write_event=44,
        hid=sony_hid, kernel32=SimpleNamespace(),
        get_last_error=lambda: 0, published=True,
    )
    feat_calls: list[int] = []

    def _record_sony(_s: Any, rid: int, *_a: Any, **_kw: Any) -> bytes | None:
        feat_calls.append(rid)
        return None

    with patch.object(tx_sony, "_get_open_feature_report", side_effect=_record_sony):
        snap_sony = tx_sony._probe_open_ds5_dongle(sess_sony, feat_cap=64, is_bt=False)
    assert feat_calls == []
    assert snap_sony.detected is False and snap_sony.feature_0xf8_supported is False

    dongle_hid = _make_fake_hid_caps((0x05, 0x09, 0x20, 0xF7, 0xF8, 0xF9))
    assert wapi.supports_feature_report_id(52, dongle_hid, 0xF8) is True
    tx_dongle = whid.Win32HidTransport(dev)
    sess_dongle = _HidSession(
        handle=52, read_event=53, write_event=54,
        hid=dongle_hid, kernel32=SimpleNamespace(),
        get_last_error=lambda: 0, published=True,
    )
    f8_buf = bytes([0xF8]) + b"v0.7.5\x00" + b"\x00" * 56
    f7_buf = bytearray(64)
    f7_buf[0] = 0xF7
    f7_buf[1] = 5  # Config_body v5 (authentic offsets: body[15]=mic, [16]=spk, [18]=trig, [19]=vol)
    f7_buf[16] = 1
    f7_buf[17] = 1
    f7_buf[19] = 2
    f7_buf[20] = 1
    f9_buf_weak = bytes([0xF9, (-84) & 0xFF, 0x83]) + b"\x00" * 61
    f9_buf_strong = bytes([0xF9, (-52) & 0xFF, 0x82]) + b"\x00" * 61
    f9_buf_invalid_flags = bytes([0xF9, (-52) & 0xFF, 0x03]) + b"\x00" * 61
    read_ids: list[int] = []

    def _fake_open_feat(_s: Any, rid: int, *_a: Any, **_kw: Any) -> bytes | None:
        read_ids.append(rid)
        return {0xF8: f8_buf, 0xF7: bytes(f7_buf), 0xF9: f9_buf_weak}.get(rid)

    with patch.object(tx_dongle, "_get_open_feature_report", side_effect=_fake_open_feat):
        snap_d = tx_dongle._probe_open_ds5_dongle(sess_dongle, feat_cap=64, is_bt=False)
    assert read_ids == [0xF8, 0xF7, 0xF9]
    assert set(read_ids).isdisjoint({0xF6, 0xFA, 0xFB})
    assert snap_d.detected is True and snap_d.feature_0xf8_supported is True
    assert snap_d.firmware_version == "v0.7.5"
    assert snap_d.rssi_dbm == -84
    assert snap_d.mic_active is True and snap_d.speaker_active is True
    assert set(snap_d.warnings) >= {
        "DONGLE_LOCK_VOLUME", "DONGLE_TRIGGER_REDUCE",
        "DONGLE_FORCED_MIC", "DONGLE_FORCED_SPEAKER",
        "DONGLE_WEAK_RSSI", "DONGLE_OUTDATED_FW",
    }
    # Verify flags without 0x80 valid-bit yield mic_active=False, speaker_active=False
    assert whid._parse_dongle_telemetry_bytes(f9_buf_invalid_flags) == (-52, False, False)

    tx_dongle._session = sess_dongle
    tx_dongle._ds5_dongle = snap_d
    tx_dongle._last_dongle_poll_ts = 100.0
    poll_calls: list[int] = []

    def _fake_poll_feat(rid: int, _min_len: int) -> bytes:
        poll_calls.append(rid)
        return f9_buf_strong

    with patch.object(tx_dongle, "_get_feature_report_overlapped", side_effect=_fake_poll_feat):
        # < 1.0s elapsed -> throttled, returns cached
        s_cached = tx_dongle.poll_ds5_dongle_telemetry(now=100.4)
        assert poll_calls == [] and s_cached.rssi_dbm == -84
        # >= 1.0s elapsed -> refreshes RSSI and clears DONGLE_WEAK_RSSI
        s_fresh = tx_dongle.poll_ds5_dongle_telemetry(now=101.2)
        assert poll_calls == [0xF9]
        assert s_fresh.rssi_dbm == -52
        assert "DONGLE_WEAK_RSSI" not in s_fresh.warnings


def test_cj24_cj55_open_locked_decomposed_and_dead_metadata_removed() -> None:
    src_path = pathlib.Path("src/dualsense_bridge/transport/win32_hid.py")
    tree = ast.parse(src_path.read_text(encoding="utf-8"))
    spans: dict[str, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            spans[node.name] = (node.end_lineno or node.lineno) - node.lineno + 1
    assert "_open_locked" in spans and spans["_open_locked"] < 50
    assert "_query_device_metadata" not in spans
    assert all(span < 50 for span in spans.values())


def test_j1b_poll_ds5_dongle_telemetry_rejects_overflow_bool_and_nan() -> None:
    dev = DeviceInfo(
        path=r"\\?\hid#vid_054c&pid_0ce6#guard",
        vid=SONY_VID, pid=DUALSENSE_PID, product_name="DualSense", connection_mode="usb",
    )
    tx = whid.Win32HidTransport(dev)
    for bad in (10**400, -10**400, True, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            tx.poll_ds5_dongle_telemetry(now=bad)
