"""v0.8.4 Batch B regression tests for transport, protocol, audio, and doctor fixes.

Covers: ARCH-001, PROTO-003, PROTO-004, PROTO-005, PERF-006, PERF-003, SEC-007,
BUG-024, CONCURRENCY-021, BUG-002, BUG-021, PERF-005, BUG-013, CONCURRENCY-017.
"""

from __future__ import annotations

import base64
import ctypes
import io
import json
import math
import pathlib
import struct
import sys
import threading
import wave
import zlib
from types import SimpleNamespace
from typing import Any

import pytest

import dualsense_bridge.audio._com_primitives as com_prim
import dualsense_bridge.audio.process_loopback as proc_lb
import dualsense_bridge.audio.wasapi_ctypes as wct
import dualsense_bridge.doctor._fs_primitives as fs_prim
import dualsense_bridge.doctor._scrub as scrub_mod
import dualsense_bridge.transport as transport_pkg
import dualsense_bridge.transport.win32_hid as win32_hid_mod
from dualsense_bridge.audio.dsp import ClickProofMicDsp
from dualsense_bridge.audio.haptics import (
    AudioToHapticsProcessor,
    HapticsConfig,
    encode_bt_haptics_tlv,
    pack_4ch_pcm16,
    resample_16_to_15,
)
from dualsense_bridge.audio.playback import MAX_WAV_RESAMPLED_FRAMES, decode_base64_audio
from dualsense_bridge.protocol.constants import (
    BT_CRC_SEED_FEATURE_GET,
    BT_CRC_SEED_FEATURE_SET,
    BT_CRC_SEED_INPUT,
    BT_CRC_SEED_OUTPUT,
    DUALSENSE_EDGE_PID,
    DUALSENSE_PID,
    SONY_VID,
)
from dualsense_bridge.protocol.crc32 import write_bt_crc32_into
from dualsense_bridge.protocol.reports import (
    BtMicPacket,
    InputState,
    decode_board_revision,
    parse_bt_input_report,
)
from dualsense_bridge.transport.base import DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.transport.win32_hid import Win32HidTransport

_SEED_TO_HIDP: dict[int, int] = {
    BT_CRC_SEED_INPUT: 0xA1,
    BT_CRC_SEED_OUTPUT: 0xA2,
    BT_CRC_SEED_FEATURE_GET: 0xA3,
    BT_CRC_SEED_FEATURE_SET: 0x53,
}


def _sign_bt_oracle(seed: int, body: bytes | bytearray) -> bytes:
    hidp = _SEED_TO_HIDP[seed]
    crc = zlib.crc32(bytes([hidp]) + bytes(body)) & 0xFFFFFFFF
    return bytes(body) + struct.pack("<I", crc)


def _make_wav_bytes(sample_rate: int, num_frames: int, channels: int = 1) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(b"\x00\x00" * (num_frames * channels))
    return buf.getvalue()


# =============================================================================
# ARCH-001: MockDualSenseTransport public hid_open_blocked constructor & property
# =============================================================================


class TestArch001MockHidOpenBlocked:
    def test_constructor_default_property_and_validation(self) -> None:
        m_default = MockDualSenseTransport()
        assert m_default.hid_open_blocked is False

        m_blocked = MockDualSenseTransport(hid_open_blocked=True)
        assert m_blocked.hid_open_blocked is True

        with pytest.raises(AttributeError):
            m_blocked.hid_open_blocked = False  # type: ignore[misc]

        with pytest.raises((TypeError, ValueError), match="hid_open_blocked"):
            MockDualSenseTransport(hid_open_blocked=1)  # type: ignore[arg-type]

    def test_open_transport_sets_hid_open_blocked_cleanly(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dev = DeviceInfo(
            path=r"\\?\hid#vid_054c&pid_0ce6#mock",
            vid=SONY_VID,
            pid=DUALSENSE_PID,
            connection_mode="usb",
            product_name="DualSense Wireless Controller",
        )

        class _FailingHid:
            def __init__(self, info: DeviceInfo) -> None:
                self._info = info

            def open(self) -> None:
                raise OSError("Access denied")

        monkeypatch.setattr(transport_pkg, "enumerate_dualsense_hid_devices", lambda: [dev])
        monkeypatch.setattr(transport_pkg, "Win32HidTransport", _FailingHid)

        t_fallback = transport_pkg.open_transport(prefer_mock=False)
        assert isinstance(t_fallback, MockDualSenseTransport)
        assert t_fallback.hid_open_blocked is True
        t_fallback.close()

        t_mock = transport_pkg.open_transport(prefer_mock=True)
        assert isinstance(t_mock, MockDualSenseTransport)
        assert t_mock.hid_open_blocked is False
        t_mock.close()

        monkeypatch.setattr(transport_pkg, "enumerate_dualsense_hid_devices", lambda: [])
        t_none = transport_pkg.open_transport(prefer_mock=False)
        assert isinstance(t_none, MockDualSenseTransport)
        assert t_none.hid_open_blocked is False
        t_none.close()


# =============================================================================
# PROTO-003: BDM-020 (0x04) & BDM-030 (0x05) mirrored player LED layout
# =============================================================================


class TestProto003BoardRevisionLedLayout:
    @pytest.mark.parametrize(
        ("code", "label", "expected_layout"),
        [
            (0x03, "BDM-010", "full"),
            (0x04, "BDM-020", "mirrored"),
            (0x05, "BDM-030", "mirrored"),
            (0x06, "BDM-040", "mirrored"),
            (0x07, "BDM-050", "mirrored"),
            (0x08, "BDM-050", "mirrored"),
            (0x09, "BDM-060R", "mirrored"),
            (0x11, "BDM-060M", "mirrored"),
            (0x13, "BDM-060X", "mirrored"),
            (0x2A, "Unknown (0x2A)", "full"),
        ],
    )
    def test_decode_board_revision_led_layout_table(
        self, code: int, label: str, expected_layout: str
    ) -> None:
        info = decode_board_revision(code << 8, DUALSENSE_PID, update_version=0x0402)
        assert info.bdm_revision == label
        assert info.player_led_layout == expected_layout

    def test_edge_remains_full_and_bdm020_030_never_full(self) -> None:
        edge = decode_board_revision(0x04 << 8, DUALSENSE_EDGE_PID, update_version=0x0402)
        assert edge.is_edge is True
        assert edge.player_led_layout == "full"
        for code in (0x04, 0x05):
            assert decode_board_revision(code << 8, DUALSENSE_PID).player_led_layout != "full"


# =============================================================================
# PROTO-004: BT 0x31 mic packet detection via bit 1 flag
# =============================================================================


class TestProto004BtMicBitFlag:
    @pytest.mark.parametrize("header_byte", [0x02, 0x03, 0x06, 0x07, 0xA2, 0xA3, 0xF6, 0xFF])
    def test_bit1_set_routes_to_bt_mic_packet(self, header_byte: int) -> None:
        body = bytearray(74)
        body[0] = 0x31
        body[1] = header_byte
        body[2] = 0x5A
        opus = bytes((i * 7) & 0xFF for i in range(71))
        body[3:74] = opus
        pkt = parse_bt_input_report(_sign_bt_oracle(BT_CRC_SEED_INPUT, body), verify_crc=True)
        assert isinstance(pkt, BtMicPacket)
        assert pkt.sequence == ((header_byte >> 4) & 0x0F) | (0x5A << 4)
        assert pkt.opus_frame == opus
        assert pkt.crc_valid is True

    @pytest.mark.parametrize("header_byte", [0x00, 0x01, 0xA0, 0xA1, 0x44, 0x45, 0xC8, 0xFD])
    def test_bit1_clear_remains_gameplay_input_state(self, header_byte: int) -> None:
        body = bytearray(74)
        body[0] = 0x31
        body[1] = header_byte
        body[2] = 177
        body[3] = 44
        pkt = parse_bt_input_report(_sign_bt_oracle(BT_CRC_SEED_INPUT, body), verify_crc=True)
        assert isinstance(pkt, InputState)
        assert pkt.lx == 177 and pkt.ly == 44


# =============================================================================
# PROTO-005: Win32HidTransport USB DualSense Edge 64-byte output report default
# =============================================================================


class TestProto005EdgeUsbOutputReportLength:
    def test_default_report_lengths_for_standard_edge_and_bt(self) -> None:
        assert Win32HidTransport._default_report_lengths(False, False) == (64, 48, 64)
        assert Win32HidTransport._default_report_lengths(False, True) == (64, 64, 64)
        assert Win32HidTransport._default_report_lengths(True, False) == (78, 547, 64)
        assert Win32HidTransport._default_report_lengths(True, True) == (78, 547, 64)

    def test_transport_init_and_caps_fallback_for_edge_vs_standard(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        edge_info = DeviceInfo(
            path=r"\\?\hid#vid_054c&pid_0df2#edge",
            vid=SONY_VID,
            pid=DUALSENSE_EDGE_PID,
            connection_mode="usb",
            product_name="DualSense Edge Wireless Controller",
        )
        std_info = DeviceInfo(
            path=r"\\?\hid#vid_054c&pid_0ce6#std",
            vid=SONY_VID,
            pid=DUALSENSE_PID,
            connection_mode="usb",
            product_name="DualSense Wireless Controller",
        )
        t_edge = Win32HidTransport(edge_info)
        t_std = Win32HidTransport(std_info)
        assert t_edge._output_report_length == 64
        assert t_std._output_report_length == 48

        monkeypatch.setattr(win32_hid_mod, "_read_hid_caps", lambda _h, _hid: None)
        fake_session: Any = SimpleNamespace(handle=1, hid=object())
        assert t_edge._query_report_lengths(fake_session, is_bt=False) == (64, 64, 64)
        assert t_std._query_report_lengths(fake_session, is_bt=False) == (64, 48, 64)


# =============================================================================
# PERF-006: Single-copy write_bt_crc32_into parity & subclass safety
# =============================================================================


class TestPerf006BtCrc32SingleCopy:
    @pytest.mark.parametrize("size", [5, 78, 142, 398, 547, 8192])
    @pytest.mark.parametrize(
        "seed",
        [BT_CRC_SEED_INPUT, BT_CRC_SEED_OUTPUT, BT_CRC_SEED_FEATURE_SET, BT_CRC_SEED_FEATURE_GET],
    )
    def test_bit_identical_crc32_all_sizes_and_seeds(self, size: int, seed: int) -> None:
        buf = bytearray((i * 31 + seed) & 0xFF for i in range(size))
        expected = _sign_bt_oracle(seed, bytes(buf[:-4]))
        out = write_bt_crc32_into(buf, seed)
        assert out == expected
        assert bytes(buf) == expected

    def test_evil_bytearray_subclass_cannot_spoof_returned_bytes(self) -> None:
        class _EvilBA(bytearray):
            def __bytes__(self) -> bytes:
                return b"\x00" * len(self)

        evil = _EvilBA(b"\x32" + bytes(range(141)))
        expected = _sign_bt_oracle(BT_CRC_SEED_OUTPUT, bytes(memoryview(evil)[:-4]))
        out = write_bt_crc32_into(evil, BT_CRC_SEED_OUTPUT)
        assert out == expected


# =============================================================================
# PERF-003: Hot 48 kHz Haptics & Mic DSP golden parity & chunk continuity
# =============================================================================


class TestPerf003AudioDspParity:
    def test_haptics_4ch_and_planar_and_tlv_and_resample_parity(self) -> None:
        stereo = [
            (
                0.45 * math.sin(2.0 * math.pi * 80.0 * i / 48000.0),
                0.40 * math.cos(2.0 * math.pi * 95.0 * i / 48000.0),
            )
            for i in range(512)
        ]
        for mode in ("standard", "transient_center_duck"):
            cfg = HapticsConfig(haptics_mode=mode, speaker_passthrough_gain=1.0)
            p1, p2, p3 = (
                AudioToHapticsProcessor(cfg),
                AudioToHapticsProcessor(cfg),
                AudioToHapticsProcessor(cfg),
            )
            vcm_ref = p1.process_to_vcm_stereo(stereo, rumble_left=160, rumble_right=75)
            pcm_ref = pack_4ch_pcm16(stereo, vcm_ref, cfg.speaker_passthrough_gain)
            vcm_opt, pcm_opt = p2.process_to_vcm_and_4ch_pcm16(
                stereo, rumble_left=160, rumble_right=75
            )
            pcm_only = p3.process_to_4ch_pcm16(stereo, rumble_left=160, rumble_right=75)
            assert vcm_opt == vcm_ref
            assert pcm_opt == pcm_ref
            assert pcm_only == pcm_ref
            tlv = encode_bt_haptics_tlv(vcm_ref)
            assert len(tlv) == 64

        res = resample_16_to_15(stereo)
        assert len(res) == 480
        assert all(-1.0 <= lv <= 1.0 and -1.0 <= rv <= 1.0 for lv, rv in res)

    def test_mic_dsp_chunk_continuity_and_subnormal_flush(self) -> None:
        sig = [0.25 * math.sin(2.0 * math.pi * 240.0 * i / 48000.0) for i in range(1920)]
        mono_out, _ = ClickProofMicDsp().process(sig)
        chunk_dsp = ClickProofMicDsp()
        chunk_out: list[float] = []
        for pos in range(0, len(sig), 240):
            part, _ = chunk_dsp.process(sig[pos : pos + 240])
            chunk_out.extend(part)
        assert chunk_out == pytest.approx(mono_out, abs=1e-12)

        sub_out, _ = ClickProofMicDsp().process([1e-320] * 32)
        assert sub_out == [0.0] * 32


# =============================================================================
# SEC-007: Non-WAVE RIFF rejection & 48 kHz resampled frame ceiling
# =============================================================================


class TestSec007DecodeBase64AudioHardening:
    def test_rejects_non_wave_riff_and_truncated_riff(self) -> None:
        for bad in (b"RIFF\x24\x00\x00\x00AVI " + b"\x00" * 32, b"RIFF1234"):
            b64 = base64.b64encode(bad).decode("ascii")
            with pytest.raises(ValueError, match="RIFF"):
                decode_base64_audio(b64)

    def test_rejects_low_rate_wav_exceeding_48khz_resampled_cap(self) -> None:
        # 1 kHz * 11s = 11,000 raw frames -> 528,000 equiv 48 kHz frames (> cap)
        wav_1k_over = _make_wav_bytes(
            sample_rate=1000, num_frames=(MAX_WAV_RESAMPLED_FRAMES // 48) + 1_000
        )
        with pytest.raises(ValueError, match="resampled 48kHz frame cap"):
            decode_base64_audio(base64.b64encode(wav_1k_over).decode("ascii"))

        # 8 kHz exceeding 48 kHz resampled frame ceiling
        wav_8k_over = _make_wav_bytes(
            sample_rate=8000, num_frames=(MAX_WAV_RESAMPLED_FRAMES // 6) + 100
        )
        with pytest.raises(ValueError, match="resampled 48kHz frame cap"):
            decode_base64_audio(base64.b64encode(wav_8k_over).decode("ascii"))

    def test_accepts_valid_raw_pcm_and_bounded_wav(self) -> None:
        raw_pcm = struct.pack("<8h", 0, 1000, -1000, 2000, 0, -2000, 500, -500)
        decoded_pcm = decode_base64_audio(base64.b64encode(raw_pcm).decode("ascii"))
        assert len(decoded_pcm.stereo_frames) == 4

        # Exactly at boundary: 8 kHz * 8,000 frames == 48,000 equiv 48 kHz frames
        wav_exact = _make_wav_bytes(
            sample_rate=8000, num_frames=MAX_WAV_RESAMPLED_FRAMES // 6
        )
        decoded_wav = decode_base64_audio(base64.b64encode(wav_exact).decode("ascii"))
        assert decoded_wav.sample_rate == 8000
        assert len(decoded_wav.stereo_frames) == MAX_WAV_RESAMPLED_FRAMES // 6


# =============================================================================
# BUG-024: sanitize_audio_error scrubs combined path + PnP ID + MMDevice GUID
# =============================================================================


class TestBug024SanitizeAudioErrorOrdering:
    def test_scrubs_combined_windows_path_pnp_and_mmdevice_guid(self) -> None:
        msg = (
            r"Failed on C:\Users\Alice\app.exe with dev "
            r"HID\VID_054C&PID_0CE6\1234 endpoint "
            "{0.0.0.00000000}.{12345678-1234-1234-1234-1234567890AB}"
        )
        out = com_prim.sanitize_audio_error(msg)
        assert "Alice" not in out
        assert "VID_054C" not in out
        assert "12345678-1234" not in out
        assert "<path>" in out
        assert "<endpoint-id>" in out


# =============================================================================
# CONCURRENCY-021: Cross-thread close() never leaks opener thread COM refcount
# =============================================================================


class _RecordingOle32:
    def __init__(self) -> None:
        self.init_tids: list[int] = []
        self.uninit_tids: list[int] = []

    def CoInitializeEx(self, _reserved: Any, _coinit: int) -> int:  # noqa: N802
        self.init_tids.append(threading.get_ident())
        return 0

    def CoUninitialize(self) -> None:  # noqa: N802
        self.uninit_tids.append(threading.get_ident())


class TestConcurrency021CrossThreadComLifecycle:
    @pytest.mark.parametrize("kind", ["wasapi_capture", "wasapi_render", "process_loopback"])
    def test_worker_thread_exit_reclaims_deferred_co_uninit_1_to_1(self, kind: str) -> None:
        ole = _RecordingOle32()
        obj_box: list[Any] = []
        opened = threading.Event()
        closed = threading.Event()
        t1_tid: list[int] = []

        def _worker() -> None:
            t1_tid.append(threading.get_ident())
            obj: Any
            if kind == "wasapi_capture":
                obj = wct.Win32WasapiLoopbackCapture()
            elif kind == "wasapi_render":
                obj = wct.Win32WasapiDualSenseRender()
            else:
                obj = proc_lb.Win32ProcessLoopbackCapture(999, _platform="win32")
            obj._ole32 = ole
            obj._co_init = com_prim._co_init_mta(ole)
            obj._co_init_tid = threading.get_ident()
            obj_box.append(obj)
            opened.set()
            closed.wait(timeout=3.0)

        t1 = threading.Thread(target=_worker)
        t1.start()
        assert opened.wait(timeout=3.0)
        obj = obj_box[0]

        # Foreign thread T2 calls close() -> MUST NOT call CoUninitialize() on T2
        t2_err: list[BaseException] = []

        def _closer() -> None:
            try:
                obj.close()
                obj.close()  # idempotent double close on foreign thread
            except BaseException as exc:
                t2_err.append(exc)

        t2 = threading.Thread(target=_closer)
        t2.start()
        t2.join(timeout=3.0)
        assert not t2_err
        assert ole.uninit_tids == []

        # Allow T1 to exit -> thread-local lifecycle guard reclaims CoUninitialize() on T1
        closed.set()
        t1.join(timeout=3.0)
        assert ole.init_tids == t1_tid
        assert ole.uninit_tids == t1_tid
        assert obj._co_init is False
        assert obj._co_init_tid is None

    def test_reused_worker_thread_has_zero_refcount_leak_across_cycles(self) -> None:
        ole = _RecordingOle32()
        t1_tid: list[int] = []
        cycles = 8
        ready = threading.Event()
        proceed = threading.Event()
        current_obj: list[Any] = []

        def _pool_worker() -> None:
            t1_tid.append(threading.get_ident())
            for _ in range(cycles):
                cap = wct.Win32WasapiLoopbackCapture()
                cap._ole32 = ole
                cap._co_init = com_prim._co_init_mta(ole)
                cap._co_init_tid = threading.get_ident()
                current_obj.clear()
                current_obj.append(cap)
                ready.set()
                proceed.wait(timeout=3.0)
                proceed.clear()

        t1 = threading.Thread(target=_pool_worker)
        t1.start()
        for _ in range(cycles):
            assert ready.wait(timeout=3.0)
            ready.clear()
            current_obj[0].close()  # closed from main thread (foreign to T1)
            proceed.set()
        t1.join(timeout=3.0)
        assert len(ole.init_tids) == cycles
        assert len(ole.uninit_tids) == cycles
        assert set(ole.uninit_tids) == set(t1_tid)


# =============================================================================
# BUG-002: Unicode non-ASCII digits adjacent to ANSI/obfuscated IPv4
# =============================================================================


class TestBug002UnicodeDigitIpv4Glue:
    @pytest.mark.parametrize(
        "sample",
        [
            "²\x1b[0m192.168.1.1",
            "192.168.1.1\x1b[0m²",
            "192.168.1.1:80\x1b[0m²",
            "192.168.1.1\x1b[0m₂",
            "192.168.1.1\x1b[0m①",
            "192.168.1.1\x1b[0m٢",
            "²1\x1b[0m92.168.1.1",
        ],
    )
    def test_unicode_digits_never_raise_and_scrub_ipv4(self, sample: str) -> None:
        out = scrub_mod.scrub_pii_text(sample)
        assert "192.168.1.1" not in out
        assert "<ip>" in out

    def test_benign_version_numbers_preserved(self) -> None:
        assert scrub_mod.scrub_pii_text("version 1.2.3.4 ok") == "version 1.2.3.4 ok"


# =============================================================================
# BUG-021: Quoted HTML attribute URL boundaries vs real URL credentials
# =============================================================================


class TestBug021HtmlAttrUrlBoundary:
    def test_quoted_html_href_preserves_url_and_scrubs_email(self) -> None:
        assert (
            scrub_mod.scrub_pii_text('<a href="https://example.com">user@example.com</a>')
            == '<a href="https://example.com"><email></a>'
        )
        assert (
            scrub_mod.scrub_pii_text("<a href='https://example.com'>user@example.com</a>")
            == "<a href='https://example.com'><email></a>"
        )
        assert (
            scrub_mod.scrub_pii_text('<a href="https://example.com"><b>user@example.com</b></a>')
            == '<a href="https://example.com"><b><email></b></a>'
        )

    def test_html_href_with_real_url_creds_still_redacts_both(self) -> None:
        out = scrub_mod.scrub_pii_text(
            '<a href="https://alice:secret@example.com">user@example.com</a>'
        )
        assert out == '<a href="https://<redacted>@example.com"><email></a>'

    def test_genuine_url_creds_outside_html_still_redacted(self) -> None:
        assert (
            scrub_mod.scrub_pii_text("https://alice:secret@host.example/api")
            == "https://<redacted>@host.example/api"
        )
        out = scrub_mod.scrub_pii_text('"https://user">pass@host.example"')
        assert "<redacted>@" in out and "user" not in out


# =============================================================================
# PERF-005: Single identity/env resolution per top-level scrub_diag_value()
# =============================================================================


class TestPerf005SingleEnvCapturePerDiagCall:
    def test_at_most_one_identity_load_per_top_level_call_and_zero_stale_cache(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orig_load = scrub_mod._load_identity_snapshot
        loads = 0

        def _counting_load() -> Any:
            nonlocal loads
            loads += 1
            return orig_load()

        monkeypatch.setattr(scrub_mod, "_load_identity_snapshot", _counting_load)

        # Numeric-only structure performs 0 identity loads
        assert scrub_mod.scrub_diag_value([1, 2, 3]) == [1, 2, 3]
        assert loads == 0

        # 40-key diagnostic payload with 80 unique strings loads identity ONCE
        monkeypatch.setenv("USERNAME", "AliceUniqueUser991")
        scrub_mod._IDENTITY_CACHE = None
        payload = {f"metric_{i}": f"owner AliceUniqueUser991 val_{i}" for i in range(40)}
        out1 = scrub_mod.scrub_diag_value(payload)
        assert loads == 1
        assert all("AliceUniqueUser991" not in v and "<user>" in v for v in out1.values())

        # Changing env between two separate top-level calls takes effect immediately
        monkeypatch.setenv("USERNAME", "BobFreshUser882")
        out2 = scrub_mod.scrub_diag_value({"note": "owner BobFreshUser882"})
        assert loads == 2
        assert out2 == {"note": "owner <user>"}


# =============================================================================
# BUG-013: Windows 8.3 short paths accepted by _verify_open_handle_path
# =============================================================================


class TestBug013Win32ShortPathVerification:
    @pytest.mark.skipif(sys.platform != "win32", reason="Win32 handle path verification only")
    def test_verify_open_handle_path_normalizes_83_short_path_and_blocks_toctou(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        long_dir = tmp_path / "Long Directory With Spaces"
        long_dir.mkdir()
        target = long_dir / "manifest.json"
        target.write_text('{"ok": true}', encoding="utf-8")
        short_alias = tmp_path / "LONGDI~1" / "manifest.json"
        canonical_long = str(target.resolve())

        def _fake_final(_handle: Any, buf: Any, buf_len: int, _flags: int) -> int:
            val = "\\\\?\\" + canonical_long
            if len(val) < buf_len:
                buf.value = val
            return len(val)

        def _fake_long(path_in: str, buf: Any, buf_len: int) -> int:
            if "LONGDI~1" in path_in.upper():
                if len(canonical_long) < buf_len:
                    buf.value = canonical_long
                return len(canonical_long)
            if len(path_in) < buf_len:
                buf.value = path_in
            return len(path_in)

        monkeypatch.setattr(fs_prim, "_get_win32_final_path_fn", lambda: _fake_final)
        monkeypatch.setattr(fs_prim, "_get_win32_long_path_fn", lambda: _fake_long)

        with target.open("rb") as fh:
            # 8.3 short path normalizes to canonical_long and passes
            fs_prim._verify_open_handle_path(fh.fileno(), short_alias)

            # Genuine TOCTOU swap to a different file STILL raises ValueError
            other = tmp_path / "different.json"
            with pytest.raises(ValueError, match="mismatch"):
                fs_prim._verify_open_handle_path(fh.fileno(), other)

    @pytest.mark.skipif(sys.platform != "win32", reason="Win32 8.3 short path test only")
    def test_live_win32_short_path_read_and_write_if_enabled(
        self, tmp_path: pathlib.Path
    ) -> None:
        long_dir = tmp_path / "Long Directory With Spaces"
        long_dir.mkdir()
        target = long_dir / "cfg.json"
        target.write_text('{"v": 1}', encoding="utf-8")

        k32: Any = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        k32.GetShortPathNameW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        k32.GetShortPathNameW.restype = ctypes.c_uint32
        buf = ctypes.create_unicode_buffer(512)
        n = int(k32.GetShortPathNameW(str(target), buf, len(buf)))
        short_path = pathlib.Path(buf.value) if 0 < n < len(buf) else target

        # Works both when 8.3 names are enabled on drive (short != target) and when disabled
        assert fs_prim.read_bounded_json_file(short_path) == {"v": 1}
        fs_prim.atomic_write_bytes(short_path, json.dumps({"v": 2}).encode("utf-8"))
        assert fs_prim.read_bounded_json_file(short_path) == {"v": 2}


# =============================================================================
# CONCURRENCY-017: Bounded WinError 5/32 retry in read_bounded_json_file
# =============================================================================


class TestConcurrency017ReadBoundedJsonRetry:
    def test_retries_transient_winerror_32_and_5_then_succeeds(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "state.json"
        target.write_text('{"status": "ok"}', encoding="utf-8")
        orig_once = fs_prim._read_bounded_once
        attempts = 0
        sleeps: list[float] = []

        def _flaky_once(path: pathlib.Path, *, max_bytes: int, label: str) -> bytes:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                err32 = OSError(13, "sharing violation")
                err32.winerror = 32
                raise err32
            if attempts == 2:
                err5 = PermissionError(13, "access denied")
                err5.winerror = 5
                raise err5
            return orig_once(path, max_bytes=max_bytes, label=label)

        import time

        monkeypatch.setattr(fs_prim, "_read_bounded_once", _flaky_once)
        monkeypatch.setattr(time, "sleep", sleeps.append)

        assert fs_prim.read_bounded_json_file(target) == {"status": "ok"}
        assert attempts == 3
        assert len(sleeps) == 2

    def test_does_not_retry_file_not_found_or_corrupt_json(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import time

        sleeps: list[float] = []
        monkeypatch.setattr(time, "sleep", sleeps.append)

        missing = tmp_path / "does_not_exist.json"
        with pytest.raises(FileNotFoundError):
            fs_prim.read_bounded_json_file(missing)
        assert sleeps == []

        bad = tmp_path / "corrupt.json"
        bad.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(ValueError, match="Corrupt"):
            fs_prim.read_bounded_json_file(bad)
        assert sleeps == []
