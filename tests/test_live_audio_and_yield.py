# ruff: noqa: N802
"""Tests for audio_control, BT 0x32 prime/haptics, WASAPI ctypes, Live Haptics & Native Yield."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import ctypes
import io
import pathlib
import struct
import sys
import threading
import time
import wave
import zipfile
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from tests.test_win32_hid import _make_libs

from dualsense_bridge.audio import wasapi_com, wasapi_ctypes
from dualsense_bridge.audio.dsp import MicDspConfig
from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.audio.live_stream import (
    BtHapticsSink,
    LiveAudioHapticsWorker,
    LiveHapticsStatus,
    resample_stereo_linear,
)
from dualsense_bridge.audio.wasapi_ctypes import (
    AUDCLNT_BUFFERFLAGS_SILENT,
    AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
    KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    KSDATAFORMAT_SUBTYPE_PCM,
    WASAPI_LOOPBACK_CAPTURE_FLAGS,
    WASAPI_RENDER_FLAGS,
    WAVE_FORMAT_EXTENSIBLE,
    WAVE_FORMAT_IEEE_FLOAT,
    WAVE_FORMAT_PCM,
    WasapiEndpointDescriptor,
    WasapiRenderFormat,
    WaveFormatEx,
    WaveFormatExtensible,
    Win32WasapiDualSenseRender,
    Win32WasapiLoopbackCapture,
    _extract_mix_format,
    build_capture_float32_format,
    enter_pro_audio_mmcss,
    enumerate_wasapi_render_endpoints,
    inspect_render_mix_format,
    is_dualsense_instance_id,
    leave_pro_audio_mmcss,
    pack_render_frames,
    unpack_capture_float32_stereo,
)
from dualsense_bridge.core.engine import DualSenseWorkbenchEngine
from dualsense_bridge.core.game_detector import GameDetector, GameMetadata
from dualsense_bridge.core.profiles import ProfileConfigModel
from dualsense_bridge.core.recorder import RecordingFrame, TriggerRecording
from dualsense_bridge.mods.catalog import ModCatalog
from dualsense_bridge.mods.downloader import ModDownloader
from dualsense_bridge.mods.installer import ModInstaller
from dualsense_bridge.protocol.constants import (
    BT_CRC_SEED_OUTPUT,
    DUALSENSE_PID,
    SONY_VID,
    ValidFlag0,
    ValidFlag1,
)
from dualsense_bridge.protocol.crc32 import verify_bt_crc32
from dualsense_bridge.protocol.reports import (
    InputState,
    OutputCommand,
    build_usb_output_report,
)
from dualsense_bridge.protocol.triggers import TriggerEffect
from dualsense_bridge.telemetry.receivers import read_win32_shared_memory
from dualsense_bridge.transport.base import ConnectionMode, DeviceInfo
from dualsense_bridge.transport.mock import MockDualSenseTransport
from dualsense_bridge.transport.win32_hid import Win32HidTransport
from dualsense_bridge.web.server import create_web_app


class _FakeProcessProbe:
    def __init__(self, exe: str | None = None) -> None:
        self.exe = exe

    def get_foreground_exe(self) -> str | None:
        return self.exe


class _FakePhysicalTransport:
    """Minimal transport exposing real 'usb' or 'bluetooth' DeviceInfo for Yield tests."""

    def __init__(self, mode: ConnectionMode) -> None:
        self._info = DeviceInfo(f"fake://{mode}", SONY_VID, DUALSENSE_PID, "DualSense", mode)
        self._connected = True
        self.sent_commands: list[OutputCommand] = []

    @property
    def device_info(self) -> DeviceInfo:
        return self._info

    @property
    def is_connected(self) -> bool:
        return self._connected

    def open(self) -> None:
        self._connected = True

    def close(self) -> None:
        self._connected = False

    def read_input(self, timeout_ms: int = 16) -> InputState | None:
        del timeout_ms
        return InputState()

    def read_latest_input(self, timeout_ms: int = 4, max_drain: int = 64) -> InputState | None:
        del max_drain
        return self.read_input(timeout_ms=timeout_ms)

    def send_output(self, command: OutputCommand) -> bytes:
        self.sent_commands.append(command)
        return build_usb_output_report(command)


class _FakeCaptureSource:
    def __init__(self) -> None:
        self.opened = False
        self.closed = False

    @property
    def endpoint_name(self) -> str:
        return "Fake System Loopback"

    def open(self) -> None:
        self.opened = True

    def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
        del timeout_ms
        time.sleep(0.004)
        return [(0.5, -0.5)] * 512

    def close(self) -> None:
        self.closed = True


class _FakeUsbRenderSink:
    def __init__(self) -> None:
        self.open_count = 0
        self.close_count = 0
        self.frames_written = 0

    @property
    def endpoint_name(self) -> str:
        return "Fake DualSense 4-ch WASAPI"

    def open(self) -> object:
        self.open_count += 1
        return "4ch"

    def write_frames(
        self,
        stereo_frames: list[tuple[float, float]],
        vcm_frames: list[tuple[float, float]],
        *,
        speaker_gain: float = 0.0,
    ) -> int:
        del stereo_frames, speaker_gain
        self.frames_written += len(vcm_frames)
        return len(vcm_frames)

    def close(self) -> None:
        self.close_count += 1


@pytest.mark.unit
class TestAudioControlAndBt0x32Transport:
    def test_audio_control_and_audio_control2_wire_offsets(self) -> None:
        cmd = OutputCommand(
            speaker_volume=0,
            audio_control=0x25,
            audio_control2=0x07,
        )
        raw = build_usb_output_report(cmd)
        # common[0] = raw[1], common[1] = raw[2], common[7] = raw[8], common[37] = raw[38]
        assert (raw[1] & ValidFlag0.AUDIO_CONTROL) != 0
        assert (raw[2] & ValidFlag1.AUDIO_CONTROL2) != 0
        assert raw[8] == 0x25
        assert raw[38] == 0x07

        with pytest.raises(ValueError, match="audio_control"):
            OutputCommand(audio_control=256)
        with pytest.raises(ValueError, match="audio_control2"):
            OutputCommand(audio_control2=-1)

    def test_win32_hid_bt_prime_and_0x32_haptics_thread_safe(self) -> None:
        libs, _hid, k32 = _make_libs(in_len=78, out_len=547)
        dev = DeviceInfo(
            r"\\?\hid#{00001124-0000-1000-8000-00805f9b34fb}_vid&0002054c",
            SONY_VID,
            DUALSENSE_PID,
            "DualSense BT",
            "bluetooth",
        )
        tx = Win32HidTransport(dev, libs=libs)
        tx.open()

        # 1. Mandatory 142B 0x32 init-prime report (seq=1, 0x90 0x3F + 47B state + CRC32)
        prime = tx.prime_bt_audio()
        assert len(prime) == 142
        assert prime[0] == 0x32 and prime[1] == 0x10  # seq=1
        assert prime[2] == 0x90 and prime[3] == 0x3F
        assert verify_bt_crc32(prime, seed=BT_CRC_SEED_OUTPUT) is True
        assert len(k32.written_buffers[-1]) == 547

        # 2. 142B 0x32 haptics frame (0x91 0x07 + 0x92 0x40 + 64B payload + CRC32)
        tlv = bytes([15] * 64)
        hap = tx.send_bt_haptics(tlv)
        assert len(hap) == 142
        assert hap[0] == 0x32 and hap[1] == 0x20  # seq=2 after prime
        assert hap[2:4] == bytes([0x91, 0x07])
        assert hap[11:13] == bytes([0x92, 0x40])
        assert hap[13:77] == tlv
        assert verify_bt_crc32(hap, seed=BT_CRC_SEED_OUTPUT) is True

        # 3. Concurrent writes protected by _write_lock
        errors: list[Exception] = []

        def _spam_haptics() -> None:
            try:
                for _ in range(15):
                    tx.send_bt_haptics(tlv)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        def _spam_state() -> None:
            try:
                for _ in range(15):
                    tx.send_output(OutputCommand(lightbar_rgb=(1, 2, 3)))
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        t1 = threading.Thread(target=_spam_haptics)
        t2 = threading.Thread(target=_spam_state)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        assert not errors
        tx.close()

        # USB transport rejects BT audio methods
        usb_libs, _, _ = _make_libs(in_len=64, out_len=48)
        usb_tx = Win32HidTransport(
            DeviceInfo(r"\\?\hid#vid_054c&pid_0ce6", SONY_VID, DUALSENSE_PID, "DS5", "usb"),
            libs=usb_libs,
        )
        usb_tx.open()
        with pytest.raises(RuntimeError):
            usb_tx.prime_bt_audio()
        with pytest.raises(RuntimeError):
            usb_tx.send_bt_haptics(tlv)
        usb_tx.close()


@pytest.mark.unit
class TestWasapiCtypesAndLiveWorker:
    def test_packed_struct_sizes_flags_instance_matching_and_render_formats(self) -> None:
        # CRITICAL: _pack_ = 1 produces exact 18B WAVEFORMATEX and 40B WAVEFORMATEXTENSIBLE
        assert ctypes.sizeof(WaveFormatEx) == 18
        assert ctypes.sizeof(WaveFormatExtensible) == 40
        assert WASAPI_LOOPBACK_CAPTURE_FLAGS == 0x88060000
        assert (WASAPI_RENDER_FLAGS & AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM) == 0

        cap_fmt = build_capture_float32_format(48_000, 2)
        assert cap_fmt.nChannels == 2 and cap_fmt.wBitsPerSample == 32

        # Strict VID_054C instance ID matching
        assert is_dualsense_instance_id(r"SWD\MMDEVAPI\{0.0.0}\USB#VID_054C&PID_0CE6&MI_00") is True
        assert is_dualsense_instance_id(r"USB\VID_054C&PID_0DF2\EDGE") is True
        assert is_dualsense_instance_id(r"HDAUDIO\FUNC_01&VEN_10EC&DEV_0892") is False

        # Reject < 4 channels (never silent stereo downmix!)
        stereo_wfx = WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 2, 48_000, 384_000, 8, 32, 0)
        with pytest.raises(ValueError, match=">= 4 channels"):
            inspect_render_mix_format(stereo_wfx)

        # Accept both IEEE float32 and PCM16 4-ch render formats
        f32_fmt = inspect_render_mix_format(
            WaveFormatEx(WAVE_FORMAT_EXTENSIBLE, 4, 48_000, 768_000, 16, 32, 22),
            KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.to_bytes(),
        )
        assert f32_fmt.sample_format == "float32" and f32_fmt.channels == 4

        pcm_fmt = inspect_render_mix_format(
            WaveFormatEx(WAVE_FORMAT_PCM, 4, 48_000, 384_000, 8, 16, 0),
        )
        assert pcm_fmt.sample_format == "pcm16"
        pcm_ext = inspect_render_mix_format(
            WaveFormatEx(WAVE_FORMAT_EXTENSIBLE, 4, 48_000, 384_000, 8, 16, 22),
            KSDATAFORMAT_SUBTYPE_PCM.to_bytes(),
        )
        assert pcm_ext.sample_format == "pcm16"

        # Pack render buffers (speaker muted ch0/1, VCM on ch2/3)
        raw_f32 = pack_render_frames([(0.9, -0.9)], [(0.5, -0.25)], f32_fmt, speaker_gain=0.0)
        assert struct.unpack("<4f", raw_f32) == pytest.approx((0.0, 0.0, 0.5, -0.25))
        raw_i16 = pack_render_frames([(0.9, -0.9)], [(0.5, -0.5)], pcm_fmt, speaker_gain=0.0)
        ch0, ch1, ch2, ch3 = struct.unpack("<4h", raw_i16)
        assert ch0 == 0 and ch1 == 0 and ch2 > 15000 and ch3 < -15000

        # Capture float32 unpack roundtrip
        packed_cap = struct.pack("<4f", 0.25, -0.25, 0.75, -0.75)
        assert unpack_capture_float32_stereo(packed_cap) == [(0.25, -0.25), (0.75, -0.75)]

    def test_live_worker_usb_4ch_pause_releases_handle_and_bt_0x32_streams(self) -> None:
        fake_sink = _FakeUsbRenderSink()
        worker = LiveAudioHapticsWorker(
            config=HapticsConfig(),
            capture_factory=_FakeCaptureSource,
            usb_render_factory=lambda: fake_sink,
        )
        worker.start(sink_mode="usb_4ch", connection_mode="usb")
        time.sleep(0.04)
        st = worker.get_status()
        assert st.running is True and st.frames_processed > 0 and fake_sink.frames_written > 0
        assert fake_sink.open_count == 1 and fake_sink.close_count == 0

        # Pausing for native_usb_yield MUST close/release DualSense 4-ch WASAPI handle!
        worker.set_paused(True, reason="native_usb_yield")
        time.sleep(0.05)
        assert fake_sink.close_count >= 1
        assert worker.get_status().paused is True

        # Unpausing cleanly reopens 4-ch WASAPI render
        worker.set_paused(False)
        time.sleep(0.05)
        assert fake_sink.open_count >= 2
        worker.stop()

        # BT 0x32 live mode primes once and delivers TLV 0x12 packets
        bt_mock = MockDualSenseTransport(wire_mode="bluetooth")
        bt_mock.open()
        bt_worker = LiveAudioHapticsWorker(capture_factory=_FakeCaptureSource)
        bt_worker.start(sink_mode="bt_0x32", connection_mode="bluetooth", bt_sink=bt_mock)
        time.sleep(0.06)
        bt_st = bt_worker.get_status()
        bt_worker.stop()
        assert bt_mock.bt_primed is True
        assert bt_mock.bt_haptics_count >= 1 and bt_st.bt_packets_sent >= 1

    def test_live_worker_bt_paused_does_not_prime_capture_closes_on_render_error_and_resamples(
        self,
    ) -> None:
        # 1. BT 0x32 started while paused (direct_hid_mod_yield) MUST NOT call prime_bt_audio()
        bt_mock = MockDualSenseTransport(wire_mode="bluetooth")
        bt_mock.open()
        bt_worker = LiveAudioHapticsWorker(capture_factory=_FakeCaptureSource)
        bt_worker.set_paused(True, reason="direct_hid_mod_yield")
        bt_worker.start(sink_mode="bt_0x32", connection_mode="bluetooth", bt_sink=bt_mock)
        time.sleep(0.05)
        assert bt_mock.bt_primed is False and bt_mock.bt_haptics_count == 0
        # Unpausing lazily primes BT audio and begins streaming
        bt_worker.set_paused(False)
        time.sleep(0.06)
        bt_worker.stop()
        assert bt_mock.bt_primed is True and bt_mock.bt_haptics_count >= 1

        # 2. If usb_render.open() raises, capture source MUST be closed cleanly (no COM leak)
        cap_inst = _FakeCaptureSource()

        class _FailingRender(_FakeUsbRenderSink):
            def open(self) -> object:
                raise OSError("DualSense not connected")

        err_worker = LiveAudioHapticsWorker(
            capture_factory=lambda: cap_inst, usb_render_factory=_FailingRender
        )
        err_worker.start(sink_mode="usb_4ch", connection_mode="usb")
        time.sleep(0.05)
        err_st = err_worker.get_status()
        err_worker.stop()
        assert cap_inst.opened is True and cap_inst.closed is True
        assert err_st.running is False and err_st.last_error is not None

        # 3. 44.1 kHz render endpoint resamples cleanly from 48 kHz capture
        resampled = resample_stereo_linear([(0.2, -0.2)] * 480, 48_000, 44_100)
        assert len(resampled) == 441

        class _Render441(_FakeUsbRenderSink):
            render_format = WasapiRenderFormat(4, 44_100, 32, "float32")

        sink441 = _Render441()
        w441 = LiveAudioHapticsWorker(
            capture_factory=_FakeCaptureSource, usb_render_factory=lambda: sink441
        )
        w441.start(sink_mode="usb_4ch", connection_mode="usb")
        time.sleep(0.04)
        w441.stop()
        assert sink441.frames_written > 0 and sink441.frames_written % 470 == 0

    def test_real_win32_wasapi_enumeration_mmcss_loopback_and_shm_readonly(self) -> None:
        if sys.platform != "win32":
            pytest.skip("Windows-only read-only COM & SHM verification")
        eps = enumerate_wasapi_render_endpoints()
        assert isinstance(eps, list)
        if eps:
            # Verify PKEY_MMDEVICE_INSTANCE_ID populates real hardware PnP instance IDs
            assert any(bool(ep.instance_id) for ep in eps)
        mmcss = enter_pro_audio_mmcss()
        leave_pro_audio_mmcss(mmcss)
        # Non-existent AC shared memory returns None without creating phantom mapping
        assert read_win32_shared_memory(r"Local\dualsense_nonexistent_shm_test", 64) is None
        if any(not ep.is_dualsense for ep in eps):
            cap = Win32WasapiLoopbackCapture()
            cap.open()
            try:
                assert bool(cap.endpoint_name)
                frames = cap.read_stereo_frames(timeout_ms=10)
                assert isinstance(frames, list)
            finally:
                cap.close()

    def test_wasapi_render_extract_mix_com_order_and_capture_copy_paths(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        events: list[str] = []
        render_buf = ctypes.create_string_buffer(64)
        cap_pcm = ctypes.create_string_buffer(struct.pack("<4f", 0.25, -0.5, 0.75, -0.25))
        mix_ext = WaveFormatExtensible(
            Format=WaveFormatEx(WAVE_FORMAT_EXTENSIBLE, 4, 48_000, 768_000, 16, 32, 22),
            wValidBitsPerSample=32,
            dwChannelMask=0x0033,
            SubFormat=KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
        )
        stereo_wfx = WaveFormatEx(WAVE_FORMAT_IEEE_FLOAT, 2, 48_000, 384_000, 8, 32, 0)
        enum_ptr, dev_ptr, client_ptr, render_ptr, cap_ptr = 0x101, 0x102, 0x103, 0x104, 0x105

        class _FakeOle32:
            def CoInitializeEx(self, _res: Any, _flags: int) -> int:
                events.append("CoInitializeEx")
                return 0

            def CoUninitialize(self) -> None:
                events.append("CoUninitialize")

            def CoCreateInstance(
                self, _clsid: Any, _outer: Any, _ctx: int, _iid: Any, out_p: Any
            ) -> int:
                ctypes.cast(out_p, ctypes.POINTER(ctypes.c_void_p)).contents.value = enum_ptr
                return 0

            def CoTaskMemFree(self, ptr: Any) -> None:
                events.append(f"CoTaskMemFree:{ptr}")

        class _FakeK32:
            def CreateEventW(self, *_args: Any) -> int:
                return 0x777

            def WaitForSingleObject(self, _h: int, _ms: int) -> int:
                return 0

            def CloseHandle(self, _h: int) -> bool:
                events.append("CloseHandle")
                return True

        start_hr = 0
        release_hr = 0
        mix_addr = ctypes.addressof(mix_ext)
        mode = "render"
        released_frames: list[int] = []
        cap_pkts: list[tuple[int, int, int]] = [
            (2, 0, ctypes.addressof(cap_pcm)),
            (1, AUDCLNT_BUFFERFLAGS_SILENT, 0),
        ]

        def _fake_vtable(ptr: int, slot: int, _restype: Any, *_argtypes: Any) -> Any:
            def _call(self_ptr: int, *args: Any) -> int:
                if slot == 2:
                    events.append(f"Release:{self_ptr}")
                    return 0
                if self_ptr == enum_ptr and slot in (4, 5):
                    out_arg = args[-1]
                    ctypes.cast(out_arg, ctypes.POINTER(ctypes.c_void_p)).contents.value = dev_ptr
                    return 0
                if self_ptr == dev_ptr and slot == 3:
                    ctypes.cast(args[3], ctypes.POINTER(ctypes.c_void_p)).contents.value = (
                        client_ptr
                    )
                    return 0
                if self_ptr == client_ptr:
                    if slot == 3:
                        return 0
                    if slot == 4:
                        ctypes.cast(args[0], ctypes.POINTER(ctypes.c_uint)).contents.value = 16
                        return 0
                    if slot == 6:
                        ctypes.cast(args[0], ctypes.POINTER(ctypes.c_uint)).contents.value = 12
                        return 0
                    if slot == 8:
                        ctypes.cast(args[0], ctypes.POINTER(ctypes.c_void_p)).contents.value = (
                            mix_addr
                        )
                        return 0
                    if slot == 10:
                        return start_hr
                    if slot in (11, 13):
                        return 0
                    if slot == 14:
                        out = render_ptr if mode == "render" else cap_ptr
                        ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p)).contents.value = out
                        return 0
                if self_ptr == render_ptr:
                    if slot == 3:
                        ctypes.cast(args[1], ctypes.POINTER(ctypes.c_void_p)).contents.value = (
                            ctypes.addressof(render_buf)
                        )
                        return 0
                    if slot == 4:
                        released_frames.append(int(args[0]))
                        return release_hr
                if self_ptr == cap_ptr:
                    if slot == 5:
                        n = cap_pkts[0][0] if cap_pkts else 0
                        ctypes.cast(args[0], ctypes.POINTER(ctypes.c_uint)).contents.value = n
                        return 0
                    if slot == 3:
                        n, fl, addr = cap_pkts.pop(0)
                        ctypes.cast(args[0], ctypes.POINTER(ctypes.c_void_p)).contents.value = addr
                        ctypes.cast(args[1], ctypes.POINTER(ctypes.c_uint)).contents.value = n
                        ctypes.cast(args[2], ctypes.POINTER(ctypes.c_uint32)).contents.value = fl
                        return 0
                    if slot == 4:
                        events.append(f"CapRelease:{args[0]}")
                        return 0
                return 0

            return _call

        ole = _FakeOle32()
        k32 = _FakeK32()
        monkeypatch.setattr(wasapi_com, "_vtable_func", _fake_vtable)
        monkeypatch.setattr(wasapi_ctypes, "_vtable_func", _fake_vtable)
        monkeypatch.setattr(wasapi_ctypes, "_load_ole32", lambda: ole)
        monkeypatch.setattr(wasapi_ctypes, "_bind_kernel32_events", lambda: k32)
        monkeypatch.setattr(
            wasapi_ctypes,
            "enumerate_wasapi_render_endpoints",
            lambda: [WasapiEndpointDescriptor("ep-ds5", "DualSense", "VID_054C&PID_0CE6", True)],
        )
        monkeypatch.setattr(
            wasapi_ctypes,
            "_describe_imm_device",
            lambda _ole, _dev: WasapiEndpointDescriptor("ep-spk", "Speakers", "HDAUDIO", False),
        )

        # 1. _extract_mix_format succeeds on 4-ch extensible and frees memory on invalid 2-ch
        mptr, fmt = _extract_mix_format(client_ptr, ole)
        assert mptr == ctypes.addressof(mix_ext) and fmt.channels == 4
        mix_addr = ctypes.addressof(stereo_wfx)
        with pytest.raises(ValueError, match=">= 4 channels"):
            _extract_mix_format(client_ptr, ole)
        assert any(e.startswith("CoTaskMemFree:") for e in events)
        mix_addr = ctypes.addressof(mix_ext)

        # 2. Render open failure MUST release dev/enum & free mix_ptr BEFORE CoUninitialize!
        events.clear()
        mode = "render"
        start_hr = -2147467259  # E_FAIL
        bad_render = Win32WasapiDualSenseRender()
        with pytest.raises(OSError, match="Start failed"):
            bad_render.open()
        uninit_idx = events.index("CoUninitialize")
        assert events.index(f"Release:{dev_ptr}") < uninit_idx
        assert events.index(f"Release:{enum_ptr}") < uninit_idx
        assert any(i < uninit_idx and e.startswith("CoTaskMemFree:") for i, e in enumerate(events))

        # 3. Render open + write_frames success, pack error -> ReleaseBuffer(0, 0), and HR error
        start_hr = 0
        render = Win32WasapiDualSenseRender()
        opened_fmt = render.open()
        assert opened_fmt.sample_format == "float32" and render.endpoint_name == "DualSense"
        wrote = render.write_frames([(0.5, -0.5), (0.1, -0.1)], [(0.25, -0.75), (0.5, -0.5)])
        assert wrote == 2 and released_frames[-1] == 2
        got_f32 = struct.unpack_from("<4f", render_buf.raw, 0)
        assert got_f32 == pytest.approx((0.0, 0.0, 0.25, -0.75))

        # ReleaseBuffer HRESULT failure (AUDCLNT_E_DEVICE_INVALIDATED = 0x88890004) raises OSError
        release_hr = -2004287484
        with pytest.raises(OSError, match="88890004"):
            render.write_frames([(0.0, 0.0)], [(0.2, -0.2)])
        release_hr = 0

        # Exception inside pack_render_frames MUST still call ReleaseBuffer(0, 0)
        def _boom_pack(*_a: Any, **_kw: Any) -> bytes:
            raise RuntimeError("boom")

        monkeypatch.setattr(wasapi_ctypes, "pack_render_frames", _boom_pack)
        with pytest.raises(RuntimeError, match="boom"):
            render.write_frames([(0.0, 0.0)], [(0.2, -0.2)])
        assert released_frames[-1] == 0
        render.close()

        # 4. Loopback open failure releases dev/enum BEFORE CoUninitialize; copy path works
        events.clear()
        mode = "capture"
        start_hr = -2147467259
        bad_cap = Win32WasapiLoopbackCapture()
        with pytest.raises(OSError, match="Start failed"):
            bad_cap.open()
        cap_uninit_idx = events.index("CoUninitialize")
        assert events.index(f"Release:{dev_ptr}") < cap_uninit_idx
        assert events.index(f"Release:{enum_ptr}") < cap_uninit_idx

        start_hr = 0
        cap = Win32WasapiLoopbackCapture()
        cap.open()
        frames = cap.read_stereo_frames(timeout_ms=5)
        assert len(frames) == 3
        assert frames[0] == pytest.approx((0.25, -0.5))
        assert frames[2] == (0.0, 0.0)  # AUDCLNT_BUFFERFLAGS_SILENT packet
        assert "CapRelease:2" in events and "CapRelease:1" in events
        cap.close()

        # 5. _load_ole32 prototype hygiene & null COM pointer raises OSError (never AssertionError)
        if sys.platform == "win32":
            real_ole = wasapi_com._load_ole32()
            assert real_ole.CoUninitialize.restype is None
            assert real_ole.CoTaskMemFree.restype is None
        monkeypatch.undo()
        with pytest.raises(OSError, match="Null COM"):
            wasapi_com._vtable_func(0, 2, ctypes.c_ulong)

    def test_live_worker_partial_usb_write_no_drop_and_silence_resets_meters(self) -> None:
        batches: list[list[tuple[float, float]]] = [[(0.6, -0.6)] * 512, [], [], []]

        class _SequencedCapture(_FakeCaptureSource):
            def read_stereo_frames(self, timeout_ms: int = 10) -> list[tuple[float, float]]:
                del timeout_ms
                time.sleep(0.004)
                return batches.pop(0) if batches else []

        class _PartialSink(_FakeUsbRenderSink):
            def __init__(self) -> None:
                super().__init__()
                self.chunks: list[int] = []

            def write_frames(
                self,
                stereo_frames: list[tuple[float, float]],
                vcm_frames: list[tuple[float, float]],
                *,
                speaker_gain: float = 0.0,
            ) -> int:
                del stereo_frames, speaker_gain
                take = min(200, len(vcm_frames))
                self.chunks.append(take)
                self.frames_written += take
                return take

        partial = _PartialSink()
        worker = LiveAudioHapticsWorker(
            config=HapticsConfig(),
            capture_factory=_SequencedCapture,
            usb_render_factory=lambda: partial,
        )
        worker.start(sink_mode="usb_4ch", connection_mode="usb")
        time.sleep(0.06)
        st = worker.get_status()
        worker.stop()
        # All 512 frames delivered across 200 + 200 + 112 slices with zero dropped tail!
        assert partial.chunks == [200, 200, 112]
        assert partial.frames_written == 512
        assert st.frames_processed == 512
        # Subsequent silence batches reset RMS & peak meters to 0.0!
        assert st.rms_left == 0.0 and st.rms_right == 0.0
        assert st.peak_left == 0.0 and st.peak_right == 0.0


@pytest.mark.unit
class TestNativeGameYieldInEngine:
    def test_usb_yields_hid_and_audio_while_bt_applies_profile(
        self, tmp_path: pathlib.Path
    ) -> None:
        # 1. USB DualSense + TLOU Part I -> MUST yield HID writes & pause live Audio-to-Haptics!
        usb_tx = _FakePhysicalTransport("usb")
        probe = _FakeProcessProbe(exe="tlou-i.exe")
        fake_sink = _FakeUsbRenderSink()
        live = LiveAudioHapticsWorker(
            capture_factory=_FakeCaptureSource, usb_render_factory=lambda: fake_sink
        )
        engine = DualSenseWorkbenchEngine(
            usb_tx, profile_dir=tmp_path, game_detector=GameDetector(probe=probe), live_haptics=live
        )
        engine.start_live_haptics(sink_mode="usb_4ch")
        tx_before = len(usb_tx.sent_commands)

        snap = engine.tick(poll_game=True)
        assert snap["arbitration"]["yield_active"] is True
        assert snap["arbitration"]["yield_reason"] == "native_usb_yield"
        assert engine.is_yielding_hid is True
        assert live.get_status().paused is True
        # Attempting flush_output while yielding sends ZERO HID reports!
        assert engine.flush_output() == b""
        assert len(usb_tx.sent_commands) == tx_before

        # Force override disables yield and resumes HID + live haptics
        engine.set_connection_policy(force_override_native=True)
        assert engine.is_yielding_hid is False
        assert live.get_status().paused is False
        assert len(usb_tx.sent_commands) > tx_before
        engine.stop_live_haptics()

        # 2. Bluetooth DualSense + TLOU Part I -> does NOT yield; auto-applies tlou_stealth!
        bt_tx = _FakePhysicalTransport("bluetooth")
        bt_engine = DualSenseWorkbenchEngine(
            bt_tx,
            profile_dir=tmp_path,
            game_detector=GameDetector(probe=_FakeProcessProbe("tlou-ii.exe")),
        )
        bt_snap = bt_engine.tick(poll_game=True)
        assert bt_snap["arbitration"]["yield_active"] is False
        assert bt_snap["arbitration"]["active_source"] == "GAME_PROFILE"
        assert bt_snap["arbitration"]["label"] == "tlou_stealth"

        # 3. Direct-HID mod yield (RDR2 + OldKrab) yields even over Bluetooth
        rdr_probe = _FakeProcessProbe("RDR2.exe")
        rdr_engine = DualSenseWorkbenchEngine(
            bt_tx, profile_dir=tmp_path, game_detector=GameDetector(probe=rdr_probe)
        )
        snap_toggled = rdr_engine.toggle_direct_hid_yield_game("rdr2", True)
        assert "rdr2" in snap_toggled["arbitration"]["direct_hid_yield_games"]
        rdr_snap = rdr_engine.tick(poll_game=True)
        assert rdr_snap["arbitration"]["yield_active"] is True
        assert rdr_snap["arbitration"]["yield_reason"] == "direct_hid_mod_yield"
        snap_untoggled = rdr_engine.toggle_direct_hid_yield_game("rdr2", False)
        assert "rdr2" not in snap_untoggled["arbitration"]["direct_hid_yield_games"]
        assert snap_untoggled["arbitration"]["yield_active"] is False

    def test_disable_auto_profile_unyields_with_speaker_mute_and_telemetry_pause_blocks_racing_sim(
        self, tmp_path: pathlib.Path
    ) -> None:
        # 1. set_auto_profile_enabled(False) while yielding USB + live haptics MUST mute USB speaker
        usb_tx = _FakePhysicalTransport("usb")
        live = LiveAudioHapticsWorker(
            capture_factory=_FakeCaptureSource, usb_render_factory=_FakeUsbRenderSink
        )
        engine = DualSenseWorkbenchEngine(
            usb_tx,
            profile_dir=tmp_path,
            game_detector=GameDetector(probe=_FakeProcessProbe("tlou-i.exe")),
            live_haptics=live,
        )
        engine.start_live_haptics(sink_mode="usb_4ch")
        engine.tick(poll_game=True)
        assert engine.is_yielding_hid is True
        assert live.get_status().paused is True
        usb_tx.sent_commands.clear()

        engine.set_auto_profile_enabled(False)
        assert engine.is_yielding_hid is False
        assert live.get_status().paused is False
        assert any(
            cmd.speaker_volume == 0 and cmd.audio_control is not None
            for cmd in usb_tx.sent_commands
        )
        engine.stop_live_haptics()

        # 2. Racing pause (is_race_on=False) while AC EVO racing_sim GAME_PROFILE is active
        # MUST keep triggers OFF on TELEMETRY past 1.5s until driving resumes or game switches!
        bt_tx = _FakePhysicalTransport("bluetooth")
        race_probe = _FakeProcessProbe("AssettoCorsaEVO.exe")
        race_engine = DualSenseWorkbenchEngine(
            bt_tx,
            profile_dir=tmp_path,
            game_detector=GameDetector(probe=race_probe),
        )
        snap_game = race_engine.tick(poll_game=True)
        assert snap_game["arbitration"]["active_source"] == "GAME_PROFILE"
        assert snap_game["arbitration"]["label"] == "racing_sim"
        assert snap_game["output"]["left_trigger"]["mode"] == "feedback"
        assert snap_game["output"]["right_trigger"]["mode"] == "vibration"

        race_engine.simulate_telemetry("ac_evo", is_race_on=True, brake=0.8, abs_active=True)
        assert race_engine.get_snapshot()["arbitration"]["active_source"] == "TELEMETRY"

        race_engine.simulate_telemetry("ac_evo", is_race_on=False)
        # Advance time far past 1.5s while paused in AC EVO: MUST remain OFF (never racing_sim!)
        future_now = time.monotonic() + 10.0
        paused_snap = race_engine.tick(now=future_now, poll_game=True)
        assert paused_snap["arbitration"]["active_source"] == "TELEMETRY"
        assert paused_snap["arbitration"]["label"] == "telemetry:ac_evo:paused"
        assert paused_snap["output"]["left_trigger"]["mode"] == "off"
        assert paused_snap["output"]["right_trigger"]["mode"] == "off"

        # Resuming driving restores active TELEMETRY trigger effects immediately
        race_engine.simulate_telemetry("ac_evo", is_race_on=True, brake=0.9, abs_active=True)
        resumed_snap = race_engine.get_snapshot()
        assert resumed_snap["arbitration"]["active_source"] == "TELEMETRY"
        assert resumed_snap["output"]["left_trigger"]["mode"] == "vibration"

        # Pause again, then switch foreground away from racing game -> clears TELEMETRY cleanly
        race_engine.simulate_telemetry("ac_evo", is_race_on=False)
        race_probe.exe = "Cyberpunk2077.exe"
        switched_snap = race_engine.tick(poll_game=True)
        assert switched_snap["arbitration"]["active_source"] == "GAME_PROFILE"
        assert switched_snap["arbitration"]["label"] == "cyberpunk_2077"

    def test_engine_start_stop_idempotency_run_loop_oserror_recovery_and_subscribers(
        self, tmp_path: pathlib.Path
    ) -> None:
        class _FlakyPhysicalTransport(_FakePhysicalTransport):
            def __init__(self) -> None:
                super().__init__("usb")
                self._connected = False
                self.open_calls = 0
                self.close_calls = 0
                self.read_plan: list[InputState | None | BaseException] = [
                    OSError("transient HID disconnect"),
                    None,
                    InputState(lx=210, r2=190),
                ]

            def open(self) -> None:
                self.open_calls += 1
                self._connected = True

            def close(self) -> None:
                self.close_calls += 1
                self._connected = False

            def read_input(self, timeout_ms: int = 16) -> InputState | None:
                del timeout_ms
                if self.read_plan:
                    nxt = self.read_plan.pop(0)
                    if isinstance(nxt, BaseException):
                        raise nxt
                    return nxt
                return InputState(lx=210, r2=190)

        async def _run() -> None:
            tx = _FlakyPhysicalTransport()
            engine = DualSenseWorkbenchEngine(
                tx,
                profile_dir=tmp_path / "p1",
                game_detector=GameDetector(probe=_FakeProcessProbe()),
            )
            assert engine.is_running is False
            assert engine.is_mock is False
            # Calling _run_loop while stopped exits immediately
            await engine._run_loop(0.001)
            q1 = engine.subscribe()
            q_unknown: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=1)

            await engine.start(poll_hz=200.0)
            first_task = engine._loop_task
            assert engine.is_running is True and tx.open_calls == 1
            # Second start() is idempotent
            await engine.start(poll_hz=200.0)
            assert tx.open_calls == 1 and engine._loop_task is first_task

            # Wait until flaky transport finishes error -> None -> recovered InputState
            for _ in range(40):
                if engine.get_snapshot()["input"]["lx"] == 210:
                    break
                await asyncio.sleep(0.01)
            assert engine.get_snapshot()["input"]["lx"] == 210
            assert engine.get_snapshot()["input"]["r2"] == 190
            assert not q1.empty()

            # Unsubscribe stops updates; unknown queue discard is safe
            engine.unsubscribe(q1)
            engine.unsubscribe(q_unknown)
            await engine.stop()
            assert engine.is_running is False
            # Second stop() is idempotent
            await engine.stop()
            assert engine.is_running is False

            # Subscriber queue-full backpressure drops oldest and retains newest 16
            mock = MockDualSenseTransport(wire_mode="usb")
            mock_engine = DualSenseWorkbenchEngine(
                mock,
                profile_dir=tmp_path / "p2",
                game_detector=GameDetector(probe=_FakeProcessProbe()),
            )
            await mock_engine.start(poll_hz=100.0)
            await asyncio.sleep(0.025)
            await mock_engine.stop()

            mock.open()
            q_full = mock_engine.subscribe()
            for idx in range(20):
                mock_engine.set_mock_input(lx=idx)
                mock_engine.tick(poll_game=False)
            assert q_full.qsize() == 16
            drained = [q_full.get_nowait()["input"]["lx"] for _ in range(16)]
            assert drained == list(range(4, 20))
            mock_engine.unsubscribe(q_full)

        asyncio.run(_run())

    def test_engine_5_layer_priority_triggers_profiles_and_error_resilience(
        self, tmp_path: pathlib.Path
    ) -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        probe = _FakeProcessProbe("AssettoCorsaEVO.exe")
        engine = DualSenseWorkbenchEngine(
            mock, profile_dir=tmp_path / "profiles", game_detector=GameDetector(probe=probe)
        )

        # Profiles list/save/select
        assert len(engine.list_profiles()) == 12
        custom = ProfileConfigModel(id="torture_prof", name="Torture", lightbar_rgb=(11, 22, 33))
        saved = engine.save_custom_profile(custom)
        assert saved.id == "torture_prof"
        selected = engine.select_profile("torture_prof")
        assert selected.lightbar_rgb == (11, 22, 33)
        assert engine.get_snapshot()["arbitration"]["active_source"] == "DEFAULT"

        # Layer 2: GAME_PROFILE (AC EVO -> racing_sim)
        engine.tick(poll_game=True)
        assert engine.get_snapshot()["arbitration"]["active_source"] == "GAME_PROFILE"

        # Layer 3: TELEMETRY
        engine.simulate_telemetry("ac_evo", is_race_on=True, brake=0.8, abs_active=True)
        assert engine.get_snapshot()["arbitration"]["active_source"] == "TELEMETRY"

        # Layer 4: MANUAL_LAB via apply_trigger (left + right) & firewall rejection
        l_eff = TriggerEffect(mode="feedback", position=2, strength=5)
        r_eff = TriggerEffect(mode="weapon", position=2, end_position=5, strength=7)
        wire_l = engine.apply_trigger("left", l_eff)
        wire_r = engine.apply_trigger("right", r_eff)
        assert len(wire_l) == 48 and len(wire_r) == 48
        snap_lab = engine.get_snapshot()
        assert snap_lab["arbitration"]["active_source"] == "MANUAL_LAB"
        assert snap_lab["output"]["left_trigger"]["mode"] == "feedback"
        assert snap_lab["output"]["right_trigger"]["mode"] == "weapon"

        # Layer 5: MOD_UDP
        engine.apply_mod_command(OutputCommand(lightbar_rgb=(250, 10, 10)), ttl_seconds=10.0)
        snap_mod = engine.get_snapshot()
        assert snap_mod["arbitration"]["active_source"] == "MOD_UDP"
        assert snap_mod["arbitration"]["active_layers"] == [
            "MOD_UDP",
            "MANUAL_LAB",
            "TELEMETRY",
            "GAME_PROFILE",
            "DEFAULT",
        ]

        # Peel layers back cleanly: reset_mod -> clear_manual -> stop_telemetry -> disable auto
        engine.reset_mod_override()
        assert engine.get_snapshot()["arbitration"]["active_source"] == "MANUAL_LAB"
        engine.clear_manual_override()
        assert engine.get_snapshot()["arbitration"]["active_source"] == "TELEMETRY"
        asyncio.run(engine.stop_telemetry())
        assert engine.get_snapshot()["arbitration"]["active_source"] == "GAME_PROFILE"
        engine.set_auto_profile_enabled(False)
        assert engine.get_snapshot()["arbitration"]["active_source"] == "DEFAULT"
        engine.set_auto_profile_enabled(True)
        assert engine.get_snapshot()["arbitration"]["auto_profile_enabled"] is True

        # Error resilience when transport fails during flush_output across engine paths
        class _FailOutputTransport(_FakePhysicalTransport):
            def __init__(self) -> None:
                super().__init__("usb")
                self.fail_send = True

            def read_input(self, timeout_ms: int = 16) -> InputState | None:
                del timeout_ms
                return None

            def send_output(self, command: OutputCommand) -> bytes:
                if self.fail_send:
                    raise OSError("HID write failed")
                return super().send_output(command)

        fail_tx = _FailOutputTransport()
        err_engine = DualSenseWorkbenchEngine(
            fail_tx,
            profile_dir=tmp_path / "err_p",
            game_detector=GameDetector(probe=_FakeProcessProbe("RDR2.exe")),
        )
        # All of these must catch OSError cleanly without crashing
        err_engine.tick(poll_game=True, read_transport=True)
        err_engine.tick(poll_game=False, read_transport=False)
        err_engine.set_connection_policy(
            direct_hid_yield_games=["  ", "other_game"], force_override_native=False
        )
        err_engine.toggle_direct_hid_yield_game("  ", True)
        err_engine.toggle_direct_hid_yield_game("unknown_game", False)
        err_engine.simulate_telemetry("forza", is_race_on=True, brake=0.7)
        asyncio.run(err_engine.stop_telemetry())
        err_engine._mute_usb_speaker_for_haptics()

        # set_mock_input rejected on non-mock transport
        with pytest.raises(RuntimeError, match="Mock mode"):
            err_engine.set_mock_input(lx=128)

    def test_engine_yield_policy_edge_cases_haptics_mic_and_replay_concurrency(
        self, tmp_path: pathlib.Path
    ) -> None:
        # 1. Custom catalog with direct_hid_mod_yield + unknown profile_id fallback
        custom_catalog = (
            GameMetadata(
                game_id="mod_yield_game",
                title="Direct Mod Game",
                exe_names=("directmod.exe",),
                profile_id="default",
                native_dualsense_usb=False,
                native_dualsense_bt=False,
                passthrough_mode="direct_hid_mod_yield",
                notes="yields always",
            ),
            GameMetadata(
                game_id="bad_profile_game",
                title="Missing Profile Game",
                exe_names=("badprof.exe",),
                profile_id="does_not_exist_profile",
                native_dualsense_usb=False,
                native_dualsense_bt=False,
                passthrough_mode="profile",
                notes="unknown profile fallback",
            ),
        )
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        probe = _FakeProcessProbe("badprof.exe")
        engine = DualSenseWorkbenchEngine(
            mock,
            profile_dir=tmp_path / "p_edge",
            game_detector=GameDetector(probe=probe, catalog=custom_catalog),
        )
        # Unknown profile_id falls back cleanly to DEFAULT
        assert engine.tick(poll_game=True)["arbitration"]["active_source"] == "DEFAULT"

        # Mock simulated_connection_mode transitions: usb -> bluetooth -> mock
        def _eff_mode() -> ConnectionMode:
            return engine.effective_connection_mode

        assert _eff_mode() == "mock"
        engine.set_connection_policy(simulated_connection_mode="usb")
        assert _eff_mode() == "usb"
        engine.set_connection_policy(simulated_connection_mode="bluetooth")
        assert _eff_mode() == "bluetooth"
        engine.set_connection_policy(simulated_connection_mode="mock")
        assert _eff_mode() == "mock"

        # Catalog direct_hid_mod_yield yields + toggle/policy skips flush while yielding
        probe.exe = "directmod.exe"
        snap_y = engine.tick(poll_game=True)
        assert snap_y["arbitration"]["yield_active"] is True
        assert snap_y["arbitration"]["yield_reason"] == "direct_hid_mod_yield"
        tx_cnt = len(mock.sent_reports)
        engine.set_connection_policy(direct_hid_yield_games=["mod_yield_game"])
        engine.toggle_direct_hid_yield_game("mod_yield_game", True)
        assert len(mock.sent_reports) == tx_cnt  # Zero HID writes while yielded!

        # set_auto_profile_enabled(False) while yielding WITHOUT live haptics unyields cleanly
        engine.set_auto_profile_enabled(False)
        assert engine.is_yielding_hid is False

        # _mute_usb_speaker_for_haptics is a no-op on non-USB mode
        bt_tx = _FakePhysicalTransport("bluetooth")
        bt_eng = DualSenseWorkbenchEngine(bt_tx, profile_dir=tmp_path / "p_bt")
        bt_eng._mute_usb_speaker_for_haptics()
        assert bt_tx.sent_commands == []

        # 2. Haptics config, live status, pipeline (empty / short / full), base64 WAV, Mic DSP
        hcfg = engine.update_haptics_config(HapticsConfig(crossover_hz=180.0, haptics_gain=1.1))
        assert hcfg.crossover_hz == 180.0
        assert engine.get_live_haptics_status().running is False
        engine.start_live_haptics(sink_mode="mock")
        assert engine.get_live_haptics_status().running is True
        engine.stop_live_haptics()
        assert engine.get_live_haptics_status().running is False

        res_empty = engine.run_haptics_pipeline([])
        assert res_empty["frames_processed"] == 512 and len(res_empty["bt_tlv_0x12_hex"]) == 128
        res_short = engine.run_haptics_pipeline([(0.5, -0.5)] * 64)
        assert res_short["frames_processed"] == 64 and res_short["bt_tlv_0x12_hex"] == ""
        res_full = engine.run_haptics_pipeline(
            [(0.7, -0.7)] * 512, rumble_left=200, rumble_right=120
        )
        assert res_full["vcm_rms_left"] > 0.0 and len(res_full["bt_tlv_0x12_hex"]) == 128

        # Base64 WAV decode -> pipeline
        wav_buf = io.BytesIO()
        with wave.open(wav_buf, "wb") as wf:
            wf.setnchannels(2)
            wf.setsampwidth(2)
            wf.setframerate(48_000)
            wf.writeframes(struct.pack("<2h", 12000, -12000) * 512)
        b64_wav = base64.b64encode(wav_buf.getvalue()).decode("ascii")
        res_b64 = engine.process_base64_haptic_audio(b64_wav)
        assert res_b64["frames_processed"] == 512

        # Mic DSP config + test
        mcfg = engine.update_mic_dsp_config(MicDspConfig(boost_db=6.0))
        assert mcfg.boost_db == 6.0
        mic_res = engine.run_mic_dsp_test([0.2, -0.2] * 256)
        assert mic_res["sample_count"] == 512 and len(mic_res["preview"]) == 64

        # 3. Telemetry start/status/stop lifecycle
        async def _test_telemetry_and_replay() -> None:
            t_started = await engine.start_telemetry()
            assert "running" in t_started
            assert engine.get_telemetry_status()["running"] == t_started["running"]
            t_stopped = await engine.stop_telemetry()
            assert t_stopped["running"] is False

            # Recording lifecycle: start -> flush captures frame -> stop -> get_last_recording
            assert engine.get_last_recording() is None
            assert await engine.replay_recording() == 0

            started_info = engine.start_recording("lab_run")
            assert started_info == {"recording": True, "name": "lab_run"}
            engine.apply_manual_command(OutputCommand(lightbar_rgb=(44, 55, 66)), label="step1")
            recorded = engine.stop_recording()
            assert engine.get_last_recording() == recorded
            assert len(recorded.frames) >= 2

            # Empty recording replay returns 0
            engine.load_recording(TriggerRecording(name="empty", frames=()))
            assert await engine.replay_recording() == 0

            # 0ms delta frames replay without sleeping
            zero_rec = TriggerRecording(
                name="instant",
                frames=(
                    RecordingFrame(offset_ms=0, lightbar_rgb=(1, 2, 3)),
                    RecordingFrame(offset_ms=0, lightbar_rgb=(4, 5, 6)),
                ),
            )
            engine.load_recording(zero_rec)
            assert await engine.replay_recording(speed=100.0) == 2

            # Concurrent replays serialize cleanly via _replay_lock (no interleaving)
            timed_rec = TriggerRecording(
                name="timed",
                frames=(
                    RecordingFrame(offset_ms=0, lightbar_rgb=(10, 0, 0)),
                    RecordingFrame(offset_ms=40, lightbar_rgb=(20, 0, 0)),
                ),
            )
            engine.load_recording(timed_rec)
            c1, c2 = await asyncio.gather(
                engine.replay_recording(speed=10.0), engine.replay_recording(speed=10.0)
            )
            assert c1 == 2 and c2 == 2

            # Cancelling a slow replay mid-sleep releases _replay_lock cleanly
            slow_rec = TriggerRecording(
                name="slow",
                frames=(
                    RecordingFrame(offset_ms=0, lightbar_rgb=(1, 1, 1)),
                    RecordingFrame(offset_ms=5000, lightbar_rgb=(2, 2, 2)),
                ),
            )
            engine.load_recording(slow_rec)
            task = asyncio.create_task(engine.replay_recording(speed=0.1))
            await asyncio.sleep(0.02)
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            assert not engine._replay_lock.locked()
            # Subsequent replay works after cancellation
            engine.load_recording(zero_rec)
            assert await engine.replay_recording() == 2

        asyncio.run(_test_telemetry_and_replay())


@pytest.mark.e2e
def test_extended_web_api_mods_live_telemetry_guide_and_policy(
    tmp_path: pathlib.Path,
) -> None:
    async def _run() -> None:
        mock = MockDualSenseTransport(wire_mode="usb")
        mock.open()
        engine = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "profiles", os_build=19045)
        cat = ModCatalog()
        dl = ModDownloader(cat, staging_root=tmp_path / "mods")
        inst = ModInstaller(staging_root=tmp_path / "mods", backup_root=tmp_path / "backups")
        app = create_web_app(engine, mod_catalog=cat, mod_downloader=dl, mod_installer=inst)

        async with TestClient(TestServer(app)) as client:
            try:
                # 1. Buyer's Guide & Mod Catalog & Game Scanner
                g_resp = await client.get("/api/buyers-guide")
                assert g_resp.status == 200
                g_data = (await g_resp.json())["data"]
                assert g_data["recommended_controller"]["revision"] == "BDM-060"

                m_resp = await client.get("/api/mods/catalog")
                assert m_resp.status == 200
                assert len((await m_resp.json())["data"]["mods"]) >= 20

                s_resp = await client.get("/api/games/scan")
                assert s_resp.status == 200 and "installed_games" in (await s_resp.json())["data"]

                # 2. Local ZIP upload + install + 1-click uninstall via REST
                game_dir = tmp_path / "FakeRDR2"
                game_dir.mkdir()
                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w") as zf:
                    zf.writestr("mod_file.txt", b"hello")
                form = aiohttp.FormData()
                form.add_field("mod_id", "nexus_rdr2_ps_icons")
                form.add_field("file", buf.getvalue(), filename="ps_icons.zip")
                up_resp = await client.post("/api/mods/upload-zip", data=form)
                assert up_resp.status == 200

                in_resp = await client.post(
                    "/api/mods/install",
                    json={"mod_id": "nexus_rdr2_ps_icons", "target_dir": str(game_dir)},
                )
                assert in_resp.status == 200
                assert (game_dir / "mod_file.txt").is_file()

                un_resp = await client.post(
                    "/api/mods/uninstall", json={"mod_id": "nexus_rdr2_ps_icons"}
                )
                assert un_resp.status == 200
                assert not (game_dir / "mod_file.txt").exists()

                # 2b. Malformed multipart & corrupt ZIP return clean HTTP 400 (never 500!)
                bad_ct = await client.post(
                    "/api/mods/upload-zip",
                    data=b"{}",
                    headers={"Content-Type": "application/json"},
                )
                assert bad_ct.status == 400
                bad_form = aiohttp.FormData()
                bad_form.add_field("mod_id", "nexus_rdr2_ps_icons")
                bad_form.add_field("file", b"NOT_A_ZIP_ARCHIVE", filename="broken.zip")
                bad_zip_resp = await client.post("/api/mods/upload-zip", data=bad_form)
                assert bad_zip_resp.status == 400

                # 3. Live Audio-to-Haptics start/status/stop in Mock mode
                ls = await client.post("/api/audio/live/start", json={"sink_mode": "mock"})
                assert ls.status == 200
                await asyncio.sleep(0.03)
                lst = await client.get("/api/audio/live/status")
                assert (await lst.json())["data"]["running"] is True
                lstop = await client.post("/api/audio/live/stop", json={})
                assert (await lstop.json())["data"]["running"] is False

                # 4. Racing Telemetry simulate + pause release + policy
                tsim = await client.post(
                    "/api/telemetry/simulate",
                    json={"source": "forza", "speed_kmh": 210, "abs_active": True},
                )
                assert tsim.status == 200
                assert (await (await client.get("/api/telemetry/status")).json())["data"][
                    "packets_by_source"
                ]["forza"] >= 1

                pol = await client.post(
                    "/api/connection/policy",
                    json={
                        "simulated_connection_mode": "bluetooth",
                        "toggle_direct_hid_game": "rdr2",
                        "toggle_direct_hid_enabled": True,
                    },
                )
                assert pol.status == 200
                pdata = (await pol.json())["data"]
                assert pdata["connection_mode"] == "bluetooth"
                assert "rdr2" in pdata["direct_hid_yield_games"]
            finally:
                await engine.stop()

    asyncio.run(_run())


@pytest.mark.integration
class TestHotplugAsyncFlushAndSnapshotOptimizations:
    def test_hotplug_reconnect_wake_resync_read_latest_and_skip_idle_snapshot(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from dualsense_bridge.core import engine as engine_mod

        class _SpyLiveHaptics(LiveAudioHapticsWorker):
            def __init__(self) -> None:
                super().__init__(
                    capture_factory=_FakeCaptureSource, usb_render_factory=_FakeUsbRenderSink
                )
                self.reconfig_calls: list[tuple[str, bool, bool]] = []

            def reconfigure_transport(
                self,
                *,
                connection_mode: str,
                bt_sink: BtHapticsSink | None,
                connected: bool,
            ) -> LiveHapticsStatus:
                self.reconfig_calls.append((connection_mode, bt_sink is not None, connected))
                return self.get_status()

        class _FakeHotplugTransport(_FakePhysicalTransport):
            def __init__(self, dev: DeviceInfo) -> None:
                super().__init__(dev.connection_mode)
                self._info = dev
                self._connected = False
                self.latest_calls = 0
                self.next_input: InputState | None = InputState(lx=77, r2=111)

            def open(self) -> None:
                self._connected = True

            def close(self) -> None:
                self._connected = False

            def read_latest_input(
                self, timeout_ms: int = 4, max_drain: int = 64
            ) -> InputState | None:
                del timeout_ms, max_drain
                self.latest_calls += 1
                return self.next_input

        async def _run() -> None:
            usb_dev = DeviceInfo(
                r"\\?\hid#vid_054c&pid_0ce6#1", SONY_VID, DUALSENSE_PID, "DS5", "usb"
            )
            bt_dev = DeviceInfo(
                r"\\?\hid#{00001124-0000-1000-8000-00805f9b34fb}",
                SONY_VID,
                DUALSENSE_PID,
                "DS5 BT",
                "bluetooth",
            )
            discovered: list[DeviceInfo] = [usb_dev]
            created_txs: list[_FakeHotplugTransport] = []

            def _make_tx(dev: DeviceInfo) -> _FakeHotplugTransport:
                tx = _FakeHotplugTransport(dev)
                created_txs.append(tx)
                return tx

            monkeypatch.setattr(
                engine_mod, "enumerate_dualsense_hid_devices", lambda: list(discovered)
            )
            monkeypatch.setattr(engine_mod, "Win32HidTransport", _make_tx)

            # 1. explicit_mock=True MUST NEVER upgrade out of mock!
            explicit_mock = MockDualSenseTransport(wire_mode="usb")
            explicit_eng = DualSenseWorkbenchEngine(
                explicit_mock,
                profile_dir=tmp_path / "p_exp",
                game_detector=GameDetector(probe=_FakeProcessProbe()),
                explicit_mock=True,
            )
            explicit_eng._discovery_interval_s = 0.0
            explicit_eng._last_discovery_monotonic = 0.0
            await explicit_eng.start(poll_hz=100.0)
            await asyncio.sleep(0.04)
            assert explicit_eng.is_mock is True
            assert created_txs == []
            await explicit_eng.stop()

            # 2. explicit_mock=False upgrades mock -> USB, triggers yield & notifies worker
            spy_live = _SpyLiveHaptics()
            probe = _FakeProcessProbe("tlou-i.exe")
            auto_mock = MockDualSenseTransport(wire_mode="usb")
            eng = DualSenseWorkbenchEngine(
                auto_mock,
                profile_dir=tmp_path / "p_auto",
                game_detector=GameDetector(probe=probe),
                live_haptics=spy_live,
                explicit_mock=False,
            )
            eng._discovery_interval_s = 0.0
            eng._last_discovery_monotonic = 0.0
            eng._wake_resync_silence_s = 0.03

            def _eff_mode() -> ConnectionMode:
                return eng.effective_connection_mode

            # Verify _run_loop skips get_snapshot() when there are 0 subscribers!
            snap_calls = 0
            orig_get_snap = eng.get_snapshot

            def _counting_snap(*, now: float | None = None) -> dict[str, Any]:
                nonlocal snap_calls
                snap_calls += 1
                return orig_get_snap(now=now)

            monkeypatch.setattr(eng, "get_snapshot", _counting_snap)

            await eng.start(poll_hz=120.0)
            try:
                for _ in range(40):
                    if not eng.is_mock:
                        break
                    await asyncio.sleep(0.01)
                assert eng.is_mock is False
                assert len(created_txs) == 1
                usb_tx = created_txs[0]
                assert _eff_mode() == "usb"
                assert usb_tx.latest_calls >= 1
                assert snap_calls == 0  # Zero subscribers -> zero _run_loop get_snapshot() calls!
                assert spy_live.reconfig_calls
                assert spy_live.reconfig_calls[-1] == ("usb", False, True)

                # Attach subscriber -> get_snapshot() resumes broadcasting
                q = eng.subscribe()
                await asyncio.sleep(0.03)
                assert snap_calls >= 1 and not q.empty()
                eng.unsubscribe(q)

                # Simulate DS5Dongle sleep -> wake (>= 3.0s, shortened to 0.03s for fast test)
                probe.exe = None  # leave native_usb_yield so flush happens
                await asyncio.sleep(0.03)
                eng.tick(poll_game=True, read_transport=False)
                usb_tx.next_input = None
                await asyncio.sleep(0.05)
                sent_before_wake = len(usb_tx.sent_commands)
                usb_tx.next_input = InputState(lx=199, r2=88)
                for _ in range(30):
                    if len(usb_tx.sent_commands) > sent_before_wake:
                        break
                    await asyncio.sleep(0.01)
                assert len(usb_tx.sent_commands) > sent_before_wake

                # Mid-session disconnect + reconnect over BT updates yield & reconfigures worker
                probe.exe = "tlou-i.exe"
                discovered[:] = [bt_dev]
                usb_tx.close()
                for _ in range(40):
                    if _eff_mode() == "bluetooth":
                        break
                    await asyncio.sleep(0.01)
                assert _eff_mode() == "bluetooth"
                assert eng.is_yielding_hid is False  # BT does not native_usb_yield TLOU!
                assert any(c == ("bluetooth", False, True) for c in spy_live.reconfig_calls)
            finally:
                await eng.stop()

        asyncio.run(_run())

    def test_flush_output_async_coalescing_errors_and_telemetry_dedup(
        self, tmp_path: pathlib.Path
    ) -> None:
        from dualsense_bridge.core._hid_async import discover_and_open_hid_transport

        class _SlowPhysicalTransport(_FakePhysicalTransport):
            def __init__(self) -> None:
                super().__init__("bluetooth")
                self.fail = False

            def send_output(self, command: OutputCommand) -> bytes:
                time.sleep(0.025)
                if self.fail:
                    raise OSError("BT HID disconnected")
                return super().send_output(command)

        class _FailOpenTx(_FakePhysicalTransport):
            def __init__(self, dev: DeviceInfo) -> None:
                super().__init__(dev.connection_mode)

            def open(self) -> None:
                raise OSError("HID busy")

        # discover_and_open_hid_transport skips busy devices cleanly
        busy_dev = DeviceInfo(r"\\?\hid#busy", SONY_VID, DUALSENSE_PID, "Busy", "usb")
        assert discover_and_open_hid_transport(lambda: [busy_dev], _FailOpenTx) is None

        async def _run() -> None:
            # 1. Mock fast path + yielded fast path
            mock = MockDualSenseTransport(wire_mode="usb")
            mock.open()
            mock_eng = DualSenseWorkbenchEngine(mock, profile_dir=tmp_path / "p_m")
            raw_m = await mock_eng.flush_output_async(note="mock_fast")
            assert len(raw_m) == 48

            # 2. Telemetry deduplication: repeated identical frames send only 1 report!
            before_tel = len(mock.sent_reports)
            mock_eng.simulate_telemetry("forza", is_race_on=True, brake=0.5, speed_kmh=120.0)
            assert len(mock.sent_reports) == before_tel + 1
            mock_eng.simulate_telemetry("forza", is_race_on=True, brake=0.5, speed_kmh=120.0)
            assert len(mock.sent_reports) == before_tel + 1

            # 3. Physical HID single-slot coalescing under slow writes
            slow_tx = _SlowPhysicalTransport()
            phys_eng = DualSenseWorkbenchEngine(slow_tx, profile_dir=tmp_path / "p_phys")
            t0 = time.perf_counter()
            results = await asyncio.gather(
                *(phys_eng.flush_output_async(note=f"burst_{i}") for i in range(8))
            )
            elapsed = time.perf_counter() - t0
            assert len(results) == 8 and all(len(r) == 48 for r in results)
            # Coalesced: 8 concurrent requests trigger at most 2 physical writes, NOT 8!
            assert len(slow_tx.sent_commands) <= 2
            assert elapsed < 0.18

            # 4. OSError propagates cleanly to waiters & background telemetry flush swallows OSError
            slow_tx.fail = True
            with pytest.raises(OSError, match="BT HID disconnected"):
                await phys_eng.flush_output_async(note="fail_test")
            phys_eng.simulate_telemetry("forza", is_race_on=True, brake=0.9, speed_kmh=210.0)
            await asyncio.sleep(0.04)

            # 5. Cancelling pending flush on stop() leaves zero leaked tasks
            slow_tx.fail = False
            pending_task = asyncio.create_task(phys_eng.flush_output_async(note="cancel_me"))
            await asyncio.sleep(0.005)
            await phys_eng.stop()
            with contextlib.suppress(asyncio.CancelledError):
                await pending_task
            await mock_eng.stop()

        asyncio.run(_run())
