# ruff: noqa: N802
"""Tests for audio_control, BT 0x32 prime/haptics, WASAPI ctypes, Live Haptics & Native Yield."""

from __future__ import annotations

import asyncio
import ctypes
import io
import pathlib
import struct
import sys
import threading
import time
import zipfile
from typing import Any

import aiohttp
import pytest
from aiohttp.test_utils import TestClient, TestServer
from tests.test_win32_hid import _make_libs

from dualsense_bridge.audio import wasapi_com, wasapi_ctypes
from dualsense_bridge.audio.haptics import HapticsConfig
from dualsense_bridge.audio.live_stream import LiveAudioHapticsWorker, resample_stereo_linear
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
from dualsense_bridge.core.game_detector import GameDetector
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
