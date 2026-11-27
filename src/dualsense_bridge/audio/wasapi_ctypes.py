"""Pure-ctypes Windows Core Audio / WASAPI loopback capture & 4-ch DualSense render (Layer 1).

No third-party audio packages (numpy/PyAudioWPatch) required.
Enforces:
- `_pack_ = 1` on WAVEFORMATEX (18B) and WAVEFORMATEXTENSIBLE (40B)
- Strict DualSense discovery via PKEY_Device_InstanceId (VID_054C&PID_0CE6 / 0DF2)
- Render requires native GetMixFormat().nChannels >= 4 (NEVER AUTOCONVERTPCM on render)
- Loopback uses 0x88060000 (2-ch 48kHz float32) with 10ms WaitForSingleObject silence guard
- AvSetMmThreadCharacteristicsW("Pro Audio") MMCSS scheduling
"""

from __future__ import annotations

import ctypes
import logging
import math
import struct
from ctypes import wintypes
from typing import Any

from dualsense_bridge.audio.wasapi_com import (
    AUDCLNT_BUFFERFLAGS_SILENT,
    AUDCLNT_SHAREMODE_SHARED,
    AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
    AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
    AUDCLNT_STREAMFLAGS_LOOPBACK,
    AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
    CAPTURE_WAIT_TIMEOUT_MS,
    CLSCTX_ALL,
    CLSID_MMDEVICE_ENUMERATOR,
    COINIT_MULTITHREADED,
    DEVICE_STATE_ACTIVE,
    DUALSENSE_INSTANCE_MARKERS,
    E_CONSOLE,
    E_RENDER,
    IID_IAUDIO_CAPTURE_CLIENT,
    IID_IAUDIO_CLIENT,
    IID_IAUDIO_RENDER_CLIENT,
    IID_IMMDEVICE_ENUMERATOR,
    KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    KSDATAFORMAT_SUBTYPE_PCM,
    PKEY_DEVICE_FRIENDLY_NAME,
    PKEY_DEVICE_INSTANCE_ID,
    PKEY_MMDEVICE_INSTANCE_ID,
    PKEY_MMDEVICE_INTERFACE_PATH,
    STGM_READ,
    VT_LPWSTR,
    WAIT_OBJECT_0,
    WASAPI_LOOPBACK_CAPTURE_FLAGS,
    WASAPI_RENDER_FLAGS,
    WAVE_FORMAT_EXTENSIBLE,
    WAVE_FORMAT_IEEE_FLOAT,
    WAVE_FORMAT_PCM,
    ComGuid,
    PropertyKey,
    PropVariant,
    RenderSampleFormat,
    WasapiEndpointDescriptor,
    WasapiRenderFormat,
    WaveFormatEx,
    WaveFormatExtensible,
    _activate_audio_client,
    _bind_kernel32_events,
    _create_device_enumerator,
    _describe_imm_device,
    _get_audio_service,
    _init_wasapi_client,
    _load_ole32,
    _vtable_func,
    build_capture_float32_format,
    com_release,
    enter_pro_audio_mmcss,
    enumerate_wasapi_render_endpoints,
    inspect_render_mix_format,
    is_dualsense_instance_id,
    leave_pro_audio_mmcss,
    make_guid,
)

logger = logging.getLogger(__name__)


def _clamp_f32(value: float) -> float:
    return max(-1.0, min(1.0, value)) if math.isfinite(value) else 0.0


def _clamp_i16(value: float) -> int:
    if not math.isfinite(value):
        return 0
    return max(-32768, min(32767, round(max(-1.0, min(1.0, value)) * 32767.0)))


def pack_render_frames(
    stereo_frames: list[tuple[float, float]],
    vcm_frames: list[tuple[float, float]],
    fmt: WasapiRenderFormat,
    *,
    speaker_gain: float = 0.0,
) -> bytes:
    """Pack stereo + VCM channels into native DualSense render format (float32 or pcm16)."""
    ch = fmt.channels
    if ch < 4:
        raise ValueError(f"DualSense render format requires >= 4 channels, got {ch}")
    n_frames = min(len(stereo_frames), len(vcm_frames))
    gain = speaker_gain if math.isfinite(speaker_gain) else 0.0
    if fmt.sample_format == "float32":
        stride = ch * 4
        buf = bytearray(n_frames * stride)
        for i in range(n_frames):
            sp_l, sp_r = stereo_frames[i]
            v_l, v_r = vcm_frames[i]
            struct.pack_into(
                "<4f",
                buf,
                i * stride,
                _clamp_f32(sp_l * gain),
                _clamp_f32(sp_r * gain),
                _clamp_f32(v_l),
                _clamp_f32(v_r),
            )
        return bytes(buf)

    stride = ch * 2
    buf = bytearray(n_frames * stride)
    for i in range(n_frames):
        sp_l, sp_r = stereo_frames[i]
        v_l, v_r = vcm_frames[i]
        struct.pack_into(
            "<4h",
            buf,
            i * stride,
            _clamp_i16(sp_l * gain),
            _clamp_i16(sp_r * gain),
            _clamp_i16(v_l),
            _clamp_i16(v_r),
        )
    return bytes(buf)


def unpack_capture_float32_stereo(raw: bytes) -> list[tuple[float, float]]:
    """Unpack interleaved 2-ch float32 loopback PCM into stereo float tuples."""
    usable = (len(raw) // 8) * 8
    return [(l_val, r_val) for l_val, r_val in struct.iter_unpack("<2f", raw[:usable])]


def _extract_mix_format(client_ptr: int, ole32: Any) -> tuple[int, WasapiRenderFormat]:
    mix_ptr = ctypes.c_void_p()
    get_mix = _vtable_func(client_ptr, 8, ctypes.c_long, ctypes.POINTER(ctypes.c_void_p))
    if int(get_mix(client_ptr, ctypes.byref(mix_ptr))) < 0 or not mix_ptr.value:
        raise OSError("DualSense IAudioClient::GetMixFormat failed")
    try:
        wfx = ctypes.cast(mix_ptr.value, ctypes.POINTER(WaveFormatEx)).contents
        sub_bytes: bytes | None = None
        if int(wfx.wFormatTag) == WAVE_FORMAT_EXTENSIBLE and int(wfx.cbSize) >= 22:
            ext = ctypes.cast(mix_ptr.value, ctypes.POINTER(WaveFormatExtensible)).contents
            sub_bytes = ext.SubFormat.to_bytes()
        fmt = inspect_render_mix_format(wfx, sub_bytes)
    except Exception:
        ole32.CoTaskMemFree(mix_ptr)
        raise
    return int(mix_ptr.value), fmt


class Win32WasapiLoopbackCapture:
    """Pure-ctypes WASAPI 2-ch 48kHz float32 loopback capture (excludes DualSense endpoint)."""

    def __init__(self) -> None:
        self._ole32: Any = None
        self._k32: Any = None
        self._client: int | None = None
        self._capture: int | None = None
        self._event: int | None = None
        self._endpoint_name: str = ""
        self._co_init = False

    @property
    def endpoint_name(self) -> str:
        return self._endpoint_name

    def _pick_capture_device(self, ole32: Any, enum_ptr: int) -> int:
        dev_ptr = ctypes.c_void_p()
        get_def = _vtable_func(
            enum_ptr, 4, ctypes.c_long, ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)
        )
        hr_def = int(get_def(enum_ptr, E_RENDER, E_CONSOLE, ctypes.byref(dev_ptr)))
        if hr_def >= 0 and dev_ptr.value:
            dev_addr = int(dev_ptr.value)
            try:
                desc = _describe_imm_device(ole32, dev_addr)
            except Exception:
                com_release(dev_addr)
                raise
            if not desc.is_dualsense:
                self._endpoint_name = desc.friendly_name or desc.endpoint_id
                return dev_addr
            com_release(dev_addr)
        for ep in enumerate_wasapi_render_endpoints():
            if not ep.is_dualsense and ep.endpoint_id:
                get_dev = _vtable_func(
                    enum_ptr, 5, ctypes.c_long, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)
                )
                alt_ptr = ctypes.c_void_p()
                if (
                    int(get_dev(enum_ptr, ep.endpoint_id, ctypes.byref(alt_ptr))) >= 0
                    and alt_ptr.value
                ):
                    self._endpoint_name = ep.friendly_name or ep.endpoint_id
                    return int(alt_ptr.value)
        raise OSError("No non-DualSense render endpoint available for loopback (loop guard)")

    def open(self) -> None:
        self.close()
        self._ole32 = _load_ole32()
        self._k32 = _bind_kernel32_events()
        self._co_init = int(self._ole32.CoInitializeEx(None, COINIT_MULTITHREADED)) >= 0
        enum_ptr: int | None = None
        dev_ptr: int | None = None
        try:
            try:
                enum_ptr = _create_device_enumerator(self._ole32)
                dev_ptr = self._pick_capture_device(self._ole32, enum_ptr)
                self._client = _activate_audio_client(dev_ptr)
                fmt = build_capture_float32_format(48_000, 2)
                _init_wasapi_client(self._client, WASAPI_LOOPBACK_CAPTURE_FLAGS, ctypes.byref(fmt))
                self._event = int(self._k32.CreateEventW(None, False, False, None) or 0) or None
                if not self._event:
                    raise OSError("Failed to create WASAPI capture event handle")
                set_evt = _vtable_func(self._client, 13, ctypes.c_long, ctypes.c_void_p)
                if int(set_evt(self._client, self._event)) < 0:
                    raise OSError("IAudioClient::SetEventHandle failed")
                self._capture = _get_audio_service(self._client, IID_IAUDIO_CAPTURE_CLIENT)
                if int(_vtable_func(self._client, 10, ctypes.c_long)(self._client)) < 0:
                    raise OSError("Loopback IAudioClient::Start failed")
            finally:
                # Release local COM pointers BEFORE self.close() calls CoUninitialize()
                com_release(dev_ptr)
                com_release(enum_ptr)
        except Exception:
            self.close()
            raise

    def _drain_packet(
        self, get_buf: Any, rel_buf: Any, out: list[tuple[float, float]]
    ) -> None:
        assert_cap = self._capture
        if not assert_cap:
            return
        data_ptr, frames, flags = ctypes.c_void_p(), wintypes.UINT(0), wintypes.DWORD(0)
        hr = int(
            get_buf(
                assert_cap,
                ctypes.byref(data_ptr),
                ctypes.byref(frames),
                ctypes.byref(flags),
                None,
                None,
            )
        )
        if hr < 0:
            raise OSError(f"WASAPI loopback GetBuffer failed: 0x{hr & 0xFFFFFFFF:08X}")
        hr_rel = 0
        try:
            n = int(frames.value)
            if n > 0:
                if (int(flags.value) & AUDCLNT_BUFFERFLAGS_SILENT) != 0 or not data_ptr.value:
                    out.extend([(0.0, 0.0)] * n)
                else:
                    raw = ctypes.string_at(data_ptr.value, n * 8)
                    out.extend(unpack_capture_float32_stereo(raw))
        finally:
            hr_rel = int(rel_buf(assert_cap, frames.value))
        if hr_rel < 0:
            raise OSError(f"WASAPI loopback ReleaseBuffer failed: 0x{hr_rel & 0xFFFFFFFF:08X}")

    def read_stereo_frames(
        self, timeout_ms: int = CAPTURE_WAIT_TIMEOUT_MS
    ) -> list[tuple[float, float]]:
        if not self._capture or not self._event or not self._k32:
            return []
        self._k32.WaitForSingleObject(self._event, max(1, timeout_ms))
        out: list[tuple[float, float]] = []
        get_next = _vtable_func(self._capture, 5, ctypes.c_long, ctypes.POINTER(wintypes.UINT))
        get_buf = _vtable_func(
            self._capture,
            3,
            ctypes.c_long,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.UINT),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
        )
        rel_buf = _vtable_func(self._capture, 4, ctypes.c_long, wintypes.UINT)
        pkt_len = wintypes.UINT(0)
        while True:
            hr_next = int(get_next(self._capture, ctypes.byref(pkt_len)))
            if hr_next < 0:
                raise OSError(f"WASAPI GetNextPacketSize failed: 0x{hr_next & 0xFFFFFFFF:08X}")
            if pkt_len.value == 0:
                break
            self._drain_packet(get_buf, rel_buf, out)
        return out

    def close(self) -> None:
        if self._client:
            try:
                _vtable_func(self._client, 11, ctypes.c_long)(self._client)
            except OSError as exc:
                logger.debug("Loopback IAudioClient::Stop failed: %s", exc)
        com_release(self._capture)
        com_release(self._client)
        self._capture = None
        self._client = None
        if self._event and self._k32:
            self._k32.CloseHandle(self._event)
            self._event = None
        if self._co_init and self._ole32:
            self._ole32.CoUninitialize()
            self._co_init = False


class Win32WasapiDualSenseRender:
    """Pure-ctypes native 4-ch WASAPI render sink strictly bound to VID_054C DualSense."""

    def __init__(self) -> None:
        self._ole32: Any = None
        self._client: int | None = None
        self._render: int | None = None
        self._fmt: WasapiRenderFormat | None = None
        self._buf_frames: int = 0
        self._endpoint_name: str = ""
        self._co_init = False

    @property
    def endpoint_name(self) -> str:
        return self._endpoint_name

    @property
    def render_format(self) -> WasapiRenderFormat | None:
        return self._fmt

    def _open_dualsense_device(self, enum_ptr: int) -> int:
        ds_eps = [ep for ep in enumerate_wasapi_render_endpoints() if ep.is_dualsense]
        if not ds_eps:
            raise OSError("No active DualSense WASAPI render endpoint (VID_054C&PID_0CE6/0DF2)")
        target = ds_eps[0]
        self._endpoint_name = target.friendly_name or target.endpoint_id
        dev_ptr = ctypes.c_void_p()
        get_dev = _vtable_func(
            enum_ptr, 5, ctypes.c_long, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)
        )
        hr_dev = int(get_dev(enum_ptr, target.endpoint_id, ctypes.byref(dev_ptr)))
        if hr_dev < 0 or not dev_ptr.value:
            raise OSError("Failed to open DualSense IMMDevice")
        return int(dev_ptr.value)

    def open(self) -> WasapiRenderFormat:
        self.close()
        self._ole32 = _load_ole32()
        self._co_init = int(self._ole32.CoInitializeEx(None, COINIT_MULTITHREADED)) >= 0
        enum_ptr: int | None = None
        dev_ptr: int | None = None
        mix_ptr_val: int | None = None
        try:
            try:
                enum_ptr = _create_device_enumerator(self._ole32)
                dev_ptr = self._open_dualsense_device(enum_ptr)
                self._client = _activate_audio_client(dev_ptr)
                mix_ptr_val, self._fmt = _extract_mix_format(self._client, self._ole32)
                _init_wasapi_client(self._client, WASAPI_RENDER_FLAGS, mix_ptr_val)
                buf_sz = wintypes.UINT(0)
                hr_sz = int(
                    _vtable_func(self._client, 4, ctypes.c_long, ctypes.POINTER(wintypes.UINT))(
                        self._client, ctypes.byref(buf_sz)
                    )
                )
                if hr_sz < 0 or buf_sz.value == 0:
                    raise OSError(f"DualSense GetBufferSize failed: 0x{hr_sz & 0xFFFFFFFF:08X}")
                self._buf_frames = int(buf_sz.value)
                self._render = _get_audio_service(self._client, IID_IAUDIO_RENDER_CLIENT)
                if int(_vtable_func(self._client, 10, ctypes.c_long)(self._client)) < 0:
                    raise OSError("DualSense render Start failed")
                return self._fmt
            finally:
                # Release local COM pointers & CoTaskMem BEFORE self.close() calls CoUninitialize()
                if mix_ptr_val:
                    self._ole32.CoTaskMemFree(mix_ptr_val)
                com_release(dev_ptr)
                com_release(enum_ptr)
        except Exception:
            self.close()
            raise

    def write_frames(
        self,
        stereo_frames: list[tuple[float, float]],
        vcm_frames: list[tuple[float, float]],
        *,
        speaker_gain: float = 0.0,
    ) -> int:
        if not self._client or not self._render or self._fmt is None or not vcm_frames:
            return 0
        padding = wintypes.UINT(0)
        hr_pad = int(
            _vtable_func(self._client, 6, ctypes.c_long, ctypes.POINTER(wintypes.UINT))(
                self._client, ctypes.byref(padding)
            )
        )
        if hr_pad < 0:
            raise OSError(f"DualSense GetCurrentPadding failed: 0x{hr_pad & 0xFFFFFFFF:08X}")
        avail = max(0, self._buf_frames - int(padding.value))
        to_write = min(avail, len(vcm_frames), len(stereo_frames))
        if to_write <= 0:
            return 0
        data_ptr = ctypes.c_void_p()
        get_buf = _vtable_func(
            self._render, 3, ctypes.c_long, wintypes.UINT, ctypes.POINTER(ctypes.c_void_p)
        )
        hr_buf = int(get_buf(self._render, to_write, ctypes.byref(data_ptr)))
        if hr_buf < 0 or not data_ptr.value:
            raise OSError(f"DualSense render GetBuffer failed: 0x{hr_buf & 0xFFFFFFFF:08X}")
        rel_buf = _vtable_func(self._render, 4, ctypes.c_long, wintypes.UINT, wintypes.DWORD)
        written = 0
        hr_rel = 0
        try:
            payload = pack_render_frames(
                stereo_frames[:to_write],
                vcm_frames[:to_write],
                self._fmt,
                speaker_gain=speaker_gain,
            )
            ctypes.memmove(data_ptr.value, payload, len(payload))
            written = to_write
        finally:
            hr_rel = int(rel_buf(self._render, written, 0))
        if hr_rel < 0:
            raise OSError(f"DualSense render ReleaseBuffer failed: 0x{hr_rel & 0xFFFFFFFF:08X}")
        return to_write

    def close(self) -> None:
        if self._client:
            try:
                _vtable_func(self._client, 11, ctypes.c_long)(self._client)
            except OSError as exc:
                logger.debug("DualSense render IAudioClient::Stop failed: %s", exc)
        com_release(self._render)
        com_release(self._client)
        self._render = None
        self._client = None
        self._fmt = None
        self._buf_frames = 0
        if self._co_init and self._ole32:
            self._ole32.CoUninitialize()
            self._co_init = False


__all__ = [
    "AUDCLNT_BUFFERFLAGS_SILENT", "AUDCLNT_SHAREMODE_SHARED", "AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM",
    "AUDCLNT_STREAMFLAGS_EVENTCALLBACK", "AUDCLNT_STREAMFLAGS_LOOPBACK",
    "AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY", "CAPTURE_WAIT_TIMEOUT_MS", "CLSCTX_ALL",
    "CLSID_MMDEVICE_ENUMERATOR", "COINIT_MULTITHREADED", "DEVICE_STATE_ACTIVE",
    "DUALSENSE_INSTANCE_MARKERS", "E_CONSOLE", "E_RENDER", "IID_IAUDIO_CAPTURE_CLIENT",
    "IID_IAUDIO_CLIENT", "IID_IAUDIO_RENDER_CLIENT", "IID_IMMDEVICE_ENUMERATOR",
    "KSDATAFORMAT_SUBTYPE_IEEE_FLOAT", "KSDATAFORMAT_SUBTYPE_PCM", "PKEY_DEVICE_FRIENDLY_NAME",
    "PKEY_DEVICE_INSTANCE_ID", "PKEY_MMDEVICE_INSTANCE_ID", "PKEY_MMDEVICE_INTERFACE_PATH",
    "STGM_READ", "VT_LPWSTR", "WAIT_OBJECT_0", "WASAPI_LOOPBACK_CAPTURE_FLAGS",
    "WASAPI_RENDER_FLAGS", "WAVE_FORMAT_EXTENSIBLE", "WAVE_FORMAT_IEEE_FLOAT", "WAVE_FORMAT_PCM",
    "ComGuid", "PropVariant", "PropertyKey", "RenderSampleFormat", "WasapiEndpointDescriptor",
    "WasapiRenderFormat", "WaveFormatEx", "WaveFormatExtensible", "Win32WasapiDualSenseRender",
    "Win32WasapiLoopbackCapture", "build_capture_float32_format",
    "com_release", "enter_pro_audio_mmcss", "enumerate_wasapi_render_endpoints",
    "inspect_render_mix_format", "is_dualsense_instance_id", "leave_pro_audio_mmcss",
    "make_guid", "pack_render_frames", "unpack_capture_float32_stereo",
]
