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

import array
import ctypes
import logging
import math
import sys
from ctypes import wintypes
from typing import Any

from dualsense_bridge.audio.wasapi_com import (
    _MAX_CAPTURE_FRAMES_PER_READ,
    _MAX_CAPTURE_PACKET_FRAMES,
    _MAX_CAPTURE_PACKETS_PER_READ,
    _MAX_CONSECUTIVE_ZERO_FRAME_PACKETS,
    AUDCLNT_BUFFERFLAGS_SILENT,
    AUDCLNT_E_DEVICE_INVALIDATED,
    AUDCLNT_E_RESOURCES_INVALIDATED,
    AUDCLNT_E_SERVICE_NOT_RUNNING,
    AUDCLNT_S_BUFFER_EMPTY,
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
    WasapiDeviceInvalidatedError,
    WasapiEndpointDescriptor,
    WasapiRenderFormat,
    WaveFormatEx,
    WaveFormatExtensible,
    _activate_audio_client,
    _bind_kernel32_events,
    _co_init_mta,
    _create_device_enumerator,
    _describe_imm_device,
    _get_audio_service,
    _hr_failed,
    _init_wasapi_client,
    _load_ole32,
    _raise_wasapi_hr,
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
    if not math.isfinite(value):
        return 0.0
    return 1.0 if value > 1.0 else (-1.0 if value < -1.0 else value)


def _clamp_i16(value: float) -> int:
    if not math.isfinite(value):
        return 0
    clamped = 1.0 if value > 1.0 else (-1.0 if value < -1.0 else value)
    return max(-32768, min(32767, round(clamped * 32767.0)))


def _pack_f32_slice(
    frames: list[tuple[float, float]], idx: int, gain: float
) -> array.array[float]:
    isfinite = math.isfinite
    if gain == 1.0:
        return array.array(
            "f",
            (
                (1.0 if s > 1.0 else (-1.0 if s < -1.0 else s)) if isfinite(s) else 0.0
                for s in (f[idx] for f in frames)
            ),
        )
    return array.array(
        "f",
        (
            1.0 if v > 1.0 else (-1.0 if v < -1.0 else v)
            for v in (
                (s * gain) if isfinite(s) else 0.0
                for s in (f[idx] for f in frames)
            )
        ),
    )


def _pack_render_float32(
    stereo_frames: list[tuple[float, float]],
    vcm_frames: list[tuple[float, float]],
    n_frames: int,
    ch: int,
    gain: float,
) -> bytes:
    out_f = array.array("f")
    out_f.frombytes(b"\x00" * (n_frames * ch * 4))
    vcm_slice = vcm_frames if len(vcm_frames) == n_frames else vcm_frames[:n_frames]
    if gain != 0.0:
        st_slice = stereo_frames if len(stereo_frames) == n_frames else stereo_frames[:n_frames]
        out_f[0::ch] = _pack_f32_slice(st_slice, 0, gain)
        out_f[1::ch] = _pack_f32_slice(st_slice, 1, gain)
    out_f[2::ch] = _pack_f32_slice(vcm_slice, 0, 1.0)
    out_f[3::ch] = _pack_f32_slice(vcm_slice, 1, 1.0)
    if sys.byteorder != "little":
        out_f.byteswap()
    return out_f.tobytes()


def _pack_i16_slice(
    frames: list[tuple[float, float]], idx: int, gain: float
) -> array.array[int]:
    isfinite = math.isfinite
    rnd = round
    if gain == 1.0:
        return array.array(
            "h",
            (
                rnd((1.0 if s > 1.0 else (-1.0 if s < -1.0 else s)) * 32767.0)
                if isfinite(s)
                else 0
                for s in (f[idx] for f in frames)
            ),
        )
    return array.array(
        "h",
        (
            rnd((1.0 if v > 1.0 else (-1.0 if v < -1.0 else v)) * 32767.0)
            for v in (
                (s * gain) if isfinite(s) else 0.0
                for s in (f[idx] for f in frames)
            )
        ),
    )


def _pack_render_pcm16(
    stereo_frames: list[tuple[float, float]],
    vcm_frames: list[tuple[float, float]],
    n_frames: int,
    ch: int,
    gain: float,
) -> bytes:
    out_h = array.array("h")
    out_h.frombytes(b"\x00" * (n_frames * ch * 2))
    vcm_slice = vcm_frames if len(vcm_frames) == n_frames else vcm_frames[:n_frames]
    if gain != 0.0:
        st_slice = stereo_frames if len(stereo_frames) == n_frames else stereo_frames[:n_frames]
        out_h[0::ch] = _pack_i16_slice(st_slice, 0, gain)
        out_h[1::ch] = _pack_i16_slice(st_slice, 1, gain)
    out_h[2::ch] = _pack_i16_slice(vcm_slice, 0, 1.0)
    out_h[3::ch] = _pack_i16_slice(vcm_slice, 1, 1.0)
    if sys.byteorder != "little":
        out_h.byteswap()
    return out_h.tobytes()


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
    if n_frames == 0:
        return b""
    gain = speaker_gain if math.isfinite(speaker_gain) and speaker_gain > 0.0 else 0.0
    if fmt.sample_format == "float32":
        return _pack_render_float32(stereo_frames, vcm_frames, n_frames, ch, gain)
    return _pack_render_pcm16(stereo_frames, vcm_frames, n_frames, ch, gain)


def unpack_capture_float32_stereo(raw: bytes) -> list[tuple[float, float]]:
    """Unpack interleaved 2-ch float32 loopback PCM into stereo float tuples."""
    usable = (len(raw) // 8) * 8
    if usable == 0:
        return []
    arr = array.array("f")
    arr.frombytes(memoryview(raw)[:usable])
    if sys.byteorder != "little":
        arr.byteswap()
    return list(zip(arr[0::2], arr[1::2], strict=True))


def _extract_mix_format(client_ptr: int, ole32: Any) -> tuple[int, WasapiRenderFormat]:
    mix_ptr = ctypes.c_void_p()
    get_mix = _vtable_func(client_ptr, 8, ctypes.c_long, ctypes.POINTER(ctypes.c_void_p))
    hr_mix = int(get_mix(client_ptr, ctypes.byref(mix_ptr)))
    if _hr_failed(hr_mix) or not mix_ptr.value:
        if mix_ptr.value:
            ole32.CoTaskMemFree(mix_ptr)
        _raise_wasapi_hr("DualSense IAudioClient::GetMixFormat", hr_mix)
    try:
        wfx = ctypes.cast(mix_ptr.value, ctypes.POINTER(WaveFormatEx)).contents
        sub_bytes: bytes | None = None
        if int(wfx.wFormatTag) == WAVE_FORMAT_EXTENSIBLE and int(wfx.cbSize) >= 22:
            ext = ctypes.cast(mix_ptr.value, ctypes.POINTER(WaveFormatExtensible)).contents
            sub_bytes = ext.SubFormat.to_bytes()
        fmt = inspect_render_mix_format(wfx, sub_bytes)
    except BaseException:
        ole32.CoTaskMemFree(mix_ptr)
        raise
    return int(mix_ptr.value), fmt


def _stop_and_release_client(client: int | None, service: int | None, label: str) -> None:
    try:
        if client:
            try:
                _vtable_func(client, 11, ctypes.c_long)(client)
            except (OSError, ValueError) as exc:
                logger.debug("%s IAudioClient::Stop failed: %s", label, exc)
    finally:
        try:
            com_release(service)
        finally:
            com_release(client)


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
        self._fn_get_next: Any = None
        self._fn_get_buf: Any = None
        self._fn_rel_buf: Any = None

    @property
    def endpoint_name(self) -> str:
        return self._endpoint_name

    def _bind_capture_vtable(self) -> None:
        if not self._capture:
            return
        self._fn_get_next = _vtable_func(
            self._capture, 5, ctypes.c_long, ctypes.POINTER(wintypes.UINT)
        )
        self._fn_get_buf = _vtable_func(
            self._capture,
            3,
            ctypes.c_long,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.UINT),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64),
        )
        self._fn_rel_buf = _vtable_func(self._capture, 4, ctypes.c_long, wintypes.UINT)

    def _pick_capture_device(self, ole32: Any, enum_ptr: int) -> int:
        dev_ptr = ctypes.c_void_p()
        get_def = _vtable_func(
            enum_ptr, 4, ctypes.c_long, ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)
        )
        hr_def = int(get_def(enum_ptr, E_RENDER, E_CONSOLE, ctypes.byref(dev_ptr)))
        if dev_ptr.value:
            dev_addr = int(dev_ptr.value)
            if _hr_failed(hr_def):
                com_release(dev_addr)
            else:
                try:
                    desc = _describe_imm_device(ole32, dev_addr)
                except BaseException:
                    com_release(dev_addr)
                    raise
                if desc.instance_id and not desc.is_dualsense:
                    self._endpoint_name = desc.friendly_name or desc.endpoint_id
                    return dev_addr
                com_release(dev_addr)
        for ep in enumerate_wasapi_render_endpoints():
            if ep.instance_id and not ep.is_dualsense and ep.endpoint_id:
                get_dev = _vtable_func(
                    enum_ptr, 5, ctypes.c_long, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)
                )
                alt_ptr = ctypes.c_void_p()
                hr_alt = int(get_dev(enum_ptr, ep.endpoint_id, ctypes.byref(alt_ptr)))
                if not _hr_failed(hr_alt) and alt_ptr.value:
                    self._endpoint_name = ep.friendly_name or ep.endpoint_id
                    return int(alt_ptr.value)
                com_release(int(alt_ptr.value) if alt_ptr.value else None)
        raise OSError("No non-DualSense render endpoint available for loopback (loop guard)")

    def open(self) -> None:
        self.close()
        self._ole32 = _load_ole32()
        self._k32 = _bind_kernel32_events()
        self._co_init = _co_init_mta(self._ole32)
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
                hr_evt = int(set_evt(self._client, self._event))
                if _hr_failed(hr_evt):
                    _raise_wasapi_hr("IAudioClient::SetEventHandle", hr_evt)
                self._capture = _get_audio_service(self._client, IID_IAUDIO_CAPTURE_CLIENT)
                self._bind_capture_vtable()
                hr_start = int(_vtable_func(self._client, 10, ctypes.c_long)(self._client))
                if _hr_failed(hr_start):
                    _raise_wasapi_hr("Loopback IAudioClient::Start", hr_start)
            finally:
                # Release local COM pointers BEFORE self.close() calls CoUninitialize()
                com_release(dev_ptr)
                com_release(enum_ptr)
        except BaseException:
            self.close()
            raise

    def _drain_packet(
        self, get_buf: Any, rel_buf: Any, out: list[tuple[float, float]]
    ) -> bool:
        cap_ptr = self._capture
        if not cap_ptr:
            return False
        data_ptr, frames, flags = ctypes.c_void_p(), wintypes.UINT(0), wintypes.DWORD(0)
        hr = int(
            get_buf(
                cap_ptr,
                ctypes.byref(data_ptr),
                ctypes.byref(frames),
                ctypes.byref(flags),
                None,
                None,
            )
        )
        if _hr_failed(hr):
            _raise_wasapi_hr("WASAPI loopback GetBuffer", hr)
        if (hr & 0xFFFFFFFF) == AUDCLNT_S_BUFFER_EMPTY:
            return False
        hr_rel = 0
        try:
            n = int(frames.value)
            if n > _MAX_CAPTURE_PACKET_FRAMES:
                raise OSError(f"WASAPI loopback GetBuffer returned corrupt frame count: {n}")
            if n > 0:
                if (int(flags.value) & AUDCLNT_BUFFERFLAGS_SILENT) != 0 or not data_ptr.value:
                    out.extend([(0.0, 0.0)] * n)
                else:
                    raw = ctypes.string_at(data_ptr.value, n * 8)
                    out.extend(unpack_capture_float32_stereo(raw))
        finally:
            hr_rel = int(rel_buf(cap_ptr, frames.value))
        if _hr_failed(hr_rel):
            _raise_wasapi_hr("WASAPI loopback ReleaseBuffer", hr_rel)
        return True

    def read_stereo_frames(
        self, timeout_ms: int = CAPTURE_WAIT_TIMEOUT_MS
    ) -> list[tuple[float, float]]:
        if not self._capture or not self._event or not self._k32:
            return []
        self._k32.WaitForSingleObject(self._event, max(1, timeout_ms))
        if self._fn_get_next is None or self._fn_get_buf is None or self._fn_rel_buf is None:
            self._bind_capture_vtable()
        out: list[tuple[float, float]] = []
        get_next, get_buf, rel_buf = self._fn_get_next, self._fn_get_buf, self._fn_rel_buf
        pkt_len, packets, zero_streak = wintypes.UINT(0), 0, 0
        while packets < _MAX_CAPTURE_PACKETS_PER_READ and len(out) < _MAX_CAPTURE_FRAMES_PER_READ:
            hr_next = int(get_next(self._capture, ctypes.byref(pkt_len)))
            if _hr_failed(hr_next):
                _raise_wasapi_hr("WASAPI GetNextPacketSize", hr_next)
            pkt_n = int(pkt_len.value)
            if pkt_n == 0:
                break
            if (
                out
                and pkt_n <= _MAX_CAPTURE_PACKET_FRAMES
                and len(out) + pkt_n > _MAX_CAPTURE_FRAMES_PER_READ
            ):
                break
            before = len(out)
            if not self._drain_packet(get_buf, rel_buf, out):
                break
            packets += 1
            zero_streak = (zero_streak + 1) if len(out) == before else 0
            if zero_streak >= _MAX_CONSECUTIVE_ZERO_FRAME_PACKETS:
                break
        return out

    def close(self) -> None:
        client, capture = self._client, self._capture
        self._client = self._capture = None
        self._fn_get_next = self._fn_get_buf = self._fn_rel_buf = None
        try:
            _stop_and_release_client(client, capture, "Loopback")
        finally:
            try:
                if (evt := self._event) and self._k32:
                    self._event = None
                    self._k32.CloseHandle(evt)
            finally:
                if self._co_init and self._ole32:
                    self._co_init = False
                    self._ole32.CoUninitialize()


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
        self._fn_get_pad: Any = None
        self._fn_get_buf: Any = None
        self._fn_rel_buf: Any = None

    @property
    def endpoint_name(self) -> str:
        return self._endpoint_name

    @property
    def render_format(self) -> WasapiRenderFormat | None:
        return self._fmt

    @staticmethod
    def _resolve_render_vtable(client_ptr: int, render_ptr: int) -> tuple[Any, Any, Any]:
        fn_get_pad = _vtable_func(
            client_ptr, 6, ctypes.c_long, ctypes.POINTER(wintypes.UINT)
        )
        fn_get_buf = _vtable_func(
            render_ptr, 3, ctypes.c_long, wintypes.UINT, ctypes.POINTER(ctypes.c_void_p)
        )
        fn_rel_buf = _vtable_func(
            render_ptr, 4, ctypes.c_long, wintypes.UINT, wintypes.DWORD
        )
        return fn_get_pad, fn_get_buf, fn_rel_buf

    def _bind_render_vtable(self) -> None:
        if not self._client or not self._render:
            return
        self._fn_get_pad, self._fn_get_buf, self._fn_rel_buf = self._resolve_render_vtable(
            self._client, self._render
        )

    def _get_device_ptr(self, enum_ptr: int, endpoint_id: str) -> int:
        dev_ptr = ctypes.c_void_p()
        get_dev = _vtable_func(
            enum_ptr, 5, ctypes.c_long, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)
        )
        hr_dev = int(get_dev(enum_ptr, endpoint_id, ctypes.byref(dev_ptr)))
        if _hr_failed(hr_dev) or not dev_ptr.value:
            com_release(int(dev_ptr.value) if dev_ptr.value else None)
            _raise_wasapi_hr("IMMDeviceEnumerator::GetDevice", hr_dev)
        return int(dev_ptr.value)

    def _open_candidate_device(
        self, enum_ptr: int, ep: WasapiEndpointDescriptor
    ) -> WasapiRenderFormat:
        dev_ptr: int | None = None
        mix_ptr_val: int | None = None
        client_ptr: int | None = None
        render_ptr: int | None = None
        try:
            dev_ptr = self._get_device_ptr(enum_ptr, ep.endpoint_id)
            client_ptr = _activate_audio_client(dev_ptr)
            mix_ptr_val, fmt = _extract_mix_format(client_ptr, self._ole32)
            _init_wasapi_client(client_ptr, WASAPI_RENDER_FLAGS, mix_ptr_val)
            buf_sz = wintypes.UINT(0)
            hr_sz = int(
                _vtable_func(client_ptr, 4, ctypes.c_long, ctypes.POINTER(wintypes.UINT))(
                    client_ptr, ctypes.byref(buf_sz)
                )
            )
            if _hr_failed(hr_sz) or buf_sz.value == 0:
                _raise_wasapi_hr("DualSense GetBufferSize", hr_sz)
            render_ptr = _get_audio_service(client_ptr, IID_IAUDIO_RENDER_CLIENT)
            fn_get_pad, fn_get_buf, fn_rel_buf = self._resolve_render_vtable(
                client_ptr, render_ptr
            )
            hr_start = int(_vtable_func(client_ptr, 10, ctypes.c_long)(client_ptr))
            if _hr_failed(hr_start):
                _raise_wasapi_hr("DualSense render Start", hr_start)
            self._endpoint_name = ep.friendly_name or ep.endpoint_id
            self._client = client_ptr
            self._render = render_ptr
            self._fmt = fmt
            self._buf_frames = int(buf_sz.value)
            self._fn_get_pad = fn_get_pad
            self._fn_get_buf = fn_get_buf
            self._fn_rel_buf = fn_rel_buf
            client_ptr = None
            render_ptr = None
            return fmt
        except BaseException:
            com_release(render_ptr)
            com_release(client_ptr)
            raise
        finally:
            if mix_ptr_val:
                self._ole32.CoTaskMemFree(mix_ptr_val)
            com_release(dev_ptr)

    def _probe_dualsense_endpoints(self, enum_ptr: int) -> WasapiRenderFormat:
        ds_eps = [
            ep
            for ep in enumerate_wasapi_render_endpoints()
            if ep.is_dualsense and ep.endpoint_id
        ]
        if not ds_eps:
            raise OSError("No active DualSense WASAPI render endpoint (VID_054C&PID_0CE6/0DF2)")
        last_err: Exception | None = None
        for ep in ds_eps:
            try:
                return self._open_candidate_device(enum_ptr, ep)
            except (OSError, ValueError) as exc:
                if not isinstance(last_err, WasapiDeviceInvalidatedError) or isinstance(
                    exc, WasapiDeviceInvalidatedError
                ):
                    last_err = exc
        if last_err is not None:
            raise last_err
        raise OSError("No active DualSense WASAPI render endpoint (VID_054C&PID_0CE6/0DF2)")

    def open(self) -> WasapiRenderFormat:
        self.close()
        self._ole32 = _load_ole32()
        self._co_init = _co_init_mta(self._ole32)
        enum_ptr: int | None = None
        try:
            try:
                enum_ptr = _create_device_enumerator(self._ole32)
                return self._probe_dualsense_endpoints(enum_ptr)
            finally:
                # Release local COM pointers BEFORE self.close() calls CoUninitialize()
                com_release(enum_ptr)
        except BaseException:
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
        if self._fn_get_pad is None or self._fn_get_buf is None or self._fn_rel_buf is None:
            self._bind_render_vtable()
        padding = wintypes.UINT(0)
        hr_pad = int(self._fn_get_pad(self._client, ctypes.byref(padding)))
        if _hr_failed(hr_pad):
            _raise_wasapi_hr("DualSense GetCurrentPadding", hr_pad)
        avail = max(0, self._buf_frames - int(padding.value))
        to_write = min(avail, len(vcm_frames), len(stereo_frames))
        if to_write <= 0:
            return 0
        data_ptr = ctypes.c_void_p()
        hr_buf = int(self._fn_get_buf(self._render, to_write, ctypes.byref(data_ptr)))
        if _hr_failed(hr_buf) or not data_ptr.value:
            _raise_wasapi_hr("DualSense render GetBuffer", hr_buf)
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
            hr_rel = int(self._fn_rel_buf(self._render, written, 0))
        if _hr_failed(hr_rel):
            _raise_wasapi_hr("DualSense render ReleaseBuffer", hr_rel)
        return to_write

    def close(self) -> None:
        client, render = self._client, self._render
        self._client = self._render = None
        self._fmt = None
        self._buf_frames = 0
        self._fn_get_pad = self._fn_get_buf = self._fn_rel_buf = None
        try:
            _stop_and_release_client(client, render, "DualSense render")
        finally:
            if self._co_init and self._ole32:
                self._co_init = False
                self._ole32.CoUninitialize()


# Low-level wasapi_com symbols re-exported here for v0.2 backward compatibility (removal in v0.3).
__all__ = [
    "AUDCLNT_BUFFERFLAGS_SILENT",
    "AUDCLNT_E_DEVICE_INVALIDATED",
    "AUDCLNT_E_RESOURCES_INVALIDATED",
    "AUDCLNT_E_SERVICE_NOT_RUNNING",
    "AUDCLNT_SHAREMODE_SHARED",
    "AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM",
    "AUDCLNT_STREAMFLAGS_EVENTCALLBACK",
    "AUDCLNT_STREAMFLAGS_LOOPBACK",
    "AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY",
    "AUDCLNT_S_BUFFER_EMPTY",
    "CAPTURE_WAIT_TIMEOUT_MS",
    "CLSCTX_ALL",
    "CLSID_MMDEVICE_ENUMERATOR",
    "COINIT_MULTITHREADED",
    "DEVICE_STATE_ACTIVE",
    "DUALSENSE_INSTANCE_MARKERS",
    "E_CONSOLE",
    "E_RENDER",
    "IID_IAUDIO_CAPTURE_CLIENT",
    "IID_IAUDIO_CLIENT",
    "IID_IAUDIO_RENDER_CLIENT",
    "IID_IMMDEVICE_ENUMERATOR",
    "KSDATAFORMAT_SUBTYPE_IEEE_FLOAT",
    "KSDATAFORMAT_SUBTYPE_PCM",
    "PKEY_DEVICE_FRIENDLY_NAME",
    "PKEY_DEVICE_INSTANCE_ID",
    "PKEY_MMDEVICE_INSTANCE_ID",
    "PKEY_MMDEVICE_INTERFACE_PATH",
    "STGM_READ",
    "VT_LPWSTR",
    "WAIT_OBJECT_0",
    "WASAPI_LOOPBACK_CAPTURE_FLAGS",
    "WASAPI_RENDER_FLAGS",
    "WAVE_FORMAT_EXTENSIBLE",
    "WAVE_FORMAT_IEEE_FLOAT",
    "WAVE_FORMAT_PCM",
    "ComGuid",
    "PropVariant",
    "PropertyKey",
    "RenderSampleFormat",
    "WasapiDeviceInvalidatedError",
    "WasapiEndpointDescriptor",
    "WasapiRenderFormat",
    "WaveFormatEx",
    "WaveFormatExtensible",
    "Win32WasapiDualSenseRender",
    "Win32WasapiLoopbackCapture",
    "build_capture_float32_format",
    "com_release",
    "enter_pro_audio_mmcss",
    "enumerate_wasapi_render_endpoints",
    "inspect_render_mix_format",
    "is_dualsense_instance_id",
    "leave_pro_audio_mmcss",
    "make_guid",
    "pack_render_frames",
    "unpack_capture_float32_stereo",
]
