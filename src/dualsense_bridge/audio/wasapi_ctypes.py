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
import contextlib
import ctypes
import logging
import math
import struct
import sys
import threading
from ctypes import wintypes
from typing import Any

from dualsense_bridge.audio.wasapi_com import (
    _MAX_RENDER_CHANNELS,
    AUDCLNT_BUFFERFLAGS_SILENT,
    AUDCLNT_E_DEVICE_INVALIDATED,
    AUDCLNT_E_ENDPOINT_CREATE_FAILED,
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
    E_NOTFOUND,
    E_RENDER,
    IID_IAUDIO_CAPTURE_CLIENT,
    IID_IAUDIO_CLIENT,
    IID_IAUDIO_CLIENT3,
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
    WAIT_FAILED,
    WAIT_OBJECT_0,
    WASAPI_LOOPBACK_CAPTURE_FLAGS,
    WASAPI_RENDER_FLAGS,
    WASAPI_RENDER_LEGACY_FLAGS,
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
    _co_uninit_if_same_thread,
    _create_device_enumerator,
    _describe_imm_device,
    _drain_capture_packet,
    _get_audio_service,
    _hr_failed,
    _init_wasapi_client,
    _load_ole32,
    _raise_wasapi_hr,
    _read_capture_stereo_frames,
    _read_capture_stereo_planar,
    _scrub_endpoint_label,
    _try_init_wasapi_client3,
    _validate_capture_timeout_ms,
    _vtable_func,
    build_capture_float32_format,
    com_release,
    enter_pro_audio_mmcss,
    enumerate_wasapi_render_endpoints,
    inspect_render_mix_format,
    is_dualsense_instance_id,
    leave_pro_audio_mmcss,
    make_guid,
    unpack_capture_float32_stereo,
)

logger = logging.getLogger(__name__)


_PACK_512X4_F32 = struct.Struct("<2048f")
_PACK_512X4_I16 = struct.Struct("<2048h")


def _clamp_f32(value: float) -> float:
    if not math.isfinite(value):
        return 0.0
    return 1.0 if value > 1.0 else (-1.0 if value < -1.0 else value)


def _clamp_i16(value: float) -> int:
    if not math.isfinite(value):
        return 0
    clamped = 1.0 if value > 1.0 else (-1.0 if value < -1.0 else value)
    return max(-32768, min(32767, round(clamped * 32767.0)))


def _sanitize_planar_f32(vals: list[float], n_frames: int) -> list[float]:
    sl = vals if len(vals) == n_frames else vals[:n_frames]
    isf = math.isfinite
    return [
        v if -1.0 <= v <= 1.0 else ((1.0 if v > 1.0 else -1.0) if isf(v) else 0.0)
        for v in sl
    ]


def _validate_speaker_gain(speaker_gain: object) -> float:
    if isinstance(speaker_gain, bool) or not isinstance(speaker_gain, (int, float)):
        raise ValueError(f"speaker_gain must be numeric, got {type(speaker_gain).__name__}")
    try:
        gain_f = float(speaker_gain)
    except OverflowError as exc:
        raise ValueError("speaker_gain numeric value exceeds float range") from exc
    return gain_f if math.isfinite(gain_f) and gain_f > 0.0 else 0.0


def pack_render_planar_f32_vcm_only(
    vcm_l: list[float], vcm_r: list[float], ch: int
) -> bytes:
    """Fast zero-tuple 4+ch float32 render packer for speaker_gain == 0.0."""
    if isinstance(ch, bool) or not isinstance(ch, int) or not 4 <= ch <= _MAX_RENDER_CHANNELS:
        raise ValueError(f"DualSense render requires ch in [4, {_MAX_RENDER_CHANNELS}], got {ch!r}")
    n_frames = min(len(vcm_l), len(vcm_r))
    if n_frames == 0:
        return b""
    out_f = array.array("f", bytes(n_frames * ch * 4))
    out_f[2::ch] = array.array("f", _sanitize_planar_f32(vcm_l, n_frames))
    out_f[3::ch] = array.array("f", _sanitize_planar_f32(vcm_r, n_frames))
    if sys.byteorder != "little":
        out_f.byteswap()
    return out_f.tobytes()


def _scale_planar_f32(samples: list[float], n_frames: int, gain: float) -> list[float]:
    isf = math.isfinite
    return [
        (1.0 if (u := s * gain) > 1.0 else (-1.0 if u < -1.0 else u)) if isf(s) else 0.0
        for s in samples[:n_frames]
    ]


def pack_render_planar_f32(
    stereo_l: list[float] | None, stereo_r: list[float] | None,
    vcm_l: list[float], vcm_r: list[float], ch: int, *, speaker_gain: float = 0.0,
) -> bytes:
    """Zero-tuple 4+ch float32 render packer with optional 3.5mm stereo ch1-2 passthrough."""
    if isinstance(ch, bool) or not isinstance(ch, int) or not 4 <= ch <= _MAX_RENDER_CHANNELS:
        raise ValueError(f"DualSense render requires ch in [4, {_MAX_RENDER_CHANNELS}], got {ch!r}")
    gain = _validate_speaker_gain(speaker_gain)
    if gain == 0.0 or stereo_l is None or stereo_r is None:
        return pack_render_planar_f32_vcm_only(vcm_l, vcm_r, ch)
    n_frames = min(len(stereo_l), len(stereo_r), len(vcm_l), len(vcm_r))
    if n_frames == 0:
        return b""
    out_f = array.array("f", bytes(n_frames * ch * 4))
    out_f[0::ch] = array.array("f", _scale_planar_f32(stereo_l, n_frames, gain))
    out_f[1::ch] = array.array("f", _scale_planar_f32(stereo_r, n_frames, gain))
    out_f[2::ch] = array.array("f", _sanitize_planar_f32(vcm_l, n_frames))
    out_f[3::ch] = array.array("f", _sanitize_planar_f32(vcm_r, n_frames))
    if sys.byteorder != "little":
        out_f.byteswap()
    return out_f.tobytes()


def _pack_render_f32_vcm_only(vcm_slice: list[tuple[float, float]], ch: int, total: int) -> bytes:
    isf = math.isfinite
    out_f = array.array("f", bytes(total * 4))
    vcm_l, vcm_r = [0.0] * len(vcm_slice), [0.0] * len(vcm_slice)
    for i, (vl, vr) in enumerate(vcm_slice):
        vcm_l[i] = vl if -1.0 <= vl <= 1.0 else ((1.0 if vl > 1.0 else -1.0) if isf(vl) else 0.0)
        vcm_r[i] = vr if -1.0 <= vr <= 1.0 else ((1.0 if vr > 1.0 else -1.0) if isf(vr) else 0.0)
    out_f[2::ch], out_f[3::ch] = array.array("f", vcm_l), array.array("f", vcm_r)
    if sys.byteorder != "little":
        out_f.byteswap()
    return out_f.tobytes()


def _pack_render_float32(
    stereo_frames: list[tuple[float, float]],
    vcm_frames: list[tuple[float, float]],
    n_frames: int,
    ch: int,
    gain: float,
) -> bytes:
    total = n_frames * ch
    vcm_slice = vcm_frames if len(vcm_frames) == n_frames else vcm_frames[:n_frames]
    if gain == 0.0:
        return _pack_render_f32_vcm_only(vcm_slice, ch, total)
    isf = math.isfinite
    buf = [0.0] * total
    st_slice = stereo_frames if len(stereo_frames) == n_frames else stereo_frames[:n_frames]
    idx = 0
    for (sl, sr), (vl, vr) in zip(st_slice, vcm_slice, strict=True):
        ul, ur = sl * gain, sr * gain
        if not (-1.0 <= ul <= 1.0):
            ul = (1.0 if ul > 1.0 else -1.0) if isf(sl) else 0.0
        if not (-1.0 <= ur <= 1.0):
            ur = (1.0 if ur > 1.0 else -1.0) if isf(sr) else 0.0
        if not (-1.0 <= vl <= 1.0):
            vl = (1.0 if vl > 1.0 else -1.0) if isf(vl) else 0.0
        if not (-1.0 <= vr <= 1.0):
            vr = (1.0 if vr > 1.0 else -1.0) if isf(vr) else 0.0
        buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3] = ul, ur, vl, vr
        idx += ch
    if total == 2048:
        return _PACK_512X4_F32.pack(*buf)
    out_f = array.array("f", buf)
    if sys.byteorder != "little":
        out_f.byteswap()
    return out_f.tobytes()


def _pack_render_pcm16(
    stereo_frames: list[tuple[float, float]],
    vcm_frames: list[tuple[float, float]],
    n_frames: int,
    ch: int,
    gain: float,
) -> bytes:
    total = n_frames * ch
    buf = [0] * total
    isf, rnd = math.isfinite, round
    vcm_slice = vcm_frames if len(vcm_frames) == n_frames else vcm_frames[:n_frames]
    if gain == 0.0:
        idx = 2
        for vl, vr in vcm_slice:
            if not (-1.0 <= vl <= 1.0):
                vl = (1.0 if vl > 1.0 else -1.0) if isf(vl) else 0.0
            if not (-1.0 <= vr <= 1.0):
                vr = (1.0 if vr > 1.0 else -1.0) if isf(vr) else 0.0
            buf[idx], buf[idx + 1] = rnd(vl * 32767.0), rnd(vr * 32767.0)
            idx += ch
    else:
        st_slice = stereo_frames if len(stereo_frames) == n_frames else stereo_frames[:n_frames]
        idx = 0
        for (sl, sr), (vl, vr) in zip(st_slice, vcm_slice, strict=True):
            ul, ur = sl * gain, sr * gain
            if not (-1.0 <= ul <= 1.0):
                ul = (1.0 if ul > 1.0 else -1.0) if isf(sl) else 0.0
            if not (-1.0 <= ur <= 1.0):
                ur = (1.0 if ur > 1.0 else -1.0) if isf(sr) else 0.0
            if not (-1.0 <= vl <= 1.0):
                vl = (1.0 if vl > 1.0 else -1.0) if isf(vl) else 0.0
            if not (-1.0 <= vr <= 1.0):
                vr = (1.0 if vr > 1.0 else -1.0) if isf(vr) else 0.0
            buf[idx], buf[idx + 1] = rnd(ul * 32767.0), rnd(ur * 32767.0)
            buf[idx + 2], buf[idx + 3] = rnd(vl * 32767.0), rnd(vr * 32767.0)
            idx += ch
    if total == 2048:
        return _PACK_512X4_I16.pack(*buf)
    out_h = array.array("h", buf)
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
    if isinstance(ch, bool) or not isinstance(ch, int) or not 4 <= ch <= _MAX_RENDER_CHANNELS:
        raise ValueError(
            f"DualSense render format requires >= 4 channels "
            f"(int in [4, {_MAX_RENDER_CHANNELS}]), got {ch!r}"
        )
    if fmt.sample_format not in ("float32", "pcm16"):
        raise ValueError(f"Unsupported DualSense render sample_format: {fmt.sample_format!r}")
    gain = _validate_speaker_gain(speaker_gain)
    n_frames = min(len(stereo_frames), len(vcm_frames))
    if n_frames == 0:
        return b""
    if fmt.sample_format == "float32":
        return _pack_render_float32(stereo_frames, vcm_frames, n_frames, ch, gain)
    return _pack_render_pcm16(stereo_frames, vcm_frames, n_frames, ch, gain)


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


def _signal_win32_event(evt: int | None, k32: Any) -> None:
    if evt and k32 is not None and callable(set_evt := getattr(k32, "SetEvent", None)):
        with contextlib.suppress(Exception):
            set_evt(evt)


def _finalize_close_resources(
    client: int | None, svc: int | None, label: str,
    evt: int | None, k32: Any, ole32: Any, co_init: bool, co_tid: int | None,
) -> None:
    try:
        _stop_and_release_client(client, svc, label)
    finally:
        try:
            if evt and k32:
                k32.CloseHandle(evt)
        finally:
            if co_init and ole32:
                _co_uninit_if_same_thread(ole32, co_tid, label)


def _commit_render_buffer(
    render: int, fn_buf: Any, fn_rel: Any, to_write: int,
    build_payload: Any, expected_bytes: int,
) -> int:
    data_ptr = ctypes.c_void_p()
    hr_buf = int(fn_buf(render, to_write, ctypes.byref(data_ptr)))
    if _hr_failed(hr_buf) or not data_ptr.value:
        _raise_wasapi_hr("DualSense render GetBuffer", hr_buf)
    written, hr_rel = 0, 0
    try:
        payload = build_payload()
        if len(payload) != expected_bytes:
            raise OSError(
                f"DualSense render payload byte mismatch: {len(payload)} != {expected_bytes}"
            )
        ctypes.memmove(data_ptr.value, payload, len(payload))
        written = to_write
    finally:
        hr_rel = int(fn_rel(render, written, 0))
    if _hr_failed(hr_rel):
        _raise_wasapi_hr("DualSense render ReleaseBuffer", hr_rel)
    return to_write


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
        self._co_init_tid: int | None = None
        self._fn_get_next: Any = None
        self._fn_get_buf: Any = None
        self._fn_rel_buf: Any = None
        self._io_cond = threading.Condition(threading.Lock())
        self._closing: bool = False
        self._io_inflight: int = 0

    def __enter__(self) -> Win32WasapiLoopbackCapture:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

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
            self._capture, 3, ctypes.c_long, ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.UINT), ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64),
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
                    self._endpoint_name = _scrub_endpoint_label(
                        desc.friendly_name, fallback="System Loopback Endpoint"
                    )
                    return dev_addr
                com_release(dev_addr)
        get_dev = _vtable_func(
            enum_ptr, 5, ctypes.c_long, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)
        )
        for ep in enumerate_wasapi_render_endpoints():
            if ep.instance_id and not ep.is_dualsense and ep.endpoint_id:
                alt_ptr = ctypes.c_void_p()
                hr_alt = int(get_dev(enum_ptr, ep.endpoint_id, ctypes.byref(alt_ptr)))
                if not _hr_failed(hr_alt) and alt_ptr.value:
                    self._endpoint_name = _scrub_endpoint_label(
                        ep.friendly_name, fallback="System Loopback Endpoint"
                    )
                    return int(alt_ptr.value)
                com_release(int(alt_ptr.value) if alt_ptr.value else None)
        raise OSError("No non-DualSense render endpoint available for loopback (loop guard)")

    def open(self) -> None:
        self.close()
        with self._io_cond:
            self._closing = False
        self._ole32 = _load_ole32()
        self._k32 = _bind_kernel32_events()
        self._co_init = _co_init_mta(self._ole32)
        self._co_init_tid = threading.get_ident() if self._co_init else None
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
                try:
                    com_release(dev_ptr)
                finally:
                    com_release(enum_ptr)
        except BaseException:
            self.close()
            raise

    def _drain_packet(
        self, get_buf: Any, rel_buf: Any, out: list[tuple[float, float]]
    ) -> bool:
        return _drain_capture_packet(
            self._capture, get_buf, rel_buf, out, label="WASAPI loopback"
        )

    def _ensure_capture_vtable(self) -> tuple[Any, Any, Any]:
        if self._fn_get_next is None or self._fn_get_buf is None or self._fn_rel_buf is None:
            self._bind_capture_vtable()
        return self._fn_get_next, self._fn_get_buf, self._fn_rel_buf

    def _begin_capture_io(self) -> tuple[int, int, Any, tuple[Any, Any, Any]] | None:
        with self._io_cond:
            if self._closing or not self._capture or not self._event or not self._k32:
                return None
            vtable = self._ensure_capture_vtable()
            if None in vtable:
                return None
            self._io_inflight += 1
            return self._capture, self._event, self._k32, vtable

    def _end_capture_io(self) -> None:
        with self._io_cond:
            self._io_inflight -= 1
            if self._io_inflight == 0:
                self._io_cond.notify_all()

    def read_stereo_planar(
        self, timeout_ms: int = CAPTURE_WAIT_TIMEOUT_MS
    ) -> tuple[list[float], list[float]]:
        safe_timeout = _validate_capture_timeout_ms(timeout_ms)
        if (snap := self._begin_capture_io()) is None:
            return [], []
        cap_ptr, evt, k32, vtable = snap
        try:
            return _read_capture_stereo_planar(
                cap_ptr, evt, k32, lambda: vtable, timeout_ms=safe_timeout,
                label="WASAPI loopback", next_pkt_label="WASAPI GetNextPacketSize",
                is_closing=lambda: self._closing,
            )
        finally:
            self._end_capture_io()

    def read_stereo_frames(
        self, timeout_ms: int = CAPTURE_WAIT_TIMEOUT_MS
    ) -> list[tuple[float, float]]:
        safe_timeout = _validate_capture_timeout_ms(timeout_ms)
        if (snap := self._begin_capture_io()) is None:
            return []
        cap_ptr, evt, k32, vtable = snap
        try:
            return _read_capture_stereo_frames(
                cap_ptr, evt, k32, lambda: vtable, timeout_ms=safe_timeout,
                label="WASAPI loopback", next_pkt_label="WASAPI GetNextPacketSize",
                is_closing=lambda: self._closing,
            )
        finally:
            self._end_capture_io()

    def close(self) -> None:
        with self._io_cond:
            self._closing = True
            evt_wake, k32_wake = self._event, self._k32
        _signal_win32_event(evt_wake, k32_wake)
        with self._io_cond:
            while self._io_inflight > 0:
                self._io_cond.wait()
            client, capture, evt, k32 = self._client, self._capture, self._event, self._k32
            ole32, co_init, co_tid = self._ole32, self._co_init, self._co_init_tid
            self._client = self._capture = self._event = self._co_init_tid = None
            self._fn_get_next = self._fn_get_buf = self._fn_rel_buf = None
            self._co_init = False
        _finalize_close_resources(client, capture, "Loopback", evt, k32, ole32, co_init, co_tid)


class Win32WasapiDualSenseRender:
    """Pure-ctypes native 4-ch WASAPI render sink strictly bound to VID_054C DualSense."""

    def __init__(self) -> None:
        self._ole32: Any = None
        self._k32: Any = None
        self._client: int | None = None
        self._render: int | None = None
        self._event: int | None = None
        self._fmt: WasapiRenderFormat | None = None
        self._buf_frames = self._period_frames = 0
        self._event_driven = self._co_init = self._closing = False
        self._endpoint_name = ""
        self._co_init_tid: int | None = None
        self._fn_get_pad: Any = None
        self._fn_get_buf: Any = None
        self._fn_rel_buf: Any = None
        self._io_cond = threading.Condition(threading.Lock())
        self._io_inflight: int = 0

    def __enter__(self) -> Win32WasapiDualSenseRender:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @property
    def endpoint_name(self) -> str:
        return self._endpoint_name

    @property
    def render_format(self) -> WasapiRenderFormat | None:
        return self._fmt

    @property
    def buffer_frames(self) -> int:
        """Return native WASAPI render ring-buffer capacity in frames."""
        return self._buf_frames

    @property
    def period_frames(self) -> int:
        """Return negotiated IAudioClient3 engine period in frames (0 on IAudioClient)."""
        return self._period_frames

    @property
    def event_driven(self) -> bool:
        """Return True when the render sink uses WASAPI EVENTCALLBACK pacing."""
        return self._event_driven

    @staticmethod
    def _resolve_render_vtable(client_ptr: int, render_ptr: int) -> tuple[Any, Any, Any]:
        p_void = ctypes.POINTER(ctypes.c_void_p)
        return (
            _vtable_func(client_ptr, 6, ctypes.c_long, ctypes.POINTER(wintypes.UINT)),
            _vtable_func(render_ptr, 3, ctypes.c_long, wintypes.UINT, p_void),
            _vtable_func(render_ptr, 4, ctypes.c_long, wintypes.UINT, wintypes.DWORD),
        )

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

    def _attach_render_event(self, client_ptr: int) -> int:
        if self._k32 is None:
            self._k32 = _bind_kernel32_events()
        evt = int(self._k32.CreateEventW(None, False, False, None) or 0)
        if not evt:
            raise OSError("Failed to create WASAPI render event handle")
        try:
            set_evt = _vtable_func(client_ptr, 13, ctypes.c_long, ctypes.c_void_p)
            hr_evt = int(set_evt(client_ptr, evt))
            if _hr_failed(hr_evt):
                _raise_wasapi_hr("DualSense SetEventHandle", hr_evt)
            return evt
        except BaseException:
            self._k32.CloseHandle(evt)
            raise

    def _init_render_client(
        self, dev_ptr: int, client_ptr: int, mix_ptr_val: int
    ) -> tuple[int, int | None, int, bool]:
        cur: int = client_ptr
        owned: int | None = client_ptr
        try:
            period = _try_init_wasapi_client3(cur, WASAPI_RENDER_FLAGS, mix_ptr_val)
            if period is not None:
                try:
                    evt = self._attach_render_event(cur)
                    owned = None
                    return cur, evt, period, True
                except OSError as exc:
                    if isinstance(exc, WasapiDeviceInvalidatedError):
                        raise
                    owned = None
                    com_release(cur)
                    cur = _activate_audio_client(dev_ptr)
                    owned = cur
            try:
                _init_wasapi_client(cur, WASAPI_RENDER_FLAGS, mix_ptr_val, duration_100ns=0)
                evt = self._attach_render_event(cur)
                owned = None
                return cur, evt, 0, True
            except OSError as exc:
                if isinstance(exc, WasapiDeviceInvalidatedError):
                    raise
                logger.debug("Event-driven WASAPI render fallback to legacy: %s", exc)
            owned = None
            com_release(cur)
            cur = _activate_audio_client(dev_ptr)
            owned = cur
            _init_wasapi_client(
                cur, WASAPI_RENDER_LEGACY_FLAGS, mix_ptr_val, duration_100ns=200_000
            )
            owned = None
            return cur, None, 0, False
        except BaseException:
            com_release(owned)
            raise

    @staticmethod
    def _read_render_buffer_size(client_ptr: int) -> int:
        buf_sz = wintypes.UINT(0)
        hr_sz = int(
            _vtable_func(client_ptr, 4, ctypes.c_long, ctypes.POINTER(wintypes.UINT))(
                client_ptr, ctypes.byref(buf_sz)
            )
        )
        if _hr_failed(hr_sz) or buf_sz.value == 0:
            _raise_wasapi_hr("DualSense GetBufferSize", hr_sz)
        return int(buf_sz.value)

    def _open_candidate_device(
        self, enum_ptr: int, ep: WasapiEndpointDescriptor
    ) -> WasapiRenderFormat:
        dev_ptr = mix_ptr_val = client_ptr = render_ptr = render_evt = None
        try:
            dev_ptr = self._get_device_ptr(enum_ptr, ep.endpoint_id)
            raw_client = _activate_audio_client(dev_ptr)
            try:
                mix_ptr_val, fmt = _extract_mix_format(raw_client, self._ole32)
            except BaseException:
                com_release(raw_client)
                raise
            client_ptr, render_evt, period, ev_mode = self._init_render_client(
                dev_ptr, raw_client, mix_ptr_val
            )
            buf_frames = self._read_render_buffer_size(client_ptr)
            render_ptr = _get_audio_service(client_ptr, IID_IAUDIO_RENDER_CLIENT)
            fns = self._resolve_render_vtable(client_ptr, render_ptr)
            hr_start = int(_vtable_func(client_ptr, 10, ctypes.c_long)(client_ptr))
            if _hr_failed(hr_start):
                _raise_wasapi_hr("DualSense render Start", hr_start)
            self._endpoint_name = _scrub_endpoint_label(
                ep.friendly_name, fallback="DualSense 4-ch WASAPI"
            )
            self._client, self._render, self._fmt = client_ptr, render_ptr, fmt
            self._event, self._period_frames, self._event_driven = render_evt, period, ev_mode
            self._buf_frames = buf_frames
            self._fn_get_pad, self._fn_get_buf, self._fn_rel_buf = fns
            client_ptr = render_ptr = render_evt = None
            return fmt
        except BaseException:
            try:
                try:
                    com_release(render_ptr)
                finally:
                    com_release(client_ptr)
            finally:
                if render_evt and self._k32:
                    self._k32.CloseHandle(render_evt)
            raise
        finally:
            try:
                if mix_ptr_val:
                    self._ole32.CoTaskMemFree(mix_ptr_val)
            finally:
                com_release(dev_ptr)

    def _probe_dualsense_endpoints(self, enum_ptr: int) -> WasapiRenderFormat:
        ds_eps = [
            ep
            for ep in enumerate_wasapi_render_endpoints()
            if ep.is_dualsense and ep.endpoint_id
        ]
        if not ds_eps:
            raise WasapiDeviceInvalidatedError(
                "No active DualSense WASAPI render endpoint (VID_054C&PID_0CE6/0DF2)",
                hresult=E_NOTFOUND,
            )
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
        raise WasapiDeviceInvalidatedError(
            "No active DualSense WASAPI render endpoint (VID_054C&PID_0CE6/0DF2)",
            hresult=E_NOTFOUND,
        )

    def open(self) -> WasapiRenderFormat:
        self.close()
        with self._io_cond:
            self._closing = False
        self._ole32 = _load_ole32()
        self._k32 = _bind_kernel32_events()
        self._co_init = _co_init_mta(self._ole32)
        self._co_init_tid = threading.get_ident() if self._co_init else None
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

    def _acquire_render_avail_frames_snap(
        self, requested_frames: int, client: int, fn_get_pad: Any, fmt: WasapiRenderFormat | None,
        buf_frames: int, period_frames: int, event_driven: bool, event: int | None, k32: Any,
    ) -> int:
        if requested_frames <= 0 or self._closing:
            return 0
        padding = wintypes.UINT(0)
        hr_pad = int(fn_get_pad(client, ctypes.byref(padding)))
        if _hr_failed(hr_pad):
            _raise_wasapi_hr("DualSense GetCurrentPadding", hr_pad)
        sr = fmt.sample_rate if fmt is not None else 48_000
        pad_cap = (
            max(2 * period_frames, max(1, (sr * 10) // 1000))
            if period_frames > 0 else max(1, (sr * 20) // 1000)
        )
        max_pad = min(buf_frames, pad_cap) if event_driven else buf_frames
        avail = max(0, max_pad - int(padding.value))
        if avail <= 0 and event and k32:
            p_ms = round((period_frames * 1000.0) / sr) if period_frames > 0 else 10
            wait_res = int(k32.WaitForSingleObject(event, max(2, min(20, p_ms))))
            if self._closing:
                return 0
            if (wait_res & 0xFFFFFFFF) == WAIT_FAILED:
                raise WasapiDeviceInvalidatedError(
                    "WASAPI render WaitForSingleObject failed (WAIT_FAILED)",
                    hresult=AUDCLNT_E_DEVICE_INVALIDATED,
                )
            if wait_res == WAIT_OBJECT_0:
                hr_pad = int(fn_get_pad(client, ctypes.byref(padding)))
                if _hr_failed(hr_pad):
                    _raise_wasapi_hr("DualSense GetCurrentPadding", hr_pad)
                avail = max(0, max_pad - int(padding.value))
        return min(avail, requested_frames)

    def _acquire_render_avail_frames(self, requested_frames: int) -> int:
        if requested_frames <= 0 or not self._client or self._fn_get_pad is None:
            return 0
        return self._acquire_render_avail_frames_snap(
            requested_frames, self._client, self._fn_get_pad, self._fmt,
            self._buf_frames, self._period_frames, self._event_driven, self._event, self._k32,
        )

    def _begin_render_io(
        self, *, require_float32: bool
    ) -> tuple[int, int, WasapiRenderFormat, int, int, bool, int | None, Any, Any, Any, Any] | None:
        with self._io_cond:
            if (
                self._closing or not self._client or not self._render or self._fmt is None
                or (require_float32 and self._fmt.sample_format != "float32")
            ):
                return None
            if None in (self._fn_get_pad, self._fn_get_buf, self._fn_rel_buf):
                self._bind_render_vtable()
            if None in (self._fn_get_pad, self._fn_get_buf, self._fn_rel_buf):
                return None
            self._io_inflight += 1
            return (
                self._client, self._render, self._fmt, self._buf_frames, self._period_frames,
                self._event_driven, self._event, self._k32,
                self._fn_get_pad, self._fn_get_buf, self._fn_rel_buf,
            )

    def _end_render_io(self) -> None:
        with self._io_cond:
            self._io_inflight -= 1
            if self._io_inflight == 0:
                self._io_cond.notify_all()

    def write_frames_planar(
        self, vcm_l: list[float], vcm_r: list[float], *,
        stereo_l: list[float] | None = None, stereo_r: list[float] | None = None,
        speaker_gain: float = 0.0,
    ) -> int:
        """Zero-tuple float32 write path (VCM-only at gain 0.0, or 3.5mm headset passthrough)."""
        gain = _validate_speaker_gain(speaker_gain)
        req = min(len(vcm_l), len(vcm_r))
        if stereo_l is not None and stereo_r is not None and gain > 0.0:
            req = min(req, len(stereo_l), len(stereo_r))
        if req <= 0 or (snap := self._begin_render_io(require_float32=True)) is None:
            return 0
        cli, ren, fmt, buf_f, per_f, ev_d, evt, k32, fn_pad, fn_buf, fn_rel = snap
        try:
            to_write = self._acquire_render_avail_frames_snap(
                req, cli, fn_pad, fmt, buf_f, per_f, ev_d, evt, k32
            )
            if to_write <= 0 or self._closing:
                return 0
            return _commit_render_buffer(
                ren, fn_buf, fn_rel, to_write,
                lambda: pack_render_planar_f32(
                    stereo_l[:to_write] if stereo_l is not None else None,
                    stereo_r[:to_write] if stereo_r is not None else None,
                    vcm_l[:to_write], vcm_r[:to_write], fmt.channels, speaker_gain=gain,
                ),
                to_write * fmt.channels * 4,
            )
        finally:
            self._end_render_io()

    def write_frames(
        self, stereo_frames: list[tuple[float, float]], vcm_frames: list[tuple[float, float]],
        *, speaker_gain: float = 0.0,
    ) -> int:
        gain = _validate_speaker_gain(speaker_gain)
        req = min(len(vcm_frames), len(stereo_frames))
        if req <= 0 or (snap := self._begin_render_io(require_float32=False)) is None:
            return 0
        cli, ren, fmt, buf_f, per_f, ev_d, evt, k32, fn_pad, fn_buf, fn_rel = snap
        try:
            to_write = self._acquire_render_avail_frames_snap(
                req, cli, fn_pad, fmt, buf_f, per_f, ev_d, evt, k32
            )
            if to_write <= 0 or self._closing:
                return 0
            return _commit_render_buffer(
                ren, fn_buf, fn_rel, to_write,
                lambda: pack_render_frames(
                    stereo_frames[:to_write], vcm_frames[:to_write], fmt, speaker_gain=gain
                ),
                to_write * fmt.channels * (fmt.bits_per_sample // 8),
            )
        finally:
            self._end_render_io()

    def close(self) -> None:
        with self._io_cond:
            self._closing = True
            evt_wake, k32_wake = self._event, self._k32
        _signal_win32_event(evt_wake, k32_wake)
        with self._io_cond:
            while self._io_inflight > 0:
                self._io_cond.wait()
            client, render, evt, k32 = self._client, self._render, self._event, self._k32
            ole32, co_init, co_tid = self._ole32, self._co_init, self._co_init_tid
            self._client = self._render = self._event = self._fmt = self._co_init_tid = None
            self._buf_frames = self._period_frames = 0
            self._event_driven = self._co_init = False
            self._fn_get_pad = self._fn_get_buf = self._fn_rel_buf = None
        _finalize_close_resources(
            client, render, "DualSense render", evt, k32, ole32, co_init, co_tid
        )


# Low-level wasapi_com symbols re-exported here for v0.2 backward compatibility (removal in v0.3).
__all__ = [
    "AUDCLNT_BUFFERFLAGS_SILENT", "AUDCLNT_E_DEVICE_INVALIDATED",
    "AUDCLNT_E_ENDPOINT_CREATE_FAILED", "AUDCLNT_E_RESOURCES_INVALIDATED",
    "AUDCLNT_E_SERVICE_NOT_RUNNING", "AUDCLNT_SHAREMODE_SHARED",
    "AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM", "AUDCLNT_STREAMFLAGS_EVENTCALLBACK",
    "AUDCLNT_STREAMFLAGS_LOOPBACK", "AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY",
    "AUDCLNT_S_BUFFER_EMPTY", "CAPTURE_WAIT_TIMEOUT_MS", "CLSCTX_ALL",
    "CLSID_MMDEVICE_ENUMERATOR", "COINIT_MULTITHREADED", "DEVICE_STATE_ACTIVE",
    "DUALSENSE_INSTANCE_MARKERS", "E_CONSOLE", "E_NOTFOUND", "E_RENDER",
    "IID_IAUDIO_CAPTURE_CLIENT", "IID_IAUDIO_CLIENT", "IID_IAUDIO_CLIENT3",
    "IID_IAUDIO_RENDER_CLIENT", "IID_IMMDEVICE_ENUMERATOR",
    "KSDATAFORMAT_SUBTYPE_IEEE_FLOAT", "KSDATAFORMAT_SUBTYPE_PCM",
    "PKEY_DEVICE_FRIENDLY_NAME", "PKEY_DEVICE_INSTANCE_ID",
    "PKEY_MMDEVICE_INSTANCE_ID", "PKEY_MMDEVICE_INTERFACE_PATH",
    "STGM_READ", "VT_LPWSTR", "WAIT_FAILED", "WAIT_OBJECT_0",
    "WASAPI_LOOPBACK_CAPTURE_FLAGS", "WASAPI_RENDER_FLAGS",
    "WASAPI_RENDER_LEGACY_FLAGS", "WAVE_FORMAT_EXTENSIBLE",
    "WAVE_FORMAT_IEEE_FLOAT", "WAVE_FORMAT_PCM", "ComGuid", "PropVariant",
    "PropertyKey", "RenderSampleFormat", "WasapiDeviceInvalidatedError",
    "WasapiEndpointDescriptor", "WasapiRenderFormat", "WaveFormatEx",
    "WaveFormatExtensible", "Win32WasapiDualSenseRender",
    "Win32WasapiLoopbackCapture", "build_capture_float32_format",
    "com_release", "enter_pro_audio_mmcss", "enumerate_wasapi_render_endpoints",
    "inspect_render_mix_format", "is_dualsense_instance_id",
    "leave_pro_audio_mmcss", "make_guid", "pack_render_frames",
    "pack_render_planar_f32", "pack_render_planar_f32_vcm_only",
    "unpack_capture_float32_stereo",
]
