"""WASAPI audio client activation, capture draining, and format validation (Layer 1)."""

from __future__ import annotations

import array
import ctypes
import functools
import struct
import sys
from collections.abc import Callable
from ctypes import wintypes
from typing import Any

from dualsense_bridge.audio._com_primitives import (
    _INVALIDATED_HRESULTS,
    _MAX_RENDER_CHANNELS,
    _MAX_RENDER_SAMPLE_RATE,
    _MIN_RENDER_SAMPLE_RATE,
    AUDCLNT_BUFFERFLAGS_SILENT,
    AUDCLNT_E_DEVICE_INVALIDATED,
    AUDCLNT_S_BUFFER_EMPTY,
    AUDCLNT_SHAREMODE_SHARED,
    AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM,
    CLSCTX_ALL,
    IID_IAUDIO_CLIENT,
    IID_IAUDIO_CLIENT3,
    KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    KSDATAFORMAT_SUBTYPE_PCM,
    WAIT_FAILED,
    WAVE_FORMAT_EXTENSIBLE,
    WAVE_FORMAT_IEEE_FLOAT,
    WAVE_FORMAT_PCM,
    ComGuid,
    RenderSampleFormat,
    WasapiDeviceInvalidatedError,
    WasapiRenderFormat,
    WaveFormatEx,
    _hr_failed,
    _raise_wasapi_hr,
    _vtable_func,
    com_release,
)

_MAX_CAPTURE_WAIT_TIMEOUT_MS: int = 60_000
_MAX_CAPTURE_PACKETS_PER_READ: int = 64
_MAX_CAPTURE_FRAMES_PER_READ: int = 16_384
_MAX_CAPTURE_PACKET_FRAMES: int = 48_000
_MAX_CONSECUTIVE_ZERO_FRAME_PACKETS: int = 2
_UNPACK_512_F32 = struct.Struct("<1024f")


def _activate_audio_client(dev_ptr: int) -> int:
    client_ptr = ctypes.c_void_p()
    activate = _vtable_func(
        dev_ptr,
        3,
        ctypes.c_long,
        ctypes.POINTER(ComGuid),
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    )
    hr = int(
        activate(
            dev_ptr, ctypes.byref(IID_IAUDIO_CLIENT), CLSCTX_ALL, None, ctypes.byref(client_ptr)
        )
    )
    if _hr_failed(hr) or not client_ptr.value:
        com_release(int(client_ptr.value) if client_ptr.value else None)
        _raise_wasapi_hr("IMMDevice::Activate(IAudioClient)", hr)
    return int(client_ptr.value)


def _get_audio_service(client_ptr: int, riid: ComGuid) -> int:
    svc_ptr = ctypes.c_void_p()
    get_svc = _vtable_func(
        client_ptr, 14, ctypes.c_long, ctypes.POINTER(ComGuid), ctypes.POINTER(ctypes.c_void_p)
    )
    hr = int(get_svc(client_ptr, ctypes.byref(riid), ctypes.byref(svc_ptr)))
    if _hr_failed(hr) or not svc_ptr.value:
        com_release(int(svc_ptr.value) if svc_ptr.value else None)
        _raise_wasapi_hr("IAudioClient::GetService", hr)
    return int(svc_ptr.value)


def _init_wasapi_client(
    client_ptr: int, stream_flags: int, fmt_ptr: Any, duration_100ns: int = 200_000
) -> None:
    init_fn = _vtable_func(
        client_ptr,
        3,
        ctypes.c_long,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.c_int64,
        ctypes.c_int64,
        ctypes.c_void_p,
        ctypes.c_void_p,
    )
    hr = int(
        init_fn(
            client_ptr, AUDCLNT_SHAREMODE_SHARED, stream_flags, duration_100ns, 0, fmt_ptr, None
        )
    )
    if _hr_failed(hr):
        _raise_wasapi_hr("IAudioClient::Initialize", hr)


def _select_ac3_period(def_p: int, fund_p: int, min_p: int, max_p: int) -> int:
    period = min_p
    if fund_p > 0 and period % fund_p != 0:
        aligned = period + (fund_p - (period % fund_p))
        if max_p == 0 or aligned <= max_p:
            return aligned
        return def_p if def_p > 0 else period
    return period


def _init_ac3_shared_period(ac3_ptr: int, stream_flags: int, fmt_ptr: Any) -> int | None:
    u32p = ctypes.POINTER(wintypes.UINT)
    get_per = _vtable_func(ac3_ptr, 18, ctypes.c_long, ctypes.c_void_p, u32p, u32p, u32p, u32p)
    def_p, fund_p, min_p, max_p = (
        wintypes.UINT(0),
        wintypes.UINT(0),
        wintypes.UINT(0),
        wintypes.UINT(0),
    )
    hr_per = int(
        get_per(
            ac3_ptr,
            fmt_ptr,
            ctypes.byref(def_p),
            ctypes.byref(fund_p),
            ctypes.byref(min_p),
            ctypes.byref(max_p),
        )
    )
    if _hr_failed(hr_per) or min_p.value == 0:
        return None
    period = _select_ac3_period(
        int(def_p.value), int(fund_p.value), int(min_p.value), int(max_p.value)
    )
    init3 = _vtable_func(
        ac3_ptr,
        20,
        ctypes.c_long,
        wintypes.DWORD,
        wintypes.UINT,
        ctypes.c_void_p,
        ctypes.c_void_p,
    )
    hr_init = int(init3(ac3_ptr, stream_flags, period, fmt_ptr, None))
    if _hr_failed(hr_init):
        if (hr_init & 0xFFFFFFFF) in _INVALIDATED_HRESULTS:
            _raise_wasapi_hr("IAudioClient3::InitializeSharedAudioStream", hr_init)
        return None
    return period


def _try_init_wasapi_client3(client_ptr: int, stream_flags: int, fmt_ptr: Any) -> int | None:
    """Opt-in IAudioClient3 low-latency render init (slots 18/20); returns period frames or None."""
    if stream_flags & AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM:
        raise ValueError("IAudioClient3 render must never set AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM")
    ac3_out = ctypes.c_void_p()
    try:
        qi_fn = _vtable_func(
            client_ptr, 0, ctypes.c_long, ctypes.POINTER(ComGuid), ctypes.POINTER(ctypes.c_void_p)
        )
        hr_qi = int(qi_fn(client_ptr, ctypes.byref(IID_IAUDIO_CLIENT3), ctypes.byref(ac3_out)))
    except OSError:
        return None
    if _hr_failed(hr_qi) or not ac3_out.value:
        com_release(int(ac3_out.value) if ac3_out.value else None)
        return None
    ac3_ptr = int(ac3_out.value)
    try:
        return _init_ac3_shared_period(ac3_ptr, stream_flags, fmt_ptr)
    except OSError as exc:
        if isinstance(exc, WasapiDeviceInvalidatedError):
            raise
        return None
    finally:
        com_release(ac3_ptr)


def build_capture_float32_format(sample_rate: int = 48_000, channels: int = 2) -> WaveFormatEx:
    """Build packed 18-byte WAVEFORMATEX for 2-ch 48kHz IEEE float32 loopback capture."""
    if (
        isinstance(sample_rate, bool)
        or not isinstance(sample_rate, int)
        or not _MIN_RENDER_SAMPLE_RATE <= sample_rate <= _MAX_RENDER_SAMPLE_RATE
    ):
        raise ValueError(
            f"sample_rate must be an int in "
            f"[{_MIN_RENDER_SAMPLE_RATE}, {_MAX_RENDER_SAMPLE_RATE}], got {sample_rate!r}"
        )
    if (
        isinstance(channels, bool)
        or not isinstance(channels, int)
        or not 1 <= channels <= _MAX_RENDER_CHANNELS
    ):
        raise ValueError(
            f"channels must be an int in [1, {_MAX_RENDER_CHANNELS}], got {channels!r}"
        )
    bits = 32
    block_align = channels * (bits // 8)
    return WaveFormatEx(
        wFormatTag=WAVE_FORMAT_IEEE_FLOAT,
        nChannels=channels,
        nSamplesPerSec=sample_rate,
        nAvgBytesPerSec=sample_rate * block_align,
        nBlockAlign=block_align,
        wBitsPerSample=bits,
        cbSize=0,
    )


@functools.lru_cache(maxsize=32)
def _get_f32_unpacker(n_floats: int) -> struct.Struct:
    return struct.Struct(f"<{n_floats}f")


def unpack_capture_float32_planar(
    raw: bytes,
) -> tuple[tuple[float, ...] | list[float], tuple[float, ...] | list[float]]:
    """Unpack interleaved 2-ch float32 loopback PCM into planar (left, right) sequences."""
    usable = (len(raw) // 8) * 8
    if usable == 0:
        return (), ()
    if usable == 4096:
        vals = _UNPACK_512_F32.unpack_from(raw, 0)
        return vals[0::2], vals[1::2]
    if usable <= 16384:
        vals = _get_f32_unpacker(usable // 4).unpack_from(raw, 0)
        return vals[0::2], vals[1::2]
    arr = array.array("f")
    arr.frombytes(memoryview(raw)[:usable])
    if sys.byteorder != "little":
        arr.byteswap()
    return arr[0::2].tolist(), arr[1::2].tolist()


def unpack_capture_float32_stereo(raw: bytes) -> list[tuple[float, float]]:
    """Unpack interleaved 2-ch float32 loopback PCM into stereo float tuples."""
    left, right = unpack_capture_float32_planar(raw)
    return list(zip(left, right, strict=True)) if left else []


def _validate_capture_timeout_ms(timeout_ms: object) -> int:
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int):
        raise ValueError(f"timeout_ms must be an int, got {type(timeout_ms).__name__}")
    if timeout_ms > _MAX_CAPTURE_WAIT_TIMEOUT_MS:
        raise ValueError(
            f"timeout_ms must be <= {_MAX_CAPTURE_WAIT_TIMEOUT_MS}, got {timeout_ms}"
        )
    return max(1, timeout_ms)


def _drain_capture_packet(
    cap_ptr: int | None,
    get_buf: Any,
    rel_buf: Any,
    out: list[tuple[float, float]],
    *,
    label: str,
) -> bool:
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
        _raise_wasapi_hr(f"{label} GetBuffer", hr)
    if (hr & 0xFFFFFFFF) == AUDCLNT_S_BUFFER_EMPTY:
        return False
    hr_rel = 0
    try:
        n = int(frames.value)
        if n > _MAX_CAPTURE_PACKET_FRAMES:
            raise OSError(f"{label} GetBuffer returned corrupt frame count: {n}")
        if n > 0:
            if (int(flags.value) & AUDCLNT_BUFFERFLAGS_SILENT) != 0 or not data_ptr.value:
                out.extend([(0.0, 0.0)] * n)
            else:
                out.extend(unpack_capture_float32_stereo(ctypes.string_at(data_ptr.value, n * 8)))
    finally:
        hr_rel = int(rel_buf(cap_ptr, frames.value))
    if _hr_failed(hr_rel):
        _raise_wasapi_hr(f"{label} ReleaseBuffer", hr_rel)
    return True


def _drain_capture_packet_planar(
    cap_ptr: int | None,
    get_buf: Any,
    rel_buf: Any,
    out_l: list[float],
    out_r: list[float],
    *,
    label: str,
) -> bool:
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
        _raise_wasapi_hr(f"{label} GetBuffer", hr)
    if (hr & 0xFFFFFFFF) == AUDCLNT_S_BUFFER_EMPTY:
        return False
    hr_rel = 0
    try:
        n = int(frames.value)
        if n > _MAX_CAPTURE_PACKET_FRAMES:
            raise OSError(f"{label} GetBuffer returned corrupt frame count: {n}")
        if n > 0:
            if (int(flags.value) & AUDCLNT_BUFFERFLAGS_SILENT) != 0 or not data_ptr.value:
                zeros = [0.0] * n
                out_l.extend(zeros)
                out_r.extend(zeros)
            else:
                pl, pr = unpack_capture_float32_planar(ctypes.string_at(data_ptr.value, n * 8))
                out_l.extend(pl)
                out_r.extend(pr)
    finally:
        hr_rel = int(rel_buf(cap_ptr, frames.value))
    if _hr_failed(hr_rel):
        _raise_wasapi_hr(f"{label} ReleaseBuffer", hr_rel)
    return True


def _read_capture_stereo_planar(
    cap_ptr: int | None,
    event: int | None,
    k32: Any,
    get_vtable: Callable[[], tuple[Any, Any, Any]],
    *,
    timeout_ms: object,
    label: str,
    next_pkt_label: str,
) -> tuple[list[float], list[float]]:
    safe_timeout = _validate_capture_timeout_ms(timeout_ms)
    if not cap_ptr or not event or not k32:
        return [], []
    wait_rc = k32.WaitForSingleObject(event, safe_timeout)
    if wait_rc is not None and (int(wait_rc) & 0xFFFFFFFF) == WAIT_FAILED:
        raise WasapiDeviceInvalidatedError(
            "WASAPI capture WaitForSingleObject failed (WAIT_FAILED)",
            hresult=AUDCLNT_E_DEVICE_INVALIDATED,
        )
    get_next, get_buf, rel_buf = get_vtable()
    out_l: list[float] = []
    out_r: list[float] = []
    pkt_len, packets, zero_streak = wintypes.UINT(0), 0, 0
    while packets < _MAX_CAPTURE_PACKETS_PER_READ and len(out_l) < _MAX_CAPTURE_FRAMES_PER_READ:
        hr_next = int(get_next(cap_ptr, ctypes.byref(pkt_len)))
        if _hr_failed(hr_next):
            _raise_wasapi_hr(next_pkt_label, hr_next)
        pkt_n = int(pkt_len.value)
        if pkt_n == 0:
            break
        if (
            out_l
            and pkt_n <= _MAX_CAPTURE_PACKET_FRAMES
            and len(out_l) + pkt_n > _MAX_CAPTURE_FRAMES_PER_READ
        ):
            break
        before = len(out_l)
        if not _drain_capture_packet_planar(cap_ptr, get_buf, rel_buf, out_l, out_r, label=label):
            break
        packets += 1
        zero_streak = (zero_streak + 1) if len(out_l) == before else 0
        if zero_streak >= _MAX_CONSECUTIVE_ZERO_FRAME_PACKETS:
            break
    return out_l, out_r


def _read_capture_stereo_frames(
    cap_ptr: int | None,
    event: int | None,
    k32: Any,
    get_vtable: Callable[[], tuple[Any, Any, Any]],
    *,
    timeout_ms: object,
    label: str,
    next_pkt_label: str,
) -> list[tuple[float, float]]:
    safe_timeout = _validate_capture_timeout_ms(timeout_ms)
    if not cap_ptr or not event or not k32:
        return []
    wait_rc = k32.WaitForSingleObject(event, safe_timeout)
    if wait_rc is not None and (int(wait_rc) & 0xFFFFFFFF) == WAIT_FAILED:
        raise WasapiDeviceInvalidatedError(
            "WASAPI capture WaitForSingleObject failed (WAIT_FAILED)",
            hresult=AUDCLNT_E_DEVICE_INVALIDATED,
        )
    get_next, get_buf, rel_buf = get_vtable()
    out: list[tuple[float, float]] = []
    pkt_len, packets, zero_streak = wintypes.UINT(0), 0, 0
    while packets < _MAX_CAPTURE_PACKETS_PER_READ and len(out) < _MAX_CAPTURE_FRAMES_PER_READ:
        hr_next = int(get_next(cap_ptr, ctypes.byref(pkt_len)))
        if _hr_failed(hr_next):
            _raise_wasapi_hr(next_pkt_label, hr_next)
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
        if not _drain_capture_packet(cap_ptr, get_buf, rel_buf, out, label=label):
            break
        packets += 1
        zero_streak = (zero_streak + 1) if len(out) == before else 0
        if zero_streak >= _MAX_CONSECUTIVE_ZERO_FRAME_PACKETS:
            break
    return out


def _resolve_render_sample_format(
    tag: int, bits: int, subformat_bytes: bytes | None
) -> RenderSampleFormat:
    float_sub = KSDATAFORMAT_SUBTYPE_IEEE_FLOAT.to_bytes()
    pcm_sub = KSDATAFORMAT_SUBTYPE_PCM.to_bytes()
    if tag == WAVE_FORMAT_IEEE_FLOAT or (
        tag == WAVE_FORMAT_EXTENSIBLE and subformat_bytes == float_sub
    ):
        if bits != 32:
            raise ValueError(f"Unsupported IEEE float bit depth: {bits}")
        return "float32"
    if tag == WAVE_FORMAT_PCM or (tag == WAVE_FORMAT_EXTENSIBLE and subformat_bytes == pcm_sub):
        if bits != 16:
            raise ValueError(f"Unsupported PCM bit depth for render: {bits}")
        return "pcm16"
    raise ValueError(f"Unsupported DualSense WASAPI mix format tag: 0x{tag:04X}")


def inspect_render_mix_format(
    wfx: WaveFormatEx, subformat_bytes: bytes | None = None
) -> WasapiRenderFormat:
    """Validate DualSense render mix format: require 4..32 channels, detect float32 vs pcm16."""
    channels = int(wfx.nChannels)
    if channels < 4:
        raise ValueError(
            f"DualSense WASAPI render requires native >= 4 channels, got {channels} "
            "(refusing AUTOCONVERTPCM downmix)."
        )
    if channels > _MAX_RENDER_CHANNELS:
        raise ValueError(
            f"Unsupported WASAPI render channel count: {channels} (max {_MAX_RENDER_CHANNELS})"
        )
    sample_rate = int(wfx.nSamplesPerSec)
    if not _MIN_RENDER_SAMPLE_RATE <= sample_rate <= _MAX_RENDER_SAMPLE_RATE:
        raise ValueError(f"Invalid WASAPI render sample rate: {sample_rate}")
    bits = int(wfx.wBitsPerSample)
    sample_fmt = _resolve_render_sample_format(int(wfx.wFormatTag), bits, subformat_bytes)
    expected_align = channels * (bits // 8)
    actual_align = int(wfx.nBlockAlign)
    if actual_align != expected_align:
        raise ValueError(
            f"Invalid WASAPI render nBlockAlign: {actual_align} != {expected_align}"
        )
    return WasapiRenderFormat(
        channels=channels,
        sample_rate=sample_rate,
        bits_per_sample=bits,
        sample_format=sample_fmt,
    )
