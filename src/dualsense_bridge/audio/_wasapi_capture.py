"""WASAPI audio client activation, capture draining, and format validation (Layer 1)."""

from __future__ import annotations

import array
import contextlib
import ctypes
import functools
import logging
import math
import struct
import sys
import threading
import time
from collections.abc import Callable
from ctypes import wintypes
from dataclasses import asdict, dataclass, replace
from typing import Any, Literal, Protocol

from dualsense_bridge.audio._com_primitives import (
    _INVALIDATED_HRESULTS,
    _MAX_RENDER_CHANNELS,
    _MAX_RENDER_SAMPLE_RATE,
    _MIN_RENDER_SAMPLE_RATE,
    _VOL_EPSILON,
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
    _activate_dev_volume,
    _activate_dev_volume_hr,
    _apply_endpoint_fix,
    _apply_flow_volume_fix,
    _describe_dualsense_item,
    _hr_failed,
    _iter_dualsense_flow_devices,
    _raise_wasapi_hr,
    _read_vol_pair,
    _vtable_func,
    com_release,
)
from dualsense_bridge.audio._com_primitives import (
    BtHapticsSink as BtHapticsSink,
)
from dualsense_bridge.audio._com_primitives import (
    _inspect_dualsense_capture_impl as _inspect_dualsense_capture_impl,
)
from dualsense_bridge.audio._com_primitives import (
    _set_dualsense_volume_impl as _set_dualsense_volume_impl,
)

_logger = logging.getLogger(__name__)
_REEXPORTED_VOL_HELPERS = (
    _VOL_EPSILON, _activate_dev_volume, _activate_dev_volume_hr, _apply_endpoint_fix,
    _apply_flow_volume_fix, _describe_dualsense_item, _inspect_dualsense_capture_impl,
    _iter_dualsense_flow_devices, _read_vol_pair, _set_dualsense_volume_impl,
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


def _prepare_capture_drain(
    cap_ptr: int | None, event: int | None, k32: Any,
    get_vtable: Callable[[], tuple[Any, Any, Any]],
    timeout_ms: object, is_closing: Callable[[], bool] | None,
) -> tuple[Any, Any, Any] | None:
    safe_timeout = _validate_capture_timeout_ms(timeout_ms)
    if not cap_ptr or not event or not k32:
        return None
    wait_rc = k32.WaitForSingleObject(event, safe_timeout)
    if is_closing is not None and is_closing():
        return None
    if wait_rc is not None and (int(wait_rc) & 0xFFFFFFFF) == WAIT_FAILED:
        raise WasapiDeviceInvalidatedError(
            "WASAPI capture WaitForSingleObject failed (WAIT_FAILED)",
            hresult=AUDCLNT_E_DEVICE_INVALIDATED,
        )
    fns = get_vtable()
    return None if None in fns else fns


def _next_capture_pkt_ok(
    cap_ptr: int | None, get_next: Any, pkt_len: wintypes.UINT, cur_len: int,
    next_pkt_label: str, is_closing: Callable[[], bool] | None,
) -> bool:
    if is_closing is not None and is_closing():
        return False
    hr_next = int(get_next(cap_ptr, ctypes.byref(pkt_len)))
    if _hr_failed(hr_next):
        _raise_wasapi_hr(next_pkt_label, hr_next)
    pkt_n = int(pkt_len.value)
    if pkt_n == 0:
        return False
    return not (
        cur_len
        and pkt_n <= _MAX_CAPTURE_PACKET_FRAMES
        and cur_len + pkt_n > _MAX_CAPTURE_FRAMES_PER_READ
    )


def _read_capture_stereo_planar(
    cap_ptr: int | None, event: int | None, k32: Any,
    get_vtable: Callable[[], tuple[Any, Any, Any]], *,
    timeout_ms: object, label: str, next_pkt_label: str,
    is_closing: Callable[[], bool] | None = None,
) -> tuple[list[float], list[float]]:
    fns = _prepare_capture_drain(cap_ptr, event, k32, get_vtable, timeout_ms, is_closing)
    if fns is None:
        return [], []
    get_next, get_buf, rel_buf = fns
    out_l: list[float] = []
    out_r: list[float] = []
    pkt_len, packets, zero_streak = wintypes.UINT(0), 0, 0
    while packets < _MAX_CAPTURE_PACKETS_PER_READ and len(out_l) < _MAX_CAPTURE_FRAMES_PER_READ:
        if not _next_capture_pkt_ok(
            cap_ptr, get_next, pkt_len, len(out_l), next_pkt_label, is_closing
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
    cap_ptr: int | None, event: int | None, k32: Any,
    get_vtable: Callable[[], tuple[Any, Any, Any]], *,
    timeout_ms: object, label: str, next_pkt_label: str,
    is_closing: Callable[[], bool] | None = None,
) -> list[tuple[float, float]]:
    fns = _prepare_capture_drain(cap_ptr, event, k32, get_vtable, timeout_ms, is_closing)
    if fns is None:
        return []
    get_next, get_buf, rel_buf = fns
    out: list[tuple[float, float]] = []
    pkt_len, packets, zero_streak = wintypes.UINT(0), 0, 0
    while packets < _MAX_CAPTURE_PACKETS_PER_READ and len(out) < _MAX_CAPTURE_FRAMES_PER_READ:
        if not _next_capture_pkt_ok(
            cap_ptr, get_next, pkt_len, len(out), next_pkt_label, is_closing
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


class _DeniedPidCache:
    """Bounded per-PID E_ACCESSDENIED (PPL) deny cache preventing loopback retry storms."""

    def __init__(self, *, ttl_s: float = 60.0, max_entries: int = 256) -> None:
        self._lock = threading.Lock()
        self._ttl_s = max(1.0, float(ttl_s))
        self._max_entries = max(1, int(max_entries))
        self._entries: dict[int, float] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [pid for pid, exp in self._entries.items() if exp <= now]
        for pid in expired:
            self._entries.pop(pid, None)

    def record(self, pid: int | None, *, now: float | None = None) -> None:
        if pid is None or isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            self._prune_locked(ts)
            if len(self._entries) >= self._max_entries and pid not in self._entries:
                oldest = min(self._entries, key=self._entries.__getitem__)
                self._entries.pop(oldest, None)
            self._entries[pid] = ts + self._ttl_s

    def is_denied(self, pid: int | None, *, now: float | None = None) -> bool:
        if pid is None or isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            return False
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            exp = self._entries.get(pid)
            if exp is None:
                return False
            if exp <= ts:
                self._entries.pop(pid, None)
                return False
            return True

    def snapshot(self, *, now: float | None = None) -> frozenset[int]:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            self._prune_locked(ts)
            return frozenset(self._entries)

    def clear(self, pid: int | None = None) -> None:
        with self._lock:
            if pid is None:
                self._entries.clear()
            else:
                self._entries.pop(pid, None)


_MAX_CAPTURE_UNWRAP_DEPTH: int = 16


def _extract_capture_pid(obj: object) -> int | None:
    seen: set[int] = set()
    cur: object = obj
    for _ in range(_MAX_CAPTURE_UNWRAP_DEPTH):
        if cur is None or (obj_id := id(cur)) in seen:
            return None
        seen.add(obj_id)
        raw = getattr(cur, "target_pid", None)
        if raw is None:
            raw = getattr(cur, "_target_pid", None)
        if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
            return raw
        if (cur := getattr(cur, "_inner", None)) is None:
            return None
    return None


def _open_capture_with_deny_guard(
    cap_factory: Callable[[], CaptureSource] | None,
    default_factory: Callable[[], CaptureSource] | None,
    denied_pids: _DeniedPidCache,
    fallback_cls: Callable[[], CaptureSource],
    on_attempt_pid: Callable[[int | None], None],
    *,
    mock_cls: Callable[[], CaptureSource] | None = None,
) -> tuple[CaptureSource, bool]:
    """Open capture source, falling back immediately if target PID is in deny cache."""
    if mock_cls is not None:
        on_attempt_pid(None)
        cap = cap_factory() if cap_factory else mock_cls()
        cap.open()
        return cap, False
    is_custom = cap_factory is not default_factory
    fac_pid = _extract_capture_pid(cap_factory) if is_custom else None
    if is_custom and denied_pids.is_denied(fac_pid):
        on_attempt_pid(None)
        cap = default_factory() if default_factory else fallback_cls()
        cap.open()
        return cap, True
    try:
        cap = cap_factory() if cap_factory else fallback_cls()
    except BaseException:
        on_attempt_pid(fac_pid)
        raise
    cap_pid = _extract_capture_pid(cap) if is_custom else None
    if is_custom and denied_pids.is_denied(cap_pid):
        on_attempt_pid(None)
        cap = default_factory() if default_factory else fallback_cls()
        cap.open()
        return cap, True
    on_attempt_pid(cap_pid if cap_pid is not None else fac_pid)
    cap.open()
    return cap, False


_StereoFrames = list[tuple[float, float]]
LiveSinkMode = Literal["auto", "usb_4ch", "bt_0x32", "mock"]
ResolvedSinkMode = Literal["usb_4ch", "bt_0x32", "mock"]


class CaptureSource(Protocol):
    """Abstract stereo 48 kHz capture source for live WASAPI or mock testing."""

    @property
    def endpoint_name(self) -> str: ...
    def open(self) -> None: ...
    def read_stereo_frames(self, timeout_ms: int = 10) -> _StereoFrames: ...
    def close(self) -> None: ...


class UsbRenderSink(Protocol):
    """Abstract 4-ch DualSense render sink."""

    @property
    def endpoint_name(self) -> str: ...
    def open(self) -> object: ...
    def write_frames(
        self, stereo_frames: _StereoFrames, vcm_frames: _StereoFrames, *, speaker_gain: float = 0.0
    ) -> int: ...
    def close(self) -> None: ...


_BT_HAPTICS_SINK_PROTO = BtHapticsSink


@dataclass(frozen=True, slots=True)
class LiveHapticsStatus:
    """Immutable status snapshot of the live Audio-to-Haptics worker."""

    running: bool = False
    paused: bool = False
    pause_reason: str = ""
    reconnecting: bool = False
    sink_mode: ResolvedSinkMode = "mock"
    capture_endpoint: str = ""
    render_endpoint: str = ""
    rms_left: float = 0.0
    rms_right: float = 0.0
    peak_left: float = 0.0
    peak_right: float = 0.0
    frames_processed: int = 0
    bt_packets_sent: int = 0
    mmcss_active: bool = False
    last_error: str | None = None

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class _SessionCtx:
    gen: int | None
    stop: threading.Event
    reconfig: threading.Event
    wake: threading.Event


_VALID_LIVE_SINK_MODES: frozenset[str] = frozenset({"auto", "usb_4ch", "bt_0x32", "mock"})


def _validate_live_start_args(sink_mode: object, connected: object, bt_sink: object) -> None:
    if not isinstance(sink_mode, str) or sink_mode not in _VALID_LIVE_SINK_MODES:
        raise ValueError(f"Unsupported sink_mode: {sink_mode!r}")
    if not isinstance(connected, bool):
        raise ValueError(f"connected must be a bool, got {type(connected).__name__}")
    if sink_mode == "bt_0x32" and bt_sink is None:
        raise ValueError("bt_0x32 mode requires a connected Bluetooth DualSense transport")


def _resolve_render_sample_rate(usb_render: object) -> int:
    raw = getattr(getattr(usb_render, "render_format", None), "sample_rate", 48_000)
    ok = (
        isinstance(raw, int)
        and not isinstance(raw, bool)
        and _MIN_RENDER_SAMPLE_RATE <= raw <= _MAX_RENDER_SAMPLE_RATE
    )
    return raw if ok else 48_000


def _close_live_one(obj: CaptureSource | UsbRenderSink | None, label: str, log: Any) -> None:
    if obj is not None:
        try:
            obj.close()
        except (OSError, RuntimeError) as exc:
            log.debug("%s close failed: %s", label, exc)


def _close_live_backends(
    cap: CaptureSource | None, usb_render: UsbRenderSink | None, log: Any
) -> None:
    try:
        _close_live_one(usb_render, "USB render", log)
    finally:
        _close_live_one(cap, "Capture", log)


def _write_planar_usb(
    usb_render: UsbRenderSink,
    write_pl: Callable[..., int],
    vl: list[float],
    vr: list[float],
    in_l: Any,
    in_r: Any,
    spk_gain: float,
    render_cls: type[Any],
) -> int:
    if spk_gain > 0.0 and isinstance(usb_render, render_cls):
        return int(
            usb_render.write_frames_planar(
                vl, vr, stereo_l=in_l, stereo_r=in_r, speaker_gain=spk_gain
            )
        )
    return int(write_pl(vl, vr))


def _zero_meters(st: LiveHapticsStatus) -> LiveHapticsStatus:
    return replace(st, rms_left=0.0, rms_right=0.0, peak_left=0.0, peak_right=0.0)


def _emit_access_denied(
    denied_pids: _DeniedPidCache,
    denied_pid: int | None,
    denied_cb: Callable[[int | None, str], None] | None,
    safe_err: str,
    log: Any,
) -> None:
    denied_pids.record(denied_pid)
    if denied_cb is not None:
        with contextlib.suppress(Exception):
            denied_cb(denied_pid, safe_err)
    log.warning("Process loopback denied (PID=%s), fallback: %s", denied_pid, safe_err)


def _open_usb_render_sink(
    usb_render_factory: Callable[[], UsbRenderSink] | None,
    render_cls: Callable[[], UsbRenderSink],
    is_paused: Callable[[], bool],
    ctx: _SessionCtx,
    log: Any,
) -> tuple[UsbRenderSink | None, str]:
    render: UsbRenderSink = usb_render_factory() if usb_render_factory else render_cls()
    try:
        render.open()
        if is_paused() or ctx.stop.is_set() or ctx.reconfig.is_set():
            _close_live_backends(None, render, log)
            return None, "DualSense 4-ch WASAPI (Yielded)"
        return render, render.endpoint_name or "DualSense 4-ch WASAPI"
    except BaseException:
        _close_live_backends(None, render, log)
        raise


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
